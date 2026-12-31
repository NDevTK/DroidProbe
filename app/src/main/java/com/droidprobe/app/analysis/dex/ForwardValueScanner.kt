package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction3rc
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.PackedSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.SparseSwitchPayload
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference

/**
 * CFG-aware forward-scanning utility for detecting possible values after API calls.
 *
 * Uses [MethodCFG] successor edges to walk all reachable instructions from a
 * starting point, following actual control flow rather than a fixed instruction
 * window. This eliminates arbitrary window limits and correctly handles branches,
 * loops, and non-linear control flow.
 *
 * Used by both [UriPatternExtractor] (getQueryParameter, Map.get results)
 * and [IntentExtraExtractor] (getXxxExtra results).
 */
object ForwardValueScanner {

    data class ValueScanResult(
        val values: List<String>,
        val detectedType: String?,
        val convertedResultReg: Int?,
        val convertedResultIndex: Int?,
        /** Field reference if the tracked value was stored via iput-object (for field tracking). */
        val storedToField: String? = null
    )

    /**
     * BFS state: instruction index + which register currently holds the tracked value.
     * Different CFG paths may rename the register (move-object, move-result-object),
     * so each path carries its own tracked register.
     */
    private data class RegState(val index: Int, val reg: Int)

    /**
     * Scan forward from [startIndex] using CFG [successors] edges, tracking [resultReg]
     * through all reachable paths to detect:
     * - String comparisons: equals / equalsIgnoreCase / TextUtils.equals / Objects.equals / Intrinsics.areEqual
     * - String prefix checks: startsWith
     * - Type conversions: Integer.parseInt → type="int", Boolean.parseBoolean → type="boolean"
     * - URI component checks: Uri.getHost/getScheme/getPath → equals (qualified as full URLs)
     *
     * Tracks the register through move-object, check-cast, and method call results.
     * Each CFG path stops when the tracked register is overwritten; terminal
     * instructions (RETURN/THROW) have no successors and stop naturally.
     */
    fun scanStringValues(
        instructions: List<Instruction>,
        startIndex: Int,
        resultReg: Int,
        cfgStrings: Array<Map<Int, String>?>,
        successors: Array<IntArray>
    ): ValueScanResult {
        val values = mutableSetOf<String>()
        var detectedType: String? = null
        var convertedResultReg: Int? = null
        var convertedResultIndex: Int? = null
        var storedToField: String? = null

        val queue = ArrayDeque<RegState>()
        val visited = mutableSetOf<RegState>()

        if (startIndex in instructions.indices) {
            val initial = RegState(startIndex, resultReg)
            queue.add(initial)
            visited.add(initial)
        }

        while (queue.isNotEmpty()) {
            val (i, trackedReg) = queue.removeFirst()
            val instr = instructions[i]
            var nextReg = trackedReg
            var enqueue = true

            // Track move-object: handle both aliasing (src == tracked) and overwrite (dst == tracked)
            if (DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction) {
                when {
                    instr.registerB == trackedReg -> {
                        // Value copied into registerA; both registerA and original trackedReg now hold it
                        enqueueRegSuccessors(queue, visited, successors, i, instr.registerA)
                        if (instr.registerA != trackedReg) {
                            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                        }
                    }
                    instr.registerA == trackedReg -> {
                        // Tracked register was overwritten with an unrelated register — kill this path
                    }
                    else -> {
                        enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                    }
                }
                continue
            }

            // check-cast: value stays in same register
            if (instr.opcode == Opcode.CHECK_CAST) {
                enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                continue
            }

            // Track through move-result-object after method calls on the tracked register.
            // Skip update if the previous instruction was a Uri component call or hashCode
            // (we want to keep tracking the original Uri/String register).
            if (instr.opcode == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction && i > 0) {
                val prev = instructions[i - 1]
                val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                val skipUpdate = prevRef != null && (
                    (prevRef.definingClass == "Landroid/net/Uri;" &&
                        prevRef.name in URI_COMPONENT_METHODS && prevRef.parameterTypes.isEmpty()) ||
                    (prevRef.definingClass == "Ljava/lang/String;" &&
                        prevRef.name == "hashCode" && prevRef.parameterTypes.isEmpty())
                )
                val prevArg0 = DexUtils.getArgReg(prev, 0)
                if (!skipUpdate && prevArg0 == trackedReg) {
                    enqueueRegSuccessors(queue, visited, successors, i, instr.registerA)
                    if (instr.registerA != trackedReg) {
                        enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                    }
                } else if (instr.registerA == trackedReg) {
                    // Tracked register was overwritten by an unrelated return value — kill this path
                } else {
                    enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                }
                continue
            }

            // Record field stores of tracked value (for caller field-tracking pass)
            if (instr.opcode == Opcode.IPUT_OBJECT &&
                instr is TwoRegisterInstruction && instr.registerA == trackedReg &&
                instr is ReferenceInstruction
            ) {
                val ref = instr.reference
                if (ref is FieldReference && storedToField == null) {
                    storedToField = "${ref.definingClass}->${ref.name}:${ref.type}"
                }
                enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                continue
            }

            // Stop THIS PATH if tracked register is overwritten (including wide register pairs)
            if (DexUtils.overwritesRegister(instr, trackedReg)) {
                continue
            }

            // Process method calls for value detection (supports both Instruction35c and Instruction3rc)
            if (instr is ReferenceInstruction && (instr is Instruction35c || instr is Instruction3rc)) {
                val ref = instr.reference
                if (ref is MethodReference) {
                    val regStrings = cfgStrings[i]
                    val arg0 = DexUtils.getArgReg(instr, 0)
                    val arg1 = DexUtils.getArgReg(instr, 1)
                    if (regStrings != null) {
                        // Integer.parseInt(String) or Integer.valueOf(String)
                        if (ref.definingClass == "Ljava/lang/Integer;" &&
                            (ref.name == "parseInt" || ref.name == "valueOf") &&
                            ref.parameterTypes.size == 1 && arg0 == trackedReg
                        ) {
                            detectedType = "int"
                            val intReg = getMoveResultRegister(instructions, i)
                            if (intReg != null) {
                                convertedResultReg = intReg
                                convertedResultIndex = i + 2
                            }
                        }

                        // Boolean.parseBoolean(String)
                        if (ref.definingClass == "Ljava/lang/Boolean;" &&
                            ref.name == "parseBoolean" && ref.parameterTypes.size == 1 &&
                            arg0 == trackedReg
                        ) {
                            detectedType = "boolean"
                            values.addAll(listOf("true", "false"))
                        }

                        // Uri.getHost / getScheme / getPath on a parsed Uri register
                        if (ref.definingClass == "Landroid/net/Uri;" &&
                            ref.name in URI_COMPONENT_METHODS &&
                            ref.parameterTypes.isEmpty() && arg0 == trackedReg
                        ) {
                            val componentReg = getMoveResultRegister(instructions, i)
                            if (componentReg != null) {
                                collectUriComponentValues(
                                    values, instructions, i + 2, componentReg, cfgStrings, ref.name, successors
                                )
                            }
                        }

                        // String.hashCode() — compiled string switch: hashCode → switch → equals branches
                        if (ref.definingClass == "Ljava/lang/String;" && ref.name == "hashCode" &&
                            ref.parameterTypes.isEmpty() && arg0 == trackedReg
                        ) {
                            values.addAll(
                                scanStringSwitchValues(instructions, i + 1, trackedReg, cfgStrings, successors)
                            )
                            enqueue = false
                        }

                        // String.equals / equalsIgnoreCase
                        if (ref.definingClass == "Ljava/lang/String;" &&
                            (ref.name == "equals" || ref.name == "equalsIgnoreCase")
                        ) {
                            extractComparedValue(arg0, arg1, trackedReg, regStrings)?.let { values.add(it) }
                        }

                        // TextUtils.equals
                        if (ref.definingClass == "Landroid/text/TextUtils;" && ref.name == "equals") {
                            extractComparedValue(arg0, arg1, trackedReg, regStrings)?.let { values.add(it) }
                        }

                        // Objects.equals (desugared j$.util.Objects or java.util.Objects) — 2-param static
                        if (ref.name == "equals" && ref.parameterTypes.size == 2 &&
                            ref.definingClass.endsWith("/Objects;")
                        ) {
                            extractComparedValue(arg0, arg1, trackedReg, regStrings)?.let { values.add(it) }
                        }

                        // Kotlin == compiles to Intrinsics.areEqual(Object, Object) — 2-param static
                        if (ref.name == "areEqual" && ref.parameterTypes.size == 2 &&
                            ref.definingClass == "Lkotlin/jvm/internal/Intrinsics;"
                        ) {
                            extractComparedValue(arg0, arg1, trackedReg, regStrings)?.let { values.add(it) }
                        }

                        // String.startsWith (Java direct call)
                        if (ref.definingClass == "Ljava/lang/String;" && ref.name == "startsWith" &&
                            ref.parameterTypes.size == 1 && arg0 == trackedReg && arg1 != null
                        ) {
                            regStrings[arg1]?.let { values.add(it) }
                        }
                        // Kotlin StringsKt.startsWith$default(self, prefix, ignoreCase, flags, handler)
                        if (ref.definingClass == "Lkotlin/text/StringsKt;" &&
                            ref.name == "startsWith\$default" &&
                            arg0 == trackedReg && arg1 != null
                        ) {
                            regStrings[arg1]?.let { values.add(it) }
                        }
                    }
                }
            }

            // Enqueue successors with current tracked register
            if (enqueue) {
                enqueueRegSuccessors(queue, visited, successors, i, nextReg)
            }
        }

        return ValueScanResult(values.toList(), detectedType, convertedResultReg, convertedResultIndex, storedToField)
    }

    /**
     * Scan forward from [startIndex] using CFG [successors] for integer value
     * comparisons on [resultReg]:
     * - packed-switch / sparse-switch → extract all case keys
     * - if-eq / if-ne vs int constant → extract compared value
     *
     * Tracks `move` aliases and stops each path when the tracked register is overwritten.
     */
    fun scanIntValues(
        instructions: List<Instruction>,
        startIndex: Int,
        resultReg: Int,
        successors: Array<IntArray>,
        cfgInts: Array<Map<Int, Int>?>
    ): List<String> {
        val values = mutableSetOf<String>()
        val visited = mutableSetOf<RegState>()
        val queue = ArrayDeque<RegState>()

        if (startIndex in instructions.indices) {
            val initial = RegState(startIndex, resultReg)
            queue.add(initial)
            visited.add(initial)
        }

        while (queue.isNotEmpty()) {
            val (i, trackedReg) = queue.removeFirst()
            val instr = instructions[i]

            // Track int move aliases and overwrite kills
            if (DexUtils.isMoveInt(instr.opcode) && instr is TwoRegisterInstruction) {
                when {
                    instr.registerB == trackedReg -> {
                        enqueueRegSuccessors(queue, visited, successors, i, instr.registerA)
                        if (instr.registerA != trackedReg) {
                            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                        }
                    }
                    instr.registerA == trackedReg -> {
                        // Overwritten with unrelated value — kill this path
                    }
                    else -> {
                        enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                    }
                }
                continue
            }

            // Stop this path if tracked register is overwritten (including wide pairs)
            if (DexUtils.overwritesRegister(instr, trackedReg)) {
                continue
            }

            // packed-switch / sparse-switch on tracked register
            if (instr.opcode == Opcode.PACKED_SWITCH || instr.opcode == Opcode.SPARSE_SWITCH) {
                if (instr is OneRegisterInstruction && instr.registerA == trackedReg) {
                    findSwitchPayload(instructions, i)?.let { keys ->
                        values.addAll(keys.map { it.toString() })
                    }
                    continue
                }
            }

            // if-eq / if-ne comparisons with CFG-resolved int constants
            if (instr.opcode == Opcode.IF_EQ || instr.opcode == Opcode.IF_NE) {
                if (instr is TwoRegisterInstruction) {
                    val otherReg = when {
                        instr.registerA == trackedReg -> instr.registerB
                        instr.registerB == trackedReg -> instr.registerA
                        else -> null
                    }
                    if (otherReg != null) {
                        cfgInts[i]?.get(otherReg)?.let {
                            values.add(it.toString())
                        }
                    }
                }
            }

            // if-eqz / if-nez: implicit comparison to 0
            if (instr.opcode == Opcode.IF_EQZ || instr.opcode == Opcode.IF_NEZ) {
                if (instr is OneRegisterInstruction && instr.registerA == trackedReg) {
                    values.add("0")
                }
            }

            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
        }
        return values.toList()
    }

    /** Get move-result / move-result-object / move-result-wide register after a call. */
    fun getMoveResultRegister(instructions: List<Instruction>, callIndex: Int): Int? {
        if (callIndex + 1 >= instructions.size) return null
        val next = instructions[callIndex + 1]
        if (next.opcode == Opcode.MOVE_RESULT || next.opcode == Opcode.MOVE_RESULT_OBJECT ||
            next.opcode == Opcode.MOVE_RESULT_WIDE
        ) {
            return (next as? OneRegisterInstruction)?.registerA
        }
        return null
    }

    /**
     * Follow an int register into a called method and scan for int comparisons there.
     * Detects patterns like: invoke-static {intReg}, Lsome/Enum;->fromValue(I)Lsome/Enum;
     * and scans the target method for if-eqz/if-eq/switch patterns on the parameter.
     */
    fun resolveEnumValues(
        classIndex: Map<String, DexBackedClassDef>,
        instructions: List<Instruction>,
        startIndex: Int,
        intReg: Int,
        successors: Array<IntArray>
    ): List<String> {
        val visited = mutableSetOf<RegState>()
        val queue = ArrayDeque<RegState>()

        if (startIndex in instructions.indices) {
            val initial = RegState(startIndex, intReg)
            queue.add(initial)
            visited.add(initial)
        }

        while (queue.isNotEmpty()) {
            val (i, trackedReg) = queue.removeFirst()
            val instr = instructions[i]

            if (DexUtils.isMoveInt(instr.opcode) && instr is TwoRegisterInstruction) {
                when {
                    instr.registerB == trackedReg -> {
                        enqueueRegSuccessors(queue, visited, successors, i, instr.registerA)
                        if (instr.registerA != trackedReg) {
                            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                        }
                    }
                    instr.registerA == trackedReg -> Unit
                    else -> enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                }
                continue
            }

            if (DexUtils.overwritesRegister(instr, trackedReg)) {
                continue
            }

            if (instr is ReferenceInstruction && (instr is Instruction35c || instr is Instruction3rc)) {
                val ref = instr.reference
                if (ref is MethodReference && !DexUtils.isFrameworkClass(ref.definingClass)) {
                    val isStatic = instr.opcode == Opcode.INVOKE_STATIC ||
                        instr.opcode == Opcode.INVOKE_STATIC_RANGE
                    val argCount = when (instr) {
                        is Instruction35c -> instr.registerCount
                        is Instruction3rc -> instr.registerCount
                        else -> 0
                    }

                    val targetClass = classIndex[ref.definingClass]
                    val targetMethod = targetClass?.methods?.find { m ->
                        m.name == ref.name &&
                            m.returnType == ref.returnType &&
                            m.parameterTypes.size == ref.parameterTypes.size &&
                            m.parameterTypes.zip(ref.parameterTypes).all { (a, b) -> a.toString() == b.toString() }
                    }
                    val impl = targetMethod?.implementation
                    if (impl != null) {
                        val targetIsStatic = targetMethod.accessFlags and 0x0008 != 0
                        val paramSize = computeParamSize(ref, targetIsStatic)
                        var targetInstructions: List<Instruction>? = null
                        var targetCfg: MethodCFG? = null
                        var targetCfgInts: Array<Map<Int, Int>?>? = null

                        for (wordPos in 0 until argCount) {
                            if (DexUtils.getArgReg(instr, wordPos) != trackedReg) continue
                            val paramIndex = DexUtils.wordPosToParamIndex(ref, isStatic, wordPos) ?: continue
                            val paramType = ref.parameterTypes[paramIndex].toString()
                            if (paramType != "I" && paramType != "S" && paramType != "B") continue

                            val regOffset = DexUtils.paramIndexToWordPos(ref.parameterTypes, targetIsStatic, paramIndex)
                            val paramReg = impl.registerCount - paramSize + regOffset

                            if (targetInstructions == null) {
                                targetInstructions = impl.instructions.toList()
                                targetCfg = MethodCFG(targetInstructions, impl.tryBlocks)
                                targetCfgInts = targetCfg!!.computeIntRegisters()
                            }
                            val result = scanIntValues(targetInstructions, 0, paramReg, targetCfg!!.successors, targetCfgInts!!)
                            if (result.isNotEmpty()) return result
                        }
                    }
                }
            }

            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
        }
        return emptyList()
    }

    /**
     * Follow a string register into a called method and scan for string comparisons there.
     * Mirrors [resolveEnumValues] but for String parameters — detects equals() comparisons
     * and string switch (hashCode + equals) patterns in the target method.
     */
    fun resolveStringEnumValues(
        classIndex: Map<String, DexBackedClassDef>,
        instructions: List<Instruction>,
        startIndex: Int,
        stringReg: Int,
        cfgStrings: Array<Map<Int, String>?>,
        successors: Array<IntArray>
    ): List<String> {
        val visited = mutableSetOf<RegState>()
        val queue = ArrayDeque<RegState>()

        if (startIndex in instructions.indices) {
            val initial = RegState(startIndex, stringReg)
            queue.add(initial)
            visited.add(initial)
        }

        while (queue.isNotEmpty()) {
            val (i, trackedReg) = queue.removeFirst()
            val instr = instructions[i]

            if (DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction) {
                when {
                    instr.registerB == trackedReg -> {
                        enqueueRegSuccessors(queue, visited, successors, i, instr.registerA)
                        if (instr.registerA != trackedReg) {
                            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                        }
                    }
                    instr.registerA == trackedReg -> Unit
                    else -> enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                }
                continue
            }

            if (DexUtils.overwritesRegister(instr, trackedReg)) {
                continue
            }

            if (instr is ReferenceInstruction && (instr is Instruction35c || instr is Instruction3rc)) {
                val ref = instr.reference
                if (ref is MethodReference && !DexUtils.isFrameworkClass(ref.definingClass)) {
                    val isStatic = instr.opcode == Opcode.INVOKE_STATIC ||
                        instr.opcode == Opcode.INVOKE_STATIC_RANGE
                    val argCount = when (instr) {
                        is Instruction35c -> instr.registerCount
                        is Instruction3rc -> instr.registerCount
                        else -> 0
                    }

                    val targetClass = classIndex[ref.definingClass]
                    val targetMethod = targetClass?.methods?.find { m ->
                        m.name == ref.name &&
                            m.returnType == ref.returnType &&
                            m.parameterTypes.size == ref.parameterTypes.size &&
                            m.parameterTypes.zip(ref.parameterTypes).all { (a, b) -> a.toString() == b.toString() }
                    }
                    val impl = targetMethod?.implementation
                    if (impl != null) {
                        val targetIsStatic = targetMethod.accessFlags and 0x0008 != 0
                        val paramSize = computeParamSize(ref, targetIsStatic)
                        var targetInstructions: List<Instruction>? = null
                        var targetCfg: MethodCFG? = null
                        var targetCfgStrings: Array<Map<Int, String>?>? = null

                        for (wordPos in 0 until argCount) {
                            if (DexUtils.getArgReg(instr, wordPos) != trackedReg) continue
                            val paramIndex = DexUtils.wordPosToParamIndex(ref, isStatic, wordPos) ?: continue
                            val paramType = ref.parameterTypes[paramIndex].toString()
                            if (paramType != "Ljava/lang/String;") continue

                            val regOffset = DexUtils.paramIndexToWordPos(ref.parameterTypes, targetIsStatic, paramIndex)
                            val paramReg = impl.registerCount - paramSize + regOffset

                            if (targetInstructions == null) {
                                targetInstructions = impl.instructions.toList()
                                targetCfg = MethodCFG(targetInstructions, impl.tryBlocks)
                                targetCfgStrings = targetCfg.computeStringRegisters()
                            }

                            // First try: CFG-aware scan for string switch (hashCode + equals)
                            val switchValues = scanStringSwitchValues(
                                targetInstructions, 0, paramReg, targetCfgStrings!!, targetCfg!!.successors
                            )
                            if (switchValues.isNotEmpty()) return switchValues

                            // Fallback: CFG-aware scan for direct equals comparisons
                            val scanResult = scanStringValues(
                                targetInstructions, 0, paramReg, targetCfgStrings, targetCfg.successors
                            )
                            if (scanResult.values.isNotEmpty()) return scanResult.values
                        }
                    }
                }
            }

            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
        }
        return emptyList()
    }

    // --- Private helpers ---

    /** Enqueue CFG successors with a tracked register into the BFS queue. */
    private fun enqueueRegSuccessors(
        queue: ArrayDeque<RegState>,
        visited: MutableSet<RegState>,
        successors: Array<IntArray>,
        index: Int,
        reg: Int
    ) {
        for (s in successors[index]) {
            val state = RegState(s, reg)
            if (visited.add(state)) queue.add(state)
        }
    }

    /**
     * CFG-aware scan for equals() comparisons on [stringReg] across reachable switch targets.
     * Follows move-object aliases and stops each path when [stringReg] is overwritten.
     */
    private fun scanStringSwitchValues(
        instructions: List<Instruction>,
        startIndex: Int,
        stringReg: Int,
        cfgStrings: Array<Map<Int, String>?>,
        successors: Array<IntArray>
    ): List<String> {
        val values = mutableSetOf<String>()
        val visited = mutableSetOf<RegState>()
        val queue = ArrayDeque<RegState>()

        if (startIndex in instructions.indices) {
            val initial = RegState(startIndex, stringReg)
            queue.add(initial)
            visited.add(initial)
        }

        while (queue.isNotEmpty()) {
            val (i, trackedReg) = queue.removeFirst()
            val instr = instructions[i]

            if (DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction) {
                when {
                    instr.registerB == trackedReg -> {
                        enqueueRegSuccessors(queue, visited, successors, i, instr.registerA)
                        if (instr.registerA != trackedReg) {
                            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                        }
                    }
                    instr.registerA == trackedReg -> Unit
                    else -> enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                }
                continue
            }

            if (DexUtils.overwritesRegister(instr, trackedReg)) {
                continue
            }

            if (instr is ReferenceInstruction && (instr is Instruction35c || instr is Instruction3rc)) {
                val ref = instr.reference
                if (ref is MethodReference) {
                    val regStrings = cfgStrings[i]
                    if (regStrings != null && isStringEqualityCall(ref)) {
                        val arg0 = DexUtils.getArgReg(instr, 0)
                        val arg1 = DexUtils.getArgReg(instr, 1)
                        extractComparedValue(arg0, arg1, trackedReg, regStrings)?.let { values.add(it) }
                    }
                }
            }

            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
        }
        return values.toList()
    }

    private fun isStringEqualityCall(ref: MethodReference): Boolean {
        if (ref.definingClass == "Ljava/lang/String;" &&
            (ref.name == "equals" || ref.name == "equalsIgnoreCase")
        ) return true
        if (ref.definingClass == "Landroid/text/TextUtils;" && ref.name == "equals") return true
        if (ref.name == "equals" && ref.parameterTypes.size == 2 && ref.definingClass.endsWith("/Objects;")) return true
        if (ref.name == "areEqual" && ref.parameterTypes.size == 2 &&
            ref.definingClass == "Lkotlin/jvm/internal/Intrinsics;"
        ) return true
        return false
    }

    /** Extract the string constant being compared to [trackedReg] in an equals call. */
    private fun extractComparedValue(
        arg0: Int?,
        arg1: Int?,
        trackedReg: Int,
        regStrings: Map<Int, String>
    ): String? {
        return when {
            arg0 == trackedReg && arg1 != null -> regStrings[arg1]
            arg1 == trackedReg && arg0 != null -> regStrings[arg0]
            else -> null
        }
    }

    /**
     * CFG-aware mini-scan for equals comparisons on a Uri component register
     * (from getHost/getScheme/getPath). Walks reachable instructions via [successors],
     * qualifies values based on the component type, and adds to [values].
     */
    private fun collectUriComponentValues(
        values: MutableSet<String>,
        instructions: List<Instruction>,
        startIndex: Int,
        componentReg: Int,
        cfgStrings: Array<Map<Int, String>?>,
        componentName: String,
        successors: Array<IntArray>
    ) {
        val visited = mutableSetOf<RegState>()
        val queue = ArrayDeque<RegState>()

        if (startIndex in instructions.indices) {
            val initial = RegState(startIndex, componentReg)
            queue.add(initial)
            visited.add(initial)
        }

        while (queue.isNotEmpty()) {
            val (i, trackedReg) = queue.removeFirst()
            val instr = instructions[i]

            if (DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction) {
                when {
                    instr.registerB == trackedReg -> {
                        enqueueRegSuccessors(queue, visited, successors, i, instr.registerA)
                        if (instr.registerA != trackedReg) {
                            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                        }
                    }
                    instr.registerA == trackedReg -> Unit
                    else -> enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                }
                continue
            }

            if (DexUtils.overwritesRegister(instr, trackedReg)) {
                continue
            }

            if (instr is ReferenceInstruction && (instr is Instruction35c || instr is Instruction3rc)) {
                val ref = instr.reference
                if (ref is MethodReference && isStringEqualityCall(ref)) {
                    val regStrings = cfgStrings[i]
                    if (regStrings != null) {
                        val arg0 = DexUtils.getArgReg(instr, 0)
                        val arg1 = DexUtils.getArgReg(instr, 1)
                        extractComparedValue(arg0, arg1, trackedReg, regStrings)?.let {
                            values.add(qualifyUriComponent(it, componentName))
                        }
                    }
                }
            }

            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
        }
    }

    /** Qualify a raw comparison value based on which Uri component it came from. */
    private fun qualifyUriComponent(value: String, componentName: String): String {
        return when (componentName) {
            "getHost" -> "https://$value/"
            "getScheme" -> "$value://"
            else -> value
        }
    }

    /** Find switch payload values for a packed-switch or sparse-switch instruction. */
    private fun findSwitchPayload(instructions: List<Instruction>, switchIndex: Int): List<Int>? {
        val switchInstr = instructions[switchIndex]
        if (switchInstr !is OffsetInstruction) return null

        val targetCodeOffset = switchInstr.codeOffset
        var codeAddr = 0
        var switchCodeAddr = 0
        for (i in instructions.indices) {
            if (i == switchIndex) switchCodeAddr = codeAddr
            codeAddr += instructions[i].codeUnits
        }
        val payloadAddr = switchCodeAddr + targetCodeOffset
        codeAddr = 0
        for (i in instructions.indices) {
            if (codeAddr == payloadAddr) {
                val payload = instructions[i]
                if (payload is PackedSwitchPayload) return payload.switchElements.map { it.key }
                if (payload is SparseSwitchPayload) return payload.switchElements.map { it.key }
            }
            codeAddr += instructions[i].codeUnits
        }
        return null
    }

    private val URI_COMPONENT_METHODS = setOf("getHost", "getScheme", "getPath")

    /** Compute total parameter register slots for a method reference (including 'this' for virtual). */
    private fun computeParamSize(ref: MethodReference, isStatic: Boolean): Int {
        var size = if (isStatic) 0 else 1
        for (pType in ref.parameterTypes) {
            val t = pType.toString()
            size += if (t == "J" || t == "D") 2 else 1
        }
        return size
    }
}
