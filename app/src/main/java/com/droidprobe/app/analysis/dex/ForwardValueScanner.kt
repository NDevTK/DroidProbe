package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction3rc
import com.android.tools.smali.dexlib2.iface.instruction.formats.PackedSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.SparseSwitchPayload
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference

/**
 * CFG-aware forward-scanning utility for detecting possible values after API calls.
 *
 * Uses [MethodCFG] feasible successor edges to walk all reachable instructions from a
 * starting point, following actual control flow rather than a fixed instruction window.
 *
 * Used by [UriPatternExtractor], [IntentExtraExtractor], and [ContentProviderCrudExtractor].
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
     * - String prefix checks: startsWith (and optionally contains/indexOf when [includeContainsChecks] is true)
     * - Type conversions: Integer.parseInt -> type="int", Boolean.parseBoolean -> type="boolean"
     * - URI component checks: Uri.getHost/getScheme/getPath -> equals (qualified as full URLs)
     */
    fun scanStringValues(
        instructions: List<Instruction>,
        startIndex: Int,
        resultReg: Int,
        cfgStrings: Array<Map<Int, String>?>,
        successors: Array<IntArray>,
        includeContainsChecks: Boolean = false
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
            var enqueue = true

            // Track move-object: handle both aliasing (src == tracked) and overwrite (dst == tracked)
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

            // check-cast: value stays in same register
            if (instr.opcode == Opcode.CHECK_CAST) {
                enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
                continue
            }

            // Track through move-result-object after method calls on the tracked register.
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
                            val intReg = DexUtils.getMoveResultRegister(instructions, i)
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
                            val componentReg = DexUtils.getMoveResultRegister(instructions, i)
                            if (componentReg != null) {
                                collectUriComponentValues(
                                    values, instructions, i + 2, componentReg, cfgStrings, ref.name, successors
                                )
                            }
                        }

                        // String.hashCode() — compiled string switch: hashCode -> switch -> equals branches
                        if (ref.definingClass == "Ljava/lang/String;" && ref.name == "hashCode" &&
                            ref.parameterTypes.isEmpty() && arg0 == trackedReg
                        ) {
                            values.addAll(
                                scanStringSwitchValues(instructions, i + 1, trackedReg, cfgStrings, successors)
                            )
                            if (!includeContainsChecks) enqueue = false
                        }

                        // String equality checks
                        if (isStringEqualityCall(ref)) {
                            extractComparedValue(arg0, arg1, trackedReg, regStrings)?.let { values.add(it) }
                        }

                        // String.startsWith / Kotlin StringsKt.startsWith$default
                        if (arg0 == trackedReg && arg1 != null) {
                            if ((ref.definingClass == "Ljava/lang/String;" && ref.name == "startsWith" && ref.parameterTypes.size == 1) ||
                                (ref.definingClass == "Lkotlin/text/StringsKt;" && ref.name == "startsWith\$default")
                            ) {
                                regStrings[arg1]?.let { values.add(it) }
                            }
                            if (includeContainsChecks && isStringContainsCall(ref)) {
                                regStrings[arg1]?.let { values.add(it) }
                            }
                        }
                    }
                }
            }

            if (enqueue) {
                enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
            }
        }

        return ValueScanResult(values.toList(), detectedType, convertedResultReg, convertedResultIndex, storedToField)
    }

    /**
     * Scan forward from [startIndex] using CFG [successors] for integer value
     * comparisons on [resultReg]:
     * - packed-switch / sparse-switch -> extract all case keys
     * - if-eq / if-ne vs int constant -> extract compared value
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

            if (instr.opcode == Opcode.PACKED_SWITCH || instr.opcode == Opcode.SPARSE_SWITCH) {
                if (instr is OneRegisterInstruction && instr.registerA == trackedReg) {
                    findSwitchPayload(instructions, i)?.let { keys ->
                        values.addAll(keys.map { it.toString() })
                    }
                    continue
                }
            }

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

            if (instr.opcode == Opcode.IF_EQZ || instr.opcode == Opcode.IF_NEZ) {
                if (instr is OneRegisterInstruction && instr.registerA == trackedReg) {
                    values.add("0")
                }
            }

            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
        }
        return values.toList()
    }

    /**
     * Follow an int register into a called method and scan for int comparisons there,
     * reusing [InterproceduralTaintEngine.getMethodContext] and feasible-flow successors.
     */
    fun resolveEnumValues(
        taintEngine: InterproceduralTaintEngine,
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
                    val argCount = DexUtils.getArgCount(instr)

                    val targetMethod = taintEngine.resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                    val targetCtx = targetMethod?.let { taintEngine.getMethodContext(it) }
                    if (targetMethod != null && targetCtx != null && targetCtx.instructions.isNotEmpty()) {
                        val targetIsStatic = (targetMethod.accessFlags and 0x0008) != 0
                        val firstReg = DexUtils.firstParamReg(
                            ref.parameterTypes, targetIsStatic, targetCtx.implementation.registerCount
                        )
                        if (firstReg >= 0) {
                            for (wordPos in 0 until argCount) {
                                if (DexUtils.getArgReg(instr, wordPos) != trackedReg) continue
                                val paramIndex = DexUtils.wordPosToParamIndex(ref, isStatic, wordPos) ?: continue
                                val paramType = ref.parameterTypes[paramIndex].toString()
                                if (paramType != "I" && paramType != "S" && paramType != "B") continue

                                val regOffset = DexUtils.paramIndexToWordPos(ref.parameterTypes, targetIsStatic, paramIndex)
                                val paramReg = firstReg + regOffset
                                val result = scanIntValues(
                                    targetCtx.instructions,
                                    0,
                                    paramReg,
                                    targetCtx.feasibleSuccessors,
                                    targetCtx.cfgInts
                                )
                                if (result.isNotEmpty()) return result
                            }
                        }
                    }
                }
            }

            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
        }
        return emptyList()
    }

    /**
     * Follow a string register into a called method and scan for string comparisons there,
     * reusing [InterproceduralTaintEngine.getMethodContext], feasible-flow successors, and
     * dynamically resolved strings.
     */
    fun resolveStringEnumValues(
        taintEngine: InterproceduralTaintEngine,
        instructions: List<Instruction>,
        startIndex: Int,
        stringReg: Int,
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
                    val argCount = DexUtils.getArgCount(instr)

                    val targetMethod = taintEngine.resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                    val targetCtx = targetMethod?.let { taintEngine.getMethodContext(it) }
                    if (targetMethod != null && targetCtx != null && targetCtx.instructions.isNotEmpty()) {
                        val targetIsStatic = (targetMethod.accessFlags and 0x0008) != 0
                        val firstReg = DexUtils.firstParamReg(
                            ref.parameterTypes, targetIsStatic, targetCtx.implementation.registerCount
                        )
                        if (firstReg >= 0) {
                            for (wordPos in 0 until argCount) {
                                if (DexUtils.getArgReg(instr, wordPos) != trackedReg) continue
                                val paramIndex = DexUtils.wordPosToParamIndex(ref, isStatic, wordPos) ?: continue
                                val paramType = ref.parameterTypes[paramIndex].toString()
                                if (paramType != "Ljava/lang/String;") continue

                                val regOffset = DexUtils.paramIndexToWordPos(ref.parameterTypes, targetIsStatic, paramIndex)
                                val paramReg = firstReg + regOffset

                                val targetStrings = targetCtx.resolvedStrings
                                val targetSucc = targetCtx.feasibleSuccessors

                                val switchValues = scanStringSwitchValues(
                                    targetCtx.instructions, 0, paramReg, targetStrings, targetSucc
                                )
                                if (switchValues.isNotEmpty()) return switchValues

                                val scanResult = scanStringValues(
                                    targetCtx.instructions, 0, paramReg, targetStrings, targetSucc
                                )
                                if (scanResult.values.isNotEmpty()) return scanResult.values
                            }
                        }
                    }
                }
            }

            enqueueRegSuccessors(queue, visited, successors, i, trackedReg)
        }
        return emptyList()
    }

    // --- Private helpers ---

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

    private fun isStringContainsCall(ref: MethodReference): Boolean =
        (ref.definingClass == "Ljava/lang/String;" &&
            (ref.name == "contains" || ref.name == "indexOf")) ||
            (ref.definingClass == "Lkotlin/text/StringsKt;" &&
                (ref.name == "contains" || ref.name == "contains\$default"))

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

    private fun qualifyUriComponent(value: String, componentName: String): String {
        return when (componentName) {
            "getHost" -> "https://$value/"
            "getScheme" -> "$value://"
            else -> value
        }
    }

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
}
