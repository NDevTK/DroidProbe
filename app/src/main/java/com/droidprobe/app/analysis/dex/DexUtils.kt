package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction23x
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction3rc
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference

/**
 * Shared Dalvik bytecode & CFG utilities used across DEX extractors.
 */
object DexUtils {

    /**
     * Extract register at 0-based argument word position from an invoke instruction
     * (including `this` at index 0 for non-static calls). Handles both 35c and 3rc.
     */
    fun getArgReg(instr: Instruction, wordPos: Int): Int? = when (instr) {
        is Instruction35c -> when (wordPos) {
            0 -> if (instr.registerCount > 0) instr.registerC else null
            1 -> if (instr.registerCount > 1) instr.registerD else null
            2 -> if (instr.registerCount > 2) instr.registerE else null
            3 -> if (instr.registerCount > 3) instr.registerF else null
            4 -> if (instr.registerCount > 4) instr.registerG else null
            else -> null
        }
        is Instruction3rc -> if (wordPos in 0 until instr.registerCount) {
            instr.startRegister + wordPos
        } else null
        else -> null
    }

    /** Total argument register word count for an invoke instruction (both 35c and 3rc). */
    fun getArgCount(instr: Instruction): Int = when (instr) {
        is Instruction35c -> instr.registerCount
        is Instruction3rc -> instr.registerCount
        else -> 0
    }

    /**
     * True if [opcode] writes a new value to its destination register.
     * Excludes [Opcode.CHECK_CAST], which narrows an object's type in place rather than replacing it.
     */
    fun writesNewValue(opcode: Opcode): Boolean =
        opcode != Opcode.CHECK_CAST && (opcode.setsRegister() || opcode.setsWideRegister())

    /** True if [instr] writes a new value to [reg] (accounting for wide register pairs A, A+1). */
    fun overwritesRegister(instr: Instruction, reg: Int): Boolean {
        val op = instr.opcode
        if (!writesNewValue(op)) return false
        if (instr !is OneRegisterInstruction) return false
        return instr.registerA == reg || (op.setsWideRegister() && instr.registerA + 1 == reg)
    }

    fun isMoveObject(opcode: Opcode): Boolean =
        opcode == Opcode.MOVE_OBJECT ||
            opcode == Opcode.MOVE_OBJECT_FROM16 ||
            opcode == Opcode.MOVE_OBJECT_16

    fun isMoveInt(opcode: Opcode): Boolean =
        opcode == Opcode.MOVE ||
            opcode == Opcode.MOVE_FROM16 ||
            opcode == Opcode.MOVE_16

    fun isMoveWide(op: Opcode): Boolean =
        op == Opcode.MOVE_WIDE || op == Opcode.MOVE_WIDE_FROM16 || op == Opcode.MOVE_WIDE_16

    fun isReturnValueOpcode(op: Opcode): Boolean =
        op == Opcode.RETURN_OBJECT || op == Opcode.RETURN || op == Opcode.RETURN_WIDE

    fun isIgetOpcode(op: Opcode): Boolean =
        op == Opcode.IGET_OBJECT || op == Opcode.IGET || op == Opcode.IGET_WIDE ||
            op == Opcode.IGET_BOOLEAN || op == Opcode.IGET_BYTE ||
            op == Opcode.IGET_CHAR || op == Opcode.IGET_SHORT

    fun isSgetOpcode(op: Opcode): Boolean =
        op == Opcode.SGET_OBJECT || op == Opcode.SGET || op == Opcode.SGET_WIDE ||
            op == Opcode.SGET_BOOLEAN || op == Opcode.SGET_BYTE ||
            op == Opcode.SGET_CHAR || op == Opcode.SGET_SHORT

    fun isIputOpcode(op: Opcode): Boolean =
        op == Opcode.IPUT_OBJECT || op == Opcode.IPUT || op == Opcode.IPUT_WIDE ||
            op == Opcode.IPUT_BOOLEAN || op == Opcode.IPUT_BYTE ||
            op == Opcode.IPUT_CHAR || op == Opcode.IPUT_SHORT

    fun isSputOpcode(op: Opcode): Boolean =
        op == Opcode.SPUT_OBJECT || op == Opcode.SPUT || op == Opcode.SPUT_WIDE ||
            op == Opcode.SPUT_BOOLEAN || op == Opcode.SPUT_BYTE ||
            op == Opcode.SPUT_CHAR || op == Opcode.SPUT_SHORT

    fun isNumericCastOpcode(op: Opcode): Boolean =
        op == Opcode.INT_TO_LONG || op == Opcode.INT_TO_FLOAT || op == Opcode.INT_TO_DOUBLE ||
            op == Opcode.LONG_TO_INT || op == Opcode.LONG_TO_FLOAT || op == Opcode.LONG_TO_DOUBLE ||
            op == Opcode.FLOAT_TO_INT || op == Opcode.FLOAT_TO_LONG || op == Opcode.FLOAT_TO_DOUBLE ||
            op == Opcode.DOUBLE_TO_INT || op == Opcode.DOUBLE_TO_LONG || op == Opcode.DOUBLE_TO_FLOAT ||
            op == Opcode.INT_TO_BYTE || op == Opcode.INT_TO_CHAR || op == Opcode.INT_TO_SHORT

    fun isNumericArithOpcode(op: Opcode): Boolean = when (op) {
        Opcode.NEG_INT, Opcode.NOT_INT, Opcode.NEG_LONG, Opcode.NOT_LONG,
        Opcode.NEG_FLOAT, Opcode.NEG_DOUBLE,
        Opcode.ADD_INT, Opcode.SUB_INT, Opcode.MUL_INT, Opcode.DIV_INT, Opcode.REM_INT,
        Opcode.AND_INT, Opcode.OR_INT, Opcode.XOR_INT, Opcode.SHL_INT, Opcode.SHR_INT, Opcode.USHR_INT,
        Opcode.ADD_LONG, Opcode.SUB_LONG, Opcode.MUL_LONG, Opcode.DIV_LONG, Opcode.REM_LONG,
        Opcode.AND_LONG, Opcode.OR_LONG, Opcode.XOR_LONG, Opcode.SHL_LONG, Opcode.SHR_LONG, Opcode.USHR_LONG,
        Opcode.ADD_FLOAT, Opcode.SUB_FLOAT, Opcode.MUL_FLOAT, Opcode.DIV_FLOAT, Opcode.REM_FLOAT,
        Opcode.ADD_DOUBLE, Opcode.SUB_DOUBLE, Opcode.MUL_DOUBLE, Opcode.DIV_DOUBLE, Opcode.REM_DOUBLE,
        Opcode.ADD_INT_2ADDR, Opcode.SUB_INT_2ADDR, Opcode.MUL_INT_2ADDR, Opcode.DIV_INT_2ADDR, Opcode.REM_INT_2ADDR,
        Opcode.AND_INT_2ADDR, Opcode.OR_INT_2ADDR, Opcode.XOR_INT_2ADDR,
        Opcode.SHL_INT_2ADDR, Opcode.SHR_INT_2ADDR, Opcode.USHR_INT_2ADDR,
        Opcode.ADD_LONG_2ADDR, Opcode.SUB_LONG_2ADDR, Opcode.MUL_LONG_2ADDR, Opcode.DIV_LONG_2ADDR, Opcode.REM_LONG_2ADDR,
        Opcode.AND_LONG_2ADDR, Opcode.OR_LONG_2ADDR, Opcode.XOR_LONG_2ADDR,
        Opcode.SHL_LONG_2ADDR, Opcode.SHR_LONG_2ADDR, Opcode.USHR_LONG_2ADDR,
        Opcode.ADD_FLOAT_2ADDR, Opcode.SUB_FLOAT_2ADDR, Opcode.MUL_FLOAT_2ADDR, Opcode.DIV_FLOAT_2ADDR, Opcode.REM_FLOAT_2ADDR,
        Opcode.ADD_DOUBLE_2ADDR, Opcode.SUB_DOUBLE_2ADDR, Opcode.MUL_DOUBLE_2ADDR, Opcode.DIV_DOUBLE_2ADDR, Opcode.REM_DOUBLE_2ADDR,
        Opcode.ADD_INT_LIT16, Opcode.RSUB_INT, Opcode.MUL_INT_LIT16, Opcode.DIV_INT_LIT16, Opcode.REM_INT_LIT16,
        Opcode.AND_INT_LIT16, Opcode.OR_INT_LIT16, Opcode.XOR_INT_LIT16,
        Opcode.ADD_INT_LIT8, Opcode.RSUB_INT_LIT8, Opcode.MUL_INT_LIT8, Opcode.DIV_INT_LIT8, Opcode.REM_INT_LIT8,
        Opcode.AND_INT_LIT8, Opcode.OR_INT_LIT8, Opcode.XOR_INT_LIT8,
        Opcode.SHL_INT_LIT8, Opcode.SHR_INT_LIT8, Opcode.USHR_INT_LIT8 -> true
        else -> false
    }

    fun isIntArithAccumulatorOpcode(op: Opcode): Boolean = when (op) {
        Opcode.ADD_INT, Opcode.SUB_INT, Opcode.MUL_INT,
        Opcode.AND_INT, Opcode.OR_INT, Opcode.XOR_INT, Opcode.SHL_INT, Opcode.SHR_INT, Opcode.USHR_INT,
        Opcode.ADD_LONG, Opcode.SUB_LONG, Opcode.MUL_LONG,
        Opcode.AND_LONG, Opcode.OR_LONG, Opcode.XOR_LONG, Opcode.SHL_LONG, Opcode.SHR_LONG, Opcode.USHR_LONG,
        Opcode.ADD_INT_2ADDR, Opcode.SUB_INT_2ADDR, Opcode.MUL_INT_2ADDR,
        Opcode.AND_INT_2ADDR, Opcode.OR_INT_2ADDR, Opcode.XOR_INT_2ADDR,
        Opcode.SHL_INT_2ADDR, Opcode.SHR_INT_2ADDR, Opcode.USHR_INT_2ADDR,
        Opcode.ADD_LONG_2ADDR, Opcode.SUB_LONG_2ADDR, Opcode.MUL_LONG_2ADDR,
        Opcode.AND_LONG_2ADDR, Opcode.OR_LONG_2ADDR, Opcode.XOR_LONG_2ADDR,
        Opcode.SHL_LONG_2ADDR, Opcode.SHR_LONG_2ADDR, Opcode.USHR_LONG_2ADDR,
        Opcode.ADD_INT_LIT16, Opcode.RSUB_INT, Opcode.MUL_INT_LIT16,
        Opcode.AND_INT_LIT16, Opcode.OR_INT_LIT16, Opcode.XOR_INT_LIT16,
        Opcode.ADD_INT_LIT8, Opcode.RSUB_INT_LIT8, Opcode.MUL_INT_LIT8,
        Opcode.AND_INT_LIT8, Opcode.OR_INT_LIT8, Opcode.XOR_INT_LIT8,
        Opcode.SHL_INT_LIT8, Opcode.SHR_INT_LIT8, Opcode.USHR_INT_LIT8 -> true
        else -> false
    }

    fun isTwoAddrArithOpcode(op: Opcode): Boolean = when (op) {
        Opcode.ADD_INT_2ADDR, Opcode.SUB_INT_2ADDR, Opcode.MUL_INT_2ADDR, Opcode.DIV_INT_2ADDR, Opcode.REM_INT_2ADDR,
        Opcode.AND_INT_2ADDR, Opcode.OR_INT_2ADDR, Opcode.XOR_INT_2ADDR,
        Opcode.SHL_INT_2ADDR, Opcode.SHR_INT_2ADDR, Opcode.USHR_INT_2ADDR,
        Opcode.ADD_LONG_2ADDR, Opcode.SUB_LONG_2ADDR, Opcode.MUL_LONG_2ADDR, Opcode.DIV_LONG_2ADDR, Opcode.REM_LONG_2ADDR,
        Opcode.AND_LONG_2ADDR, Opcode.OR_LONG_2ADDR, Opcode.XOR_LONG_2ADDR,
        Opcode.SHL_LONG_2ADDR, Opcode.SHR_LONG_2ADDR, Opcode.USHR_LONG_2ADDR,
        Opcode.ADD_FLOAT_2ADDR, Opcode.SUB_FLOAT_2ADDR, Opcode.MUL_FLOAT_2ADDR, Opcode.DIV_FLOAT_2ADDR, Opcode.REM_FLOAT_2ADDR,
        Opcode.ADD_DOUBLE_2ADDR, Opcode.SUB_DOUBLE_2ADDR, Opcode.MUL_DOUBLE_2ADDR, Opcode.DIV_DOUBLE_2ADDR, Opcode.REM_DOUBLE_2ADDR -> true
        else -> false
    }

    fun isAputOpcode(op: Opcode): Boolean =
        op == Opcode.APUT_OBJECT || op == Opcode.APUT || op == Opcode.APUT_WIDE ||
            op == Opcode.APUT_BOOLEAN || op == Opcode.APUT_BYTE ||
            op == Opcode.APUT_CHAR || op == Opcode.APUT_SHORT

    fun isAgetOpcode(op: Opcode): Boolean =
        op == Opcode.AGET_OBJECT || op == Opcode.AGET || op == Opcode.AGET_WIDE ||
            op == Opcode.AGET_BOOLEAN || op == Opcode.AGET_BYTE ||
            op == Opcode.AGET_CHAR || op == Opcode.AGET_SHORT

    fun isInvokeOpcode(op: Opcode): Boolean =
        op == Opcode.INVOKE_VIRTUAL || op == Opcode.INVOKE_VIRTUAL_RANGE ||
            op == Opcode.INVOKE_DIRECT || op == Opcode.INVOKE_DIRECT_RANGE ||
            op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE ||
            op == Opcode.INVOKE_INTERFACE || op == Opcode.INVOKE_INTERFACE_RANGE ||
            op == Opcode.INVOKE_SUPER || op == Opcode.INVOKE_SUPER_RANGE

    /** Get `move-result` / `move-result-object` / `move-result-wide` destination register after a call. */
    fun getMoveResultRegister(instructions: List<Instruction>, callIndex: Int): Int? {
        if (callIndex + 1 >= instructions.size) return null
        val next = instructions[callIndex + 1]
        val op = next.opcode
        return if ((op == Opcode.MOVE_RESULT_OBJECT || op == Opcode.MOVE_RESULT || op == Opcode.MOVE_RESULT_WIDE) &&
            next is OneRegisterInstruction
        ) next.registerA else null
    }

    /** True if any argument register starting at [startPos] is present in [regs]. */
    fun hasAnyRegIn(instr: Instruction, regs: Set<Int>, startPos: Int = 0): Boolean {
        val count = getArgCount(instr)
        for (pos in startPos until count) {
            val r = getArgReg(instr, pos) ?: break
            if (r in regs) return true
        }
        return false
    }

    /** Monotonically merge [incoming] register IDs into `arr[target]` and schedule [target] if changed. */
    fun mergeIntSet(
        arr: Array<MutableSet<Int>?>,
        wl: ArrayDeque<Int>,
        inWl: BooleanArray,
        target: Int,
        incoming: Set<Int>
    ) {
        if (target !in arr.indices) return
        val existing = arr[target]
        if (existing == null) {
            arr[target] = incoming.toMutableSet()
            if (!inWl[target]) {
                wl.add(target)
                inWl[target] = true
            }
        } else if (existing.addAll(incoming)) {
            if (!inWl[target]) {
                wl.add(target)
                inWl[target] = true
            }
        }
    }

    /** Total argument register word count (including `this` for instance methods). */
    fun totalParamWords(paramTypes: List<CharSequence>, isStatic: Boolean): Int {
        var total = if (isStatic) 0 else 1
        for (pt in paramTypes) {
            val s = pt.toString()
            total += if (s == "J" || s == "D") 2 else 1
        }
        return total
    }

    /** Starting register index for parameter word 0 (`p0`), or negative if invalid. */
    fun firstParamReg(paramTypes: List<CharSequence>, isStatic: Boolean, registerCount: Int): Int =
        registerCount - totalParamWords(paramTypes, isStatic)

    /** Starting register index for parameter word 0 (`p0`) of [method]/[impl], or negative if invalid. */
    fun firstParamReg(
        method: com.android.tools.smali.dexlib2.iface.Method,
        impl: com.android.tools.smali.dexlib2.iface.MethodImplementation
    ): Int = firstParamReg(method.parameterTypes, (method.accessFlags and 0x0008) != 0, impl.registerCount)

    /** Map 0-based parameter word index (0 = `this` for instance methods) to Dalvik register number. */
    fun parameterWordToReg(
        method: com.android.tools.smali.dexlib2.iface.Method,
        impl: com.android.tools.smali.dexlib2.iface.MethodImplementation
    ): Map<Int, Int> {
        val isStatic = (method.accessFlags and 0x0008) != 0
        val totalWords = totalParamWords(method.parameterTypes, isStatic)
        val first = impl.registerCount - totalWords
        if (first < 0) return emptyMap()
        val map = LinkedHashMap<Int, Int>(method.parameterTypes.size + 1)
        if (!isStatic) map[0] = first
        var word = if (isStatic) 0 else 1
        for (pt in method.parameterTypes) {
            map[word] = first + word
            val s = pt.toString()
            word += if (s == "J" || s == "D") 2 else 1
        }
        return map
    }

    /**
     * Map an invoke argument word slot (0-based, including `this` for instance calls)
     * to the explicit parameter index in `ref.parameterTypes`, accounting for wide (`J`/`D`) params.
     */
    fun wordPosToParamIndex(ref: MethodReference, isStatic: Boolean, wordPos: Int): Int? {
        var cur = if (isStatic) 0 else 1
        for ((idx, pType) in ref.parameterTypes.withIndex()) {
            val width = if (pType.toString() == "J" || pType.toString() == "D") 2 else 1
            if (wordPos == cur) return idx
            if (wordPos < cur) return null
            cur += width
        }
        return null
    }

    /**
     * Compute the register word offset of explicit parameter [paramIndex] in an invoke call.
     */
    fun paramIndexToWordPos(paramTypes: List<CharSequence>, isStatic: Boolean, paramIndex: Int): Int {
        var pos = if (isStatic) 0 else 1
        for (i in 0 until paramIndex) {
            val t = paramTypes[i].toString()
            pos += if (t == "J" || t == "D") 2 else 1
        }
        return pos
    }

    fun smaliToJava(smali: String): String =
        smali.removePrefix("L").removeSuffix(";").replace('/', '.')

    fun javaToSmali(javaName: String): String =
        if (javaName.startsWith("L") && javaName.endsWith(";")) javaName
        else "L${javaName.replace('.', '/')};"

    fun shortClassName(smali: String): String =
        smali.removePrefix("L").removeSuffix(";").substringAfterLast('/')

    fun methodSignatureKey(cls: String, name: String, paramTypes: List<CharSequence>): String =
        "$cls->$name(${paramTypes.joinToString("")})"

    fun methodSignatureKey(ref: MethodReference): String =
        methodSignatureKey(ref.definingClass, ref.name, ref.parameterTypes)

    fun methodRefKey(ref: MethodReference): String =
        "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"

    /**
     * Resolve a `Uri` register back to its string value along CFG reaching definitions
     * (via `Uri.parse`, `Uri.withAppendedPath`, or a known static `CONTENT_URI` field map).
     */
    fun resolveUriString(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        fromIdx: Int,
        reg: Int,
        staticUriFields: Map<String, String> = emptyMap(),
        staticStringResolver: ((FieldReference) -> String?)? = null,
        depth: Int = 0
    ): String? {
        if (depth > 4) return null
        val defs = cfg.findReachingDefs(fromIdx, reg)
        for (defIdx in defs) {
            val def = instructions[defIdx]
            if (def.opcode == Opcode.SGET_OBJECT && def is ReferenceInstruction) {
                val fieldRef = def.reference as? FieldReference ?: continue
                staticUriFields["${fieldRef.definingClass}->${fieldRef.name}"]?.let { return it }
            } else if (def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                val invoke = instructions[defIdx - 1]
                val ref = (invoke as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.definingClass == "Landroid/net/Uri;" && ref.name == "parse" && ref.parameterTypes.size == 1) {
                    val argReg = getArgReg(invoke, 0) ?: continue
                    val resolved = cfgStrings[defIdx - 1]?.get(argReg)
                        ?: staticStringResolver?.let {
                            resolveStringOrStaticField(instructions, cfg, cfgStrings, defIdx - 1, argReg, it)
                        }
                    resolved?.let { return it }
                } else if (ref.definingClass == "Landroid/net/Uri;" &&
                    ref.name == "withAppendedPath" && ref.parameterTypes.size == 2
                ) {
                    val baseReg = getArgReg(invoke, 0) ?: continue
                    val segReg = getArgReg(invoke, 1) ?: continue
                    val seg = cfgStrings[defIdx - 1]?.get(segReg)
                        ?: staticStringResolver?.let {
                            resolveStringOrStaticField(instructions, cfg, cfgStrings, defIdx - 1, segReg, it)
                        }
                        ?: continue
                    val base = resolveUriString(
                        instructions, cfg, cfgStrings, defIdx - 1, baseReg,
                        staticUriFields, staticStringResolver, depth + 1
                    ) ?: continue
                    return "${base.trimEnd('/')}/${seg.trimStart('/')}"
                }
            }
        }
        return null
    }

    /**
     * Extract a `String[]` array literal feeding [arrayReg] at [targetIdx] using CFG reaching definitions.
     * Supports `new-array` + `aput-object`, `filled-new-array(/range)`, `move-object` aliases,
     * and static `String[]` field lookup via [staticStringArrays].
     */
    fun extractStringArray(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        targetIdx: Int,
        arrayReg: Int,
        staticStringArrays: Map<String, List<String>> = emptyMap(),
        cfgInts: Array<Map<Int, Int>?>? = null
    ): List<String> {
        val defs = cfg.findReachingDefs(targetIdx, arrayReg)
        val collected = linkedSetOf<String>()
        var lazyInts: Array<Map<Int, Int>?>? = cfgInts

        for (defIdx in defs) {
            val def = instructions[defIdx]

            if (def.opcode == Opcode.SGET_OBJECT && def is ReferenceInstruction) {
                val fRef = def.reference as? FieldReference ?: continue
                staticStringArrays["${fRef.definingClass}->${fRef.name}"]?.let { collected.addAll(it) }
                continue
            }

            if (def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                val producer = instructions[defIdx - 1]
                if ((producer.opcode == Opcode.FILLED_NEW_ARRAY || producer.opcode == Opcode.FILLED_NEW_ARRAY_RANGE) &&
                    producer is ReferenceInstruction &&
                    (producer.reference as? TypeReference)?.type == "[Ljava/lang/String;"
                ) {
                    val state = cfgStrings[defIdx - 1] ?: continue
                    val count = when (producer) {
                        is Instruction35c -> producer.registerCount
                        is Instruction3rc -> producer.registerCount
                        else -> 0
                    }
                    for (k in 0 until count) {
                        val r = getArgReg(producer, k) ?: continue
                        state[r]?.let { collected.add(it) }
                    }
                }
                continue
            }

            if (def.opcode == Opcode.NEW_ARRAY && def is ReferenceInstruction &&
                def is OneRegisterInstruction &&
                (def.reference as? TypeReference)?.type == "[Ljava/lang/String;"
            ) {
                val arrReg = def.registerA
                // Collect APUT_OBJECT writes to arrReg (and move-object aliases) along CFG paths to targetIdx
                val visited = HashSet<Long>()
                val queue = ArrayDeque<Long>()
                fun pack(idx: Int, reg: Int): Long = (idx.toLong() shl 32) or (reg.toLong() and 0xFFFFFFFFL)
                for (s in cfg.successors[defIdx]) {
                    if (s != targetIdx) {
                        val st = pack(s, arrReg)
                        if (visited.add(st)) queue.add(st)
                    }
                }
                val aputIndices = mutableSetOf<Int>()
                while (queue.isNotEmpty()) {
                    val st = queue.removeFirst()
                    val cur = (st ushr 32).toInt()
                    val reg = st.toInt()
                    val ins = instructions[cur]

                    if (isMoveObject(ins.opcode) && ins is TwoRegisterInstruction) {
                        when {
                            ins.registerB == reg -> {
                                for (s in cfg.successors[cur]) {
                                    if (s == targetIdx) continue
                                    val a = pack(s, ins.registerA)
                                    if (visited.add(a)) queue.add(a)
                                    if (ins.registerA != reg) {
                                        val b = pack(s, reg)
                                        if (visited.add(b)) queue.add(b)
                                    }
                                }
                            }
                            ins.registerA == reg -> {
                                // Tracked alias overwritten — stop along this path
                            }
                            else -> {
                                for (s in cfg.successors[cur]) {
                                    if (s == targetIdx) continue
                                    val next = pack(s, reg)
                                    if (visited.add(next)) queue.add(next)
                                }
                            }
                        }
                        continue
                    }

                    if (ins.opcode == Opcode.APUT_OBJECT && ins is Instruction23x && ins.registerB == reg) {
                        aputIndices.add(cur)
                    } else if (overwritesRegister(ins, reg)) {
                        continue
                    }
                    for (s in cfg.successors[cur]) {
                        if (s == targetIdx) continue
                        val next = pack(s, reg)
                        if (visited.add(next)) queue.add(next)
                    }
                }

                if (aputIndices.isNotEmpty()) {
                    val ints = lazyInts ?: cfg.computeIntRegisters().also { lazyInts = it }
                    val ordered = aputIndices.sortedWith(
                        compareBy<Int> { k ->
                            val i23x = instructions[k] as Instruction23x
                            ints[k]?.get(i23x.registerC) ?: Int.MAX_VALUE
                        }.thenBy { it }
                    )
                    for (k in ordered) {
                        val i23x = instructions[k] as Instruction23x
                        cfgStrings[k]?.get(i23x.registerA)?.let { collected.add(it) }
                    }
                }
            }
        }

        return collected.toList()
    }

    /**
     * Extract positional string elements from a `[Ljava/lang/Object;` or `[Ljava/lang/String;`
     * array feeding [arrayReg] at [targetIdx] (e.g. `String.format(fmt, args)`).
     * Dynamic/non-constant elements are represented as `null` at their exact slot index.
     */
    fun extractObjectArrayStrings(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        targetIdx: Int,
        arrayReg: Int,
        cfgInts: Array<Map<Int, Int>?>? = null
    ): List<String?>? {
        val defs = cfg.findReachingDefs(targetIdx, arrayReg)
        var lazyInts: Array<Map<Int, Int>?>? = cfgInts

        for (defIdx in defs) {
            val def = instructions[defIdx]

            if (def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                val producer = instructions[defIdx - 1]
                if ((producer.opcode == Opcode.FILLED_NEW_ARRAY || producer.opcode == Opcode.FILLED_NEW_ARRAY_RANGE) &&
                    producer is ReferenceInstruction
                ) {
                    val arrType = (producer.reference as? TypeReference)?.type
                    if (arrType == "[Ljava/lang/Object;" || arrType == "[Ljava/lang/String;") {
                        val state = cfgStrings[defIdx - 1]
                        val count = getArgCount(producer)
                        return List(count) { k ->
                            val r = getArgReg(producer, k)
                            if (r != null) state?.get(r) else null
                        }
                    }
                }
                continue
            }

            if (def.opcode == Opcode.NEW_ARRAY && def is ReferenceInstruction &&
                def is TwoRegisterInstruction
            ) {
                val arrType = (def.reference as? TypeReference)?.type
                if (arrType != "[Ljava/lang/Object;" && arrType != "[Ljava/lang/String;") continue

                val ints = lazyInts ?: cfg.computeIntRegisters().also { lazyInts = it }
                val declaredSize = ints[defIdx]?.get(def.registerB) ?: continue
                if (declaredSize !in 0..64) continue

                val arrReg = def.registerA
                val visited = HashSet<Long>()
                val queue = ArrayDeque<Long>()
                fun pack(idx: Int, reg: Int): Long = (idx.toLong() shl 32) or (reg.toLong() and 0xFFFFFFFFL)
                for (s in cfg.successors[defIdx]) {
                    if (s != targetIdx) {
                        val st = pack(s, arrReg)
                        if (visited.add(st)) queue.add(st)
                    }
                }

                val slotValues = arrayOfNulls<String?>(declaredSize)
                val slotConflict = BooleanArray(declaredSize)
                val slotAssigned = BooleanArray(declaredSize)

                while (queue.isNotEmpty()) {
                    val st = queue.removeFirst()
                    val cur = (st ushr 32).toInt()
                    val reg = st.toInt()
                    val ins = instructions[cur]

                    if (isMoveObject(ins.opcode) && ins is TwoRegisterInstruction) {
                        when {
                            ins.registerB == reg -> {
                                for (s in cfg.successors[cur]) {
                                    if (s == targetIdx) continue
                                    val a = pack(s, ins.registerA)
                                    if (visited.add(a)) queue.add(a)
                                    if (ins.registerA != reg) {
                                        val b = pack(s, reg)
                                        if (visited.add(b)) queue.add(b)
                                    }
                                }
                            }
                            ins.registerA == reg -> { /* overwritten */ }
                            else -> {
                                for (s in cfg.successors[cur]) {
                                    if (s == targetIdx) continue
                                    val next = pack(s, reg)
                                    if (visited.add(next)) queue.add(next)
                                }
                            }
                        }
                        continue
                    }

                    if (ins.opcode == Opcode.APUT_OBJECT && ins is Instruction23x && ins.registerB == reg) {
                        val slot = ints[cur]?.get(ins.registerC)
                        if (slot != null && slot in 0 until declaredSize) {
                            val strVal = cfgStrings[cur]?.get(ins.registerA)
                            if (!slotAssigned[slot]) {
                                slotAssigned[slot] = true
                                slotValues[slot] = strVal
                            } else if (slotValues[slot] != strVal) {
                                slotConflict[slot] = true
                                slotValues[slot] = null
                            }
                        }
                    } else if (overwritesRegister(ins, reg)) {
                        continue
                    }

                    for (s in cfg.successors[cur]) {
                        if (s == targetIdx) continue
                        val next = pack(s, reg)
                        if (visited.add(next)) queue.add(next)
                    }
                }

                return List(declaredSize) { idx -> if (slotConflict[idx]) null else slotValues[idx] }
            }
        }

        return null
    }

    /**
     * Resolve the most specific non-abstract smali class type held by [reg] at [useIdx]
     * via CFG reaching definitions (`new-instance`, `check-cast`, `iget-object`/`sget-object`,
     * `move-result-object`, or incoming method parameter/receiver type).
     */
    fun resolveConcreteType(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        useIdx: Int,
        reg: Int,
        definingClass: String? = null,
        method: com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod? = null,
        impl: com.android.tools.smali.dexlib2.iface.MethodImplementation? = null,
        excludedBaseTypes: Set<String> = emptySet()
    ): String? {
        val candidates = linkedSetOf<String>()

        // Walk backward through CFG reaching definitions; also inspect CHECK_CAST along the way
        val defs = cfg.findReachingDefs(useIdx, reg)
        for (defIdx in defs) {
            val def = instructions[defIdx]
            when {
                def.opcode == Opcode.NEW_INSTANCE && def is ReferenceInstruction -> {
                    val t = (def.reference as? TypeReference)?.type
                    if (t != null && t !in excludedBaseTypes) return t
                }
                (def.opcode == Opcode.IGET_OBJECT || def.opcode == Opcode.SGET_OBJECT) &&
                    def is ReferenceInstruction -> {
                    val t = (def.reference as? FieldReference)?.type
                    if (t != null && t.startsWith("L") && t !in excludedBaseTypes) candidates.add(t)
                }
                def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0 -> {
                    val prev = instructions[defIdx - 1]
                    val mRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                    val t = mRef?.returnType
                    if (t != null && t.startsWith("L") && t !in excludedBaseTypes) candidates.add(t)
                }
            }
        }

        // Also check immediate CHECK_CAST narrowing on reg (CHECK_CAST isn't a writesNewValue kill)
        val visited = HashSet<Long>()
        val queue = ArrayDeque<Long>()
        fun pack(idx: Int, r: Int): Long = (idx.toLong() shl 32) or (r.toLong() and 0xFFFFFFFFL)
        for (p in cfg.predecessors[useIdx]) {
            val st = pack(p, reg)
            if (visited.add(st)) queue.add(st)
        }
        var visits = 0
        while (queue.isNotEmpty() && visits < 256) {
            val st = queue.removeFirst()
            visits++
            val idx = (st ushr 32).toInt()
            val r = st.toInt()
            val ins = instructions[idx]
            if (ins.opcode == Opcode.CHECK_CAST && ins is OneRegisterInstruction &&
                ins is ReferenceInstruction && ins.registerA == r
            ) {
                val t = (ins.reference as? TypeReference)?.type
                if (t != null && t.startsWith("L") && t !in excludedBaseTypes) return t
            }
            if (isMoveObject(ins.opcode) && ins is TwoRegisterInstruction && ins.registerA == r) {
                for (p in cfg.predecessors[idx]) {
                    val next = pack(p, ins.registerB)
                    if (visited.add(next)) queue.add(next)
                }
                continue
            }
            if (overwritesRegister(ins, r)) continue
            for (p in cfg.predecessors[idx]) {
                val next = pack(p, r)
                if (visited.add(next)) queue.add(next)
            }
        }

        if (candidates.isNotEmpty()) return candidates.first()

        // Fall back to incoming method parameter / `this` type when reg reaches method entry unmodified
        if (method != null && impl != null && definingClass != null) {
            val isStatic = (method.accessFlags and 0x0008) != 0
            val firstParamReg = firstParamReg(method.parameterTypes, isStatic, impl.registerCount)
            if (firstParamReg >= 0) {
                val paramTypeByReg = mutableMapOf<Int, String>()
                var wordOff = 0
                if (!isStatic) {
                    paramTypeByReg[firstParamReg] = definingClass
                    wordOff = 1
                }
                for (pt in method.parameterTypes) {
                    val s = pt.toString()
                    paramTypeByReg[firstParamReg + wordOff] = s
                    wordOff += if (s == "J" || s == "D") 2 else 1
                }
                // Check if any reaching path arrived at entry with a param register
                for (st in visited) {
                    val idx = (st ushr 32).toInt()
                    val r = st.toInt()
                    if (idx == 0 && !overwritesRegister(instructions[0], r)) {
                        val t = paramTypeByReg[r]
                        if (t != null && t.startsWith("L") && t !in excludedBaseTypes) return t
                    }
                }
                if (useIdx == 0) {
                    val t = paramTypeByReg[reg]
                    if (t != null && t.startsWith("L") && t !in excludedBaseTypes) return t
                }
            }
        }

        return null
    }

    /**
     * Collect all static `String[]` fields initialized in a class's `<clinit>` (e.g. `DEFAULT_PROJECTION`).
     */
    fun extractStaticStringArrayFields(
        classDef: DexBackedClassDef,
        targetMap: MutableMap<String, List<String>>,
        engine: InterproceduralTaintEngine? = null
    ) {
        val hasStringArrayField = classDef.staticFields.any { it.type == "[Ljava/lang/String;" }
        if (!hasStringArrayField) return
        val clinit = classDef.methods.find { it.name == "<clinit>" } ?: return
        val impl = clinit.implementation ?: return
        val ctx = engine?.getMethodContext(clinit)
        val instructions = ctx?.instructions ?: impl.instructions.toList()
        if (instructions.isEmpty()) return

        val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
        val cfgStrings = ctx?.resolvedStrings ?: cfg.computeStringRegisters()

        for ((i, instr) in instructions.withIndex()) {
            if (instr.opcode != Opcode.SPUT_OBJECT) continue
            if (instr !is OneRegisterInstruction || instr !is ReferenceInstruction) continue
            val fieldRef = instr.reference as? FieldReference ?: continue
            if (fieldRef.type != "[Ljava/lang/String;") continue

            val items = extractStringArray(instructions, cfg, cfgStrings, i, instr.registerA, cfgInts = ctx?.cfgInts)
            if (items.isNotEmpty()) {
                targetMap["${fieldRef.definingClass}->${fieldRef.name}"] = items
            }
        }
    }

    /**
     * Resolve a register to a known string constant or static String field value via CFG.
     * Falls back to CFG [MethodCFG.findReachingDefs] when [cfgStrings] has no direct constant,
     * requiring all reaching `sget-object` defs to agree.
     */
    fun resolveStringOrStaticField(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        instrIdx: Int,
        reg: Int,
        fieldResolver: (FieldReference) -> String?
    ): String? {
        cfgStrings[instrIdx]?.get(reg)?.let { return it }
        val defs = cfg.findReachingDefs(instrIdx, reg)
        if (defs.isEmpty()) return null
        var resolved: String? = null
        for (defIdx in defs) {
            val defInstr = instructions[defIdx]
            if (defInstr.opcode != Opcode.SGET_OBJECT || defInstr !is ReferenceInstruction) return null
            val fRef = defInstr.reference as? FieldReference ?: return null
            if (fRef.type != "Ljava/lang/String;") return null
            val value = fieldResolver(fRef) ?: return null
            if (resolved == null) resolved = value
            else if (resolved != value) return null
        }
        return resolved
    }

    // --- Shared CFG int switch / if-else branch isolator (UriMatcher.match & R8 $r8$classId) ---

    data class UriMatcherDispatch(
        /** Match code → set of instruction indices belonging exclusively to that case branch. */
        val codeToBranchInstructions: Map<Int, Set<Int>>,
        /** Instruction indices in the `default` / fallthrough branch when present. */
        val defaultBranchInstructions: Set<Int> = emptySet()
    ) {
        fun matchCodesAt(instrIndex: Int): Set<Int> {
            val result = mutableSetOf<Int>()
            for ((code, indices) in codeToBranchInstructions) {
                if (instrIndex in indices) result.add(code)
            }
            return result
        }

        fun branchFor(code: Int): Set<Int> =
            codeToBranchInstructions[code] ?: defaultBranchInstructions
    }

    /**
     * Detect `UriMatcher.match(uri)` switch / if-else chains in a method and compute the
     * set of CFG-reachable instructions inside each match-code branch.
     */
    fun detectUriMatcherDispatch(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgInts: Array<Map<Int, Int>?> = cfg.computeIntRegisters()
    ): UriMatcherDispatch? {
        var matchCallIdx = -1
        for ((i, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/content/UriMatcher;" && ref.name == "match") {
                matchCallIdx = i
                break
            }
        }
        if (matchCallIdx < 0) return null

        val matchReg = getMoveResultRegister(instructions, matchCallIdx) ?: return null
        return resolveIntDispatchBranches(instructions, cfg, matchCallIdx + 2, matchReg, cfgInts)
    }

    /**
     * Forward CFG int-register dispatch analyzer starting at ([startIdx], [initReg]).
     * Tracks [initReg] through int moves and isolates exclusive CFG branch instruction sets
     * for every `packed-switch`, `sparse-switch`, `if-eq`/`if-ne`, and `if-eqz`/`if-nez` case,
     * plus the `default` fallthrough branch when present.
     */
    fun resolveIntDispatchBranches(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        startIdx: Int,
        initReg: Int,
        cfgInts: Array<Map<Int, Int>?> = cfg.computeIntRegisters()
    ): UriMatcherDispatch? {
        if (startIdx !in instructions.indices) return null

        val caseStarts = mutableMapOf<Int, Int>() // int case key -> branch start index
        val dispatchBranches = mutableSetOf<Int>() // all branch starts (including default) to stop sibling bleed
        var defaultStart = -1

        // Forward CFG propagation of registers holding the dispatched int value
        val trackedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        trackedAt[startIdx] = mutableSetOf(initReg)
        val worklist = ArrayDeque<Int>()
        worklist.add(startIdx)
        val inWorklist = BooleanArray(instructions.size)
        inWorklist[startIdx] = true

        while (worklist.isNotEmpty()) {
            val i = worklist.removeFirst()
            inWorklist[i] = false
            val pre = trackedAt[i] ?: continue
            if (pre.isEmpty()) continue

            val instr = instructions[i]
            val op = instr.opcode
            val post = pre.toMutableSet()

            // packed-switch / sparse-switch on a tracked dispatch register
            if ((op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) &&
                instr is OneRegisterInstruction && instr is OffsetInstruction &&
                instr.registerA in pre
            ) {
                val payloadAddr = cfg.instructionAddress(i) + instr.codeOffset
                val payloadIdx = cfg.instructionIndex(payloadAddr)
                val payload = if (payloadIdx >= 0) instructions[payloadIdx] as? SwitchPayload else null
                if (payload != null) {
                    val switchAddr = cfg.instructionAddress(i)
                    for (elem in payload.switchElements) {
                        val targetIdx = cfg.instructionIndex(switchAddr + elem.offset)
                        if (targetIdx >= 0) {
                            caseStarts.putIfAbsent(elem.key, targetIdx)
                            dispatchBranches.add(targetIdx)
                        }
                    }
                    if (i + 1 < instructions.size && (i + 1) !in dispatchBranches) {
                        defaultStart = i + 1
                        dispatchBranches.add(i + 1)
                    }
                    continue
                }
            }

            // if-eq / if-ne comparing a tracked dispatch register against an int constant
            if ((op == Opcode.IF_EQ || op == Opcode.IF_NE) &&
                instr is TwoRegisterInstruction && instr is OffsetInstruction
            ) {
                val regA = instr.registerA
                val regB = instr.registerB
                val constVal = when {
                    regA in pre -> cfgInts[i]?.get(regB)
                    regB in pre -> cfgInts[i]?.get(regA)
                    else -> null
                }
                if (constVal != null) {
                    val jumpTarget = cfg.instructionIndex(cfg.instructionAddress(i) + instr.codeOffset)
                    val fallthrough = if (i + 1 < instructions.size) i + 1 else -1
                    val branchStart = if (op == Opcode.IF_EQ) jumpTarget else fallthrough
                    val elseBranch = if (op == Opcode.IF_EQ) fallthrough else jumpTarget
                    if (branchStart >= 0 && constVal !in caseStarts) {
                        caseStarts[constVal] = branchStart
                        dispatchBranches.add(branchStart)
                    }
                    // Continue tracing dispatch register down the non-matching else-if chain
                    if (elseBranch >= 0) {
                        defaultStart = elseBranch
                        val existing = trackedAt[elseBranch]
                        if (existing == null) {
                            trackedAt[elseBranch] = post.toMutableSet()
                            worklist.add(elseBranch)
                            inWorklist[elseBranch] = true
                        } else if (existing.addAll(post) && !inWorklist[elseBranch]) {
                            worklist.add(elseBranch)
                            inWorklist[elseBranch] = true
                        }
                    }
                    continue
                }
            }

            // if-eqz / if-nez testing dispatchReg == 0
            if ((op == Opcode.IF_EQZ || op == Opcode.IF_NEZ) &&
                instr is OneRegisterInstruction && instr is OffsetInstruction &&
                instr.registerA in pre
            ) {
                val jumpTarget = cfg.instructionIndex(cfg.instructionAddress(i) + instr.codeOffset)
                val fallthrough = if (i + 1 < instructions.size) i + 1 else -1
                val branchStart = if (op == Opcode.IF_EQZ) jumpTarget else fallthrough
                val elseBranch = if (op == Opcode.IF_EQZ) fallthrough else jumpTarget
                if (branchStart >= 0 && 0 !in caseStarts) {
                    caseStarts[0] = branchStart
                    dispatchBranches.add(branchStart)
                }
                if (elseBranch >= 0) {
                    defaultStart = elseBranch
                    val existing = trackedAt[elseBranch]
                    if (existing == null) {
                        trackedAt[elseBranch] = post.toMutableSet()
                        worklist.add(elseBranch)
                        inWorklist[elseBranch] = true
                    } else if (existing.addAll(post) && !inWorklist[elseBranch]) {
                        worklist.add(elseBranch)
                        inWorklist[elseBranch] = true
                    }
                }
                continue
            }

            if (isMoveInt(op) && instr is TwoRegisterInstruction) {
                if (instr.registerB in pre) post.add(instr.registerA)
                else post.remove(instr.registerA)
            } else if (writesNewValue(op) && instr is OneRegisterInstruction) {
                post.remove(instr.registerA)
                if (op.setsWideRegister()) post.remove(instr.registerA + 1)
            }

            if (post.isEmpty()) continue
            for (s in cfg.successors[i]) {
                val existing = trackedAt[s]
                if (existing == null) {
                    trackedAt[s] = post.toMutableSet()
                    worklist.add(s)
                    inWorklist[s] = true
                } else if (existing.addAll(post) && !inWorklist[s]) {
                    worklist.add(s)
                    inWorklist[s] = true
                }
            }
        }

        if (caseStarts.isEmpty()) return null
        if (defaultStart >= 0) {
            dispatchBranches.add(defaultStart)
        }

        val distinctCaseTargets = caseStarts.values.toSet()
        fun bfsBranch(start: Int, blocked: Set<Int>): Set<Int> {
            val visited = mutableSetOf(start)
            val queue = ArrayDeque<Int>()
            queue.add(start)
            while (queue.isNotEmpty()) {
                val cur = queue.removeFirst()
                for (next in cfg.successors[cur]) {
                    if (next in blocked) continue
                    if (visited.add(next)) queue.add(next)
                }
            }
            return visited
        }

        // For each case key, BFS forward from its case start stopping at other case starts
        val rawReachable = mutableMapOf<Int, Set<Int>>()
        for ((code, bStart) in caseStarts) {
            rawReachable[code] = bfsBranch(bStart, dispatchBranches - bStart)
        }
        val rawDefault = if (defaultStart >= 0 && defaultStart !in distinctCaseTargets) {
            bfsBranch(defaultStart, dispatchBranches - defaultStart)
        } else {
            emptySet()
        }

        // Remove post-switch convergence tail instructions reachable from ALL distinct branches
        val allBranchSets = buildList {
            addAll(rawReachable.values)
            if (rawDefault.isNotEmpty()) add(rawDefault)
        }
        val convergenceTail = if (allBranchSets.size >= 2) {
            allBranchSets.reduce { acc, set -> acc.intersect(set) }
        } else {
            emptySet()
        }
        val exclusive = if (convergenceTail.isNotEmpty()) {
            rawReachable.mapValues { (_, set) -> set - convergenceTail }
        } else {
            rawReachable
        }
        val defaultExclusive = if (rawDefault.isNotEmpty()) rawDefault - convergenceTail else emptySet()

        return UriMatcherDispatch(exclusive, defaultExclusive)
    }

    /** Canonical framework/library prefix check shared across DEX analyzers. */
    fun isFrameworkClass(type: String): Boolean {
        return type.startsWith("Landroid/") ||
            type.startsWith("Landroidx/") ||
            type.startsWith("Lkotlin/") ||
            type.startsWith("Lkotlinx/") ||
            type.startsWith("Ljava/") ||
            type.startsWith("Ljavax/") ||
            type.startsWith("Ldalvik/") ||
            type.startsWith("Lsun/") ||
            type.startsWith("Lorg/json/") ||
            type.startsWith("Lorg/xmlpull/") ||
            type.startsWith("Lorg/xml/") ||
            type.startsWith("Lorg/w3c/") ||
            type.startsWith("Lorg/apache/") ||
            // Google support/framework libraries (NOT first-party app code)
            type.startsWith("Lcom/google/android/material/") ||
            type.startsWith("Lcom/google/android/gms/") ||
            type.startsWith("Lcom/google/android/play/") ||
            type.startsWith("Lcom/google/android/exoplayer") ||
            type.startsWith("Lcom/google/android/datatransport/") ||
            type.startsWith("Lcom/google/android/libraries/") ||
            // HTTP client libraries (scan annotations/calls but skip internal classes)
            type.startsWith("Lretrofit2/") ||
            type.startsWith("Lokhttp3/") ||
            type.startsWith("Lcom/squareup/okhttp/")
    }

    /** True if [className] is [ancestor] or extends [ancestor] along [classHierarchy]. */
    fun isSubclassOf(
        className: String,
        ancestor: String,
        classHierarchy: Map<String, String>
    ): Boolean {
        var cur: String? = className
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            if (cur == ancestor) return true
            cur = classHierarchy[cur]
        }
        return false
    }

    /** True if [className] is in [ancestors] or extends any class in [ancestors] along [classHierarchy]. */
    fun isSubclassOfAny(
        className: String,
        ancestors: Set<String>,
        classHierarchy: Map<String, String>
    ): Boolean {
        var cur: String? = className
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            if (cur in ancestors) return true
            cur = classHierarchy[cur]
        }
        return false
    }

    val CONTEXT_CLASSES: Set<String> = setOf(
        "Landroid/content/Context;",
        "Landroid/content/ContextWrapper;",
        "Landroid/view/ContextThemeWrapper;",
        "Landroid/app/Application;",
        "Landroid/app/Activity;",
        "Landroid/app/Service;",
        "Landroid/app/IntentService;",
        "Landroidx/activity/ComponentActivity;",
        "Landroidx/fragment/app/FragmentActivity;",
        "Landroidx/appcompat/app/AppCompatActivity;"
    )

    val PROVIDER_BASE_CLASSES: Set<String> = setOf(
        "Landroid/content/ContentProvider;",
        "Landroid/provider/DocumentsProvider;",
        "Landroid/content/SearchRecentSuggestionsProvider;"
    )

    val RECEIVER_BASE_CLASSES: Set<String> = setOf(
        "Landroid/content/BroadcastReceiver;",
        "Landroid/appwidget/AppWidgetProvider;",
        "Landroid/app/admin/DeviceAdminReceiver;",
        "Landroidx/legacy/content/WakefulBroadcastReceiver;"
    )

    val FILE_PROVIDER_BASE_TYPES: Set<String> = setOf(
        "Landroidx/core/content/FileProvider;",
        "Landroid/support/v4/content/FileProvider;"
    )

    val BUNDLE_CLASSES: Set<String> = setOf(
        "Landroid/os/Bundle;",
        "Landroid/os/BaseBundle;",
        "Landroid/os/PersistableBundle;"
    )

    const val WEBVIEW_CLASS: String = "Landroid/webkit/WebView;"

    fun <T> commonPrefix(a: List<T>, b: List<T>): List<T> {
        val len = minOf(a.size, b.size)
        var k = 0
        while (k < len && a[k] == b[k]) k++
        return if (k == a.size) a else a.subList(0, k)
    }
}
