package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.ExceptionHandler
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference

/**
 * Per-method shared instruction list with lazily computed CFG and string register map.
 * Constructed once per method and shared across all Pass 2 extractors so MethodCFG +
 * computeStringRegisters() executes at most once per method.
 */
class MethodContext(
    val method: DexBackedMethod,
    val implementation: MethodImplementation,
    val instructions: List<Instruction> = implementation.instructions.toList()
) {
    val cfg: MethodCFG by lazy(LazyThreadSafetyMode.NONE) {
        MethodCFG(instructions, implementation.tryBlocks)
    }

    val cfgStrings: Array<Map<Int, String>?> by lazy(LazyThreadSafetyMode.NONE) {
        cfg.computeStringRegisters()
    }

    val cfgInts: Array<Map<Int, Int>?> by lazy(LazyThreadSafetyMode.NONE) {
        cfg.computeIntRegisters()
    }

    val cfgClasses: Array<Map<Int, String>?> by lazy(LazyThreadSafetyMode.NONE) {
        cfg.computeClassRegisters()
    }

    val successors: Array<IntArray>
        get() = cfg.successors

    companion object {
        fun keyFor(method: Method): String =
            "${method.name}(${method.parameterTypes.joinToString("")})${method.returnType}"

        fun buildForClass(classDef: DexBackedClassDef): Map<String, MethodContext> {
            val map = HashMap<String, MethodContext>()
            for (method in classDef.methods) {
                val impl = method.implementation ?: continue
                map[keyFor(method)] = MethodContext(method, impl)
            }
            return map
        }
    }
}

/**
 * Lightweight control flow graph for a method's instruction list.
 *
 * Builds successor edges from branch/jump/switch/exception semantics,
 * then runs forward dataflow to compute which const-string values each
 * register provably holds at every reachable instruction.
 *
 * Merge semantics are "must-agree" (intersection): a register has a
 * known value only when ALL predecessor paths agree on the same string.
 */
class MethodCFG(
    private val instructions: List<Instruction>,
    tryBlocks: Iterable<TryBlock<out ExceptionHandler>>? = null
) {
    /** For each instruction index → array of successor indices (including implicit exception-handler edges). */
    val successors: Array<IntArray>

    /**
     * For each instruction index → array of normal-flow successor indices (fall-through, branches,
     * switches, and explicit `THROW` instructions to their catch handlers, excluding implicit
     * `canThrow()` edges into `catch` blocks).
     */
    val normalSuccessors: Array<IntArray>

    /** Code-unit address → instruction index. */
    private val addressToIndex: IntArray   // indexed by code-unit address

    /** Instruction index → code-unit address. */
    private val indexToAddress: IntArray

    init {
        val n = instructions.size

        // Build bidirectional address ↔ index mappings
        val idxToAddr = IntArray(n)
        var maxAddr = 0
        run {
            var addr = 0
            for (i in 0 until n) {
                idxToAddr[i] = addr
                addr += instructions[i].codeUnits
            }
            maxAddr = addr
        }
        indexToAddress = idxToAddr

        // Sparse map: address → index  (-1 = no instruction at that address)
        val addrToIdx = IntArray(maxAddr + 1) { -1 }
        for (i in 0 until n) {
            addrToIdx[idxToAddr[i]] = i
        }
        addressToIndex = addrToIdx

        // Build successor edges
        val succ = Array(n) { mutableSetOf<Int>() }
        val normalSucc = Array(n) { mutableSetOf<Int>() }

        for (i in 0 until n) {
            val instr = instructions[i]
            val op = instr.opcode

            // Fall-through: if the instruction can continue to the next one
            if (op.canContinue() && i + 1 < n) {
                succ[i].add(i + 1)
                normalSucc[i].add(i + 1)
            }

            // Branch/jump target
            if (instr is OffsetInstruction) {
                when (op) {
                    // Switch instructions: target is the payload, but we need to
                    // resolve the actual case targets from the payload
                    Opcode.PACKED_SWITCH, Opcode.SPARSE_SWITCH -> {
                        val payloadAddr = idxToAddr[i] + instr.codeOffset
                        if (payloadAddr in addrToIdx.indices) {
                            val payloadIdx = addrToIdx[payloadAddr]
                            if (payloadIdx >= 0) {
                                val payload = instructions[payloadIdx]
                                if (payload is SwitchPayload) {
                                    for (elem in payload.switchElements) {
                                        // Switch element offsets are relative to
                                        // the switch instruction, not the payload
                                        val targetAddr = idxToAddr[i] + elem.offset
                                        if (targetAddr in addrToIdx.indices) {
                                            val targetIdx = addrToIdx[targetAddr]
                                            if (targetIdx >= 0) {
                                                succ[i].add(targetIdx)
                                                normalSucc[i].add(targetIdx)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // fill-array-data: target is data payload, not a branch
                    Opcode.FILL_ARRAY_DATA -> { /* payload, not a branch target */ }
                    // All other offset instructions: goto, if-*
                    else -> {
                        val targetAddr = idxToAddr[i] + instr.codeOffset
                        if (targetAddr in addrToIdx.indices) {
                            val targetIdx = addrToIdx[targetAddr]
                            if (targetIdx >= 0) {
                                succ[i].add(targetIdx)
                                normalSucc[i].add(targetIdx)
                            }
                        }
                    }
                }
            }
        }

        // Exception handler edges: every throwing instruction in a try range can jump
        // to each associated catch handler; normalSuccessors only wires explicit THROW.
        if (tryBlocks != null && n > 0) {
            for (tryBlock in tryBlocks) {
                val startAddr = tryBlock.startCodeAddress
                val endAddr = startAddr + tryBlock.codeUnitCount

                // Collect handler target indices once per try block
                val handlerIndices = mutableListOf<Int>()
                for (handler in tryBlock.exceptionHandlers) {
                    val hAddr = handler.handlerCodeAddress
                    if (hAddr in addrToIdx.indices) {
                        val hIdx = addrToIdx[hAddr]
                        if (hIdx >= 0) handlerIndices.add(hIdx)
                    }
                }
                if (handlerIndices.isEmpty()) continue

                // Jump directly to startIdx (or binary search) and break past endAddr
                val startIdx = if (startAddr in addrToIdx.indices && addrToIdx[startAddr] >= 0) {
                    addrToIdx[startAddr]
                } else {
                    val bs = idxToAddr.binarySearch(startAddr)
                    if (bs >= 0) bs else -(bs + 1)
                }
                for (i in startIdx until n) {
                    val instrAddr = idxToAddr[i]
                    if (instrAddr >= endAddr) break
                    val op = instructions[i].opcode
                    if (op.canThrow()) {
                        succ[i].addAll(handlerIndices)
                        if (op == Opcode.THROW) {
                            normalSucc[i].addAll(handlerIndices)
                        }
                    }
                }
            }
        }

        successors = Array(n) { succ[it].toIntArray() }
        normalSuccessors = Array(n) { normalSucc[it].toIntArray() }
    }

    /**
     * Runs forward "must-agree" dataflow to compute const-string register
     * values at every reachable instruction index.
     *
     * Returns an array indexed by instruction index. Each entry is a map
     * from register number to the known string value. Null entry means
     * the instruction is unreachable or has no known string registers.
     *
     * A register has a known value at instruction I only when EVERY CFG
     * path reaching I agrees on the same const-string value for that
     * register (with no intervening non-const-string write).
     */
    /**
     * Generic forward must-agree (intersection) CFG dataflow engine.
     */
    private fun <T> runMustAgreeDataflow(
        initialEntry: Map<Int, T> = emptyMap(),
        transfer: (Instruction, Map<Int, T>) -> Map<Int, T>
    ): Array<Map<Int, T>?> {
        val n = instructions.size
        if (n == 0) return emptyArray()

        val preState = arrayOfNulls<MutableMap<Int, T>>(n)
        preState[0] = initialEntry.toMutableMap()

        val worklist = ArrayDeque<Int>(n)
        worklist.add(0)
        val inWorklist = BooleanArray(n)
        inWorklist[0] = true

        val postState = arrayOfNulls<Map<Int, T>>(n)

        while (worklist.isNotEmpty()) {
            val i = worklist.removeFirst()
            inWorklist[i] = false

            val pre = preState[i] ?: continue
            val post = transfer(instructions[i], pre)

            val oldPost = postState[i]
            if (oldPost != null && oldPost == post) continue
            postState[i] = post

            for (s in successors[i]) {
                val oldPre = preState[s]
                if (oldPre == null) {
                    preState[s] = post.toMutableMap()
                } else {
                    var changed = false
                    val toRemove = mutableListOf<Int>()
                    for ((reg, value) in oldPre) {
                        if (post[reg] != value) {
                            toRemove.add(reg)
                            changed = true
                        }
                    }
                    for (reg in toRemove) oldPre.remove(reg)
                    if (!changed) continue
                }

                if (!inWorklist[s]) {
                    worklist.add(s)
                    inWorklist[s] = true
                }
            }
        }

        return Array(n) { preState[it]?.toMap() }
    }

    fun computeStringRegisters(): Array<Map<Int, String>?> =
        runMustAgreeDataflow(transfer = ::applyTransfer)

    /**
     * Apply the transfer function for a single instruction (string constants).
     * Returns the post-state (new map, does not mutate input).
     */
    private fun applyTransfer(
        instr: Instruction,
        pre: Map<Int, String>
    ): Map<Int, String> {
        val op = instr.opcode

        // const-string / const-string/jumbo: register gets a known value
        if (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) {
            if (instr is OneRegisterInstruction && instr is ReferenceInstruction) {
                val ref = instr.reference
                if (ref is StringReference) {
                    if (pre[instr.registerA] == ref.string) return pre
                    val result = pre.toMutableMap()
                    result[instr.registerA] = ref.string
                    return result
                }
            }
        }

        // move-object: propagate known string values across register copies
        if (DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction) {
            val srcVal = pre[instr.registerB]
            val dstReg = instr.registerA
            if (srcVal != null) {
                if (pre[dstReg] == srcVal) return pre
                val result = pre.toMutableMap()
                result[dstReg] = srcVal
                return result
            } else if (dstReg in pre) {
                val result = pre.toMutableMap()
                result.remove(dstReg)
                return result
            }
            return pre
        }

        // Any other instruction that writes to registerA (or wide register pair A, A+1): value becomes unknown
        if (DexUtils.writesNewValue(op) && instr is OneRegisterInstruction) {
            val reg = instr.registerA
            val killLo = reg in pre
            val killHi = op.setsWideRegister() && (reg + 1) in pre
            if (killLo || killHi) {
                val result = pre.toMutableMap()
                if (killLo) result.remove(reg)
                if (killHi) result.remove(reg + 1)
                return result
            }
        }

        // No change
        return pre
    }

    /**
     * Forward dataflow analysis: compute which `const-class` type descriptor each register
     * provably holds at every reachable instruction (must-agree intersection merge).
     */
    fun computeClassRegisters(): Array<Map<Int, String>?> =
        runMustAgreeDataflow(transfer = ::applyClassTransfer)

    private fun applyClassTransfer(
        instr: Instruction,
        pre: Map<Int, String>
    ): Map<Int, String> {
        val op = instr.opcode

        if (op == Opcode.CONST_CLASS && instr is OneRegisterInstruction && instr is ReferenceInstruction) {
            val typeRef = instr.reference as? TypeReference
            if (typeRef != null) {
                if (pre[instr.registerA] == typeRef.type) return pre
                val result = pre.toMutableMap()
                result[instr.registerA] = typeRef.type
                return result
            }
        }

        if (DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction) {
            val srcVal = pre[instr.registerB]
            val dstReg = instr.registerA
            if (srcVal != null) {
                if (pre[dstReg] == srcVal) return pre
                val result = pre.toMutableMap()
                result[dstReg] = srcVal
                return result
            } else if (dstReg in pre) {
                val result = pre.toMutableMap()
                result.remove(dstReg)
                return result
            }
            return pre
        }

        if (DexUtils.writesNewValue(op) && instr is OneRegisterInstruction) {
            val reg = instr.registerA
            val killLo = reg in pre
            val killHi = op.setsWideRegister() && (reg + 1) in pre
            if (killLo || killHi) {
                val result = pre.toMutableMap()
                if (killLo) result.remove(reg)
                if (killHi) result.remove(reg + 1)
                return result
            }
        }

        return pre
    }

    /**
     * Forward dataflow analysis: propagate initial parameter register → slot/offset identities
     * across `move` / `move-object` instructions with CFG must-agree merges and write kills.
     */
    fun computeParamRegisters(initialParams: Map<Int, Int>): Array<Map<Int, Int>?> =
        runMustAgreeDataflow(initialEntry = initialParams, transfer = ::applyParamTransfer)

    private fun applyParamTransfer(
        instr: Instruction,
        pre: Map<Int, Int>
    ): Map<Int, Int> {
        val op = instr.opcode

        if ((DexUtils.isMoveObject(op) || DexUtils.isMoveInt(op)) && instr is TwoRegisterInstruction) {
            val srcVal = pre[instr.registerB]
            val dstReg = instr.registerA
            if (srcVal != null) {
                if (pre[dstReg] == srcVal) return pre
                val result = pre.toMutableMap()
                result[dstReg] = srcVal
                return result
            } else if (dstReg in pre) {
                val result = pre.toMutableMap()
                result.remove(dstReg)
                return result
            }
            return pre
        }

        if (DexUtils.writesNewValue(op) && instr is OneRegisterInstruction) {
            val reg = instr.registerA
            val killLo = reg in pre
            val killHi = op.setsWideRegister() && (reg + 1) in pre
            if (killLo || killHi) {
                val result = pre.toMutableMap()
                if (killLo) result.remove(reg)
                if (killHi) result.remove(reg + 1)
                return result
            }
        }

        return pre
    }

    /**
     * Forward may-point-to CFG dataflow computing logical object IDs held by each register at
     * every reachable instruction.
     *
     * - `NEW_INSTANCE` at index `i` produces fresh positive object ID `i`.
     * - `move-object*` propagates register aliases; `CHECK_CAST` preserves object IDs.
     * - `MOVE_RESULT_OBJECT` at index `i` delegates to [resolveCallResult] for the immediately
     *   preceding method invocation (if any). Non-empty returned IDs alias onto `registerA`;
     *   otherwise `registerA` receives fresh ID `i` when [allocateUnknownCallResults] is true,
     *   or is cleared when false.
     * - `IGET_OBJECT` / `SGET_OBJECT` at index `i` delegates to [resolveFieldLoad]. Non-empty
     *   returned IDs bind onto `registerA`; otherwise `registerA` receives fresh ID `i` when
     *   [allocateUnknownCallResults] is true, or is cleared when false.
     * - Other instructions writing a new value clear `registerA` (and `registerA + 1` if wide).
     * - Registers in [initialSeedRegs] start at entry `0` with unique negative IDs `-(reg + 1)`
     *   so parameter-passed objects preserve distinct identities across the CFG.
     * - Union merge (`addAll`) at CFG join points guarantees strict monotonicity and convergence.
     */
    fun computeObjectIds(
        initialSeedRegs: Set<Int> = emptySet(),
        allocateUnknownCallResults: Boolean = false,
        resolveFieldLoad: (
            instrIdx: Int,
            fieldRef: FieldReference
        ) -> Set<Int>? = { _, _ -> null },
        resolveCallResult: (
            invokeIdx: Int,
            invokeInstr: Instruction,
            ref: MethodReference,
            pre: Map<Int, Set<Int>>
        ) -> Set<Int>? = { _, _, _, _ -> null }
    ): Array<Map<Int, Set<Int>>?> {
        val n = instructions.size
        if (n == 0) return emptyArray()

        val regObjectsAt = arrayOfNulls<MutableMap<Int, MutableSet<Int>>>(n)
        val initialState = HashMap<Int, MutableSet<Int>>(initialSeedRegs.size)
        for (r in initialSeedRegs) {
            initialState[r] = mutableSetOf(-(r + 1))
        }
        regObjectsAt[0] = initialState

        val worklist = ArrayDeque<Int>(n)
        worklist.add(0)
        val inWorklist = BooleanArray(n)
        inWorklist[0] = true

        while (worklist.isNotEmpty()) {
            val i = worklist.removeFirst()
            inWorklist[i] = false
            val pre = regObjectsAt[i] ?: continue
            val instr = instructions[i]
            val op = instr.opcode

            fun copyPre(): HashMap<Int, MutableSet<Int>> {
                val copy = HashMap<Int, MutableSet<Int>>(pre.size + 1)
                for ((r, ids) in pre) copy[r] = ids.toMutableSet()
                return copy
            }

            val post: Map<Int, Set<Int>> = when {
                op == Opcode.NEW_INSTANCE && instr is OneRegisterInstruction -> {
                    copyPre().apply { this[instr.registerA] = mutableSetOf(i) }
                }
                DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction -> {
                    val srcIds = pre[instr.registerB]
                    val dst = instr.registerA
                    when {
                        !srcIds.isNullOrEmpty() -> copyPre().apply { this[dst] = srcIds.toMutableSet() }
                        dst in pre -> copyPre().apply { remove(dst) }
                        else -> pre
                    }
                }
                op == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                    var propagated: Set<Int>? = null
                    if (i > 0) {
                        val prev = instructions[i - 1]
                        val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                        if (prevRef != null) {
                            propagated = resolveCallResult(i - 1, prev, prevRef, pre)
                        }
                    }
                    val dst = instr.registerA
                    when {
                        !propagated.isNullOrEmpty() -> copyPre().apply { this[dst] = propagated.toMutableSet() }
                        allocateUnknownCallResults -> copyPre().apply { this[dst] = mutableSetOf(i) }
                        dst in pre -> copyPre().apply { remove(dst) }
                        else -> pre
                    }
                }
                (op == Opcode.IGET_OBJECT || op == Opcode.SGET_OBJECT) &&
                    instr is OneRegisterInstruction && instr is ReferenceInstruction -> {
                    val fieldRef = instr.reference as? FieldReference
                    val fieldIds = fieldRef?.let { resolveFieldLoad(i, it) }
                    val dst = instr.registerA
                    when {
                        !fieldIds.isNullOrEmpty() -> copyPre().apply { this[dst] = fieldIds.toMutableSet() }
                        allocateUnknownCallResults -> copyPre().apply { this[dst] = mutableSetOf(i) }
                        dst in pre -> copyPre().apply { remove(dst) }
                        else -> pre
                    }
                }
                DexUtils.writesNewValue(op) && instr is OneRegisterInstruction -> {
                    val reg = instr.registerA
                    val killLo = reg in pre
                    val killHi = op.setsWideRegister() && (reg + 1) in pre
                    if (killLo || killHi) {
                        copyPre().apply {
                            if (killLo) remove(reg)
                            if (killHi) remove(reg + 1)
                        }
                    } else {
                        pre
                    }
                }
                else -> pre
            }

            for (s in successors[i]) {
                val target = regObjectsAt[s]
                if (target == null) {
                    val copy = HashMap<Int, MutableSet<Int>>(post.size)
                    for ((r, ids) in post) if (ids.isNotEmpty()) copy[r] = ids.toMutableSet()
                    regObjectsAt[s] = copy
                    if (!inWorklist[s]) {
                        worklist.add(s)
                        inWorklist[s] = true
                    }
                } else {
                    var changed = false
                    for ((r, ids) in post) {
                        if (ids.isEmpty()) continue
                        val existing = target.getOrPut(r) { mutableSetOf() }
                        if (existing.addAll(ids)) changed = true
                    }
                    if (changed && !inWorklist[s]) {
                        worklist.add(s)
                        inWorklist[s] = true
                    }
                }
            }
        }

        @Suppress("UNCHECKED_CAST")
        return regObjectsAt as Array<Map<Int, Set<Int>>?>
    }

    /** Resolve a code-unit address to its instruction index, or -1. */
    fun instructionIndex(address: Int): Int =
        if (address in addressToIndex.indices) addressToIndex[address] else -1

    /** Get the code-unit address of the instruction at the given index. */
    fun instructionAddress(index: Int): Int = indexToAddress[index]

    /** Reverse CFG edges: for each instruction index → array of predecessor indices. */
    val predecessors: Array<IntArray> by lazy(LazyThreadSafetyMode.NONE) {
        val n = instructions.size
        val counts = IntArray(n)
        for (i in 0 until n) {
            for (s in successors[i]) {
                if (s in 0 until n) counts[s]++
            }
        }
        val preds = Array(n) { IntArray(counts[it]) }
        val pos = IntArray(n)
        for (i in 0 until n) {
            for (s in successors[i]) {
                if (s in 0 until n) {
                    preds[s][pos[s]++] = i
                }
            }
        }
        preds
    }

    /**
     * Forward dataflow analysis: compute which int constant each register provably
     * holds at every reachable instruction (must-agree intersection merge).
     */
    fun computeIntRegisters(): Array<Map<Int, Int>?> =
        runMustAgreeDataflow(transfer = ::applyIntTransfer)

    private fun applyIntTransfer(
        instr: Instruction,
        pre: Map<Int, Int>
    ): Map<Int, Int> {
        val op = instr.opcode

        if ((op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST || op == Opcode.CONST_HIGH16) &&
            instr is com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction &&
            instr is OneRegisterInstruction
        ) {
            val value = instr.narrowLiteral
            if (pre[instr.registerA] == value) return pre
            val result = pre.toMutableMap()
            result[instr.registerA] = value
            return result
        }

        if ((op == Opcode.CONST_WIDE_16 || op == Opcode.CONST_WIDE_32 || op == Opcode.CONST_WIDE || op == Opcode.CONST_WIDE_HIGH16) &&
            instr is com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction &&
            instr is OneRegisterInstruction
        ) {
            val lit = instr.wideLiteral
            val reg = instr.registerA
            val result = pre.toMutableMap()
            if (lit in Int.MIN_VALUE..Int.MAX_VALUE) {
                result[reg] = lit.toInt()
            } else {
                result.remove(reg)
            }
            result.remove(reg + 1)
            return if (result == pre) pre else result
        }

        if (DexUtils.isMoveInt(op) && instr is TwoRegisterInstruction) {
            val srcVal = pre[instr.registerB]
            val dstReg = instr.registerA
            if (srcVal != null) {
                if (pre[dstReg] == srcVal) return pre
                val result = pre.toMutableMap()
                result[dstReg] = srcVal
                return result
            } else if (dstReg in pre) {
                val result = pre.toMutableMap()
                result.remove(dstReg)
                return result
            }
            return pre
        }

        // Exact bitwise constant folding for composite Android flags (e.g. PendingIntent, Intent, registerReceiver)
        when (op) {
            Opcode.OR_INT, Opcode.AND_INT, Opcode.XOR_INT -> {
                if (instr is com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction) {
                    val b = pre[instr.registerB]
                    val c = pre[instr.registerC]
                    val dst = instr.registerA
                    if (b != null && c != null) {
                        val folded = when (op) {
                            Opcode.OR_INT -> b or c
                            Opcode.AND_INT -> b and c
                            else -> b xor c
                        }
                        if (pre[dst] == folded) return pre
                        return pre.toMutableMap().apply { this[dst] = folded }
                    }
                }
            }
            Opcode.OR_INT_2ADDR, Opcode.AND_INT_2ADDR, Opcode.XOR_INT_2ADDR -> {
                if (instr is TwoRegisterInstruction) {
                    val a = pre[instr.registerA]
                    val b = pre[instr.registerB]
                    val dst = instr.registerA
                    if (a != null && b != null) {
                        val folded = when (op) {
                            Opcode.OR_INT_2ADDR -> a or b
                            Opcode.AND_INT_2ADDR -> a and b
                            else -> a xor b
                        }
                        if (pre[dst] == folded) return pre
                        return pre.toMutableMap().apply { this[dst] = folded }
                    }
                }
            }
            Opcode.OR_INT_LIT16, Opcode.OR_INT_LIT8,
            Opcode.AND_INT_LIT16, Opcode.AND_INT_LIT8,
            Opcode.XOR_INT_LIT16, Opcode.XOR_INT_LIT8 -> {
                if (instr is TwoRegisterInstruction &&
                    instr is com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
                ) {
                    val b = pre[instr.registerB]
                    val lit = instr.narrowLiteral
                    val dst = instr.registerA
                    if (b != null) {
                        val folded = when (op) {
                            Opcode.OR_INT_LIT16, Opcode.OR_INT_LIT8 -> b or lit
                            Opcode.AND_INT_LIT16, Opcode.AND_INT_LIT8 -> b and lit
                            else -> b xor lit
                        }
                        if (pre[dst] == folded) return pre
                        return pre.toMutableMap().apply { this[dst] = folded }
                    }
                }
            }
            else -> {}
        }

        if (DexUtils.writesNewValue(op) && instr is OneRegisterInstruction) {
            val reg = instr.registerA
            val killLo = reg in pre
            val killHi = op.setsWideRegister() && (reg + 1) in pre
            if (killLo || killHi) {
                val result = pre.toMutableMap()
                if (killLo) result.remove(reg)
                if (killHi) result.remove(reg + 1)
                return result
            }
        }

        return pre
    }

    /**
     * Find all CFG-reaching defining instruction indices for [register] arriving at [useIndex].
     * Walks backward along CFG [predecessors], following `move` / `move-object` register aliases
     * and stopping at any instruction that writes to the tracked register.
     */
    fun findReachingDefs(useIndex: Int, register: Int, maxVisits: Int = 512): List<Int> {
        if (useIndex !in instructions.indices) return emptyList()
        val defs = linkedSetOf<Int>()
        val visited = HashSet<Long>()
        val queue = ArrayDeque<Long>()

        fun pack(idx: Int, reg: Int): Long = (idx.toLong() shl 32) or (reg.toLong() and 0xFFFFFFFFL)

        for (p in predecessors[useIndex]) {
            val state = pack(p, register)
            if (visited.add(state)) queue.add(state)
        }

        var visits = 0
        while (queue.isNotEmpty() && visits < maxVisits) {
            val state = queue.removeFirst()
            visits++
            val idx = (state ushr 32).toInt()
            val reg = state.toInt()
            val instr = instructions[idx]

            // Follow move / move-object aliases transparently
            if ((DexUtils.isMoveObject(instr.opcode) || DexUtils.isMoveInt(instr.opcode)) &&
                instr is TwoRegisterInstruction && instr.registerA == reg
            ) {
                val srcReg = instr.registerB
                for (p in predecessors[idx]) {
                    val next = pack(p, srcReg)
                    if (visited.add(next)) queue.add(next)
                }
                continue
            }

            if (DexUtils.overwritesRegister(instr, reg)) {
                defs.add(idx)
                continue
            }

            for (p in predecessors[idx]) {
                val next = pack(p, reg)
                if (visited.add(next)) queue.add(next)
            }
        }

        return defs.toList()
    }
}
