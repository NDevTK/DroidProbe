package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.ExceptionHandler
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.VariableRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference

/**
 * Per-method R8 discriminant context for instance methods on horizontally-merged leaf classes.
 */
data class ThisDiscriminantContext(
    val discInfo: InterproceduralTaintEngine.DiscriminantFieldInfo,
    val thisReg: Int,
    val thisAliases: Array<Set<Int>?>,
    val thisTagAtInstr: Array<Int?>
)

/**
 * Per-method shared instruction list with lazily computed CFG, feasible-flow intervals,
 * dynamic/resource string values, reflection resolution, and R8 discriminant context.
 * Constructed once per method and shared across all Pass 2 extractors and [InterproceduralTaintEngine]
 * so each analysis executes at most once per method.
 */
class MethodContext(
    val method: DexBackedMethod,
    val implementation: MethodImplementation,
    val engine: InterproceduralTaintEngine? = null,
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

    /** Pruned CFG with interval abstract interpretation, dead branch/switch/catch pruning. */
    val feasibleFlow: MethodCFG.FeasibleFlowResult by lazy(LazyThreadSafetyMode.NONE) {
        engine?.computeFeasibleFlow(instructions, cfg) ?: cfg.computeFeasibleFlow()
    }

    /** Reflective call/class/string resolution (only runs when Java reflection APIs appear). */
    val reflectionInfo: ReflectionResolver.MethodReflectionInfo? by lazy(LazyThreadSafetyMode.NONE) {
        val eng = engine ?: return@lazy null
        if (!eng.reflectionResolver.containsReflection(instructions)) return@lazy null
        eng.reflectionResolver.analyze(
            classType = method.definingClass,
            method = method,
            impl = implementation,
            instructions = instructions,
            cfg = cfg,
            feasibleFlow = feasibleFlow
        )
    }

    /**
     * Unified CFG-resolved strings combining `const-string`, `StringBuilder`/`StringBuffer`
     * (`append`/`reverse`/`toString`), `String.concat`/`substring`, `Context.getString(R.string.*)`
     * via `resources.arsc`, static `String` fields, intraprocedural `this.field` strings, and
     * feasible-flow dead-branch pruning. Falls back to [cfgStrings] in O(1) for plain methods.
     */
    val resolvedStrings: Array<Map<Int, String>?> by lazy(LazyThreadSafetyMode.NONE) {
        reflectionInfo?.let { return@lazy it.resolvedStrings }
        val eng = engine
        if (eng != null && eng.reflectionResolver.containsDynamicStringOps(instructions)) {
            eng.reflectionResolver.evaluateStrings(instructions, cfg, feasibleFlow)
        } else if (feasibleFlow.hasPrunedEdges) {
            cfg.computeStringRegisters(feasibleFlow)
        } else {
            cfgStrings
        }
    }

    /** Unified CFG-resolved `Class<?>` descriptors (including `Class.forName` / dead-branch pruning). */
    val resolvedClasses: Array<Map<Int, String>?> by lazy(LazyThreadSafetyMode.NONE) {
        reflectionInfo?.let { return@lazy it.classObjTypes }
        if (feasibleFlow.hasPrunedEdges) cfg.computeClassRegisters(feasibleFlow) else cfgClasses
    }

    /** Resolve constant `int` register value at [idx] using feasible-flow intervals + static int fields. */
    fun resolveIntAt(idx: Int, reg: Int): Int? {
        feasibleFlow.intervals.getOrNull(idx)?.get(reg)?.constVal()?.let { return it }
        cfgInts.getOrNull(idx)?.get(reg)?.let { return it }
        return engine?.resolveIntAt(instructions, cfg, cfgInts, idx, reg)
    }

    /** Lazily computed R8 horizontal-merging discriminant context for non-static non-`<init>` methods. */
    val thisDiscriminant: ThisDiscriminantContext? by lazy(LazyThreadSafetyMode.NONE) {
        val eng = engine ?: return@lazy null
        if ((method.accessFlags and 0x0008) != 0 || method.name == "<init>") return@lazy null
        val discInfo = eng.getDiscriminantField(method.definingClass) ?: return@lazy null
        val thisReg = DexUtils.parameterWordToReg(method, implementation)[0] ?: return@lazy null
        val thisAliases = cfg.computeRegisterMoveAliases(thisReg)
        val thisTagAt = cfg.computeThisTagAtInstructions(
            thisReg, discInfo.definingClass, discInfo.fieldName, cfgInts, discInfo.knownTags, thisAliases
        )
        ThisDiscriminantContext(discInfo, thisReg, thisAliases, thisTagAt)
    }

    val successors: Array<IntArray>
        get() = cfg.successors

    val feasibleSuccessors: Array<IntArray>
        get() = feasibleFlow.feasibleSuccessors

    companion object {
        fun keyFor(method: Method): String =
            "${method.name}(${method.parameterTypes.joinToString("")})${method.returnType}"

        fun buildForClass(
            classDef: DexBackedClassDef,
            engine: InterproceduralTaintEngine? = null
        ): Map<String, MethodContext> {
            val map = HashMap<String, MethodContext>()
            for (method in classDef.methods) {
                val impl = method.implementation ?: continue
                map[keyFor(method)] = MethodContext(method, impl, engine)
            }
            return map
        }
    }
}

/**
 * Closed 32-bit signed integer interval `[min, max]` for abstract interpretation.
 */
data class IntInterval(val min: Long, val max: Long) {
    fun isConst(): Boolean = min == max
    fun constVal(): Int? = if (min == max && min in INT_MIN..INT_MAX) min.toInt() else null

    fun join(other: IntInterval): IntInterval =
        IntInterval(minOf(min, other.min), maxOf(max, other.max))

    companion object {
        const val INT_MIN: Long = Int.MIN_VALUE.toLong()
        const val INT_MAX: Long = Int.MAX_VALUE.toLong()

        fun exact(v: Int): IntInterval = IntInterval(v.toLong(), v.toLong())

        fun bounded(lo: Long, hi: Long): IntInterval? =
            if (lo <= hi && lo >= INT_MIN && hi <= INT_MAX) IntInterval(lo, hi) else null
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
    /** Decoded catch handler `(exceptionType or null for catch-all, handlerInstructionIndex)`. */
    data class CatchHandlerInfo(val exceptionType: String?, val handlerIdx: Int)

    /** Decoded try block covering `[startIdx, endIdxExclusive)` with its catch handlers. */
    data class TryBlockInfo(
        val startIdx: Int,
        val endIdxExclusive: Int,
        val handlers: List<CatchHandlerInfo>
    )

    /** Result of integer-interval abstract interpretation + dead branch/switch/catch pruning. */
    data class FeasibleFlowResult(
        val intervals: Array<Map<Int, IntInterval>?>,
        val reachable: BooleanArray,
        val feasibleSuccessors: Array<IntArray>,
        val feasibleNormalSuccessors: Array<IntArray>,
        val hasPrunedEdges: Boolean = false
    )

    /** For each instruction index → array of successor indices (including implicit exception-handler edges). */
    val successors: Array<IntArray>

    /**
     * For each instruction index → array of normal-flow successor indices (fall-through, branches,
     * switches, and explicit `THROW` instructions to their catch handlers, excluding implicit
     * `canThrow()` edges into `catch` blocks).
     */
    val normalSuccessors: Array<IntArray>

    /** Decoded try/catch metadata indexed by instruction positions. */
    val tryBlockInfos: List<TryBlockInfo>

    /** Per-instruction catch handlers covering that instruction (empty if outside any try block). */
    val handlersAtInstruction: Array<List<CatchHandlerInfo>>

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
        val decodedTryBlocks = mutableListOf<TryBlockInfo>()
        val handlersAt = Array<MutableList<CatchHandlerInfo>?>(n) { null }
        if (tryBlocks != null && n > 0) {
            for (tryBlock in tryBlocks) {
                val startAddr = tryBlock.startCodeAddress
                val endAddr = startAddr + tryBlock.codeUnitCount

                // Collect handler target indices once per try block
                val handlerInfos = mutableListOf<CatchHandlerInfo>()
                val handlerIndices = mutableListOf<Int>()
                for (handler in tryBlock.exceptionHandlers) {
                    val hAddr = handler.handlerCodeAddress
                    if (hAddr in addrToIdx.indices) {
                        val hIdx = addrToIdx[hAddr]
                        if (hIdx >= 0) {
                            handlerInfos.add(CatchHandlerInfo(handler.exceptionType, hIdx))
                            handlerIndices.add(hIdx)
                        }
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
                var endIdxExcl = startIdx
                for (i in startIdx until n) {
                    val instrAddr = idxToAddr[i]
                    if (instrAddr >= endAddr) break
                    endIdxExcl = i + 1
                    val op = instructions[i].opcode
                    if (op.canThrow()) {
                        succ[i].addAll(handlerIndices)
                        if (op == Opcode.THROW) {
                            normalSucc[i].addAll(handlerIndices)
                        }
                        val list = handlersAt[i] ?: mutableListOf<CatchHandlerInfo>().also { handlersAt[i] = it }
                        list.addAll(handlerInfos)
                    }
                }
                if (endIdxExcl > startIdx) {
                    decodedTryBlocks.add(TryBlockInfo(startIdx, endIdxExcl, handlerInfos))
                }
            }
        }

        tryBlockInfos = decodedTryBlocks
        handlersAtInstruction = Array(n) { handlersAt[it] ?: emptyList() }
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
        feasibleFlow: FeasibleFlowResult? = null,
        transfer: (Instruction, Map<Int, T>) -> Map<Int, T>
    ): Array<Map<Int, T>?> {
        val n = instructions.size
        if (n == 0) return emptyArray()

        val edgeSuccessors = feasibleFlow?.feasibleSuccessors ?: successors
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
            postState[i] = post.toMap()

            for (s in edgeSuccessors[i]) {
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

    fun computeStringRegisters(feasibleFlow: FeasibleFlowResult? = null): Array<Map<Int, String>?> =
        runMustAgreeDataflow(feasibleFlow = feasibleFlow, transfer = ::applyTransfer)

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
    fun computeClassRegisters(feasibleFlow: FeasibleFlowResult? = null): Array<Map<Int, String>?> =
        runMustAgreeDataflow(feasibleFlow = feasibleFlow, transfer = ::applyClassTransfer)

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
        feasibleFlow: FeasibleFlowResult? = null,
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

        val edgeSuccessors = feasibleFlow?.feasibleSuccessors ?: successors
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

            for (s in edgeSuccessors[i]) {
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

    /**
     * Forward integer-interval abstract interpretation with widening, constant-branch / switch-case
     * pruning, proven-in-bounds array checks, and JVM exception-type handler pruning.
     *
     * Produces per-instruction intervals, a reachability mask, and pruned successor tables
     * (`feasibleSuccessors` and `feasibleNormalSuccessors`) so downstream dataflow analyses
     * automatically skip provably unreachable branches, switch cases, and impossible catch blocks.
     */
    fun computeFeasibleFlow(
        resolveStaticInt: ((FieldReference) -> Int?)? = null,
        resolveIntCall: ((invokeIdx: Int, invokeInstr: Instruction, ref: MethodReference, preIntervals: Map<Int, IntInterval>) -> IntInterval?)? = null,
        resolveAppCalleeThrows: ((MethodReference) -> Set<String>?)? = null,
        resolveThrownType: ((throwIdx: Int, reg: Int) -> String?)? = null,
        isSubtype: ((String, String) -> Boolean)? = null,
        thisReg: Int = -1,
        resolveThisFieldInt: ((FieldReference) -> Int?)? = null
    ): FeasibleFlowResult {
        val n = instructions.size
        if (n == 0) {
            return FeasibleFlowResult(emptyArray(), BooleanArray(0), emptyArray(), emptyArray())
        }

        val thisAliasAt: Array<Set<Int>?>? = if (thisReg >= 0 && resolveThisFieldInt != null) {
            computeRegisterMoveAliases(thisReg)
        } else null

        val intervalsAt = arrayOfNulls<MutableMap<Int, IntInterval>>(n)
        val arrLenAt = arrayOfNulls<MutableMap<Int, IntInterval>>(n)
        val joinCount = IntArray(n)
        val reachable = BooleanArray(n)
        val feasSucc = Array(n) { LinkedHashSet<Int>() }
        val feasNormSucc = Array(n) { LinkedHashSet<Int>() }

        intervalsAt[0] = HashMap()
        arrLenAt[0] = HashMap()
        reachable[0] = true

        val wl = ArrayDeque<Int>(n)
        val inWl = BooleanArray(n)
        wl.add(0)
        inWl[0] = true

        fun mergeState(
            target: Int,
            inInts: Map<Int, IntInterval>,
            inArrs: Map<Int, IntInterval>
        ) {
            if (target !in 0 until n) return
            reachable[target] = true
            val oldInts = intervalsAt[target]
            val oldArrs = arrLenAt[target]
            if (oldInts == null || oldArrs == null) {
                intervalsAt[target] = HashMap(inInts)
                arrLenAt[target] = HashMap(inArrs)
                if (!inWl[target]) {
                    wl.add(target)
                    inWl[target] = true
                }
                return
            }

            joinCount[target]++
            val widen = joinCount[target] > 4
            var changed = false

            val intIter = oldInts.entries.iterator()
            while (intIter.hasNext()) {
                val (r, prev) = intIter.next()
                val cur = inInts[r]
                if (cur == null) {
                    intIter.remove()
                    changed = true
                } else {
                    val joined = prev.join(cur)
                    if (joined != prev) {
                        if (widen) {
                            intIter.remove()
                        } else {
                            oldInts[r] = joined
                        }
                        changed = true
                    }
                }
            }

            val arrIter = oldArrs.entries.iterator()
            while (arrIter.hasNext()) {
                val (r, prev) = arrIter.next()
                val cur = inArrs[r]
                if (cur == null) {
                    arrIter.remove()
                    changed = true
                } else {
                    val joined = prev.join(cur)
                    if (joined != prev) {
                        if (widen) {
                            arrIter.remove()
                        } else {
                            oldArrs[r] = joined
                        }
                        changed = true
                    }
                }
            }

            if (changed && !inWl[target]) {
                wl.add(target)
                inWl[target] = true
            }
        }

        while (wl.isNotEmpty()) {
            val i = wl.removeFirst()
            inWl[i] = false
            val preInt = intervalsAt[i] ?: continue
            val preArr = arrLenAt[i] ?: continue
            val instr = instructions[i]
            val op = instr.opcode

            val postInt = HashMap(preInt)
            val postArr = HashMap(preArr)
            applyIntervalTransfer(
                i = i,
                instr = instr,
                preInt = preInt,
                preArr = preArr,
                postInt = postInt,
                postArr = postArr,
                intervalsAt = intervalsAt,
                resolveStaticInt = resolveStaticInt,
                resolveIntCall = resolveIntCall,
                thisAliasesHere = thisAliasAt?.get(i),
                resolveThisFieldInt = resolveThisFieldInt
            )

            // 1. Feasible normal-flow edges (constant-branch & switch-case pruning)
            val normalTargets = computeFeasibleNormalTargets(i, instr, preInt)
            for (t in normalTargets) {
                if (t in 0 until n) {
                    feasSucc[i].add(t)
                    feasNormSucc[i].add(t)
                    mergeState(t, postInt, postArr)
                }
            }

            // 2. Feasible exception-handler edges (bounds-checked & exception-type-filtered)
            val handlers = handlersAtInstruction[i]
            if (handlers.isNotEmpty()) {
                for (h in handlers) {
                    if (canInstructionThrowToHandler(
                            i = i,
                            instr = instr,
                            handlerType = h.exceptionType,
                            preInt = preInt,
                            preArr = preArr,
                            resolveAppCalleeThrows = resolveAppCalleeThrows,
                            resolveThrownType = resolveThrownType,
                            isSubtype = isSubtype
                        )
                    ) {
                        feasSucc[i].add(h.handlerIdx)
                        if (op == Opcode.THROW) {
                            feasNormSucc[i].add(h.handlerIdx)
                        }
                        // On exception, the throwing instruction did not complete its normal destination write
                        mergeState(h.handlerIdx, preInt, preArr)
                    }
                }
            }
        }

        var hasPrunedEdges = false
        for (i in 0 until n) {
            if (!reachable[i] || feasSucc[i].size < successors[i].size) {
                hasPrunedEdges = true
                break
            }
        }

        return FeasibleFlowResult(
            intervals = Array(n) { intervalsAt[it] },
            reachable = reachable,
            feasibleSuccessors = Array(n) { feasSucc[it].toIntArray() },
            feasibleNormalSuccessors = Array(n) { feasNormSucc[it].toIntArray() },
            hasPrunedEdges = hasPrunedEdges
        )
    }

    /**
     * Lightweight forward move-object alias tracking for a single seed register (e.g. `this` -> `MOVE_OBJECT_FROM16`).
     */
    fun computeRegisterMoveAliases(seedReg: Int): Array<Set<Int>?> {
        val n = instructions.size
        if (n == 0 || seedReg < 0) return arrayOfNulls(n)
        val at = arrayOfNulls<MutableSet<Int>>(n)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(n)
        at[0] = hashSetOf(seedReg)
        wl.add(0)
        inWl[0] = true
        while (wl.isNotEmpty()) {
            val i = wl.removeFirst()
            inWl[i] = false
            val pre = at[i] ?: continue
            val ins = instructions[i]
            val op = ins.opcode
            var post: MutableSet<Int>? = null
            when {
                DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction -> {
                    val hasSrc = ins.registerB in pre
                    val hasDst = ins.registerA in pre
                    if (hasSrc != hasDst) {
                        post = HashSet(pre)
                        if (hasSrc) post.add(ins.registerA) else post.remove(ins.registerA)
                    }
                }
                op == Opcode.CHECK_CAST -> {}
                DexUtils.writesNewValue(op) && ins is OneRegisterInstruction -> {
                    if (ins.registerA in pre || (op.setsWideRegister() && (ins.registerA + 1) in pre)) {
                        post = HashSet(pre)
                        post.remove(ins.registerA)
                        if (op.setsWideRegister()) post.remove(ins.registerA + 1)
                    }
                }
            }
            val nextSet: Set<Int> = post ?: pre
            if (nextSet.isEmpty()) continue
            for (s in successors[i]) {
                val cur = at[s]
                if (cur == null) {
                    at[s] = HashSet(nextSet)
                    if (!inWl[s]) {
                        wl.add(s)
                        inWl[s] = true
                    }
                } else if (cur.addAll(nextSet) && !inWl[s]) {
                    wl.add(s)
                    inWl[s] = true
                }
            }
        }
        return Array(n) { at[it] }
    }

    /**
     * Must-agree forward CFG dataflow computing the exact constant value of an immutable
     * constructor-initialized discriminant field (`this.<tagField>`) at every instruction inside
     * switch/branch arms (e.g. R8 horizontally-merged Runnable/OnClickListener classes).
     *
     * Returns an array of nullable tag ints (`null` outside a uniquely determined tag arm).
     */
    fun computeThisTagAtInstructions(
        thisReg: Int,
        tagFieldDefiningClass: String,
        tagFieldName: String,
        cfgInts: Array<Map<Int, Int>?>,
        knownTags: Set<Int> = emptySet(),
        precomputedThisAliases: Array<Set<Int>?>? = null
    ): Array<Int?> {
        val n = instructions.size
        if (n == 0 || thisReg < 0) return arrayOfNulls(n)

        val thisAliases = precomputedThisAliases ?: computeRegisterMoveAliases(thisReg)

        // 1. Track registers holding `this.<tagField>` across moves
        val tagRegsAt = arrayOfNulls<MutableSet<Int>>(n)
        val regWl = ArrayDeque<Int>()
        val regInWl = BooleanArray(n)
        for ((i, ins) in instructions.withIndex()) {
            val op = ins.opcode
            if ((op == Opcode.IGET || op == Opcode.IGET_BYTE || op == Opcode.IGET_SHORT) &&
                ins is TwoRegisterInstruction && ins is ReferenceInstruction
            ) {
                val fRef = ins.reference as? FieldReference ?: continue
                if (fRef.definingClass == tagFieldDefiningClass && fRef.name == tagFieldName &&
                    thisAliases[i]?.contains(ins.registerB) == true
                ) {
                    for (s in normalSuccessors[i]) {
                        val cur = tagRegsAt[s] ?: hashSetOf<Int>().also { tagRegsAt[s] = it }
                        if (cur.add(ins.registerA) && !regInWl[s]) {
                            regWl.add(s)
                            regInWl[s] = true
                        }
                    }
                }
            }
        }
        if (regWl.isEmpty()) return arrayOfNulls(n)

        while (regWl.isNotEmpty()) {
            val i = regWl.removeFirst()
            regInWl[i] = false
            val pre = tagRegsAt[i] ?: continue
            val ins = instructions[i]
            val op = ins.opcode
            var post: MutableSet<Int>? = null
            when {
                DexUtils.isMoveInt(op) && ins is TwoRegisterInstruction -> {
                    val hasSrc = ins.registerB in pre
                    val hasDst = ins.registerA in pre
                    if (hasSrc != hasDst) {
                        post = HashSet(pre)
                        if (hasSrc) post.add(ins.registerA) else post.remove(ins.registerA)
                    }
                }
                DexUtils.writesNewValue(op) && ins is OneRegisterInstruction -> {
                    if (ins.registerA in pre) {
                        post = HashSet(pre)
                        post.remove(ins.registerA)
                    }
                }
            }
            val nextSet: Set<Int> = post ?: pre
            if (nextSet.isEmpty()) continue
            for (s in normalSuccessors[i]) {
                val cur = tagRegsAt[s] ?: hashSetOf<Int>().also { tagRegsAt[s] = it }
                if (cur.addAll(nextSet) && !regInWl[s]) {
                    regWl.add(s)
                    regInWl[s] = true
                }
            }
        }

        // 2. Must-agree propagation of exact discriminant tag values across switch & branch edges
        val unknownTag = Int.MIN_VALUE
        val tagAt = arrayOfNulls<Int>(n)
        val wl = ArrayDeque<Int>(n)
        val inWl = BooleanArray(n)
        tagAt[0] = unknownTag
        wl.add(0)
        inWl[0] = true

        fun pushTag(target: Int, incoming: Int) {
            if (target !in 0 until n) return
            val prev = tagAt[target]
            val merged = when {
                prev == null -> incoming
                prev == incoming -> return
                else -> unknownTag
            }
            if (merged == prev) return
            tagAt[target] = merged
            if (!inWl[target]) {
                wl.add(target)
                inWl[target] = true
            }
        }

        while (wl.isNotEmpty()) {
            val i = wl.removeFirst()
            inWl[i] = false
            val curTag = tagAt[i] ?: continue
            val ins = instructions[i]
            val op = ins.opcode
            val tRegs = tagRegsAt[i]

            var handledBranch = false
            if (tRegs != null && tRegs.isNotEmpty()) {
                when {
                    (op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) &&
                        ins is OneRegisterInstruction && ins is OffsetInstruction &&
                        ins.registerA in tRegs -> {
                        val payloadIdx = instructionIndex(indexToAddress[i] + ins.codeOffset)
                        val payload = if (payloadIdx in 0 until n) instructions[payloadIdx] as? SwitchPayload else null
                        if (payload != null) {
                            handledBranch = true
                            val switchedKeys = HashSet<Int>()
                            for (elem in payload.switchElements) {
                                switchedKeys.add(elem.key)
                                val tIdx = instructionIndex(indexToAddress[i] + elem.offset)
                                pushTag(tIdx, elem.key)
                            }
                            if (i + 1 < n) {
                                val rem = if (knownTags.isNotEmpty()) (knownTags - switchedKeys).singleOrNull() else null
                                pushTag(i + 1, rem ?: curTag)
                            }
                        }
                    }
                    (op == Opcode.IF_EQZ || op == Opcode.IF_NEZ) &&
                        ins is OneRegisterInstruction && ins is OffsetInstruction &&
                        ins.registerA in tRegs -> {
                        handledBranch = true
                        val tIdx = instructionIndex(indexToAddress[i] + ins.codeOffset)
                        val otherTag = if (knownTags.isNotEmpty()) (knownTags - 0).singleOrNull() else null
                        if (op == Opcode.IF_EQZ) {
                            pushTag(tIdx, 0)
                            if (i + 1 < n) pushTag(i + 1, otherTag ?: curTag)
                        } else {
                            pushTag(tIdx, otherTag ?: curTag)
                            if (i + 1 < n) pushTag(i + 1, 0)
                        }
                    }
                    (op == Opcode.IF_EQ || op == Opcode.IF_NE) &&
                        ins is TwoRegisterInstruction && ins is OffsetInstruction -> {
                        val aTag = ins.registerA in tRegs
                        val bTag = ins.registerB in tRegs
                        val cmpConst = when {
                            aTag && !bTag -> cfgInts[i]?.get(ins.registerB)
                            bTag && !aTag -> cfgInts[i]?.get(ins.registerA)
                            else -> null
                        }
                        if (cmpConst != null) {
                            handledBranch = true
                            val tIdx = instructionIndex(indexToAddress[i] + ins.codeOffset)
                            val otherTag = if (knownTags.isNotEmpty()) (knownTags - cmpConst).singleOrNull() else null
                            if (op == Opcode.IF_EQ) {
                                pushTag(tIdx, cmpConst)
                                if (i + 1 < n) pushTag(i + 1, otherTag ?: curTag)
                            } else {
                                pushTag(tIdx, otherTag ?: curTag)
                                if (i + 1 < n) pushTag(i + 1, cmpConst)
                            }
                        }
                    }
                }
            }

            if (!handledBranch) {
                for (s in successors[i]) pushTag(s, curTag)
            } else {
                for (h in handlersAtInstruction[i]) pushTag(h.handlerIdx, curTag)
            }
        }

        return Array(n) { idx ->
            val v = tagAt[idx]
            if (v == null || v == unknownTag) null else v
        }
    }

    private fun computeFeasibleNormalTargets(
        i: Int,
        instr: Instruction,
        preInt: Map<Int, IntInterval>
    ): List<Int> {
        val op = instr.opcode
        val n = instructions.size

        // Two-register conditional branches: if-eq / if-ne / if-lt / if-ge / if-gt / if-le
        if (instr is TwoRegisterInstruction && instr is OffsetInstruction && isTwoRegBranch(op)) {
            val targetIdx = instructionIndex(indexToAddress[i] + instr.codeOffset)
            val fallIdx = i + 1
            val a = preInt[instr.registerA]
            val b = preInt[instr.registerB]
            val (canTrue, canFalse) = evaluateBranchFeasibility(op, a, b)
            val out = ArrayList<Int>(2)
            if (canTrue && targetIdx in 0 until n) out.add(targetIdx)
            if (canFalse && fallIdx in 0 until n) out.add(fallIdx)
            return out
        }

        // One-register zero-comparison branches: if-eqz / if-nez / if-ltz / if-gez / if-gtz / if-lez
        if (instr is OneRegisterInstruction && instr is OffsetInstruction && isZeroBranch(op)) {
            val targetIdx = instructionIndex(indexToAddress[i] + instr.codeOffset)
            val fallIdx = i + 1
            val a = preInt[instr.registerA]
            val (canTrue, canFalse) = evaluateBranchFeasibility(op, a, IntInterval.exact(0))
            val out = ArrayList<Int>(2)
            if (canTrue && targetIdx in 0 until n) out.add(targetIdx)
            if (canFalse && fallIdx in 0 until n) out.add(fallIdx)
            return out
        }

        // Packed / sparse switch: prune cases outside key's interval
        if ((op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) &&
            instr is OneRegisterInstruction && instr is OffsetInstruction
        ) {
            val keyInt = preInt[instr.registerA]
            val payloadIdx = instructionIndex(indexToAddress[i] + instr.codeOffset)
            val payload = if (payloadIdx in 0 until n) instructions[payloadIdx] as? SwitchPayload else null
            if (payload != null) {
                val out = LinkedHashSet<Int>()
                var exactCaseMatched = false
                val exactKey = keyInt?.constVal()
                for (elem in payload.switchElements) {
                    val keyLong = elem.key.toLong()
                    if (keyInt == null || keyLong in keyInt.min..keyInt.max) {
                        val tIdx = instructionIndex(indexToAddress[i] + elem.offset)
                        if (tIdx in 0 until n) out.add(tIdx)
                        if (exactKey != null && elem.key == exactKey) exactCaseMatched = true
                    }
                }
                // Default fall-through is feasible unless key is an exact constant matching a case
                if (!exactCaseMatched && i + 1 < n) {
                    out.add(i + 1)
                }
                return out.toList()
            }
        }

        // Explicit THROW jumps only via exception handlers (handled in step 2)
        if (op == Opcode.THROW) return emptyList()

        return normalSuccessors[i].toList()
    }

    private fun applyIntervalTransfer(
        i: Int,
        instr: Instruction,
        preInt: Map<Int, IntInterval>,
        preArr: Map<Int, IntInterval>,
        postInt: MutableMap<Int, IntInterval>,
        postArr: MutableMap<Int, IntInterval>,
        intervalsAt: Array<MutableMap<Int, IntInterval>?>,
        resolveStaticInt: ((FieldReference) -> Int?)?,
        resolveIntCall: ((Int, Instruction, MethodReference, Map<Int, IntInterval>) -> IntInterval?)?,
        thisAliasesHere: Set<Int>? = null,
        resolveThisFieldInt: ((FieldReference) -> Int?)? = null
    ) {
        val op = instr.opcode
        when {
            (op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST || op == Opcode.CONST_HIGH16) &&
                instr is NarrowLiteralInstruction && instr is OneRegisterInstruction -> {
                postInt[instr.registerA] = IntInterval.exact(instr.narrowLiteral)
                postArr.remove(instr.registerA)
            }
            (op == Opcode.CONST_WIDE_16 || op == Opcode.CONST_WIDE_32 || op == Opcode.CONST_WIDE || op == Opcode.CONST_WIDE_HIGH16) &&
                instr is WideLiteralInstruction && instr is OneRegisterInstruction -> {
                val lit = instr.wideLiteral
                if (lit in IntInterval.INT_MIN..IntInterval.INT_MAX) {
                    postInt[instr.registerA] = IntInterval(lit, lit)
                } else {
                    postInt.remove(instr.registerA)
                }
                postInt.remove(instr.registerA + 1)
                postArr.remove(instr.registerA)
                postArr.remove(instr.registerA + 1)
            }
            DexUtils.isMoveInt(op) && instr is TwoRegisterInstruction -> {
                val v = preInt[instr.registerB]
                if (v != null) postInt[instr.registerA] = v else postInt.remove(instr.registerA)
                postArr.remove(instr.registerA)
            }
            DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction -> {
                val a = preArr[instr.registerB]
                if (a != null) postArr[instr.registerA] = a else postArr.remove(instr.registerA)
                val v = preInt[instr.registerB]
                if (v != null) postInt[instr.registerA] = v else postInt.remove(instr.registerA)
            }
            op == Opcode.CHECK_CAST -> {
                // Preserve array length knowledge across check-cast
            }
            op == Opcode.NEW_ARRAY && instr is TwoRegisterInstruction -> {
                val len = preInt[instr.registerB]
                if (len != null && len.min >= 0) {
                    postArr[instr.registerA] = len
                } else {
                    postArr.remove(instr.registerA)
                }
                postInt.remove(instr.registerA)
            }
            op == Opcode.ARRAY_LENGTH && instr is TwoRegisterInstruction -> {
                val len = preArr[instr.registerB]
                if (len != null) postInt[instr.registerA] = len else postInt.remove(instr.registerA)
                postArr.remove(instr.registerA)
            }
            op == Opcode.SGET && instr is OneRegisterInstruction && instr is ReferenceInstruction -> {
                val fRef = instr.reference as? FieldReference
                val v = fRef?.let { resolveStaticInt?.invoke(it) }
                if (v != null) postInt[instr.registerA] = IntInterval.exact(v) else postInt.remove(instr.registerA)
                postArr.remove(instr.registerA)
            }
            (op == Opcode.IGET || op == Opcode.IGET_BYTE || op == Opcode.IGET_SHORT) &&
                instr is TwoRegisterInstruction && instr is ReferenceInstruction &&
                resolveThisFieldInt != null && thisAliasesHere?.contains(instr.registerB) == true -> {
                val fRef = instr.reference as? FieldReference
                val v = fRef?.let { resolveThisFieldInt.invoke(it) }
                if (v != null) postInt[instr.registerA] = IntInterval.exact(v) else postInt.remove(instr.registerA)
                postArr.remove(instr.registerA)
            }
            op == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                postInt.remove(instr.registerA)
                val prev = if (i > 0) instructions[i - 1] else null
                if (prev != null &&
                    (prev.opcode == Opcode.FILLED_NEW_ARRAY || prev.opcode == Opcode.FILLED_NEW_ARRAY_RANGE) &&
                    prev is VariableRegisterInstruction
                ) {
                    postArr[instr.registerA] = IntInterval.exact(prev.registerCount)
                } else {
                    postArr.remove(instr.registerA)
                }
            }
            op == Opcode.MOVE_RESULT && instr is OneRegisterInstruction -> {
                postArr.remove(instr.registerA)
                var computed: IntInterval? = null
                if (i > 0) {
                    val prev = instructions[i - 1]
                    val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                    if (prevRef != null) {
                        val callInts = intervalsAt[i - 1] ?: preInt
                        computed = evaluateKnownIntCall(prev, prevRef, callInts)
                            ?: resolveIntCall?.invoke(i - 1, prev, prevRef, callInts)
                    }
                }
                if (computed != null) postInt[instr.registerA] = computed else postInt.remove(instr.registerA)
            }
            op == Opcode.NEG_INT && instr is TwoRegisterInstruction -> {
                val b = preInt[instr.registerB]
                val res = b?.let { IntInterval.bounded(-it.max, -it.min) }
                if (res != null) postInt[instr.registerA] = res else postInt.remove(instr.registerA)
                postArr.remove(instr.registerA)
            }
            op == Opcode.NOT_INT && instr is TwoRegisterInstruction -> {
                val c = preInt[instr.registerB]?.constVal()
                if (c != null) postInt[instr.registerA] = IntInterval.exact(c.inv()) else postInt.remove(instr.registerA)
                postArr.remove(instr.registerA)
            }
            (op == Opcode.INT_TO_BYTE || op == Opcode.INT_TO_CHAR || op == Opcode.INT_TO_SHORT) &&
                instr is TwoRegisterInstruction -> {
                val c = preInt[instr.registerB]?.constVal()
                if (c != null) {
                    val v = when (op) {
                        Opcode.INT_TO_BYTE -> c.toByte().toInt()
                        Opcode.INT_TO_CHAR -> c.toChar().code
                        else -> c.toShort().toInt()
                    }
                    postInt[instr.registerA] = IntInterval.exact(v)
                } else {
                    postInt.remove(instr.registerA)
                }
                postArr.remove(instr.registerA)
            }
            isBinaryInt3Reg(op) && instr is ThreeRegisterInstruction -> {
                val res = evalBinaryIntOp(op, preInt[instr.registerB], preInt[instr.registerC])
                if (res != null) postInt[instr.registerA] = res else postInt.remove(instr.registerA)
                postArr.remove(instr.registerA)
            }
            isBinaryInt2Addr(op) && instr is TwoRegisterInstruction -> {
                val res = evalBinaryIntOp(op, preInt[instr.registerA], preInt[instr.registerB])
                if (res != null) postInt[instr.registerA] = res else postInt.remove(instr.registerA)
                postArr.remove(instr.registerA)
            }
            isBinaryIntLit(op) && instr is TwoRegisterInstruction && instr is NarrowLiteralInstruction -> {
                val lit = IntInterval.exact(instr.narrowLiteral)
                val b = preInt[instr.registerB]
                val res = if (op == Opcode.RSUB_INT || op == Opcode.RSUB_INT_LIT8) {
                    evalBinaryIntOp(Opcode.SUB_INT, lit, b)
                } else {
                    evalBinaryIntOp(op, b, lit)
                }
                if (res != null) postInt[instr.registerA] = res else postInt.remove(instr.registerA)
                postArr.remove(instr.registerA)
            }
            DexUtils.writesNewValue(op) && instr is OneRegisterInstruction -> {
                postInt.remove(instr.registerA)
                postArr.remove(instr.registerA)
                if (op.setsWideRegister()) {
                    postInt.remove(instr.registerA + 1)
                    postArr.remove(instr.registerA + 1)
                }
            }
        }
    }

    private fun evaluateKnownIntCall(
        invokeInstr: Instruction,
        ref: MethodReference,
        callInts: Map<Int, IntInterval>
    ): IntInterval? {
        val dc = ref.definingClass
        val mn = ref.name
        return when {
            (dc == "Ljava/util/Random;" || dc == "Ljava/security/SecureRandom;" ||
                dc == "Ljava/util/concurrent/ThreadLocalRandom;") && mn == "nextInt" -> {
                when (ref.parameterTypes.size) {
                    1 -> {
                        val bound = DexUtils.getArgReg(invokeInstr, 1)?.let { callInts[it] }
                        if (bound != null && bound.min > 0) IntInterval(0, bound.max - 1) else null
                    }
                    2 -> {
                        val origin = DexUtils.getArgReg(invokeInstr, 1)?.let { callInts[it] }
                        val bound = DexUtils.getArgReg(invokeInstr, 2)?.let { callInts[it] }
                        if (origin != null && bound != null && origin.max < bound.min) {
                            IntInterval(origin.min, bound.max - 1)
                        } else null
                    }
                    else -> null
                }
            }
            dc == "Ljava/lang/Math;" && mn == "abs" && ref.parameterTypes.size == 1 &&
                ref.parameterTypes[0].toString() == "I" -> {
                val x = DexUtils.getArgReg(invokeInstr, 0)?.let { callInts[it] } ?: return null
                if (x.min >= 0) x
                else if (x.max <= 0) IntInterval.bounded(-x.max, -x.min)
                else IntInterval.bounded(0, maxOf(-x.min, x.max))
            }
            dc == "Ljava/lang/Math;" && (mn == "min" || mn == "max") && ref.parameterTypes.size == 2 &&
                ref.parameterTypes[0].toString() == "I" && ref.parameterTypes[1].toString() == "I" -> {
                val a = DexUtils.getArgReg(invokeInstr, 0)?.let { callInts[it] } ?: return null
                val b = DexUtils.getArgReg(invokeInstr, 1)?.let { callInts[it] } ?: return null
                if (mn == "min") IntInterval(minOf(a.min, b.min), minOf(a.max, b.max))
                else IntInterval(maxOf(a.min, b.min), maxOf(a.max, b.max))
            }
            else -> null
        }
    }

    private fun canInstructionThrowToHandler(
        i: Int,
        instr: Instruction,
        handlerType: String?,
        preInt: Map<Int, IntInterval>,
        preArr: Map<Int, IntInterval>,
        resolveAppCalleeThrows: ((MethodReference) -> Set<String>?)?,
        resolveThrownType: ((Int, Int) -> String?)?,
        isSubtype: ((String, String) -> Boolean)?
    ): Boolean {
        val op = instr.opcode
        return when {
            op == Opcode.THROW -> {
                val thrown = (instr as? OneRegisterInstruction)?.let { resolveThrownType?.invoke(i, it.registerA) }
                if (thrown == null) true else exceptionMatchesHandler(thrown, handlerType, isSubtype)
            }
            op == Opcode.NEW_ARRAY && instr is TwoRegisterInstruction -> {
                val size = preInt[instr.registerB]
                if (size != null && size.min >= 0) {
                    // Non-negative NEW_ARRAY cannot throw NegativeArraySizeException (only OutOfMemoryError)
                    exceptionMatchesHandler("Ljava/lang/OutOfMemoryError;", handlerType, isSubtype)
                } else {
                    exceptionMatchesHandler("Ljava/lang/NegativeArraySizeException;", handlerType, isSubtype)
                }
            }
            isArrayAccessOpcode(op) && instr is ThreeRegisterInstruction -> {
                val arrLen = preArr[instr.registerB]
                val idxInt = preInt[instr.registerC]
                val provenInBounds = arrLen != null && idxInt != null &&
                    idxInt.min >= 0 && idxInt.max < arrLen.min
                if (provenInBounds) {
                    // Non-null in-bounds access cannot throw AIOOBE or NPE (only APUT_OBJECT can throw ArrayStoreException)
                    op == Opcode.APUT_OBJECT &&
                        exceptionMatchesHandler("Ljava/lang/ArrayStoreException;", handlerType, isSubtype)
                } else {
                    exceptionMatchesHandler("Ljava/lang/ArrayIndexOutOfBoundsException;", handlerType, isSubtype) ||
                        (arrLen == null && exceptionMatchesHandler("Ljava/lang/NullPointerException;", handlerType, isSubtype)) ||
                        (op == Opcode.APUT_OBJECT && exceptionMatchesHandler("Ljava/lang/ArrayStoreException;", handlerType, isSubtype))
                }
            }
            isDivOrRemIntOpcode(op) -> {
                val divisor: IntInterval? = when {
                    instr is ThreeRegisterInstruction -> preInt[instr.registerC]
                    instr is TwoRegisterInstruction && instr is NarrowLiteralInstruction -> IntInterval.exact(instr.narrowLiteral)
                    instr is TwoRegisterInstruction -> preInt[instr.registerB]
                    else -> null
                }
                if (divisor != null && (divisor.min > 0 || divisor.max < 0)) {
                    false
                } else {
                    exceptionMatchesHandler("Ljava/lang/ArithmeticException;", handlerType, isSubtype)
                }
            }
            op == Opcode.ARRAY_LENGTH && instr is TwoRegisterInstruction -> {
                if (preArr[instr.registerB] != null) false
                else exceptionMatchesHandler("Ljava/lang/NullPointerException;", handlerType, isSubtype)
            }
            op == Opcode.CHECK_CAST -> {
                exceptionMatchesHandler("Ljava/lang/ClassCastException;", handlerType, isSubtype)
            }
            op == Opcode.MONITOR_ENTER || op == Opcode.MONITOR_EXIT || isInstanceFieldAccess(op) -> {
                exceptionMatchesHandler("Ljava/lang/NullPointerException;", handlerType, isSubtype)
            }
            op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO || op == Opcode.CONST_CLASS ||
                op == Opcode.NEW_INSTANCE || op == Opcode.FILLED_NEW_ARRAY || op == Opcode.FILLED_NEW_ARRAY_RANGE ||
                isStaticFieldAccess(op) -> {
                exceptionMatchesHandler("Ljava/lang/LinkageError;", handlerType, isSubtype)
            }
            instr is ReferenceInstruction && instr.reference is MethodReference -> {
                val ref = instr.reference as MethodReference
                if (!DexUtils.isFrameworkClass(ref.definingClass) && resolveAppCalleeThrows != null) {
                    val thrownSet = resolveAppCalleeThrows(ref)
                    if (thrownSet != null) {
                        return thrownSet.any { t ->
                            if (t == "*") true else exceptionMatchesHandler(t, handlerType, isSubtype)
                        }
                    }
                }
                frameworkCallCanThrowHandler(ref, handlerType)
            }
            else -> true
        }
    }

    companion object {
        private fun isTwoRegBranch(op: Opcode): Boolean =
            op == Opcode.IF_EQ || op == Opcode.IF_NE || op == Opcode.IF_LT ||
                op == Opcode.IF_GE || op == Opcode.IF_GT || op == Opcode.IF_LE

        private fun isZeroBranch(op: Opcode): Boolean =
            op == Opcode.IF_EQZ || op == Opcode.IF_NEZ || op == Opcode.IF_LTZ ||
                op == Opcode.IF_GEZ || op == Opcode.IF_GTZ || op == Opcode.IF_LEZ

        private fun evaluateBranchFeasibility(
            op: Opcode,
            a: IntInterval?,
            b: IntInterval?
        ): Pair<Boolean, Boolean> {
            if (a == null || b == null) return true to true
            return when (op) {
                Opcode.IF_EQ, Opcode.IF_EQZ -> {
                    val canEq = a.min <= b.max && b.min <= a.max
                    val mustEq = a.isConst() && b.isConst() && a.min == b.min
                    canEq to !mustEq
                }
                Opcode.IF_NE, Opcode.IF_NEZ -> {
                    val mustEq = a.isConst() && b.isConst() && a.min == b.min
                    val canEq = a.min <= b.max && b.min <= a.max
                    !mustEq to canEq
                }
                Opcode.IF_LT, Opcode.IF_LTZ -> (a.min < b.max) to (a.max >= b.min)
                Opcode.IF_GE, Opcode.IF_GEZ -> (a.max >= b.min) to (a.min < b.max)
                Opcode.IF_GT, Opcode.IF_GTZ -> (a.max > b.min) to (a.min <= b.max)
                Opcode.IF_LE, Opcode.IF_LEZ -> (a.min <= b.max) to (a.max > b.min)
                else -> true to true
            }
        }

        private fun isBinaryInt3Reg(op: Opcode): Boolean =
            op == Opcode.ADD_INT || op == Opcode.SUB_INT || op == Opcode.MUL_INT ||
                op == Opcode.DIV_INT || op == Opcode.REM_INT || op == Opcode.AND_INT ||
                op == Opcode.OR_INT || op == Opcode.XOR_INT || op == Opcode.SHL_INT ||
                op == Opcode.SHR_INT || op == Opcode.USHR_INT

        private fun isBinaryInt2Addr(op: Opcode): Boolean =
            op == Opcode.ADD_INT_2ADDR || op == Opcode.SUB_INT_2ADDR || op == Opcode.MUL_INT_2ADDR ||
                op == Opcode.DIV_INT_2ADDR || op == Opcode.REM_INT_2ADDR || op == Opcode.AND_INT_2ADDR ||
                op == Opcode.OR_INT_2ADDR || op == Opcode.XOR_INT_2ADDR || op == Opcode.SHL_INT_2ADDR ||
                op == Opcode.SHR_INT_2ADDR || op == Opcode.USHR_INT_2ADDR

        private fun isBinaryIntLit(op: Opcode): Boolean =
            op == Opcode.ADD_INT_LIT16 || op == Opcode.RSUB_INT || op == Opcode.MUL_INT_LIT16 ||
                op == Opcode.DIV_INT_LIT16 || op == Opcode.REM_INT_LIT16 || op == Opcode.AND_INT_LIT16 ||
                op == Opcode.OR_INT_LIT16 || op == Opcode.XOR_INT_LIT16 ||
                op == Opcode.ADD_INT_LIT8 || op == Opcode.RSUB_INT_LIT8 || op == Opcode.MUL_INT_LIT8 ||
                op == Opcode.DIV_INT_LIT8 || op == Opcode.REM_INT_LIT8 || op == Opcode.AND_INT_LIT8 ||
                op == Opcode.OR_INT_LIT8 || op == Opcode.XOR_INT_LIT8 ||
                op == Opcode.SHL_INT_LIT8 || op == Opcode.SHR_INT_LIT8 || op == Opcode.USHR_INT_LIT8

        private fun evalBinaryIntOp(op: Opcode, a: IntInterval?, b: IntInterval?): IntInterval? {
            if (a == null || b == null) return null
            return when (op) {
                Opcode.ADD_INT, Opcode.ADD_INT_2ADDR, Opcode.ADD_INT_LIT16, Opcode.ADD_INT_LIT8 ->
                    IntInterval.bounded(a.min + b.min, a.max + b.max)
                Opcode.SUB_INT, Opcode.SUB_INT_2ADDR ->
                    IntInterval.bounded(a.min - b.max, a.max - b.min)
                Opcode.MUL_INT, Opcode.MUL_INT_2ADDR, Opcode.MUL_INT_LIT16, Opcode.MUL_INT_LIT8 -> {
                    val p1 = a.min * b.min
                    val p2 = a.min * b.max
                    val p3 = a.max * b.min
                    val p4 = a.max * b.max
                    IntInterval.bounded(minOf(p1, p2, p3, p4), maxOf(p1, p2, p3, p4))
                }
                Opcode.DIV_INT, Opcode.DIV_INT_2ADDR, Opcode.DIV_INT_LIT16, Opcode.DIV_INT_LIT8 -> {
                    if (b.min <= 0 && b.max >= 0) return null
                    val q1 = a.min / b.min
                    val q2 = a.min / b.max
                    val q3 = a.max / b.min
                    val q4 = a.max / b.max
                    IntInterval.bounded(minOf(q1, q2, q3, q4), maxOf(q1, q2, q3, q4))
                }
                Opcode.REM_INT, Opcode.REM_INT_2ADDR, Opcode.REM_INT_LIT16, Opcode.REM_INT_LIT8 -> {
                    if (b.min <= 0 && b.max >= 0) return null
                    val ac = a.constVal()
                    val bc = b.constVal()
                    if (ac != null && bc != null && bc != 0) {
                        IntInterval.exact(ac % bc)
                    } else if (bc != null && bc > 0) {
                        if (a.min >= 0) IntInterval(0, (bc - 1).toLong())
                        else IntInterval(-(bc - 1).toLong(), (bc - 1).toLong())
                    } else null
                }
                Opcode.AND_INT, Opcode.AND_INT_2ADDR, Opcode.AND_INT_LIT16, Opcode.AND_INT_LIT8 -> {
                    val ac = a.constVal()
                    val bc = b.constVal()
                    if (ac != null && bc != null) IntInterval.exact(ac and bc) else null
                }
                Opcode.OR_INT, Opcode.OR_INT_2ADDR, Opcode.OR_INT_LIT16, Opcode.OR_INT_LIT8 -> {
                    val ac = a.constVal()
                    val bc = b.constVal()
                    if (ac != null && bc != null) IntInterval.exact(ac or bc) else null
                }
                Opcode.XOR_INT, Opcode.XOR_INT_2ADDR, Opcode.XOR_INT_LIT16, Opcode.XOR_INT_LIT8 -> {
                    val ac = a.constVal()
                    val bc = b.constVal()
                    if (ac != null && bc != null) IntInterval.exact(ac xor bc) else null
                }
                Opcode.SHL_INT, Opcode.SHL_INT_2ADDR, Opcode.SHL_INT_LIT8 -> {
                    val ac = a.constVal()
                    val bc = b.constVal()
                    if (ac != null && bc != null) IntInterval.exact(ac shl bc) else null
                }
                Opcode.SHR_INT, Opcode.SHR_INT_2ADDR, Opcode.SHR_INT_LIT8 -> {
                    val ac = a.constVal()
                    val bc = b.constVal()
                    if (ac != null && bc != null) IntInterval.exact(ac shr bc) else null
                }
                Opcode.USHR_INT, Opcode.USHR_INT_2ADDR, Opcode.USHR_INT_LIT8 -> {
                    val ac = a.constVal()
                    val bc = b.constVal()
                    if (ac != null && bc != null) IntInterval.exact(ac ushr bc) else null
                }
                else -> null
            }
        }

        private fun isArrayAccessOpcode(op: Opcode): Boolean =
            op == Opcode.AGET || op == Opcode.AGET_WIDE || op == Opcode.AGET_OBJECT ||
                op == Opcode.AGET_BOOLEAN || op == Opcode.AGET_BYTE || op == Opcode.AGET_CHAR || op == Opcode.AGET_SHORT ||
                op == Opcode.APUT || op == Opcode.APUT_WIDE || op == Opcode.APUT_OBJECT ||
                op == Opcode.APUT_BOOLEAN || op == Opcode.APUT_BYTE || op == Opcode.APUT_CHAR || op == Opcode.APUT_SHORT

        private fun isDivOrRemIntOpcode(op: Opcode): Boolean =
            op == Opcode.DIV_INT || op == Opcode.REM_INT || op == Opcode.DIV_INT_2ADDR || op == Opcode.REM_INT_2ADDR ||
                op == Opcode.DIV_INT_LIT16 || op == Opcode.REM_INT_LIT16 || op == Opcode.DIV_INT_LIT8 || op == Opcode.REM_INT_LIT8

        private fun isInstanceFieldAccess(op: Opcode): Boolean =
            op == Opcode.IGET || op == Opcode.IGET_WIDE || op == Opcode.IGET_OBJECT ||
                op == Opcode.IGET_BOOLEAN || op == Opcode.IGET_BYTE || op == Opcode.IGET_CHAR || op == Opcode.IGET_SHORT ||
                op == Opcode.IPUT || op == Opcode.IPUT_WIDE || op == Opcode.IPUT_OBJECT ||
                op == Opcode.IPUT_BOOLEAN || op == Opcode.IPUT_BYTE || op == Opcode.IPUT_CHAR || op == Opcode.IPUT_SHORT

        private fun isStaticFieldAccess(op: Opcode): Boolean =
            op == Opcode.SGET || op == Opcode.SGET_WIDE || op == Opcode.SGET_OBJECT ||
                op == Opcode.SGET_BOOLEAN || op == Opcode.SGET_BYTE || op == Opcode.SGET_CHAR || op == Opcode.SGET_SHORT ||
                op == Opcode.SPUT || op == Opcode.SPUT_WIDE || op == Opcode.SPUT_OBJECT ||
                op == Opcode.SPUT_BOOLEAN || op == Opcode.SPUT_BYTE || op == Opcode.SPUT_CHAR || op == Opcode.SPUT_SHORT

        private val JDK_EXCEPTION_SUPER = mapOf(
            "Ljava/lang/ArrayIndexOutOfBoundsException;" to "Ljava/lang/IndexOutOfBoundsException;",
            "Ljava/lang/StringIndexOutOfBoundsException;" to "Ljava/lang/IndexOutOfBoundsException;",
            "Ljava/lang/IndexOutOfBoundsException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/NullPointerException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/ArithmeticException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/NegativeArraySizeException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/ArrayStoreException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/ClassCastException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/IllegalArgumentException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/NumberFormatException;" to "Ljava/lang/IllegalArgumentException;",
            "Ljava/lang/IllegalStateException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/SecurityException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/UnsupportedOperationException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/RuntimeException;" to "Ljava/lang/Exception;",
            "Ljava/io/IOException;" to "Ljava/lang/Exception;",
            "Ljava/io/FileNotFoundException;" to "Ljava/io/IOException;",
            "Ljava/lang/ReflectiveOperationException;" to "Ljava/lang/Exception;",
            "Ljava/lang/ClassNotFoundException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/lang/NoSuchMethodException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/lang/IllegalAccessException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/lang/InstantiationException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/lang/reflect/InvocationTargetException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/lang/Exception;" to "Ljava/lang/Throwable;",
            "Ljava/lang/OutOfMemoryError;" to "Ljava/lang/VirtualMachineError;",
            "Ljava/lang/VirtualMachineError;" to "Ljava/lang/Error;",
            "Ljava/lang/LinkageError;" to "Ljava/lang/Error;",
            "Ljava/lang/Error;" to "Ljava/lang/Throwable;"
        )

        fun exceptionMatchesHandler(
            thrownType: String,
            handlerType: String?,
            isSubtype: ((String, String) -> Boolean)? = null
        ): Boolean {
            if (thrownType == "<FRAMEWORK_CALL>") {
                return handlerType != "Ljava/lang/ArrayIndexOutOfBoundsException;" &&
                    handlerType != "Ljava/lang/ArithmeticException;" &&
                    handlerType != "Ljava/lang/NegativeArraySizeException;"
            }
            if (handlerType == null || handlerType == "Ljava/lang/Throwable;") return true
            if (thrownType == handlerType) return true
            // Walk known JDK exception hierarchy
            var cur: String? = thrownType
            var hops = 0
            while (cur != null && hops < 12) {
                if (cur == handlerType) return true
                cur = JDK_EXCEPTION_SUPER[cur]
                hops++
            }
            if (isSubtype != null && isSubtype(thrownType, handlerType)) return true
            // Conservatively handle catch of subclass when thrownType is an abstract supertype
            // (e.g., throwing an unknown Exception variable could match catch (IOException))
            if (thrownType == "Ljava/lang/Throwable;" || thrownType == "Ljava/lang/Exception;") return true
            if (thrownType == "Ljava/lang/RuntimeException;") {
                // Only match if handlerType is itself a RuntimeException subclass
                var hCur: String? = handlerType
                var hHops = 0
                while (hCur != null && hHops < 12) {
                    if (hCur == "Ljava/lang/RuntimeException;") return true
                    hCur = JDK_EXCEPTION_SUPER[hCur]
                    hHops++
                }
            }
            return false
        }

        private fun frameworkCallCanThrowHandler(ref: MethodReference, handlerType: String?): Boolean {
            if (handlerType == null || handlerType == "Ljava/lang/Throwable;" ||
                handlerType == "Ljava/lang/Exception;" || handlerType == "Ljava/lang/RuntimeException;"
            ) {
                return true
            }
            if (handlerType == "Ljava/lang/ArrayIndexOutOfBoundsException;") {
                val dc = ref.definingClass
                val mn = ref.name
                return (dc == "Ljava/lang/System;" && mn == "arraycopy") ||
                    dc == "Ljava/lang/reflect/Array;" ||
                    dc == "Ljava/util/Arrays;"
            }
            if (handlerType == "Ljava/lang/ArithmeticException;") {
                return ref.definingClass == "Ljava/lang/Math;" && ref.name.endsWith("Exact")
            }
            if (handlerType == "Ljava/lang/NegativeArraySizeException;") {
                return ref.definingClass == "Ljava/lang/reflect/Array;" && ref.name == "newInstance"
            }
            return true
        }

        /**
         * Compute exact CFG control-dependence regions via Cooper-Harvey-Kennedy immediate
         * post-dominators and Ferrante-Ottenstein-Warren (1987) CDG construction.
         *
         * Returns an array indexed by instruction index `b`: for every reachable branch `b`
         * with >= 2 successors, `result[b]` lists all reachable instruction indices strictly
         * control-dependent on `b` (i.e. executed conditionally before reaching `ipdom[b]`).
         */
        fun computeControlDependence(
            succEdges: Array<IntArray>,
            reachable: BooleanArray
        ): Array<IntArray?> {
            val n = succEdges.size
            val result = arrayOfNulls<IntArray>(n)
            if (n < 2) return result

            val exitNode = n
            val total = n + 1
            // Build reverse CFG: revSucc[v] contains all reachable u with edge u -> v
            val revCount = IntArray(total)
            for (u in 0 until n) {
                if (!reachable[u]) continue
                var hasReachSucc = false
                for (v in succEdges[u]) {
                    if (v in 0 until n && reachable[v]) {
                        revCount[v]++
                        hasReachSucc = true
                    }
                }
                if (!hasReachSucc) revCount[exitNode]++
            }
            val revSucc = Array(total) { IntArray(revCount[it]) }
            val revFill = IntArray(total)
            for (u in 0 until n) {
                if (!reachable[u]) continue
                var hasReachSucc = false
                for (v in succEdges[u]) {
                    if (v in 0 until n && reachable[v]) {
                        revSucc[v][revFill[v]++] = u
                        hasReachSucc = true
                    }
                }
                if (!hasReachSucc) revSucc[exitNode][revFill[exitNode]++] = u
            }

            // Iterative DFS postorder on reverse CFG from exitNode; attach any exitless reachable loops to exitNode
            val visited = BooleanArray(total)
            val postOrder = IntArray(total)
            val postRank = IntArray(total) { -1 }
            var postCount = 0

            fun dfsFrom(start: Int) {
                val stackNode = IntArray(total)
                val stackChild = IntArray(total)
                var top = 0
                visited[start] = true
                stackNode[0] = start
                stackChild[0] = 0
                while (top >= 0) {
                    val cur = stackNode[top]
                    val ci = stackChild[top]
                    val children = revSucc[cur]
                    if (ci < children.size) {
                        stackChild[top] = ci + 1
                        val nxt = children[ci]
                        if (!visited[nxt]) {
                            visited[nxt] = true
                            top++
                            stackNode[top] = nxt
                            stackChild[top] = 0
                        }
                    } else {
                        postRank[cur] = postCount
                        postOrder[postCount++] = cur
                        top--
                    }
                }
            }

            dfsFrom(exitNode)
            val extraExitEdges = ArrayList<Int>()
            for (u in n - 1 downTo 0) {
                if (reachable[u] && !visited[u]) {
                    extraExitEdges.add(u)
                    dfsFrom(u)
                }
            }
            if (extraExitEdges.isNotEmpty()) {
                val old = revSucc[exitNode]
                val merged = IntArray(old.size + extraExitEdges.size)
                old.copyInto(merged)
                for (k in extraExitEdges.indices) merged[old.size + k] = extraExitEdges[k]
                revSucc[exitNode] = merged
                postRank[exitNode] = postCount
            }

            // Forward successors in reverse CFG = original succEdges (+ exitNode for exits/extraExitEdges)
            val extraExitSet = if (extraExitEdges.isEmpty()) null else extraExitEdges.toHashSet()
            val ipdom = IntArray(total) { -1 }
            ipdom[exitNode] = exitNode

            fun intersect(aInit: Int, bInit: Int): Int {
                var a = aInit
                var b = bInit
                var guard = 0
                while (a != b && guard++ < total) {
                    while (postRank[a] < postRank[b] && guard++ < total) {
                        val p = ipdom[a]
                        if (p < 0 || p == a) return exitNode
                        a = p
                    }
                    while (postRank[b] < postRank[a] && guard++ < total) {
                        val p = ipdom[b]
                        if (p < 0 || p == b) return exitNode
                        b = p
                    }
                }
                return if (a == b) a else exitNode
            }

            var changed = true
            var iters = 0
            while (changed && iters++ < 64) {
                changed = false
                // Reverse postorder of reverse CFG (skip exitNode at top)
                for (k in postCount - 1 downTo 0) {
                    val u = postOrder[k]
                    if (u == exitNode) continue
                    var newIdom = -1
                    var anySucc = false
                    for (v in succEdges[u]) {
                        if (v in 0 until n && reachable[v]) {
                            anySucc = true
                            if (ipdom[v] != -1) {
                                newIdom = if (newIdom == -1) v else intersect(v, newIdom)
                            }
                        }
                    }
                    if (!anySucc || (extraExitSet != null && u in extraExitSet)) {
                        newIdom = if (newIdom == -1) exitNode else intersect(exitNode, newIdom)
                    }
                    if (newIdom != -1 && ipdom[u] != newIdom) {
                        ipdom[u] = newIdom
                        changed = true
                    }
                }
            }

            // Ferrante-Ottenstein-Warren: for each branch b with >= 2 reachable successors,
            // walk up ipdom from each successor s until ipdom[b].
            for (b in 0 until n) {
                if (!reachable[b] || succEdges[b].size < 2) continue
                val stop = ipdom[b]
                if (stop < 0) continue
                val cdSet = LinkedHashSet<Int>()
                for (s in succEdges[b]) {
                    if (s !in 0 until n || !reachable[s]) continue
                    var cur = s
                    var steps = 0
                    while (cur != stop && cur != exitNode && cur in 0 until n && steps++ < n) {
                        if (cur != b && !cdSet.add(cur)) break
                        val next = ipdom[cur]
                        if (next == cur || next < 0) break
                        cur = next
                    }
                }
                if (cdSet.isNotEmpty()) {
                    result[b] = cdSet.toIntArray()
                }
            }
            return result
        }
    }
}
