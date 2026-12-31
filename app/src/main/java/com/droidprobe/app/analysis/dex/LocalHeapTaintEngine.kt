package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.VariableRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.droidprobe.app.analysis.dex.DexUtils.getMoveResultRegister
import com.droidprobe.app.analysis.dex.DexUtils.hasAnyRegIn
import com.droidprobe.app.analysis.dex.DexUtils.isAgetOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isAputOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isIgetOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isIntArithAccumulatorOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isIputOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isMoveWide
import com.droidprobe.app.analysis.dex.DexUtils.isNumericArithOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isNumericCastOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isSgetOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isSputOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isTwoAddrArithOpcode

/**
 * Flow-, object-, field-, index-, and key-sensitive intraprocedural heap taint engine with
 * finite trace-partitioned correlated aliasing and strong updates.
 *
 * Designed to run on top of [MethodCFG.FeasibleFlowResult] (already pruned for dead constant
 * branches, dead switch cases, and impossible catch handlers):
 * - Maintains per-allocation object IDs (`NEW_INSTANCE`, `NEW_ARRAY`, `FILLED_NEW_ARRAY`,
 *   `Array.newInstance`, `this`, parameters, and depth-bounded lazy child objects).
 * - Keeps up to [MAX_PARTITIONS] disjoint points-to configurations across branch joins so
 *   correlated aliasing (`if (c) { x=a; y=b; } else { x=p; y=q; } x.attr = y`) stays exact,
 *   monotonically collapsing into a single summary state if a method exceeds [MAX_PARTITIONS].
 * - Performs strong updates on singleton local object fields, singleton array indices,
 *   singleton `List` indices, and singleton `Map`/`Bundle` string keys.
 * - Tracks multidimensional arrays (`Array.newInstance` + nested `AGET_OBJECT`/`APUT_OBJECT`),
 *   `System.arraycopy`, `Arrays.toString`/`deepToString`, and lookup-table tainted-index `AGET*`.
 * - Separates non-escaping local object mutations from escaping / `this` / static field writes
 *   so local dead writes never pollute cross-method field channels.
 */
class LocalHeapTaintEngine(private val engine: InterproceduralTaintEngine) {

    data class IndexTaint(
        val indices: Set<Int> = emptySet(),
        val wildcard: Boolean = false
    ) {
        fun isEmpty(): Boolean = !wildcard && indices.isEmpty()
        fun isAnyTainted(): Boolean = wildcard || indices.isNotEmpty()
        fun matchesInterval(interval: IntInterval?): Boolean = when {
            wildcard -> true
            interval == null -> indices.isNotEmpty()
            interval.isConst() -> interval.constVal()?.let { it in indices } == true
            else -> indices.any { it.toLong() in interval.min..interval.max }
        }
        fun withSet(idx: Int, tainted: Boolean, strong: Boolean): IndexTaint = when {
            tainted -> copy(indices = indices + idx)
            strong -> copy(indices = indices - idx)
            else -> this
        }
        fun withWildcard(): IndexTaint = if (wildcard) this else copy(wildcard = true)
        fun join(other: IndexTaint): IndexTaint =
            IndexTaint(indices + other.indices, wildcard || other.wildcard)
    }

    data class ListTaint(
        val nextIdx: Int = 0, // -1 = unknown length
        val indices: Set<Int> = emptySet(),
        val wildcard: Boolean = false
    ) {
        fun isAnyTainted(): Boolean = wildcard || indices.isNotEmpty()
        fun matchesIndex(constIdx: Int?): Boolean = when {
            wildcard -> true
            constIdx == null || nextIdx < 0 -> indices.isNotEmpty()
            else -> constIdx in indices
        }
        fun join(other: ListTaint): ListTaint {
            val mergedNext = if (nextIdx == other.nextIdx) nextIdx else -1
            val mergedWild = wildcard || other.wildcard ||
                (mergedNext < 0 && (indices.isNotEmpty() || other.indices.isNotEmpty()))
            return ListTaint(mergedNext, indices + other.indices, mergedWild)
        }
    }

    data class KeyTaint(
        val keys: Set<String> = emptySet(),
        val wildcard: Boolean = false
    ) {
        fun isEmpty(): Boolean = !wildcard && keys.isEmpty()
        fun isAnyTainted(): Boolean = wildcard || keys.isNotEmpty()
        fun matchesKey(key: String?): Boolean = when {
            wildcard -> true
            key == null -> keys.isNotEmpty()
            else -> key in keys
        }
        fun withPut(key: String?, tainted: Boolean, strong: Boolean): KeyTaint = when {
            key == null -> if (tainted) copy(wildcard = true) else this
            tainted -> copy(keys = keys + key)
            strong -> copy(keys = keys - key)
            else -> this
        }
        fun join(other: KeyTaint): KeyTaint =
            KeyTaint(keys + other.keys, wildcard || other.wildcard)
    }

    /** Canonical operand of a branch predicate: either a single reaching def-site or a literal constant. */
    private data class SymOperand(
        val isConst: Boolean,
        val value: Long,
        val reg: Int = -1,
        val isWide: Boolean = false
    )

    private data class SymPredKey(
        val lhs: SymOperand,
        val rhs: SymOperand,
        val isFloatOrDouble: Boolean
    ) {
        val fullMask: Int get() = if (isFloatOrDouble) 15 else 7

        fun referencesReg(r: Int, wideWrite: Boolean): Boolean {
            fun hits(op: SymOperand): Boolean {
                if (op.isConst || op.reg < 0) return false
                if (op.reg == r) return true
                if (op.isWide && op.reg + 1 == r) return true
                if (wideWrite && op.reg == r + 1) return true
                return false
            }
            return hits(lhs) || hits(rhs)
        }
    }

    private data class BranchGuardInfo(
        val key: SymPredKey,
        val takenMask: Int, // 4-bit mask: LT=1, EQ=2, GT=4, NAN=8
        val fallMask: Int
    )

    private class PtsKey(val map: Map<Int, Set<Int>>) {
        private val h: Int = map.hashCode()
        override fun hashCode(): Int = h
        override fun equals(other: Any?): Boolean =
            this === other || (other is PtsKey && (map === other.map || (h == other.h && map == other.map)))
    }

    private class PartitionKey(
        val ptsKey: PtsKey,
        val pathConds: Map<SymPredKey, Int>
    ) {
        private val h: Int = 31 * ptsKey.hashCode() + pathConds.hashCode()
        override fun hashCode(): Int = h
        override fun equals(other: Any?): Boolean =
            this === other || (other is PartitionKey && h == other.h &&
                ptsKey == other.ptsKey && pathConds == other.pathConds)
    }

    private data class HeapState(
        val taintedRegs: Set<Int> = emptySet(),
        val ptsKey: PtsKey = EMPTY_PTS_KEY,
        val pathConds: Map<SymPredKey, Int> = emptyMap(),
        val objTag: Map<Int, Int> = emptyMap(),
        val fieldTaint: Set<Pair<Int, String>> = emptySet(),
        val fieldPts: Map<Pair<Int, String>, Set<Int>> = emptyMap(),
        val staticFieldTaint: Set<String> = emptySet(),
        val staticFieldPts: Map<String, Set<Int>> = emptyMap(),
        val arrayTaint: Map<Int, IndexTaint> = emptyMap(),
        val arrayElemPts: Map<Pair<Int, Int?>, Set<Int>> = emptyMap(),
        val listTaint: Map<Int, ListTaint> = emptyMap(),
        val mapTaint: Map<Int, KeyTaint> = emptyMap()
    ) {
        val pts: Map<Int, Set<Int>> get() = ptsKey.map
        val partKey: PartitionKey by lazy(LazyThreadSafetyMode.NONE) { PartitionKey(ptsKey, pathConds) }

        fun join(other: HeapState): HeapState {
            if (this === other) return this
            val mTaint = joinSets(taintedRegs, other.taintedRegs)
            val mPtsMap = joinSetMaps(pts, other.pts)
            val mPtsKey = if (mPtsMap === pts) ptsKey else if (mPtsMap === other.pts) other.ptsKey else PtsKey(mPtsMap)
            val mPathConds = joinPathConds(pathConds, other.pathConds)
            val mObjTag = joinObjTags(objTag, other.objTag)
            val mFieldTaint = joinSets(fieldTaint, other.fieldTaint)
            val mFieldPts = joinSetMaps(fieldPts, other.fieldPts)
            val mStaticTaint = joinSets(staticFieldTaint, other.staticFieldTaint)
            val mStaticPts = joinSetMaps(staticFieldPts, other.staticFieldPts)
            val mArr = joinIndexMaps(arrayTaint, other.arrayTaint)
            val mArrPts = joinSetMaps(arrayElemPts, other.arrayElemPts)
            val mList = joinListMaps(listTaint, other.listTaint)
            val mMap = joinKeyMaps(mapTaint, other.mapTaint)
            if (mTaint === taintedRegs &&
                mPtsKey === ptsKey &&
                mPathConds === pathConds &&
                mObjTag === objTag &&
                mFieldTaint === fieldTaint &&
                mFieldPts === fieldPts &&
                mStaticTaint === staticFieldTaint &&
                mStaticPts === staticFieldPts &&
                mArr === arrayTaint &&
                mArrPts === arrayElemPts &&
                mList === listTaint &&
                mMap === mapTaint
            ) {
                return this
            }
            return HeapState(
                taintedRegs = mTaint,
                ptsKey = mPtsKey,
                pathConds = mPathConds,
                objTag = mObjTag,
                fieldTaint = mFieldTaint,
                fieldPts = mFieldPts,
                staticFieldTaint = mStaticTaint,
                staticFieldPts = mStaticPts,
                arrayTaint = mArr,
                arrayElemPts = mArrPts,
                listTaint = mList,
                mapTaint = mMap
            )
        }
    }

    /** Records an escaping/cross-method field write along with its instruction index in this method. */
    data class FieldWriteRecord(val instrIdx: Int, val fieldKey: String, val isStatic: Boolean)

    data class HeapTaintResult(
        val taintedRegsAt: Array<Set<Int>?>,
        val fieldWrites: List<FieldWriteRecord>,
        val taintedReflectedArgs: Map<Int, Set<Int>> = emptyMap(),
        val taintedExceptionControlInstrs: Set<Int> = emptySet()
    )

    private class PartitionBucket {
        var collapsed: Boolean = false
        var summary: HeapState? = null
        var summaryDirty: Boolean = false
        val partitions: LinkedHashMap<PartitionKey, HeapState> = LinkedHashMap()
        val dirtyKeys: LinkedHashSet<PartitionKey> = LinkedHashSet()

        fun allStates(): Collection<HeapState> =
            if (collapsed) listOfNotNull(summary) else partitions.values

        fun drainDirtyStates(): List<HeapState> {
            if (collapsed) {
                if (!summaryDirty) return emptyList()
                summaryDirty = false
                return listOfNotNull(summary)
            }
            if (dirtyKeys.isEmpty()) return emptyList()
            val out = ArrayList<HeapState>(dirtyKeys.size)
            for (k in dirtyKeys) {
                partitions[k]?.let { out.add(it) }
            }
            dirtyKeys.clear()
            return out
        }

        fun markAllDirty(): Boolean {
            if (collapsed) {
                if (summary == null) return false
                summaryDirty = true
                return true
            }
            if (partitions.isEmpty()) return false
            dirtyKeys.addAll(partitions.keys)
            return true
        }

        fun merge(incoming: HeapState): Boolean {
            if (collapsed) {
                val cur = summary
                val next = if (cur == null) incoming else cur.join(incoming)
                if (next === cur) return false
                summary = next
                summaryDirty = true
                return true
            }
            val key = incoming.partKey
            val existing = partitions[key]
            if (existing != null) {
                val joined = existing.join(incoming)
                if (joined === existing) return false
                partitions[key] = joined
                dirtyKeys.add(key)
                return true
            }
            if (partitions.size < MAX_PARTITIONS) {
                partitions[key] = incoming
                dirtyKeys.add(key)
                return true
            }
            // Exceeded partition budget: collapse monotonically into a single summary state
            var acc = incoming
            for (s in partitions.values) acc = acc.join(s)
            partitions.clear()
            dirtyKeys.clear()
            collapsed = true
            summary = acc
            summaryDirty = true
            return true
        }
    }

    /**
     * Run flow-/object-/field-/index-/key-sensitive forward taint propagation over [instructions]
     * using pruned [feasibleFlow], starting from method entry `0` so all object allocations and
     * alias relationships preceding any taint source are faithfully modeled.
     *
     * Restricts traversal to the exact backward-∪-forward reachable slice of [initialSeeds] and
     * evaluates instructions in Reverse Postorder (RPO) so acyclic CFGs converge in a single pass.
     */
    fun propagate(
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        initialSeeds: List<Pair<Int, Int>>,
        config: InterproceduralTaintEngine.TaintConfig = InterproceduralTaintEngine.TaintConfig(),
        depth: Int = 0,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo? = null,
        thisTagConst: Int? = null,
        thisTagAtInstr: Array<Int?>? = null
    ): HeapTaintResult {
        val n = instructions.size
        if (n == 0 || initialSeeds.isEmpty()) {
            return HeapTaintResult(arrayOfNulls(n), emptyList())
        }

        // Index mid-method taint seeds by instruction index (ignoring seeds on unreachable instructions).
        // When a non-entry seed `(idx, reg)` sits directly after a predecessor `idx - 1` that defines `reg`
        // (e.g. `MOVE_RESULT*` / `IGET*` / `SGET*` / `CONST_STRING`), attach it as a post-definition seed
        // on `idx - 1` so bypass edges into a CFG merge point at `idx` cannot falsely inherit the seed.
        val seedsByIdx = HashMap<Int, MutableSet<Int>>()
        val postDefSeedsByIdx = HashMap<Int, MutableSet<Int>>()
        val sliceSeedIndices = HashSet<Int>()
        var anyReachableSeed = false
        for ((idx, reg) in initialSeeds) {
            if (idx in 0 until n && feasibleFlow.reachable[idx]) {
                val prev = idx - 1
                if (idx > 0 && prev in cfg.predecessors[idx] && feasibleFlow.reachable[prev] &&
                    DexUtils.overwritesRegister(instructions[prev], reg)
                ) {
                    postDefSeedsByIdx.getOrPut(prev) { linkedSetOf() }.add(reg)
                    sliceSeedIndices.add(prev)
                } else {
                    seedsByIdx.getOrPut(idx) { linkedSetOf() }.add(reg)
                    sliceSeedIndices.add(idx)
                }
                anyReachableSeed = true
            }
        }
        if (!anyReachableSeed) {
            return HeapTaintResult(arrayOfNulls(n), emptyList())
        }

        val succEdges = if (config.excludeImplicitExceptionEdges) {
            feasibleFlow.feasibleNormalSuccessors
        } else {
            feasibleFlow.feasibleSuccessors
        }

        // Exact backward-∪-forward reachable slice from seeds: any instruction outside this slice
        // can neither establish pre-seed aliases nor receive taint from any seed.
        val inScope = computeSeedSlice(n, succEdges, feasibleFlow.reachable, sliceSeedIndices)
        val rpoRank = computeRpoRank(n, succEdges, inScope)
        val branchGuards = computeCorrelatedBranchGuards(instructions, cfg, feasibleFlow, inScope)

        // Precompute local app NEW_INSTANCE allocation indices & non-this parameter bindings
        val localAllocIds = HashSet<Int>()
        val localAppInstanceIds = HashSet<Int>()
        for (i in 0 until n) {
            if (!inScope[i]) continue
            val ins = instructions[i]
            when (ins.opcode) {
                Opcode.NEW_INSTANCE -> {
                    localAllocIds.add(i)
                    val t = ((ins as? ReferenceInstruction)?.reference as? TypeReference)?.type
                    if (t != null && !DexUtils.isFrameworkClass(t)) localAppInstanceIds.add(i)
                }
                Opcode.NEW_ARRAY -> localAllocIds.add(i)
                Opcode.MOVE_RESULT_OBJECT -> if (i > 0) {
                    val prev = instructions[i - 1]
                    val prevOp = prev.opcode
                    val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                    if (prevOp == Opcode.FILLED_NEW_ARRAY || prevOp == Opcode.FILLED_NEW_ARRAY_RANGE ||
                        (prevRef?.definingClass == "Ljava/lang/reflect/Array;" && prevRef.name == "newInstance") ||
                        (prevRef?.definingClass == "Ljava/lang/Class;" && prevRef.name == "newInstance") ||
                        (prevRef?.definingClass == "Ljava/lang/reflect/Constructor;" && prevRef.name == "newInstance")
                    ) {
                        localAllocIds.add(i)
                    }
                }
                else -> {}
            }
        }

        // Deterministic depth-bounded lazy child object IDs (guaranteed finite!)
        val lazyIdTable = HashMap<Pair<Int, String>, Int>()
        val lazyDepth = HashMap<Int, Int>()
        var nextLazyId = LAZY_ID_START
        fun lazyChildObjId(parentId: Int, slotKey: String): Int {
            val d = lazyDepth[parentId] ?: 0
            if (d >= 2) return parentId // Self-summarize beyond depth 2 for guaranteed termination
            val key = parentId to slotKey
            lazyIdTable[key]?.let { return it }
            val fresh = nextLazyId--
            lazyIdTable[key] = fresh
            lazyDepth[fresh] = d + 1
            return fresh
        }

        val staticLazyIds = HashMap<String, Int>()
        val staticLazyIdToField = HashMap<Int, String>()
        fun lazyStaticFieldObjId(fKey: String): Int {
            staticLazyIds[fKey]?.let { return it }
            val fresh = nextLazyId--
            staticLazyIds[fKey] = fresh
            staticLazyIdToField[fresh] = fKey
            lazyDepth[fresh] = 0
            return fresh
        }

        // Entry state: bind `this` -> -1 and object params -> -(reg + 2)
        val entryPts = HashMap<Int, Set<Int>>()
        if (method != null && impl != null) {
            val isStatic = (method.accessFlags and 0x0008) != 0
            val wordToReg = engine.parameterWordToReg(method, impl)
            for ((word, reg) in wordToReg) {
                entryPts[reg] = setOf(if (!isStatic && word == 0) THIS_OBJ_ID else -(reg + 2))
            }
        }

        val buckets = Array<PartitionBucket?>(n) { null }
        // Primitive binary min-heap ordered by rpoRank[idx] (zero boxing)
        val heap = IntArray(n)
        var heapSize = 0
        val inWl = BooleanArray(n)
        fun heapPush(node: Int) {
            var pos = heapSize++
            val rank = rpoRank[node]
            while (pos > 0) {
                val parent = (pos - 1) ushr 1
                val pNode = heap[parent]
                if (rpoRank[pNode] <= rank) break
                heap[pos] = pNode
                pos = parent
            }
            heap[pos] = node
        }
        fun heapPop(): Int {
            val top = heap[0]
            val last = heap[--heapSize]
            if (heapSize > 0) {
                var pos = 0
                val rank = rpoRank[last]
                val half = heapSize ushr 1
                while (pos < half) {
                    var child = (pos shl 1) + 1
                    val right = child + 1
                    if (right < heapSize && rpoRank[heap[right]] < rpoRank[heap[child]]) {
                        child = right
                    }
                    val cNode = heap[child]
                    if (rank <= rpoRank[cNode]) break
                    heap[pos] = cNode
                    pos = child
                }
                heap[pos] = last
            }
            return top
        }

        val fieldWrites = LinkedHashSet<FieldWriteRecord>()
        val objIdsFromStaticField = HashMap<Int, MutableSet<String>>()
        val objIdsFromInstanceField = HashMap<Int, MutableSet<Pair<Int, String>>>()

        fun enqueue(target: Int, state: HeapState) {
            if (target !in 0 until n || !inScope[target]) return
            val bucket = buckets[target] ?: PartitionBucket().also { buckets[target] = it }
            if (bucket.merge(state) && !inWl[target]) {
                inWl[target] = true
                heapPush(target)
            }
        }

        fun qualifyEscapedFieldKey(objTags: Map<Int, Int>, oid: Int, fKey: String, instrIdx: Int): String {
            if ('#' in fKey) return fKey
            val cls = fKey.substringBefore("->")
            val disc = engine.getDiscriminantField(cls) ?: return fKey
            val rawTag = objTags[oid] ?: if (oid == THIS_OBJ_ID) thisTagAtInstr?.getOrNull(instrIdx) else null
            return if (rawTag != null) "$fKey#${engine.normalizeDiscriminantTag(disc, rawTag)}" else fKey
        }

        fun collectTaintedFieldsOfObject(
            state: HeapState,
            rootId: Int,
            visited: MutableSet<Int>,
            out: MutableSet<String>,
            instrIdx: Int
        ) {
            if (state.fieldTaint.isEmpty() || !visited.add(rootId)) return
            for ((oid, fKey) in state.fieldTaint) {
                if (oid == rootId) out.add(qualifyEscapedFieldKey(state.objTag, oid, fKey, instrIdx))
            }
            if (state.fieldPts.isNotEmpty()) {
                for ((k, childIds) in state.fieldPts) {
                    if (k.first == rootId) {
                        for (cid in childIds) collectTaintedFieldsOfObject(state, cid, visited, out, instrIdx)
                    }
                }
            }
        }

        fun isContainerDeeplyTainted(state: HeapState, objId: Int, visited: MutableSet<Int>): Boolean {
            if (state.arrayTaint.isEmpty() && state.listTaint.isEmpty() && state.mapTaint.isEmpty()) return false
            if (!visited.add(objId)) return false
            if (state.arrayTaint[objId]?.isAnyTainted() == true) return true
            if (state.listTaint[objId]?.isAnyTainted() == true) return true
            if (state.mapTaint[objId]?.isAnyTainted() == true) return true
            if (state.arrayElemPts.isNotEmpty()) {
                for ((k, childIds) in state.arrayElemPts) {
                    if (k.first == objId) {
                        for (cid in childIds) {
                            if (isContainerDeeplyTainted(state, cid, visited)) return true
                        }
                    }
                }
            }
            return false
        }

        fun isArrayDeeplyTainted(state: HeapState, arrId: Int, visited: MutableSet<Int>): Boolean =
            isContainerDeeplyTainted(state, arrId, visited)

        fun isRegOrContainerTainted(state: HeapState, reg: Int): Boolean {
            if (reg in state.taintedRegs) return true
            if (state.arrayTaint.isEmpty() && state.listTaint.isEmpty() && state.mapTaint.isEmpty()) return false
            val oids = state.pts[reg] ?: return false
            return oids.any { isContainerDeeplyTainted(state, it, HashSet()) }
        }

        fun hasAnyRegOrContainerTainted(state: HeapState, ins: Instruction, startPos: Int): Boolean {
            if (hasAnyRegIn(ins, state.taintedRegs, startPos)) return true
            if (state.arrayTaint.isEmpty() && state.listTaint.isEmpty() && state.mapTaint.isEmpty()) return false
            val count = DexUtils.getArgCount(ins)
            for (pos in startPos until count) {
                val r = DexUtils.getArgReg(ins, pos) ?: continue
                if (isRegOrContainerTainted(state, r)) return true
            }
            return false
        }

        fun recordContainerFieldMutation(instrIdx: Int, containerIds: Set<Int>, objTags: Map<Int, Int>) {
            for (cid in containerIds) {
                staticLazyIdToField[cid]?.let { sf ->
                    fieldWrites.add(FieldWriteRecord(instrIdx, sf, isStatic = true))
                }
                objIdsFromStaticField[cid]?.forEach { sf ->
                    fieldWrites.add(FieldWriteRecord(instrIdx, sf, isStatic = true))
                }
                objIdsFromInstanceField[cid]?.forEach { (ownerOid, fk) ->
                    fieldWrites.add(
                        FieldWriteRecord(
                            instrIdx,
                            qualifyEscapedFieldKey(objTags, ownerOid, fk, instrIdx),
                            isStatic = false
                        )
                    )
                }
            }
        }

        fun isReflectedArgTainted(state: HeapState, rSite: ReflectionResolver.ResolvedInvokeSite, argIdx: Int): Boolean {
            val arrReg = rSite.argsArrayReg
            if (arrReg != null) {
                if (arrReg in state.taintedRegs) return true
                if (state.arrayTaint.isNotEmpty()) {
                    val arrIds = state.pts[arrReg].orEmpty()
                    if (arrIds.isNotEmpty()) {
                        return arrIds.any { aid -> state.arrayTaint[aid]?.matchesInterval(IntInterval.exact(argIdx)) == true }
                    }
                }
            }
            val slotReg = rSite.argSlots.getOrNull(argIdx)?.srcReg
            return slotReg != null && slotReg in state.taintedRegs
        }

        val taintedReflectedArgs = mutableMapOf<Int, MutableSet<Int>>()

        fun resolveStringKey(idx: Int, reg: Int): String? =
            reflectionInfo?.resolvedStrings?.getOrNull(idx)?.get(reg)
                ?: DexUtils.resolveStringOrStaticField(
                    instructions, cfg, cfgStrings, idx, reg, engine::resolveStaticStringField
                )

        val entryObjTag = if (thisTagConst != null) mapOf(THIS_OBJ_ID to thisTagConst) else emptyMap()
        val entryPtsKey = if (entryPts.isEmpty()) EMPTY_PTS_KEY else PtsKey(entryPts)
        enqueue(0, HeapState(ptsKey = entryPtsKey, objTag = entryObjTag))

        val processedPerIdx = IntArray(n)
        var earlyStop = false
        var cdMap: Array<IntArray?>? = null
        var cdTaintedArithInstrs: BooleanArray? = null
        var cdExpandedBranches: BooleanArray? = null
        val taintedBoundsThrowHandlers = mutableSetOf<Pair<Int, Int>>()

        while (heapSize > 0 && !earlyStop) {
            val idx = heapPop()
            inWl[idx] = false
            val bucket = buckets[idx] ?: continue
            // Safety cap per instruction against pathological CFGs
            processedPerIdx[idx]++
            if (processedPerIdx[idx] > MAX_VISITS_PER_INSTR) continue

            val ins = instructions[idx]
            val op = ins.opcode
            val intervalsHere = feasibleFlow.intervals[idx]
            val seedsHere = seedsByIdx[idx]

            // Process only newly added or strictly grown partitions since last visit
            val dirtyStates = bucket.drainDirtyStates()
            for (rawPre in dirtyStates) {
                val pre = if (seedsHere != null && !rawPre.taintedRegs.containsAll(seedsHere)) {
                    rawPre.copy(taintedRegs = rawPre.taintedRegs + seedsHere)
                } else {
                    rawPre
                }

                // Copy-on-write builders: zero allocations for untouched HeapState components
                var postTaint: MutableSet<Int>? = null
                var postPts: HashMap<Int, Set<Int>>? = null
                var postObjTag: HashMap<Int, Int>? = null
                var postFieldTaint: MutableSet<Pair<Int, String>>? = null
                var postFieldPts: HashMap<Pair<Int, String>, Set<Int>>? = null
                var postStaticTaint: MutableSet<String>? = null
                var postStaticPts: HashMap<String, Set<Int>>? = null
                var postArrayTaint: HashMap<Int, IndexTaint>? = null
                var postArrayElemPts: HashMap<Pair<Int, Int?>, Set<Int>>? = null
                var postListTaint: HashMap<Int, ListTaint>? = null
                var postMapTaint: HashMap<Int, KeyTaint>? = null

                fun curTaint(): Set<Int> = postTaint ?: pre.taintedRegs
                fun addTaint(r: Int) {
                    if (r !in curTaint()) {
                        (postTaint ?: HashSet(pre.taintedRegs).also { postTaint = it }).add(r)
                    }
                }
                fun addObjectTaint(recv: Int) {
                    addTaint(recv)
                    val rIds = pre.pts[recv] ?: return
                    if (rIds.size == 1) {
                        val targetOid = rIds.first()
                        for ((r, oids) in pre.pts) {
                            if (r != recv && targetOid in oids) addTaint(r)
                        }
                    }
                }
                fun removeTaint(r: Int) {
                    if (r in curTaint()) {
                        (postTaint ?: HashSet(pre.taintedRegs).also { postTaint = it }).remove(r)
                    }
                }
                fun curPts(): Map<Int, Set<Int>> = postPts ?: pre.pts
                fun setPts(r: Int, v: Set<Int>) {
                    if (curPts()[r] != v) {
                        (postPts ?: HashMap(pre.pts).also { postPts = it })[r] = v
                    }
                }
                fun removePts(r: Int) {
                    if (r in curPts()) {
                        (postPts ?: HashMap(pre.pts).also { postPts = it }).remove(r)
                    }
                }
                fun curObjTag(): Map<Int, Int> = postObjTag ?: pre.objTag
                fun setObjTag(oid: Int, tv: Int) {
                    if (curObjTag()[oid] != tv) {
                        (postObjTag ?: HashMap(pre.objTag).also { postObjTag = it })[oid] = tv
                    }
                }
                fun removeObjTag(oid: Int) {
                    if (oid in curObjTag()) {
                        (postObjTag ?: HashMap(pre.objTag).also { postObjTag = it }).remove(oid)
                    }
                }
                fun addFieldTaint(p: Pair<Int, String>) {
                    if (p !in (postFieldTaint ?: pre.fieldTaint)) {
                        (postFieldTaint ?: HashSet(pre.fieldTaint).also { postFieldTaint = it }).add(p)
                    }
                }
                fun removeFieldTaint(p: Pair<Int, String>) {
                    if (p in (postFieldTaint ?: pre.fieldTaint)) {
                        (postFieldTaint ?: HashSet(pre.fieldTaint).also { postFieldTaint = it }).remove(p)
                    }
                }
                fun curFieldPts(): Map<Pair<Int, String>, Set<Int>> = postFieldPts ?: pre.fieldPts
                fun setFieldPts(k: Pair<Int, String>, v: Set<Int>) {
                    if (curFieldPts()[k] != v) {
                        (postFieldPts ?: HashMap(pre.fieldPts).also { postFieldPts = it })[k] = v
                    }
                }
                fun removeFieldPts(k: Pair<Int, String>) {
                    if (k in curFieldPts()) {
                        (postFieldPts ?: HashMap(pre.fieldPts).also { postFieldPts = it }).remove(k)
                    }
                }
                fun addStaticTaint(f: String) {
                    if (f !in (postStaticTaint ?: pre.staticFieldTaint)) {
                        (postStaticTaint ?: HashSet(pre.staticFieldTaint).also { postStaticTaint = it }).add(f)
                    }
                }
                fun removeStaticTaint(f: String) {
                    if (f in (postStaticTaint ?: pre.staticFieldTaint)) {
                        (postStaticTaint ?: HashSet(pre.staticFieldTaint).also { postStaticTaint = it }).remove(f)
                    }
                }
                fun setStaticPts(f: String, v: Set<Int>) {
                    if ((postStaticPts ?: pre.staticFieldPts)[f] != v) {
                        (postStaticPts ?: HashMap(pre.staticFieldPts).also { postStaticPts = it })[f] = v
                    }
                }
                fun removeStaticPts(f: String) {
                    if (f in (postStaticPts ?: pre.staticFieldPts)) {
                        (postStaticPts ?: HashMap(pre.staticFieldPts).also { postStaticPts = it }).remove(f)
                    }
                }
                fun curArrayTaint(aid: Int): IndexTaint? = (postArrayTaint ?: pre.arrayTaint)[aid]
                fun setArrayTaint(aid: Int, v: IndexTaint) {
                    if (curArrayTaint(aid) != v) {
                        (postArrayTaint ?: HashMap(pre.arrayTaint).also { postArrayTaint = it })[aid] = v
                    }
                }
                fun removeArrayTaint(aid: Int) {
                    if (aid in (postArrayTaint ?: pre.arrayTaint)) {
                        (postArrayTaint ?: HashMap(pre.arrayTaint).also { postArrayTaint = it }).remove(aid)
                    }
                }
                fun curArrayElemPts(k: Pair<Int, Int?>): Set<Int>? = (postArrayElemPts ?: pre.arrayElemPts)[k]
                fun setArrayElemPts(k: Pair<Int, Int?>, v: Set<Int>) {
                    if (curArrayElemPts(k) != v) {
                        (postArrayElemPts ?: HashMap(pre.arrayElemPts).also { postArrayElemPts = it })[k] = v
                    }
                }
                fun removeArrayElemPts(k: Pair<Int, Int?>) {
                    if (k in (postArrayElemPts ?: pre.arrayElemPts)) {
                        (postArrayElemPts ?: HashMap(pre.arrayElemPts).also { postArrayElemPts = it }).remove(k)
                    }
                }
                fun curListTaint(lid: Int): ListTaint? = (postListTaint ?: pre.listTaint)[lid]
                fun setListTaint(lid: Int, v: ListTaint) {
                    if (curListTaint(lid) != v) {
                        (postListTaint ?: HashMap(pre.listTaint).also { postListTaint = it })[lid] = v
                    }
                }
                fun curMapTaint(mid: Int): KeyTaint? = (postMapTaint ?: pre.mapTaint)[mid]
                fun setMapTaint(mid: Int, v: KeyTaint) {
                    if (curMapTaint(mid) != v) {
                        (postMapTaint ?: HashMap(pre.mapTaint).also { postMapTaint = it })[mid] = v
                    }
                }
                fun removeMapTaint(mid: Int) {
                    if (mid in (postMapTaint ?: pre.mapTaint)) {
                        (postMapTaint ?: HashMap(pre.mapTaint).also { postMapTaint = it }).remove(mid)
                    }
                }

                // Record exact heap-tainted argument indices for resolved reflective Method.invoke sites
                val rSiteAtIdx = reflectionInfo?.invokeSites?.get(idx)
                if (rSiteAtIdx != null && rSiteAtIdx.argCount > 0 &&
                    (pre.taintedRegs.isNotEmpty() || pre.arrayTaint.isNotEmpty())
                ) {
                    for (k in 0 until rSiteAtIdx.argCount) {
                        if (isReflectedArgTainted(pre, rSiteAtIdx, k)) {
                            taintedReflectedArgs.getOrPut(idx) { linkedSetOf() }.add(k)
                        }
                    }
                }

                var callbackTaintedMoveResult = false
                val preDestTainted = ins is OneRegisterInstruction && ins.registerA in pre.taintedRegs
                if (config.onInstruction != null) {
                    var callbackPre: Set<Int> = pre.taintedRegs
                    // Whole-container sinks & app callees carrying array/list/map/Message heap taint
                    if ((pre.mapTaint.isNotEmpty() || pre.listTaint.isNotEmpty() ||
                            pre.arrayTaint.isNotEmpty() || pre.fieldTaint.isNotEmpty()) &&
                        ins is ReferenceInstruction && ins.reference is MethodReference
                    ) {
                        val mRef = ins.reference as MethodReference
                        val mDc = mRef.definingClass
                        val mMn = mRef.name
                        val containerArgWord = when {
                            mDc == "Landroid/content/ContentResolver;" &&
                                (mMn == "insert" || mMn == "update") -> 2
                            mDc == "Landroid/content/Intent;" &&
                                (mMn == "putExtras" || mMn == "putExtra") ->
                                if (mMn == "putExtras") 1 else 2
                            mDc == "Landroid/os/Messenger;" && mMn == "send" -> 1
                            mMn in HANDLER_SEND_METHODS &&
                                (mDc == "Landroid/os/Handler;" ||
                                    engine.isSubclassOf(mDc, "Landroid/os/Handler;")) -> 1
                            mMn == "execute" && mRef.parameterTypes.size == 1 &&
                                mRef.parameterTypes[0].toString().startsWith("[") &&
                                (mDc == "Landroid/os/AsyncTask;" ||
                                    engine.isSubclassOf(mDc, "Landroid/os/AsyncTask;")) -> 1
                            mMn == "executeOnExecutor" && mRef.parameterTypes.size == 2 &&
                                mRef.parameterTypes[1].toString().startsWith("[") &&
                                (mDc == "Landroid/os/AsyncTask;" ||
                                    engine.isSubclassOf(mDc, "Landroid/os/AsyncTask;")) -> 2
                            else -> -1
                        }
                        if (containerArgWord >= 0) {
                            val cReg = DexUtils.getArgReg(ins, containerArgWord)
                            if (cReg != null && cReg !in callbackPre) {
                                val cIds = pre.pts[cReg].orEmpty()
                                if (cIds.any {
                                        isContainerDeeplyTainted(pre, it, HashSet()) ||
                                            (it to "Landroid/os/Message;->obj") in pre.fieldTaint ||
                                            (it to "Landroid/os/Message;->arg1") in pre.fieldTaint ||
                                            (it to "Landroid/os/Message;->arg2") in pre.fieldTaint
                                    }
                                ) {
                                    callbackPre = callbackPre + cReg
                                }
                            }
                        } else if ((pre.mapTaint.isNotEmpty() || pre.listTaint.isNotEmpty() || pre.arrayTaint.isNotEmpty()) &&
                            ((!DexUtils.isFrameworkClass(mDc) && mMn != "<init>") ||
                                InterproceduralTaintEngine.isStreamWriteCall(mDc, mMn) ||
                                (mDc in InterproceduralTaintEngine.APACHE_HTTP_CLIENT_CLASSES && mMn == "execute"))
                        ) {
                            val isStaticCall = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE
                            val startPos = if (isStaticCall) 0 else 1
                            val argCount = DexUtils.getArgCount(ins)
                            var added: MutableSet<Int>? = null
                            for (pos in startPos until argCount) {
                                val cReg = DexUtils.getArgReg(ins, pos) ?: continue
                                if (cReg !in callbackPre && isRegOrContainerTainted(pre, cReg)) {
                                    (added ?: HashSet(callbackPre).also { added = it }).add(cReg)
                                }
                            }
                            if (added != null) callbackPre = added!!
                        }
                    }
                    if (callbackPre.isNotEmpty()) {
                        val cbPost = postTaint ?: HashSet(pre.taintedRegs).also { postTaint = it }
                        if (config.onInstruction.invoke(idx, ins, callbackPre, cbPost) { callbackTaintedMoveResult = true }) {
                            earlyStop = true
                            break
                        }
                        if (cbPost == pre.taintedRegs) postTaint = null
                    }
                }
                val callbackAddedDest = ins is OneRegisterInstruction && !preDestTainted && ins.registerA in curTaint()

                var moveResultTaintOverride: Boolean? = null
                var moveResultPtsOverride: Set<Int>? = null

                when {
                    // Allocations
                    op == Opcode.NEW_INSTANCE && ins is OneRegisterInstruction -> {
                        setPts(ins.registerA, setOf(idx))
                        removeObjTag(idx)
                        removeTaint(ins.registerA)
                    }
                    op == Opcode.NEW_ARRAY && ins is TwoRegisterInstruction -> {
                        setPts(ins.registerA, setOf(idx))
                        removeTaint(ins.registerA)
                        if (config.propagateNumericToString) {
                            if (ins.registerB in pre.taintedRegs) addFieldTaint(idx to ARRAY_LENGTH_TAINT_SLOT)
                            else removeFieldTaint(idx to ARRAY_LENGTH_TAINT_SLOT)
                        }
                    }

                    // Moves & Check-Cast
                    DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction -> {
                        if (ins.registerB in pre.taintedRegs) addTaint(ins.registerA) else removeTaint(ins.registerA)
                        val srcPts = pre.pts[ins.registerB]
                        if (srcPts != null) setPts(ins.registerA, srcPts) else removePts(ins.registerA)
                    }
                    (DexUtils.isMoveInt(op) || isMoveWide(op)) && ins is TwoRegisterInstruction -> {
                        if (ins.registerB in pre.taintedRegs) addTaint(ins.registerA) else removeTaint(ins.registerA)
                        if (isMoveWide(op)) removeTaint(ins.registerA + 1)
                        removePts(ins.registerA)
                        if (isMoveWide(op)) removePts(ins.registerA + 1)
                    }
                    op == Opcode.CHECK_CAST -> {
                        if (config.killOnCheckCastNotIn.isNotEmpty() &&
                            ins is OneRegisterInstruction && ins is ReferenceInstruction &&
                            ins.registerA in pre.taintedRegs
                        ) {
                            val targetType = (ins.reference as? TypeReference)?.type
                            if (targetType != null && targetType !in config.killOnCheckCastNotIn) {
                                removeTaint(ins.registerA)
                            }
                        }
                    }

                    // Numeric primitive casts
                    config.propagateNumericToString && isNumericCastOpcode(op) && ins is TwoRegisterInstruction -> {
                        if (ins.registerB in pre.taintedRegs) addTaint(ins.registerA) else removeTaint(ins.registerA)
                        if (op.setsWideRegister()) removeTaint(ins.registerA + 1)
                        removePts(ins.registerA)
                    }

                    // Numeric arithmetic & bitwise operations (plus control-dependent integer accumulators)
                    config.propagateNumericToString && isNumericArithOpcode(op) && ins is OneRegisterInstruction -> {
                        val opTainted = when {
                            cdTaintedArithInstrs?.get(idx) == true -> true
                            ins is ThreeRegisterInstruction ->
                                ins.registerB in pre.taintedRegs || ins.registerC in pre.taintedRegs
                            ins is TwoRegisterInstruction && isTwoAddrArithOpcode(op) ->
                                ins.registerA in pre.taintedRegs || ins.registerB in pre.taintedRegs
                            ins is TwoRegisterInstruction -> ins.registerB in pre.taintedRegs
                            else -> false
                        }
                        if (opTainted) addTaint(ins.registerA) else removeTaint(ins.registerA)
                        if (op.setsWideRegister()) removeTaint(ins.registerA + 1)
                        removePts(ins.registerA)
                    }

                    // Conditional branches testing a tainted primitive trigger post-dominator control dependence
                    // for integer accumulator updates inside their CD region (never object null-checks or constants)
                    config.propagateNumericToString && pre.taintedRegs.isNotEmpty() && isCondBranchOpcode(op) -> {
                        val testsTaintedPrimitive = when (ins) {
                            is TwoRegisterInstruction ->
                                isTaintedPrimitiveAtBranch(instructions, cfg, idx, ins.registerA, pre) ||
                                    isTaintedPrimitiveAtBranch(instructions, cfg, idx, ins.registerB, pre)
                            is OneRegisterInstruction ->
                                isTaintedPrimitiveAtBranch(instructions, cfg, idx, ins.registerA, pre)
                            else -> false
                        }
                        if (testsTaintedPrimitive && cdExpandedBranches?.get(idx) != true) {
                            val expanded = cdExpandedBranches ?: BooleanArray(n).also { cdExpandedBranches = it }
                            expanded[idx] = true
                            val cd = cdMap ?: MethodCFG.computeControlDependence(succEdges, feasibleFlow.reachable)
                                .also { cdMap = it }
                            val depNodes = cd[idx]
                            if (depNodes != null) {
                                val arithFlags = cdTaintedArithInstrs ?: BooleanArray(n).also { cdTaintedArithInstrs = it }
                                for (c in depNodes) {
                                    if (c in 0 until n && inScope[c] &&
                                        isIntArithAccumulatorOpcode(instructions[c].opcode) && !arithFlags[c]
                                    ) {
                                        arithFlags[c] = true
                                        if (buckets[c]?.markAllDirty() == true && !inWl[c]) {
                                            inWl[c] = true
                                            heapPush(c)
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Instance field write: IPUT* vVal, vObj, fRef
                    isIputOpcode(op) && ins is TwoRegisterInstruction && ins is ReferenceInstruction -> {
                        val fRef = ins.reference as? FieldReference
                        if (fRef != null && fRef.definingClass == "Landroid/os/Message;" &&
                            (fRef.name == "obj" || fRef.name == "arg1" || fRef.name == "arg2")
                        ) {
                            val fKey = "${fRef.definingClass}->${fRef.name}"
                            val valTainted = ins.registerA in pre.taintedRegs
                            val objIds = pre.pts[ins.registerB].orEmpty()
                            if (valTainted) {
                                addObjectTaint(ins.registerB)
                                for (oid in objIds) addFieldTaint(oid to fKey)
                            } else if (objIds.size == 1) {
                                removeFieldTaint(objIds.first() to fKey)
                            }
                        } else if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                            val fKey = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                            val valTainted = ins.registerA in pre.taintedRegs
                            val valPts = pre.pts[ins.registerA]
                            val objIds = pre.pts[ins.registerB].orEmpty()

                            if (objIds.size == 1) {
                                val oid = objIds.first()
                                if (valTainted) addFieldTaint(oid to fKey) else removeFieldTaint(oid to fKey)
                                if (!valPts.isNullOrEmpty()) setFieldPts(oid to fKey, valPts) else removeFieldPts(oid to fKey)
                            } else if (objIds.size > 1) {
                                for (oid in objIds) {
                                    if (valTainted) addFieldTaint(oid to fKey)
                                    if (!valPts.isNullOrEmpty()) {
                                        val existing = curFieldPts()[oid to fKey]
                                        setFieldPts(oid to fKey, if (existing == null) valPts else existing + valPts)
                                    }
                                }
                            }

                            // Track cross-method field writes ONLY when writing onto a non-local object (`this`, param, lazy external)
                            val nonLocalObjIds = if (objIds.isEmpty()) emptyList() else objIds.filter { it !in localAllocIds }
                            val writesNonLocalObj = objIds.isEmpty() || nonLocalObjIds.isNotEmpty()
                            if (writesNonLocalObj) {
                                if (!valPts.isNullOrEmpty() && nonLocalObjIds.isNotEmpty()) {
                                    for (vid in valPts) {
                                        val backs = objIdsFromInstanceField.getOrPut(vid) { linkedSetOf() }
                                        for (oid in nonLocalObjIds) backs.add(oid to fKey)
                                    }
                                }
                                val valContainerTainted = !valTainted && !valPts.isNullOrEmpty() &&
                                    valPts.any { isContainerDeeplyTainted(pre, it, HashSet()) }
                                if (valTainted || valContainerTainted) {
                                    if (nonLocalObjIds.isEmpty()) {
                                        fieldWrites.add(FieldWriteRecord(idx, fKey, isStatic = false))
                                    } else {
                                        val tags = curObjTag()
                                        for (oid in nonLocalObjIds) {
                                            fieldWrites.add(FieldWriteRecord(idx, qualifyEscapedFieldKey(tags, oid, fKey, idx), isStatic = false))
                                        }
                                    }
                                }
                                // If an object carrying tainted fields is stored into `this`/external field, those fields escape!
                                if (pre.fieldTaint.isNotEmpty() && !valPts.isNullOrEmpty()) {
                                    val escaped = LinkedHashSet<String>()
                                    val vis = HashSet<Int>()
                                    for (vid in valPts) collectTaintedFieldsOfObject(pre, vid, vis, escaped, idx)
                                    for (ef in escaped) fieldWrites.add(FieldWriteRecord(idx, ef, isStatic = false))
                                }
                            }
                        }
                    }

                    // Instance field read: IGET* vDst, vObj, fRef
                    isIgetOpcode(op) && ins is TwoRegisterInstruction && ins is ReferenceInstruction -> {
                        val fRef = ins.reference as? FieldReference
                        val dst = ins.registerA
                        val objReg = ins.registerB
                        if (fRef != null) {
                            val fKey = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                            val objIds = pre.pts[objReg].orEmpty()
                            val hitHeapField = pre.fieldTaint.isNotEmpty() &&
                                objIds.any { oid -> (oid to fKey) in pre.fieldTaint }
                            val fallbackReceiverTaint = config.propagateFieldReadsFromTaintedReceiver &&
                                objReg in pre.taintedRegs &&
                                (objIds.isEmpty() || objIds.any { it !in localAppInstanceIds })
                            if (hitHeapField || fallbackReceiverTaint) {
                                addTaint(dst)
                            } else {
                                removeTaint(dst)
                            }
                            if (op == Opcode.IGET_WIDE) removeTaint(dst + 1)

                            if (op == Opcode.IGET_OBJECT) {
                                val isAppField = !DexUtils.isFrameworkClass(fRef.definingClass)
                                if (objIds.size == 1) {
                                    val oid = objIds.first()
                                    val stored = pre.fieldPts[oid to fKey]
                                    val ids = if (!stored.isNullOrEmpty()) stored else setOf(lazyChildObjId(oid, "F:$fKey"))
                                    setPts(dst, ids)
                                    if (isAppField && oid !in localAllocIds) {
                                        for (cid in ids) {
                                            objIdsFromInstanceField.getOrPut(cid) { linkedSetOf() }.add(oid to fKey)
                                        }
                                    }
                                } else if (objIds.isNotEmpty()) {
                                    val resolvedPts = LinkedHashSet<Int>()
                                    for (oid in objIds) {
                                        val stored = pre.fieldPts[oid to fKey]
                                        val ids = if (!stored.isNullOrEmpty()) stored else setOf(lazyChildObjId(oid, "F:$fKey"))
                                        resolvedPts.addAll(ids)
                                        if (isAppField && oid !in localAllocIds) {
                                            for (cid in ids) {
                                                objIdsFromInstanceField.getOrPut(cid) { linkedSetOf() }.add(oid to fKey)
                                            }
                                        }
                                    }
                                    setPts(dst, resolvedPts)
                                } else {
                                    removePts(dst)
                                }
                            } else {
                                removePts(dst)
                            }
                        } else {
                            removeTaint(dst)
                            removePts(dst)
                        }
                    }

                    // Static field write: SPUT* vVal, fRef
                    isSputOpcode(op) && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                        val fRef = ins.reference as? FieldReference
                        if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                            val fKey = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                            val valTainted = ins.registerA in pre.taintedRegs
                            val valPts = pre.pts[ins.registerA]
                            if (valTainted) {
                                addStaticTaint(fKey)
                                fieldWrites.add(FieldWriteRecord(idx, fKey, isStatic = true))
                            } else {
                                removeStaticTaint(fKey)
                            }
                            if (!valPts.isNullOrEmpty()) {
                                setStaticPts(fKey, valPts)
                                for (vid in valPts) {
                                    objIdsFromStaticField.getOrPut(vid) { linkedSetOf() }.add(fKey)
                                }
                                if (pre.fieldTaint.isNotEmpty()) {
                                    val escaped = LinkedHashSet<String>()
                                    val vis = HashSet<Int>()
                                    for (vid in valPts) collectTaintedFieldsOfObject(pre, vid, vis, escaped, idx)
                                    for (ef in escaped) fieldWrites.add(FieldWriteRecord(idx, ef, isStatic = false))
                                }
                                if (pre.arrayTaint.isNotEmpty() || pre.listTaint.isNotEmpty() || pre.mapTaint.isNotEmpty()) {
                                    for (vid in valPts) {
                                        if (isContainerDeeplyTainted(pre, vid, HashSet())) {
                                            fieldWrites.add(FieldWriteRecord(idx, fKey, isStatic = true))
                                        }
                                    }
                                }
                            } else {
                                removeStaticPts(fKey)
                            }
                        }
                    }

                    // Static field read: SGET* vDst, fRef
                    isSgetOpcode(op) && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                        val fRef = ins.reference as? FieldReference
                        val dst = ins.registerA
                        if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                            val fKey = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                            if (fKey in pre.staticFieldTaint) addTaint(dst) else removeTaint(dst)
                            if (op == Opcode.SGET_WIDE) removeTaint(dst + 1)
                            if (op == Opcode.SGET_OBJECT) {
                                val stored = pre.staticFieldPts[fKey]
                                val ids = if (!stored.isNullOrEmpty()) stored else setOf(lazyStaticFieldObjId(fKey))
                                setPts(dst, ids)
                                for (sid in ids) objIdsFromStaticField.getOrPut(sid) { linkedSetOf() }.add(fKey)
                            } else {
                                removePts(dst)
                            }
                        } else {
                            removeTaint(dst)
                            removePts(dst)
                        }
                    }

                    // Array store: APUT* vVal, vArr, vIdx
                    config.propagateArraysAndCollections && isAputOpcode(op) && ins is ThreeRegisterInstruction -> {
                        val valTainted = ins.registerA in pre.taintedRegs
                        val valPts = pre.pts[ins.registerA]
                        val arrIds = pre.pts[ins.registerB].orEmpty()
                        val constIdx = intervalsHere?.get(ins.registerC)?.constVal()

                        if (config.propagateNumericToString && cfg.handlersAtInstruction[idx].isNotEmpty() &&
                            (ins.registerC in pre.taintedRegs ||
                                (pre.fieldTaint.isNotEmpty() && arrIds.any { (it to ARRAY_LENGTH_TAINT_SLOT) in pre.fieldTaint }))
                        ) {
                            for (h in cfg.handlersAtInstruction[idx]) {
                                if (h.exceptionType == "Ljava/lang/ArrayIndexOutOfBoundsException;" ||
                                    h.exceptionType == "Ljava/lang/IndexOutOfBoundsException;"
                                ) {
                                    taintedBoundsThrowHandlers.add(idx to h.handlerIdx)
                                }
                            }
                        }

                        if (arrIds.size == 1) {
                            val aid = arrIds.first()
                            val cur = curArrayTaint(aid) ?: IndexTaint()
                            val next = if (constIdx != null) {
                                cur.withSet(constIdx, valTainted, strong = true)
                            } else if (valTainted) {
                                cur.withWildcard()
                            } else {
                                cur
                            }
                            if (next.isEmpty()) removeArrayTaint(aid) else setArrayTaint(aid, next)
                            if (!valPts.isNullOrEmpty()) {
                                setArrayElemPts(aid to constIdx, valPts)
                            } else if (constIdx != null) {
                                removeArrayElemPts(aid to constIdx)
                            }
                        } else if (arrIds.size > 1) {
                            for (aid in arrIds) {
                                if (valTainted) {
                                    val cur = curArrayTaint(aid) ?: IndexTaint()
                                    setArrayTaint(
                                        aid,
                                        if (constIdx != null) cur.withSet(constIdx, true, strong = false) else cur.withWildcard()
                                    )
                                }
                                if (!valPts.isNullOrEmpty()) {
                                    val existing = curArrayElemPts(aid to constIdx)
                                    setArrayElemPts(aid to constIdx, if (existing == null) valPts else existing + valPts)
                                }
                            }
                        } else if (valTainted) {
                            addTaint(ins.registerB)
                        }

                        if (valTainted || (!valPts.isNullOrEmpty() && valPts.any { isContainerDeeplyTainted(pre, it, HashSet()) })) {
                            recordContainerFieldMutation(idx, arrIds, curObjTag())
                        }
                    }

                    // Array load: AGET* vDst, vArr, vIdx (index-sensitive + lookup-table tainted-index propagation!)
                    config.propagateArraysAndCollections && isAgetOpcode(op) && ins is ThreeRegisterInstruction -> {
                        val dst = ins.registerA
                        val arrReg = ins.registerB
                        val idxReg = ins.registerC
                        val arrIds = pre.pts[arrReg].orEmpty()
                        val idxInterval = intervalsHere?.get(idxReg)
                        val constIdx = idxInterval?.constVal()

                        val idxTainted = idxReg in pre.taintedRegs
                        if (config.propagateNumericToString && cfg.handlersAtInstruction[idx].isNotEmpty() &&
                            (idxTainted ||
                                (pre.fieldTaint.isNotEmpty() && arrIds.any { (it to ARRAY_LENGTH_TAINT_SLOT) in pre.fieldTaint }))
                        ) {
                            for (h in cfg.handlersAtInstruction[idx]) {
                                if (h.exceptionType == "Ljava/lang/ArrayIndexOutOfBoundsException;" ||
                                    h.exceptionType == "Ljava/lang/IndexOutOfBoundsException;"
                                ) {
                                    taintedBoundsThrowHandlers.add(idx to h.handlerIdx)
                                }
                            }
                        }
                        val elemTainted = idxTainted ||
                            arrReg in pre.taintedRegs ||
                            (pre.arrayTaint.isNotEmpty() &&
                                arrIds.any { aid -> pre.arrayTaint[aid]?.matchesInterval(idxInterval) == true })

                        if (elemTainted) addTaint(dst) else removeTaint(dst)
                        if (op == Opcode.AGET_WIDE) removeTaint(dst + 1)

                        if (op == Opcode.AGET_OBJECT) {
                            if (arrIds.isNotEmpty()) {
                                val elemPts = LinkedHashSet<Int>()
                                for (aid in arrIds) {
                                    val exact = pre.arrayElemPts[aid to constIdx]
                                    val wild = if (constIdx != null) pre.arrayElemPts[aid to null] else null
                                    if (!exact.isNullOrEmpty()) elemPts.addAll(exact)
                                    if (!wild.isNullOrEmpty()) elemPts.addAll(wild)
                                    if (exact.isNullOrEmpty() && wild.isNullOrEmpty()) {
                                        // Lazily materialize deterministic inner element object ID (e.g. multidimensional array slice)
                                        val lazyId = lazyChildObjId(aid, "E:${constIdx ?: "*"}")
                                        val lazySet = setOf(lazyId)
                                        elemPts.add(lazyId)
                                        setArrayElemPts(aid to constIdx, lazySet)
                                    }
                                }
                                setPts(dst, elemPts)
                            } else {
                                removePts(dst)
                            }
                        } else {
                            removePts(dst)
                        }
                    }

                    // Return object -> mark fields of returned object as escaping
                    op == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction -> {
                        if (pre.fieldTaint.isNotEmpty()) {
                            val retPts = pre.pts[ins.registerA].orEmpty()
                            if (retPts.isNotEmpty()) {
                                val escaped = LinkedHashSet<String>()
                                val vis = HashSet<Int>()
                                for (rid in retPts) collectTaintedFieldsOfObject(pre, rid, vis, escaped, idx)
                                for (ef in escaped) fieldWrites.add(FieldWriteRecord(idx, ef, isStatic = false))
                            }
                        }
                    }

                    // FILLED_NEW_ARRAY -> initialize array element taint & pts for following MOVE_RESULT_OBJECT
                    (op == Opcode.FILLED_NEW_ARRAY || op == Opcode.FILLED_NEW_ARRAY_RANGE) &&
                        ins is VariableRegisterInstruction -> {
                        val resReg = getMoveResultRegister(instructions, idx)
                        if (resReg != null && idx + 2 < n) {
                            val arrId = idx + 1
                            var idxTaint = IndexTaint()
                            val count = DexUtils.getArgCount(ins)
                            for (pos in 0 until count) {
                                val argReg = DexUtils.getArgReg(ins, pos) ?: continue
                                if (argReg in pre.taintedRegs) idxTaint = idxTaint.withSet(pos, true, strong = false)
                                val argPts = pre.pts[argReg]
                                if (!argPts.isNullOrEmpty()) setArrayElemPts(arrId to pos, argPts)
                            }
                            if (!idxTaint.isEmpty()) setArrayTaint(arrId, idxTaint)
                            moveResultPtsOverride = setOf(arrId)
                            moveResultTaintOverride = false
                        }
                    }

                    // Method calls
                    ins is ReferenceInstruction && ins.reference is MethodReference -> {
                        val ref = ins.reference as MethodReference
                        val dc = ref.definingClass
                        val mn = ref.name
                        val isSt = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                        var propagatedResult = callbackTaintedMoveResult

                        // Domain-configured receiver taint kill (e.g. Intent.setComponent/setClass/setPackage)
                        val killMethods = config.killReceiverOnMethods[dc]
                        if (killMethods != null && mn in killMethods && !isSt) {
                            val recv = DexUtils.getArgReg(ins, 0)
                            if (recv != null) {
                                removeTaint(recv)
                                val rIds = pre.pts[recv]
                                if (rIds != null && rIds.size == 1) {
                                    val targetOid = rIds.first()
                                    for (r in curTaint().toList()) {
                                        if (pre.pts[r] == setOf(targetOid)) removeTaint(r)
                                    }
                                }
                            }
                        }

                        // Standard null-check passthrough helpers (Objects.requireNonNull*, Preconditions.checkNotNull)
                        if (!propagatedResult &&
                            ((dc == "Ljava/util/Objects;" && (mn == "requireNonNull" || mn == "requireNonNullElseGet" || mn == "requireNonNullElse")) ||
                                ((dc == "Lcom/google/common/base/Preconditions;" || dc == "Lcom/google/android/gms/common/internal/Preconditions;") && mn == "checkNotNull"))
                        ) {
                            val a0 = DexUtils.getArgReg(ins, 0)
                            val a1 = if (mn == "requireNonNullElse") DexUtils.getArgReg(ins, 1) else null
                            if ((a0 != null && a0 in pre.taintedRegs) || (a1 != null && a1 in pre.taintedRegs)) {
                                propagatedResult = true
                            }
                            val p0 = a0?.let { pre.pts[it] }
                            val p1 = a1?.let { pre.pts[it] }
                            val mergedPts = when {
                                p0 != null && p1 != null -> p0 + p1
                                p0 != null -> p0
                                else -> p1
                            }
                            if (!mergedPts.isNullOrEmpty()) moveResultPtsOverride = mergedPts
                        }

                        // Reflective fresh allocations: Array.newInstance / Class.newInstance / Constructor.newInstance
                        if ((dc == "Ljava/lang/reflect/Array;" && mn == "newInstance") ||
                            (dc == "Ljava/lang/Class;" && mn == "newInstance") ||
                            (dc == "Ljava/lang/reflect/Constructor;" && mn == "newInstance")
                        ) {
                            val resReg = getMoveResultRegister(instructions, idx)
                            if (resReg != null) {
                                moveResultPtsOverride = setOf(idx + 1)
                                moveResultTaintOverride = false
                            }
                        }

                        // Object/Collection/Array.clone() -> clone heap taint & points-to onto fresh object ID
                        if (mn == "clone" && ref.parameterTypes.isEmpty() && !isSt) {
                            val recv = DexUtils.getArgReg(ins, 0)
                            if (recv != null) {
                                val cloneId = idx + 1
                                val rIds = pre.pts[recv].orEmpty()
                                for (oid in rIds) {
                                    if (pre.fieldTaint.isNotEmpty()) {
                                        for ((k, fKey) in pre.fieldTaint) {
                                            if (k == oid) addFieldTaint(cloneId to fKey)
                                        }
                                    }
                                    if (pre.fieldPts.isNotEmpty()) {
                                        for ((k, v) in pre.fieldPts) {
                                            if (k.first == oid) setFieldPts(cloneId to k.second, v)
                                        }
                                    }
                                    pre.arrayTaint[oid]?.let {
                                        setArrayTaint(cloneId, curArrayTaint(cloneId)?.join(it) ?: it)
                                    }
                                    if (pre.arrayElemPts.isNotEmpty()) {
                                        for ((k, v) in pre.arrayElemPts) {
                                            if (k.first == oid) setArrayElemPts(cloneId to k.second, v)
                                        }
                                    }
                                    pre.listTaint[oid]?.let {
                                        setListTaint(cloneId, curListTaint(cloneId)?.join(it) ?: it)
                                    }
                                    pre.mapTaint[oid]?.let {
                                        setMapTaint(cloneId, curMapTaint(cloneId)?.join(it) ?: it)
                                    }
                                }
                                if (rIds.isNotEmpty()) moveResultPtsOverride = setOf(cloneId)
                                if (recv in pre.taintedRegs) propagatedResult = true
                            }
                        }

                        // ByteArrayOutputStream / StringWriter / CharArrayWriter in-memory streams
                        if (config.propagateStringsAndBuilders && dc in MEMORY_WRITER_STREAM_CLASSES) {
                            val recv = DexUtils.getArgReg(ins, 0)
                            if (recv != null) {
                                when (mn) {
                                    "write", "append" -> {
                                        val arg1 = DexUtils.getArgReg(ins, 1)
                                        val argTainted = hasAnyRegIn(ins, pre.taintedRegs, 1) ||
                                            (pre.arrayTaint.isNotEmpty() && arg1 != null &&
                                                pre.pts[arg1].orEmpty().any { isArrayDeeplyTainted(pre, it, HashSet()) })
                                        if (argTainted) addObjectTaint(recv)
                                    }
                                    "toString", "toByteArray", "toCharArray" -> {
                                        if (recv in pre.taintedRegs) propagatedResult = true
                                    }
                                }
                            }
                        }

                        // Pattern.matcher(input) -> Matcher.group(...)
                        if (config.propagateStringsAndBuilders) {
                            if (dc == "Ljava/util/regex/Pattern;" && mn == "matcher" &&
                                DexUtils.getArgReg(ins, 1)?.let { it in pre.taintedRegs } == true
                            ) {
                                propagatedResult = true
                            } else if (dc == "Ljava/util/regex/Matcher;" &&
                                (mn == "group" || mn == "replaceAll" || mn == "replaceFirst") &&
                                DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true
                            ) {
                                propagatedResult = true
                            }
                        }

                        // java.util.Formatter(Appendable buf) + formatter.format(fmt, args...) -> taints buf!
                        if (config.propagateStringsAndBuilders && dc == "Ljava/util/Formatter;") {
                            val recv = DexUtils.getArgReg(ins, 0)
                            if (recv != null) {
                                val fmtIds = pre.pts[recv].orEmpty()
                                when (mn) {
                                    "<init>" -> if (ref.parameterTypes.isNotEmpty() &&
                                        ref.parameterTypes[0].toString() in APPENDABLE_CLASSES
                                    ) {
                                        val bufIds = DexUtils.getArgReg(ins, 1)?.let { pre.pts[it] }.orEmpty()
                                        if (bufIds.isNotEmpty()) {
                                            for (fid in fmtIds) setFieldPts(fid to FORMATTER_OUT_SLOT, bufIds)
                                        }
                                    }
                                    "format" -> {
                                        var argTainted = hasAnyRegIn(ins, pre.taintedRegs, 1)
                                        if (!argTainted && pre.arrayTaint.isNotEmpty()) {
                                            val count = DexUtils.getArgCount(ins)
                                            for (pos in 1 until count) {
                                                val r = DexUtils.getArgReg(ins, pos) ?: continue
                                                if (pre.pts[r].orEmpty().any { isArrayDeeplyTainted(pre, it, HashSet()) }) {
                                                    argTainted = true
                                                    break
                                                }
                                            }
                                        }
                                        if (argTainted) {
                                            addObjectTaint(recv)
                                            propagatedResult = true
                                            for (fid in fmtIds) {
                                                val outBufIds = pre.fieldPts[fid to FORMATTER_OUT_SLOT].orEmpty()
                                                for (bid in outBufIds) {
                                                    addFieldTaint(bid to BUFFER_TAINT_SLOT)
                                                    for ((r, rIds) in curPts()) {
                                                        if (bid in rIds) addTaint(r)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // ProcessBuilder.<init>(...) / ProcessBuilder.command(...)
                        if (dc == "Ljava/lang/ProcessBuilder;" && (mn == "<init>" || mn == "command")) {
                            val recv = DexUtils.getArgReg(ins, 0)
                            if (recv != null) {
                                var argTainted = hasAnyRegIn(ins, pre.taintedRegs, 1)
                                if (!argTainted && (pre.arrayTaint.isNotEmpty() || pre.listTaint.isNotEmpty())) {
                                    val count = DexUtils.getArgCount(ins)
                                    for (pos in 1 until count) {
                                        val r = DexUtils.getArgReg(ins, pos) ?: continue
                                        if (pre.pts[r].orEmpty().any {
                                                isArrayDeeplyTainted(pre, it, HashSet()) ||
                                                    pre.listTaint[it]?.isAnyTainted() == true
                                            }
                                        ) {
                                            argTainted = true
                                            break
                                        }
                                    }
                                }
                                if (argTainted) {
                                    addObjectTaint(recv)
                                    if (mn == "command") propagatedResult = true
                                }
                                if (mn == "command") pre.pts[recv]?.let { moveResultPtsOverride = it }
                            }
                        }

                        // Throwable.<init>(msg/cause) & Throwable.getMessage() / getLocalizedMessage() / getCause()
                        if (mn == "<init>" && pre.taintedRegs.isNotEmpty() &&
                            hasAnyRegIn(ins, pre.taintedRegs, 1) && engine.isThrowableClass(dc)
                        ) {
                            DexUtils.getArgReg(ins, 0)?.let { addObjectTaint(it) }
                        } else if (!propagatedResult &&
                            (mn == "getMessage" || mn == "getLocalizedMessage" || mn == "getCause") &&
                            ref.parameterTypes.isEmpty() && !isSt &&
                            DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true
                        ) {
                            propagatedResult = true
                        }

                        // java.net.URL.<init>(spec/protocol/host/file) -> taints URL receiver
                        if (dc == "Ljava/net/URL;" && mn == "<init>" && hasAnyRegIn(ins, pre.taintedRegs, 1)) {
                            DexUtils.getArgReg(ins, 0)?.let { addObjectTaint(it) }
                        }

                        // System.arraycopy(src, srcPos, dst, dstPos, length)
                        if (config.propagateArraysAndCollections && dc == "Ljava/lang/System;" && mn == "arraycopy" &&
                            ref.parameterTypes.size == 5
                        ) {
                            val srcReg = DexUtils.getArgReg(ins, 0)
                            val srcPosReg = DexUtils.getArgReg(ins, 1)
                            val dstReg = DexUtils.getArgReg(ins, 2)
                            val dstPosReg = DexUtils.getArgReg(ins, 3)
                            val lenReg = DexUtils.getArgReg(ins, 4)
                            if (srcReg != null && dstReg != null) {
                                val srcIds = pre.pts[srcReg].orEmpty()
                                val dstIds = pre.pts[dstReg].orEmpty()
                                val srcPos = srcPosReg?.let { intervalsHere?.get(it)?.constVal() }
                                val dstPos = dstPosReg?.let { intervalsHere?.get(it)?.constVal() }
                                val len = lenReg?.let { intervalsHere?.get(it)?.constVal() }
                                val srcWholeTainted = srcReg in pre.taintedRegs
                                val srcAnyElemTainted = srcWholeTainted ||
                                    (pre.arrayTaint.isNotEmpty() && srcIds.any { pre.arrayTaint[it]?.isAnyTainted() == true })

                                if (dstIds.isNotEmpty()) {
                                    if (srcPos != null && dstPos != null && len != null && len in 0..64 && !srcWholeTainted) {
                                        for (did in dstIds) {
                                            var cur = curArrayTaint(did) ?: IndexTaint()
                                            for (k in 0 until len) {
                                                val sIdx = srcPos + k
                                                val dIdx = dstPos + k
                                                val t = pre.arrayTaint.isNotEmpty() && srcIds.any { sid ->
                                                    pre.arrayTaint[sid]?.matchesInterval(IntInterval.exact(sIdx)) == true
                                                }
                                                cur = cur.withSet(dIdx, t, strong = dstIds.size == 1)
                                                if (pre.arrayElemPts.isNotEmpty()) {
                                                    val copiedPts = srcIds.flatMap { sid ->
                                                        pre.arrayElemPts[sid to sIdx].orEmpty()
                                                    }.toSet()
                                                    if (copiedPts.isNotEmpty()) setArrayElemPts(did to dIdx, copiedPts)
                                                }
                                            }
                                            if (cur.isEmpty()) removeArrayTaint(did) else setArrayTaint(did, cur)
                                        }
                                    } else if (srcAnyElemTainted) {
                                        for (did in dstIds) {
                                            setArrayTaint(did, (curArrayTaint(did) ?: IndexTaint()).withWildcard())
                                        }
                                    }
                                } else if (srcAnyElemTainted) {
                                    addObjectTaint(dstReg)
                                }
                            }
                        }

                        // Arrays.toString(arr) / Arrays.deepToString(arr)
                        if (!propagatedResult && config.propagateArraysAndCollections &&
                            dc == "Ljava/util/Arrays;" && (mn == "toString" || mn == "deepToString") &&
                            ref.parameterTypes.size == 1
                        ) {
                            val arrReg = DexUtils.getArgReg(ins, 0)
                            if (arrReg != null) {
                                val arrIds = pre.pts[arrReg].orEmpty()
                                if (arrReg in pre.taintedRegs ||
                                    (pre.arrayTaint.isNotEmpty() && arrIds.any { isArrayDeeplyTainted(pre, it, HashSet()) })
                                ) {
                                    propagatedResult = true
                                }
                            }
                        }

                        // StringBuilder / StringBuffer
                        if (config.propagateStringsAndBuilders &&
                            (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;")
                        ) {
                            when (mn) {
                                "<init>", "append", "insert" -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    if (recv != null && hasAnyRegIn(ins, pre.taintedRegs, 0)) {
                                        addObjectTaint(recv)
                                        if (mn != "<init>") {
                                            propagatedResult = true
                                            pre.pts[recv]?.let { moveResultPtsOverride = it }
                                        }
                                    } else if (mn != "<init>" && recv != null) {
                                        pre.pts[recv]?.let { moveResultPtsOverride = it }
                                    }
                                }
                                "toString", "reverse", "substring", "subSequence" -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    if (recv != null &&
                                        (recv in pre.taintedRegs ||
                                            (pre.fieldTaint.isNotEmpty() &&
                                                pre.pts[recv].orEmpty().any { (it to BUFFER_TAINT_SLOT) in pre.fieldTaint }))
                                    ) {
                                        propagatedResult = true
                                    }
                                    if (mn == "reverse" && recv != null) pre.pts[recv]?.let { moveResultPtsOverride = it }
                                }
                            }
                        }

                        // String / CharSequence / Editable / View.getText
                        if (!propagatedResult && config.propagateStringsAndBuilders) {
                            when {
                                dc == "Ljava/lang/String;" && mn == "<init>" -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    val arg1 = DexUtils.getArgReg(ins, 1)
                                    val arg1Tainted = hasAnyRegIn(ins, pre.taintedRegs, 1) ||
                                        (pre.arrayTaint.isNotEmpty() && arg1 != null &&
                                            pre.pts[arg1].orEmpty().any { isArrayDeeplyTainted(pre, it, HashSet()) })
                                    if (recv != null && arg1Tainted) addObjectTaint(recv)
                                }
                                dc == "Ljava/lang/String;" && mn == "getChars" && ref.parameterTypes.size == 4 -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    val dst = DexUtils.getArgReg(ins, 3)
                                    if (recv != null && dst != null && recv in pre.taintedRegs) {
                                        addObjectTaint(dst)
                                        for (did in pre.pts[dst].orEmpty()) {
                                            setArrayTaint(did, (curArrayTaint(did) ?: IndexTaint()).withWildcard())
                                        }
                                    }
                                }
                                dc == "Ljava/lang/String;" && (mn == "valueOf" || mn == "copyValueOf") && isSt -> {
                                    val arg0 = DexUtils.getArgReg(ins, 0)
                                    if (hasAnyRegIn(ins, pre.taintedRegs, 0) ||
                                        (pre.arrayTaint.isNotEmpty() && arg0 != null &&
                                            pre.pts[arg0].orEmpty().any { isArrayDeeplyTainted(pre, it, HashSet()) })
                                    ) {
                                        propagatedResult = true
                                    }
                                }
                                dc == "Ljava/lang/String;" && mn in InterproceduralTaintEngine.STRING_PROPAGATING_METHODS -> {
                                    if (hasAnyRegIn(ins, pre.taintedRegs, 0)) propagatedResult = true
                                }
                                config.propagateNumericToString &&
                                    (dc == "Ljava/lang/String;" || dc == "Ljava/lang/CharSequence;") &&
                                    (mn == "charAt" || mn == "codePointAt") && !isSt -> {
                                    if (hasAnyRegIn(ins, pre.taintedRegs, 0)) propagatedResult = true
                                }
                                ((dc == "Landroid/net/Uri;" || dc == "Ljava/net/URLDecoder;") && mn == "decode") ||
                                    ((dc == "Landroid/net/Uri;" || dc == "Ljava/net/URLEncoder;") && mn == "encode") ||
                                    (dc == "Ljavax/crypto/Cipher;" && (mn == "doFinal" || mn == "update") && !isSt) -> {
                                    val start = if (dc == "Ljavax/crypto/Cipher;") 1 else 0
                                    if (hasAnyRegIn(ins, pre.taintedRegs, start)) propagatedResult = true
                                }
                                dc == "Lkotlin/text/StringsKt;" && ref.returnType == "Ljava/lang/String;" -> {
                                    if (hasAnyRegIn(ins, pre.taintedRegs, 0)) propagatedResult = true
                                }
                                (dc == "Ljava/lang/CharSequence;" || dc == "Landroid/text/Editable;" ||
                                    dc == "Landroid/text/SpannableStringBuilder;") &&
                                    (mn == "toString" || mn == "subSequence") -> {
                                    if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                }
                                config.propagateViewGetText && mn == "getText" && ref.parameterTypes.isEmpty() && !isSt &&
                                    (dc == "Landroid/widget/EditText;" || dc == "Landroid/widget/TextView;" ||
                                        dc == "Lcom/google/android/material/textfield/TextInputEditText;" ||
                                        dc == "Landroidx/appcompat/widget/AppCompatEditText;" ||
                                        engine.isSubclassOf(dc, "Landroid/widget/EditText;")) -> {
                                    if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                }
                                mn == "toString" && ref.parameterTypes.isEmpty() && !isSt -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    if (recv != null) {
                                        if (recv in pre.taintedRegs ||
                                            ((pre.listTaint.isNotEmpty() || pre.mapTaint.isNotEmpty() || pre.fieldTaint.isNotEmpty()) &&
                                                pre.pts[recv].orEmpty().any {
                                                    pre.listTaint[it]?.isAnyTainted() == true ||
                                                        pre.mapTaint[it]?.isAnyTainted() == true ||
                                                        (it to BUFFER_TAINT_SLOT) in pre.fieldTaint
                                                })
                                        ) {
                                            propagatedResult = true
                                        }
                                    }
                                }
                            }
                        }

                        // Numeric / boxing / unboxing conversions
                        if (!propagatedResult && config.propagateNumericToString && pre.taintedRegs.isNotEmpty()) {
                            if ((dc in InterproceduralTaintEngine.BOXED_NUMBER_CLASSES &&
                                    (mn == "toString" || mn == "valueOf" || mn.endsWith("Value") || mn.startsWith("parse") ||
                                        mn == "toHexString" || mn == "toOctalString" || mn == "toBinaryString" ||
                                        mn == "toUnsignedString")) ||
                                (dc == "Ljava/lang/String;" && mn == "valueOf") ||
                                (dc == "Ljava/lang/Math;" && (mn == "min" || mn == "max" || mn == "abs"))
                            ) {
                                if (hasAnyRegIn(ins, pre.taintedRegs, 0)) propagatedResult = true
                            }
                        }

                        // Data-preserving encodings and numeric byte containers (Base64, BigInteger, ByteBuffer)
                        if (!propagatedResult && config.propagateArraysAndCollections && pre.taintedRegs.isNotEmpty()) {
                            when {
                                (dc == "Landroid/util/Base64;" && (mn == "encode" || mn == "encodeToString" || mn == "decode")) ||
                                    (dc == "Ljava/util/Base64\$Encoder;" && (mn == "encode" || mn == "encodeToString")) ||
                                    (dc == "Ljava/util/Base64\$Decoder;" && mn == "decode") -> {
                                    val start = if (isSt) 0 else 1
                                    val firstArg = DexUtils.getArgReg(ins, start)
                                    if (hasAnyRegIn(ins, pre.taintedRegs, start) ||
                                        (pre.arrayTaint.isNotEmpty() && firstArg != null &&
                                            pre.pts[firstArg].orEmpty().any { isArrayDeeplyTainted(pre, it, HashSet()) })
                                    ) {
                                        propagatedResult = true
                                    }
                                }
                                dc == "Ljava/math/BigInteger;" -> {
                                    if (mn == "<init>") {
                                        val recv = DexUtils.getArgReg(ins, 0)
                                        val arg1 = DexUtils.getArgReg(ins, 1)
                                        val arg2 = DexUtils.getArgReg(ins, 2)
                                        val hasTaintedArg = hasAnyRegIn(ins, pre.taintedRegs, 1) ||
                                            (pre.arrayTaint.isNotEmpty() &&
                                                ((arg1 != null && pre.pts[arg1].orEmpty().any { isArrayDeeplyTainted(pre, it, HashSet()) }) ||
                                                    (arg2 != null && pre.pts[arg2].orEmpty().any { isArrayDeeplyTainted(pre, it, HashSet()) })))
                                        if (recv != null && hasTaintedArg) addObjectTaint(recv)
                                    } else if (mn == "toString" || mn == "toByteArray") {
                                        if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) {
                                            propagatedResult = true
                                        }
                                    }
                                }
                                dc == "Ljava/nio/ByteBuffer;" -> {
                                    when {
                                        mn == "wrap" && isSt -> {
                                            val arg0 = DexUtils.getArgReg(ins, 0)
                                            if (hasAnyRegIn(ins, pre.taintedRegs, 0) ||
                                                (pre.arrayTaint.isNotEmpty() && arg0 != null &&
                                                    pre.pts[arg0].orEmpty().any { isArrayDeeplyTainted(pre, it, HashSet()) })
                                            ) {
                                                propagatedResult = true
                                            }
                                        }
                                        mn.startsWith("put") && !isSt -> {
                                            val recv = DexUtils.getArgReg(ins, 0)
                                            if (recv != null && hasAnyRegIn(ins, pre.taintedRegs, 1)) {
                                                addObjectTaint(recv)
                                                if (ref.returnType == "Ljava/nio/ByteBuffer;") propagatedResult = true
                                            }
                                        }
                                        (mn == "array" || mn.startsWith("get")) && !isSt -> {
                                            if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) {
                                                propagatedResult = true
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Index-sensitive Lists & Collections
                        if (config.propagateArraysAndCollections && dc in InterproceduralTaintEngine.COLLECTION_CONTAINER_CLASSES) {
                            val recv = DexUtils.getArgReg(ins, 0)
                            val recvIds = recv?.let { pre.pts[it] }.orEmpty()
                            when {
                                mn in InterproceduralTaintEngine.COLLECTION_MUTATE_METHODS && recv != null -> {
                                    val isTwoArgIndexed = (mn == "add" || mn == "set") &&
                                        ref.parameterTypes.size == 2 && ref.parameterTypes[0].toString() == "I"
                                    val valWord = if (isTwoArgIndexed) 2 else 1
                                    val valReg = DexUtils.getArgReg(ins, valWord)
                                    val valTainted = valReg != null && isRegOrContainerTainted(pre, valReg)
                                    if (recvIds.size == 1) {
                                        val lid = recvIds.first()
                                        val cur = curListTaint(lid) ?: ListTaint()
                                        val nextList = when {
                                            mn == "addAll" -> {
                                                val otherIds = valReg?.let { pre.pts[it] }.orEmpty()
                                                val otherT = valTainted || otherIds.any { isContainerDeeplyTainted(pre, it, HashSet()) }
                                                cur.copy(nextIdx = -1, wildcard = cur.wildcard || otherT)
                                            }
                                            isTwoArgIndexed -> {
                                                val cIdx = DexUtils.getArgReg(ins, 1)?.let { intervalsHere?.get(it)?.constVal() }
                                                if (mn == "set" && cIdx != null) {
                                                    val nextSet = if (valTainted) cur.indices + cIdx else cur.indices - cIdx
                                                    cur.copy(indices = nextSet)
                                                } else {
                                                    cur.copy(nextIdx = -1, wildcard = cur.wildcard || valTainted)
                                                }
                                            }
                                            mn == "add" || mn == "addLast" || mn == "offer" || mn == "offerLast" -> {
                                                if (cur.nextIdx >= 0) {
                                                    val nextSet = if (valTainted) cur.indices + cur.nextIdx else cur.indices
                                                    cur.copy(nextIdx = cur.nextIdx + 1, indices = nextSet)
                                                } else {
                                                    cur.copy(wildcard = cur.wildcard || valTainted)
                                                }
                                            }
                                            else -> cur.copy(nextIdx = -1, wildcard = cur.wildcard || valTainted)
                                        }
                                        setListTaint(lid, nextList)
                                    } else if (recvIds.size > 1 && valTainted) {
                                        for (lid in recvIds) {
                                            val cur = curListTaint(lid) ?: ListTaint()
                                            setListTaint(lid, cur.copy(nextIdx = -1, wildcard = true))
                                        }
                                    } else if (valTainted) {
                                        addTaint(recv)
                                    }
                                    if (valTainted && recvIds.isNotEmpty()) {
                                        recordContainerFieldMutation(idx, recvIds, curObjTag())
                                    }
                                }
                                mn in InterproceduralTaintEngine.COLLECTION_READ_METHODS && recv != null -> {
                                    if (recv in pre.taintedRegs) {
                                        propagatedResult = true
                                    } else if (pre.listTaint.isNotEmpty() && recvIds.isNotEmpty()) {
                                        val cIdx = if ((mn == "get" || mn == "remove") && ref.parameterTypes.size == 1 &&
                                            ref.parameterTypes[0].toString() == "I"
                                        ) {
                                            DexUtils.getArgReg(ins, 1)?.let { intervalsHere?.get(it)?.constVal() }
                                        } else if (mn == "getFirst" || mn == "peek" || mn == "peekFirst") {
                                            0
                                        } else null

                                        val hit = recvIds.any { lid ->
                                            val lt = pre.listTaint[lid]
                                            if (lt == null) false
                                            else if (mn == "get" || mn == "getFirst" || mn == "peek" || mn == "peekFirst") {
                                                lt.matchesIndex(cIdx)
                                            } else {
                                                lt.isAnyTainted()
                                            }
                                        }
                                        if (hit) propagatedResult = true
                                    }
                                }
                            }
                        }

                        // Key-sensitive Maps, Bundles, ContentValues
                        if (config.propagateArraysAndCollections && dc in InterproceduralTaintEngine.MAP_BUNDLE_CONTAINER_CLASSES) {
                            val recv = DexUtils.getArgReg(ins, 0)
                            val recvIds = recv?.let { pre.pts[it] }.orEmpty()
                            when {
                                mn in InterproceduralTaintEngine.MAP_MUTATE_METHODS && recv != null -> {
                                    if (mn == "putAll") {
                                        val otherReg = DexUtils.getArgReg(ins, 1)
                                        val otherIds = otherReg?.let { pre.pts[it] }.orEmpty()
                                        val otherWhole = otherReg != null && otherReg in pre.taintedRegs
                                        if (otherWhole || (pre.mapTaint.isNotEmpty() && otherIds.any { pre.mapTaint[it]?.isAnyTainted() == true })) {
                                            if (recvIds.isNotEmpty()) {
                                                for (mid in recvIds) {
                                                    var cur = curMapTaint(mid) ?: KeyTaint()
                                                    if (otherWhole) cur = cur.copy(wildcard = true)
                                                    for (oid in otherIds) {
                                                        pre.mapTaint[oid]?.let { cur = cur.join(it) }
                                                    }
                                                    if (!cur.isEmpty()) setMapTaint(mid, cur)
                                                }
                                                recordContainerFieldMutation(idx, recvIds, curObjTag())
                                            } else {
                                                addTaint(recv)
                                            }
                                        }
                                    } else {
                                        val valTainted = hasAnyRegOrContainerTainted(pre, ins, 2)
                                        if (valTainted || (recvIds.size == 1 && recvIds.first() in pre.mapTaint)) {
                                            val keyStr = DexUtils.getArgReg(ins, 1)?.let { resolveStringKey(idx, it) }
                                            if (recvIds.size == 1) {
                                                val mid = recvIds.first()
                                                val cur = curMapTaint(mid) ?: KeyTaint()
                                                val next = cur.withPut(keyStr, valTainted, strong = true)
                                                if (next.isEmpty()) removeMapTaint(mid) else setMapTaint(mid, next)
                                            } else if (recvIds.size > 1 && valTainted) {
                                                for (mid in recvIds) {
                                                    val cur = curMapTaint(mid) ?: KeyTaint()
                                                    setMapTaint(mid, cur.withPut(keyStr, true, strong = false))
                                                }
                                            } else if (valTainted) {
                                                addTaint(recv)
                                            }
                                        }
                                        if (valTainted && recvIds.isNotEmpty()) {
                                            recordContainerFieldMutation(idx, recvIds, curObjTag())
                                        }
                                    }
                                }
                                mn in InterproceduralTaintEngine.MAP_READ_METHODS && recv != null -> {
                                    if (recv in pre.taintedRegs) {
                                        propagatedResult = true
                                    } else if (pre.mapTaint.isNotEmpty() && recvIds.isNotEmpty()) {
                                        val isKeyedLookup = mn != "values" && mn != "entrySet" && mn != "toString" && ref.parameterTypes.isNotEmpty()
                                        val keyStr = if (isKeyedLookup) {
                                            DexUtils.getArgReg(ins, 1)?.let { resolveStringKey(idx, it) }
                                        } else null
                                        val hit = recvIds.any { mid ->
                                            val mt = pre.mapTaint[mid]
                                            if (mt == null) false
                                            else if (isKeyedLookup) mt.matchesKey(keyStr)
                                            else mt.isAnyTainted()
                                        }
                                        if (hit) propagatedResult = true
                                    }
                                }
                            }
                        }

                        // Iterator / Map.Entry / NameValuePair / HTTP & Uri builders / Intent / Message / Parcel / InputStream / Reader
                        if (!propagatedResult && config.propagateArraysAndCollections) {
                            when {
                                dc == "Ljava/util/Iterator;" && mn == "next" -> {
                                    if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                }
                                dc == "Ljava/util/Map\$Entry;" && (mn == "getKey" || mn == "getValue") -> {
                                    if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                }
                                (dc == "Landroid/database/Cursor;" || dc == "Landroid/database/AbstractCursor;" ||
                                    dc == "Landroid/database/CursorWrapper;") &&
                                    (mn == "getString" || mn == "getBlob" || mn == "getInt" || mn == "getLong" ||
                                        mn == "getShort" || mn == "getFloat" || mn == "getDouble") && !isSt -> {
                                    if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                }
                                (dc == "Lorg/apache/http/NameValuePair;" || dc == "Lorg/apache/http/message/BasicNameValuePair;") &&
                                    (mn == "getName" || mn == "getValue") && !isSt -> {
                                    if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                }
                                dc == "Lorg/apache/http/client/utils/URLEncodedUtils;" && mn == "format" && isSt -> {
                                    if (hasAnyRegOrContainerTainted(pre, ins, 0)) propagatedResult = true
                                }
                                dc == "Lorg/apache/http/entity/mime/MultipartEntity;" && mn == "addPart" && !isSt -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    if (recv != null && hasAnyRegOrContainerTainted(pre, ins, 1)) addObjectTaint(recv)
                                }
                                dc == "Landroid/net/Uri\$Builder;" && !isSt -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    if (mn == "build") {
                                        if (recv != null && recv in pre.taintedRegs) propagatedResult = true
                                    } else if (recv != null) {
                                        if (recv in pre.taintedRegs || hasAnyRegIn(ins, pre.taintedRegs, 1)) {
                                            addObjectTaint(recv)
                                            if (ref.returnType == "Landroid/net/Uri\$Builder;") {
                                                propagatedResult = true
                                                pre.pts[recv]?.let { moveResultPtsOverride = it }
                                            }
                                        } else if (ref.returnType == "Landroid/net/Uri\$Builder;") {
                                            pre.pts[recv]?.let { moveResultPtsOverride = it }
                                        }
                                    }
                                }
                                (dc == "Ljava/net/URL;" && (mn == "openConnection" || mn == "openStream")) ||
                                    (dc in InterproceduralTaintEngine.URL_CONNECTION_CLASSES &&
                                        (mn == "getInputStream" || mn == "getOutputStream")) -> {
                                    if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                }
                                dc == "Landroid/content/Intent;" && mn == "<init>" &&
                                    ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "Landroid/content/Intent;" -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    val src = DexUtils.getArgReg(ins, 1)
                                    if (recv != null && src != null && src in pre.taintedRegs) addObjectTaint(recv)
                                }
                                dc == "Landroid/content/Intent;" && (mn == "cloneFilter" || mn == "createChooser") -> {
                                    if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                }
                                dc == "Landroid/content/Intent;" &&
                                    (mn == "setAction" || mn == "setData" || mn == "setType" || mn == "setDataAndType" || mn == "putExtra" || mn == "putExtras") -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    val startArg = if (mn == "putExtra") 2 else 1
                                    if (recv != null && hasAnyRegIn(ins, pre.taintedRegs, startArg)) {
                                        addObjectTaint(recv)
                                        if (ref.returnType == "Landroid/content/Intent;") {
                                            propagatedResult = true
                                            pre.pts[recv]?.let { moveResultPtsOverride = it }
                                        }
                                    }
                                }
                                dc == "Landroid/content/Intent;" &&
                                    (mn == "getAction" || mn == "getData" || mn == "getDataString" || mn == "getType" ||
                                        mn == "getExtras" || (mn.startsWith("get") && mn.endsWith("Extra"))) -> {
                                    if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                }
                                dc == "Landroid/os/Message;" && mn == "obtain" -> {
                                    if (hasAnyRegIn(ins, pre.taintedRegs, 0)) propagatedResult = true
                                }
                                mn == "obtainMessage" && hasAnyRegIn(ins, pre.taintedRegs, 1) &&
                                    (dc == "Landroid/os/Handler;" || engine.isSubclassOf(dc, "Landroid/os/Handler;")) -> {
                                    propagatedResult = true
                                }
                                dc == "Landroid/os/Message;" && mn == "setData" -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    val arg1 = DexUtils.getArgReg(ins, 1)
                                    val arg1Tainted = hasAnyRegIn(ins, pre.taintedRegs, 1) ||
                                        (pre.mapTaint.isNotEmpty() && arg1 != null &&
                                            pre.pts[arg1].orEmpty().any { pre.mapTaint[it]?.isAnyTainted() == true })
                                    if (recv != null && arg1Tainted) addObjectTaint(recv)
                                }
                                dc == "Landroid/os/Message;" && mn == "getData" -> {
                                    if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                }
                                dc == "Landroid/os/Parcel;" && mn.startsWith("write") -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    if (recv != null && hasAnyRegIn(ins, pre.taintedRegs, 1)) addObjectTaint(recv)
                                }
                                dc == "Landroid/os/Parcel;" && (mn.startsWith("read") || mn == "marshall" || mn == "unmarshall") -> {
                                    if (mn == "unmarshall") {
                                        val recv = DexUtils.getArgReg(ins, 0)
                                        if (recv != null && hasAnyRegIn(ins, pre.taintedRegs, 1)) addObjectTaint(recv)
                                    } else if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) {
                                        propagatedResult = true
                                    }
                                }
                                (dc == "Ljava/io/FileInputStream;" || dc == "Ljava/io/InputStream;" ||
                                    dc == "Ljava/io/BufferedInputStream;" || dc == "Ljava/io/DataInputStream;" ||
                                    dc == "Ljava/io/Reader;" || dc == "Ljava/io/BufferedReader;" || dc == "Ljava/io/InputStreamReader;") -> {
                                    when (mn) {
                                        "<init>" -> {
                                            val recv = DexUtils.getArgReg(ins, 0)
                                            if (recv != null && hasAnyRegIn(ins, pre.taintedRegs, 1)) addObjectTaint(recv)
                                        }
                                        "read" -> {
                                            if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) {
                                                if (ref.parameterTypes.isNotEmpty() &&
                                                    (ref.parameterTypes[0].toString() == "[B" || ref.parameterTypes[0].toString() == "[C")
                                                ) {
                                                    DexUtils.getArgReg(ins, 1)?.let { bufReg ->
                                                        addObjectTaint(bufReg)
                                                        for (bid in pre.pts[bufReg].orEmpty()) {
                                                            setArrayTaint(bid, (curArrayTaint(bid) ?: IndexTaint()).withWildcard())
                                                        }
                                                    }
                                                }
                                                propagatedResult = true
                                            }
                                        }
                                        "readLine", "readUTF" -> {
                                            if (DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true) propagatedResult = true
                                        }
                                    }
                                }
                            }
                        }

                        // File / Path / Uri wrappers + optional canonical-path prefix sanitization
                        if (config.propagateFilesAndUris) {
                            when {
                                config.killOnCanonicalPathCheck &&
                                    ((dc == "Ljava/io/File;" && (mn == "getCanonicalPath" || mn == "getCanonicalFile")) ||
                                        (dc == "Ljava/nio/file/Path;" && (mn == "normalize" || mn == "toRealPath"))) -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    if (recv != null && recv in pre.taintedRegs) {
                                        val resId = idx + 1
                                        val origins = pre.pts[recv]?.takeIf { it.isNotEmpty() } ?: setOf(CANON_REG_BASE - recv)
                                        setFieldPts(resId to CANON_ORIGIN_SLOT, origins)
                                        moveResultPtsOverride = setOf(resId)
                                        propagatedResult = true
                                    }
                                }
                                config.killOnCanonicalPathCheck &&
                                    ((dc == "Ljava/io/File;" && (mn == "getPath" || mn == "getAbsolutePath" || mn == "toString")) ||
                                        (dc == "Ljava/nio/file/Path;" && mn == "toString")) -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    val origins = recv?.let { r ->
                                        pre.pts[r].orEmpty().flatMap { oid -> pre.fieldPts[oid to CANON_ORIGIN_SLOT].orEmpty() }.toSet()
                                    }.orEmpty()
                                    if (origins.isNotEmpty()) {
                                        val resId = idx + 1
                                        setFieldPts(resId to CANON_ORIGIN_SLOT, origins)
                                        moveResultPtsOverride = setOf(resId)
                                        propagatedResult = true
                                    } else if (recv != null && recv in pre.taintedRegs) {
                                        propagatedResult = true
                                    }
                                }
                                config.killOnCanonicalPathCheck &&
                                    ((dc == "Ljava/lang/String;" && (mn == "startsWith" || mn == "regionMatches")) ||
                                        (dc == "Ljava/nio/file/Path;" && mn == "startsWith") ||
                                        (dc == "Lkotlin/text/StringsKt;" && (mn == "startsWith" || mn == "startsWith\$default")) ||
                                        (!DexUtils.isFrameworkClass(dc) && ref.returnType == "Z" &&
                                            pre.fieldPts.isNotEmpty() &&
                                            engine.summarizeStringPrefixCheckParams(ref, depth + 1).isNotEmpty())) -> {
                                    val checkedWords = if (DexUtils.isFrameworkClass(dc)) {
                                        listOf(0)
                                    } else {
                                        engine.summarizeStringPrefixCheckParams(ref, depth + 1).toList()
                                    }
                                    for (cw in checkedWords) {
                                        val cReg = DexUtils.getArgReg(ins, cw) ?: continue
                                        val originIds = pre.pts[cReg].orEmpty()
                                            .flatMap { oid -> pre.fieldPts[oid to CANON_ORIGIN_SLOT].orEmpty() }
                                            .toSet()
                                        if (originIds.isNotEmpty()) {
                                            removeTaint(cReg)
                                            for (r in curTaint().toList()) {
                                                if ((CANON_REG_BASE - r) in originIds ||
                                                    pre.pts[r]?.any { it in originIds } == true
                                                ) {
                                                    removeTaint(r)
                                                }
                                            }
                                        }
                                    }
                                }
                                !propagatedResult && pre.taintedRegs.isNotEmpty() && dc == "Ljava/io/File;" && mn == "<init>" -> {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    if (recv != null && hasAnyRegIn(ins, pre.taintedRegs, 1)) addObjectTaint(recv)
                                }
                                !propagatedResult && pre.taintedRegs.isNotEmpty() &&
                                    ((dc == "Ljava/nio/file/Paths;" && mn == "get") ||
                                        (dc == "Ljava/nio/file/Path;" && mn == "resolve") ||
                                        (dc == "Lkotlin/io/FilesKt;" && mn == "resolve") ||
                                        (dc == "Ljava/io/File;" && mn == "getAbsoluteFile")) -> {
                                    if (hasAnyRegIn(ins, pre.taintedRegs, 0)) {
                                        propagatedResult = true
                                        if (config.killOnCanonicalPathCheck) {
                                            moveResultPtsOverride = setOf(idx + 1)
                                        }
                                    }
                                }
                                !propagatedResult && pre.taintedRegs.isNotEmpty() &&
                                    ((dc == "Ljava/io/File;" && mn in FILE_PROP_METHODS) ||
                                        (dc == "Landroid/net/Uri;" && mn in URI_PROP_METHODS)) -> {
                                    if (hasAnyRegIn(ins, pre.taintedRegs, 0)) propagatedResult = true
                                }
                            }
                        }

                        // JSON serialization bridges
                        if (!propagatedResult && config.propagateJsonSerialization) {
                            if ((dc == "Lcom/google/gson/Gson;" && (mn == "toJson" || mn == "fromJson")) ||
                                (dc == "Lcom/fasterxml/jackson/databind/ObjectMapper;" &&
                                    (mn == "writeValueAsString" || mn == "readValue")) ||
                                (dc == "Lorg/json/JSONObject;" && (mn == "put" || mn == "toString" || mn == "getString" || mn == "optString"))
                            ) {
                                if (dc == "Lorg/json/JSONObject;" && mn == "put") {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    if (recv != null && hasAnyRegIn(ins, pre.taintedRegs, 2)) addObjectTaint(recv)
                                } else {
                                    val start = if (isSt) 0 else 1
                                    var jsonArgTainted = hasAnyRegIn(ins, pre.taintedRegs, start) ||
                                        (dc == "Lorg/json/JSONObject;" && DexUtils.getArgReg(ins, 0)?.let { it in pre.taintedRegs } == true)
                                    if (!jsonArgTainted && (pre.fieldTaint.isNotEmpty() || pre.mapTaint.isNotEmpty() || pre.listTaint.isNotEmpty())) {
                                        // Gson.toJson(dataObj) where a field of dataObj is tainted!
                                        val count = DexUtils.getArgCount(ins)
                                        for (pos in start until count) {
                                            val r = DexUtils.getArgReg(ins, pos) ?: continue
                                            val oids = pre.pts[r].orEmpty()
                                            if (oids.any { oid ->
                                                    val flds = HashSet<String>()
                                                    collectTaintedFieldsOfObject(pre, oid, HashSet(), flds, idx)
                                                    flds.isNotEmpty() || pre.mapTaint[oid]?.isAnyTainted() == true ||
                                                        pre.listTaint[oid]?.isAnyTainted() == true
                                                }
                                            ) {
                                                jsonArgTainted = true
                                                break
                                            }
                                        }
                                    }
                                    if (jsonArgTainted) propagatedResult = true
                                }
                            }
                        }

                        // App constructors, field setters, field getters, and multi-hop param-to-return helpers
                        if (!DexUtils.isFrameworkClass(dc)) {
                            val recvReg = if (!isSt) DexUtils.getArgReg(ins, 0) else null
                            val recvIds = recvReg?.let { pre.pts[it] }.orEmpty()

                            // 0. Track immutable constructor-initialized discriminant tag (e.g. R8 horizontal class merging)
                            if (mn == "<init>" && recvIds.isNotEmpty()) {
                                val discInit = engine.summarizeDiscriminantInit(ref)
                                if (discInit != null) {
                                    val rawTag = discInit.constTag ?: discInit.paramWord?.let { pw ->
                                        DexUtils.getArgReg(ins, pw)?.let { intervalsHere?.get(it)?.constVal() }
                                    }
                                    if (rawTag != null) {
                                        val norm = engine.normalizeDiscriminantTag(discInit.fieldInfo, rawTag)
                                        for (oid in recvIds) setObjTag(oid, norm)
                                    }
                                }
                            }

                            val hasTaintedCallArg = hasAnyRegOrContainerTainted(pre, ins, if (isSt) 0 else 1)
                            val hasRecvFieldToClear = !isSt && recvIds.size == 1 && pre.fieldTaint.isNotEmpty() &&
                                pre.fieldTaint.any { it.first == recvIds.first() }
                            val needFieldWriteSummary = hasTaintedCallArg || hasRecvFieldToClear ||
                                (pre.fieldTaint.isNotEmpty() && mn != "<init>")

                            // 1. Field writes inside constructor or setter helper (e.g. d1.setSecret(sim), new LoginData(u, pw))
                            val fieldWriteMap = if (needFieldWriteSummary) {
                                engine.summarizeFieldWrites(ref, depth + 1)
                            } else emptyMap()
                            if (fieldWriteMap.isNotEmpty()) {
                                // Invert field -> param words that write it, so we know whether strong-clear is safe
                                val writersByField = HashMap<String, MutableList<Int>>()
                                for ((pw, flds) in fieldWriteMap) {
                                    for (f in flds) writersByField.getOrPut(f) { mutableListOf() }.add(pw)
                                }
                                for ((fKey, pWords) in writersByField) {
                                    val anyWriterTainted = hasTaintedCallArg && pWords.any { pw ->
                                        DexUtils.getArgReg(ins, pw)?.let { isRegOrContainerTainted(pre, it) } == true
                                    }
                                    val isStaticFieldWrite = engine.isStaticFieldKey(fKey)
                                    if (isStaticFieldWrite) {
                                        if (anyWriterTainted) {
                                            addStaticTaint(fKey)
                                            fieldWrites.add(FieldWriteRecord(idx, fKey, isStatic = true))
                                        }
                                    } else {
                                        val fCls = fKey.substringBefore("->")
                                        val isReceiverField = !isSt && '#' !in fKey &&
                                            (fCls == dc || engine.isSubclassOf(dc, fCls) || engine.isSubclassOf(fCls, dc))
                                        if (!isReceiverField) {
                                            // Already escaped onto a distinct object inside callee (e.g. coroutine/runnable launched by helper)
                                            if (anyWriterTainted) {
                                                fieldWrites.add(FieldWriteRecord(idx, fKey, isStatic = false))
                                            }
                                        } else {
                                            if (recvIds.size == 1) {
                                                val oid = recvIds.first()
                                                if (anyWriterTainted) {
                                                    addFieldTaint(oid to fKey)
                                                } else {
                                                    removeFieldTaint(oid to fKey)
                                                }
                                            } else if (anyWriterTainted) {
                                                for (oid in recvIds) addFieldTaint(oid to fKey)
                                            }
                                            if (anyWriterTainted) {
                                                val nonLocalRecvIds = recvIds.filter { it !in localAllocIds }
                                                if (recvIds.isEmpty()) {
                                                    fieldWrites.add(FieldWriteRecord(idx, fKey, isStatic = false))
                                                } else if (nonLocalRecvIds.isNotEmpty()) {
                                                    val tags = curObjTag()
                                                    for (oid in nonLocalRecvIds) {
                                                        fieldWrites.add(FieldWriteRecord(idx, qualifyEscapedFieldKey(tags, oid, fKey, idx), isStatic = false))
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if (config.propagateConstructorsToInstance && mn == "<init>" && recvReg != null &&
                                hasTaintedCallArg && engine.resolveMethod(dc, mn, ref.parameterTypes)?.implementation == null
                            ) {
                                // Fallback only for constructors whose bytecode is unavailable in the DEX
                                addObjectTaint(recvReg)
                            }

                            // 2. Field getter helper on locally tracked receiver (e.g. d1.getSecret() vs d1.getDescription())
                            if (!propagatedResult && mn != "<init>" && ref.returnType != "V" &&
                                !isSt && recvIds.isNotEmpty() && ref.parameterTypes.isEmpty() &&
                                (pre.fieldTaint.isNotEmpty() || pre.staticFieldTaint.isNotEmpty())
                            ) {
                                val readFields = engine.summarizeFieldGetter(ref, depth + 1)
                                if (readFields.isNotEmpty()) {
                                    val hitLocalField = recvIds.any { oid ->
                                        readFields.any { fk -> (oid to fk) in pre.fieldTaint || fk in pre.staticFieldTaint }
                                    }
                                    if (hitLocalField) propagatedResult = true
                                }
                            }

                            // 3. Multi-hop param-to-return app helper (check arg taint BEFORE summarizing callee!)
                            if (!propagatedResult && config.propagateMultiHopHelpers &&
                                depth < config.maxHelperDepth && mn != "<init>" && ref.returnType != "V" &&
                                (pre.taintedRegs.isNotEmpty() || pre.arrayTaint.isNotEmpty() ||
                                    pre.listTaint.isNotEmpty() || pre.mapTaint.isNotEmpty())
                            ) {
                                if (hasAnyRegOrContainerTainted(pre, ins, 0)) {
                                    val retWords = if (config.killOnCanonicalPathCheck) {
                                        engine.summarizePathParamToReturn(ref, depth + 1)
                                    } else {
                                        engine.summarizeParamToReturn(ref, depth + 1)
                                    }
                                    if (retWords.any { w ->
                                            val argReg = DexUtils.getArgReg(ins, w) ?: return@any false
                                            isRegOrContainerTainted(pre, argReg)
                                        }
                                    ) {
                                        propagatedResult = true
                                    }
                                }
                            }
                            // 4. Escaping tainted fields when a local object is passed to an app call:
                            //    - Pure setter/getter on the receiver (`pos == 0`) keeps the receiver local.
                            //    - An argument stored exclusively into a local receiver's field transfers via `fieldPts`.
                            //    - All other arguments (e.g. `data.logData()`, `CoroutineScope.launch(scope, ..., block)`) escape!
                            if (pre.fieldTaint.isNotEmpty()) {
                                val isReceiverSetter = !isSt && (mn == "<init>" || fieldWriteMap.isNotEmpty())
                                val isReceiverGetter = !isSt && mn != "<init>" && ref.returnType != "V" &&
                                    ref.parameterTypes.isEmpty() && engine.summarizeFieldGetter(ref, depth + 1).isNotEmpty()
                                val allLocalRecv = !isSt && recvIds.isNotEmpty() && recvIds.all { it in localAllocIds }
                                val argCount = DexUtils.getArgCount(ins)
                                for (pos in 0 until argCount) {
                                    if (pos == 0 && (isReceiverSetter || isReceiverGetter)) continue
                                    val argReg = DexUtils.getArgReg(ins, pos) ?: continue
                                    val oids = pre.pts[argReg].orEmpty()
                                    if (oids.isEmpty()) continue
                                    val writtenFields = fieldWriteMap[pos]
                                    val storedOnlyOnLocalRecv = allLocalRecv && !writtenFields.isNullOrEmpty() &&
                                        writtenFields.all { fk ->
                                            '#' !in fk && !engine.isStaticFieldKey(fk) &&
                                                fk.substringBefore("->").let { c ->
                                                    c == dc || engine.isSubclassOf(dc, c) || engine.isSubclassOf(c, dc)
                                                }
                                        }
                                    if (storedOnlyOnLocalRecv) {
                                        for (rid in recvIds) {
                                            for (fk in writtenFields!!) {
                                                val existing = curFieldPts()[rid to fk]
                                                setFieldPts(rid to fk, if (existing == null) oids else existing + oids)
                                            }
                                        }
                                    } else {
                                        val escaped = LinkedHashSet<String>()
                                        val vis = HashSet<Int>()
                                        for (oid in oids) collectTaintedFieldsOfObject(pre, oid, vis, escaped, idx)
                                        for (ef in escaped) fieldWrites.add(FieldWriteRecord(idx, ef, isStatic = false))
                                    }
                                }
                            }
                        } else {
                            if (config.propagateConstructorsToInstance && mn == "<init>" &&
                                (dc == "Landroid/graphics/PointF;" || dc == "Landroid/graphics/Point;" ||
                                    dc in APACHE_HTTP_ENTITY_OR_REQ_CLASSES)
                            ) {
                                val recv = DexUtils.getArgReg(ins, 0)
                                if (recv != null && hasAnyRegOrContainerTainted(pre, ins, 1)) addObjectTaint(recv)
                            }
                            if (dc in APACHE_HTTP_MUTATOR_CLASSES &&
                                (mn == "setEntity" || mn == "addHeader" || mn == "setHeader" || mn == "setURI")
                            ) {
                                val recv = DexUtils.getArgReg(ins, 0)
                                if (recv != null && hasAnyRegOrContainerTainted(pre, ins, 1)) addObjectTaint(recv)
                            }
                            // Resolved reflective Method.invoke(recv, args) dispatch (Reflection3/7/10, Reflection_ICC)
                            val rSite = reflectionInfo?.invokeSites?.get(idx)
                            if (rSite != null) {
                                val rRecvIds = rSite.receiverReg?.let { pre.pts[it] }.orEmpty()
                                if (rSite.ownerClass == "Landroid/content/Intent;" &&
                                    (rSite.methodName == "putExtra" || rSite.methodName == "putExtras")
                                ) {
                                    val valIdx = if (rSite.methodName == "putExtra") 1 else 0
                                    if (isReflectedArgTainted(pre, rSite, valIdx)) {
                                        rSite.receiverReg?.let { addObjectTaint(it) }
                                    }
                                } else if (!DexUtils.isFrameworkClass(rSite.ownerClass)) {
                                    val targets = engine.reflectionResolver.resolveTargetMethods(
                                        rSite.ownerClass, rSite.methodName, rSite.paramTypes, rSite.argCount
                                    )
                                    for (tm in targets) {
                                        val tmStatic = (tm.accessFlags and 0x0008) != 0
                                        val paramWordOffset = if (tmStatic) 0 else 1
                                        if (pre.taintedRegs.isNotEmpty() || pre.arrayTaint.isNotEmpty()) {
                                            val rWrites = engine.summarizeFieldWrites(tm, depth + 1)
                                            for ((pw, flds) in rWrites) {
                                                val argIdx = pw - paramWordOffset
                                                if (argIdx >= 0 && isReflectedArgTainted(pre, rSite, argIdx)) {
                                                    for (fk in flds) {
                                                        if (engine.isStaticFieldKey(fk)) {
                                                            addStaticTaint(fk)
                                                            fieldWrites.add(FieldWriteRecord(idx, fk, isStatic = true))
                                                        } else {
                                                            for (oid in rRecvIds) addFieldTaint(oid to fk)
                                                            val nonLocalR = rRecvIds.filter { it !in localAllocIds }
                                                            if (rRecvIds.isEmpty()) {
                                                                fieldWrites.add(FieldWriteRecord(idx, fk, isStatic = false))
                                                            } else if (nonLocalR.isNotEmpty()) {
                                                                val tags = curObjTag()
                                                                for (oid in nonLocalR) {
                                                                    fieldWrites.add(FieldWriteRecord(idx, qualifyEscapedFieldKey(tags, oid, fk, idx), isStatic = false))
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if (!propagatedResult && tm.returnType != "V" && rSite.argCount == 0 &&
                                            (pre.fieldTaint.isNotEmpty() || pre.staticFieldTaint.isNotEmpty())
                                        ) {
                                            val readFlds = engine.summarizeFieldGetter(tm, depth + 1)
                                            if (readFlds.isNotEmpty()) {
                                                val hit = readFlds.any { fk ->
                                                    fk in pre.staticFieldTaint || rRecvIds.any { oid -> (oid to fk) in pre.fieldTaint }
                                                }
                                                if (hit) propagatedResult = true
                                            }
                                        }
                                        if (!propagatedResult && config.propagateMultiHopHelpers &&
                                            depth < config.maxHelperDepth && tm.returnType != "V" &&
                                            (pre.taintedRegs.isNotEmpty() || pre.arrayTaint.isNotEmpty())
                                        ) {
                                            val retWords = engine.summarizeParamToReturn(tm, depth + 1)
                                            val hit = retWords.any { pw ->
                                                if (!tmStatic && pw == 0) {
                                                    rSite.receiverReg?.let { it in pre.taintedRegs } == true
                                                } else {
                                                    val argIdx = pw - paramWordOffset
                                                    argIdx >= 0 && isReflectedArgTainted(pre, rSite, argIdx)
                                                }
                                            }
                                            if (hit) propagatedResult = true
                                        }
                                    }
                                }
                            }

                            // If a local app object with tainted fields is passed into a framework API
                            // (e.g., new Thread(myRunnable), executor.execute(r), view.setOnClickListener(l))
                            // OR is the receiver of a framework lifecycle trigger (e.g. Thread.start(), AsyncTask.execute()),
                            // those fields escape into framework callbacks.
                            if (pre.fieldTaint.isNotEmpty() && dc != "Ljava/lang/reflect/Method;") {
                                val escapeReceiver = !isSt && (mn in RECEIVER_ESCAPE_FRAMEWORK_METHODS ||
                                    mn in HANDLER_SEND_METHODS || mn.startsWith("post"))
                                val startArg = if (isSt || escapeReceiver) 0 else 1
                                val argCount = DexUtils.getArgCount(ins)
                                for (pos in startArg until argCount) {
                                    val argReg = DexUtils.getArgReg(ins, pos) ?: continue
                                    val oids = pre.pts[argReg].orEmpty()
                                    if (oids.any { it in localAppInstanceIds }) {
                                        val escaped = LinkedHashSet<String>()
                                        val vis = HashSet<Int>()
                                        for (oid in oids) collectTaintedFieldsOfObject(pre, oid, vis, escaped, idx)
                                        for (ef in escaped) fieldWrites.add(FieldWriteRecord(idx, ef, isStatic = false))
                                    }
                                }
                            }
                        }

                        if (propagatedResult) {
                            moveResultTaintOverride = true
                        }
                    }
                }

                // Kill overwritten register unless explicitly handled above
                val handledWrite = op == Opcode.NEW_INSTANCE || op == Opcode.NEW_ARRAY ||
                    DexUtils.isMoveObject(op) || DexUtils.isMoveInt(op) || isMoveWide(op) ||
                    (config.propagateNumericToString && (isNumericCastOpcode(op) || isNumericArithOpcode(op))) ||
                    (config.propagateArraysAndCollections && isAgetOpcode(op)) ||
                    isIgetOpcode(op) || isSgetOpcode(op)
                if (!handledWrite && !callbackAddedDest && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                    removeTaint(ins.registerA)
                    removePts(ins.registerA)
                    if (op.setsWideRegister()) {
                        removeTaint(ins.registerA + 1)
                        removePts(ins.registerA + 1)
                    }
                }

                // Apply post-definition taint seeds at their exact defining instruction (never across bypassed merge edges)
                postDefSeedsByIdx[idx]?.forEach { addTaint(it) }

                // Invalidate any tracked path condition whose operand register is overwritten here
                val postPathConds = if (pre.pathConds.isNotEmpty() && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                    killPathCondsForReg(pre.pathConds, ins.registerA, op.setsWideRegister())
                } else {
                    pre.pathConds
                }

                val postState = if (postTaint == null && postPts == null && postPathConds === pre.pathConds &&
                    postObjTag == null &&
                    postFieldTaint == null && postFieldPts == null && postStaticTaint == null &&
                    postStaticPts == null && postArrayTaint == null && postArrayElemPts == null &&
                    postListTaint == null && postMapTaint == null
                ) {
                    pre
                } else {
                    HeapState(
                        taintedRegs = postTaint ?: pre.taintedRegs,
                        ptsKey = if (postPts == null) pre.ptsKey else if (postPts!!.isEmpty()) EMPTY_PTS_KEY else PtsKey(postPts!!),
                        pathConds = postPathConds,
                        objTag = postObjTag ?: pre.objTag,
                        fieldTaint = postFieldTaint ?: pre.fieldTaint,
                        fieldPts = postFieldPts ?: pre.fieldPts,
                        staticFieldTaint = postStaticTaint ?: pre.staticFieldTaint,
                        staticFieldPts = postStaticPts ?: pre.staticFieldPts,
                        arrayTaint = postArrayTaint ?: pre.arrayTaint,
                        arrayElemPts = postArrayElemPts ?: pre.arrayElemPts,
                        listTaint = postListTaint ?: pre.listTaint,
                        mapTaint = postMapTaint ?: pre.mapTaint
                    )
                }

                // Explicit THROW propagates tainted exception object into catch handler's MOVE_EXCEPTION register
                if (op == Opcode.THROW && ins is OneRegisterInstruction && ins.registerA in pre.taintedRegs) {
                    val thrownPts = pre.pts[ins.registerA]
                    for (s in succEdges[idx]) {
                        val hIns = if (s in 0 until n) instructions[s] else null
                        if (hIns != null && hIns.opcode == Opcode.MOVE_EXCEPTION && hIns is OneRegisterInstruction) {
                            val exReg = hIns.registerA
                            val catchTaint = if (exReg in postState.taintedRegs) postState.taintedRegs else postState.taintedRegs + exReg
                            val catchPtsKey = if (postState.pts[exReg] == thrownPts) {
                                postState.ptsKey
                            } else {
                                val m = HashMap(postState.pts)
                                if (thrownPts != null) m[exReg] = thrownPts else m.remove(exReg)
                                if (m.isEmpty()) EMPTY_PTS_KEY else PtsKey(m)
                            }
                            val catchConds = if (postState.pathConds.isNotEmpty()) {
                                killPathCondsForReg(postState.pathConds, exReg, false)
                            } else postState.pathConds
                            val catchState = if (catchTaint === postState.taintedRegs && catchPtsKey === postState.ptsKey && catchConds === postState.pathConds) {
                                postState
                            } else {
                                postState.copy(taintedRegs = catchTaint, ptsKey = catchPtsKey, pathConds = catchConds)
                            }
                            for (afterMoveEx in succEdges[s]) {
                                enqueue(afterMoveEx, catchState)
                            }
                        } else {
                            enqueue(s, postState)
                        }
                    }
                    continue
                }

                // If this invoke/filled-new-array produced a taint or points-to result for its immediate MOVE_RESULT*,
                // apply it directly across the MOVE_RESULT* into idx + 2 so we don't also push an untainted ghost state.
                val resReg = if (moveResultTaintOverride != null || moveResultPtsOverride != null) {
                    getMoveResultRegister(instructions, idx)
                } else null

                val normalSuccs = feasibleFlow.feasibleNormalSuccessors[idx]
                if (resReg != null && idx + 2 < n && (idx + 1) in normalSuccs) {
                    val wantTaint = moveResultTaintOverride == true
                    val baseAfterResTaint = if (wantTaint == (resReg in postState.taintedRegs)) {
                        postState.taintedRegs
                    } else if (wantTaint) {
                        postState.taintedRegs + resReg
                    } else {
                        postState.taintedRegs - resReg
                    }
                    val skippedPostDefSeeds = postDefSeedsByIdx[idx + 1]
                    val afterResTaint = if (skippedPostDefSeeds != null && !baseAfterResTaint.containsAll(skippedPostDefSeeds)) {
                        baseAfterResTaint + skippedPostDefSeeds
                    } else {
                        baseAfterResTaint
                    }
                    val afterResPtsKey = if (postState.pts[resReg] == moveResultPtsOverride) {
                        postState.ptsKey
                    } else {
                        val m = HashMap(postState.pts)
                        if (moveResultPtsOverride != null) m[resReg] = moveResultPtsOverride else m.remove(resReg)
                        if (m.isEmpty()) EMPTY_PTS_KEY else PtsKey(m)
                    }
                    val afterResWide = instructions[idx + 1].opcode.setsWideRegister()
                    val afterResConds = if (postState.pathConds.isNotEmpty()) {
                        killPathCondsForReg(postState.pathConds, resReg, afterResWide)
                    } else postState.pathConds
                    val afterResState = if (afterResTaint === postState.taintedRegs && afterResPtsKey === postState.ptsKey && afterResConds === postState.pathConds) {
                        postState
                    } else {
                        postState.copy(taintedRegs = afterResTaint, ptsKey = afterResPtsKey, pathConds = afterResConds)
                    }
                    for (afterMove in succEdges[idx + 1]) {
                        enqueue(afterMove, afterResState)
                    }
                    for (s in succEdges[idx]) {
                        if (s != idx + 1) enqueue(s, pre)
                    }
                } else {
                    val guard = branchGuards?.get(idx)
                    if (guard != null && ins is OffsetInstruction) {
                        val takenTarget = cfg.instructionIndex(cfg.instructionAddress(idx) + ins.codeOffset)
                        val fallTarget = idx + 1
                        val existingMask = postState.pathConds[guard.key] ?: guard.key.fullMask
                        for (s in succEdges[idx]) {
                            val isNormal = s in normalSuccs
                            if (!isNormal) {
                                enqueue(s, pre)
                                continue
                            }
                            val edgeMask = when {
                                s == takenTarget && s != fallTarget -> guard.takenMask
                                s == fallTarget && s != takenTarget -> guard.fallMask
                                else -> guard.key.fullMask
                            }
                            val refined = existingMask and edgeMask
                            if (refined == 0) continue // Provably infeasible path for this trace partition
                            val edgeState = if (refined == existingMask && guard.key in postState.pathConds) {
                                postState
                            } else if (refined == guard.key.fullMask) {
                                postState
                            } else {
                                val nextConds = HashMap(postState.pathConds)
                                nextConds[guard.key] = refined
                                postState.copy(pathConds = nextConds)
                            }
                            enqueue(s, edgeState)
                        }
                    } else {
                        for (s in succEdges[idx]) {
                            val isNormal = s in normalSuccs
                            enqueue(s, if (isNormal) postState else pre)
                        }
                    }
                }
            }
        }

        // Collapse union of taintedRegs across partitions at each instruction for callers
        val unionTainted = Array<Set<Int>?>(n) { i ->
            val b = buckets[i] ?: return@Array null
            val seedsHere = seedsByIdx[i]
            val out = LinkedHashSet<Int>()
            for (st in b.allStates()) {
                out.addAll(st.taintedRegs)
                if (seedsHere != null) out.addAll(seedsHere)
            }
            if (out.isEmpty()) null else out
        }

        val taintedExceptionControlInstrs: Set<Int> = if (taintedBoundsThrowHandlers.isEmpty()) {
            emptySet()
        } else {
            val cd = cdMap ?: MethodCFG.computeControlDependence(succEdges, feasibleFlow.reachable)
                .also { cdMap = it }
            val out = LinkedHashSet<Int>()
            for ((throwIdx, handlerIdx) in taintedBoundsThrowHandlers) {
                val depArr = cd[throwIdx] ?: continue
                val depSet = HashSet<Int>(depArr.size * 2)
                for (d in depArr) depSet.add(d)
                if (handlerIdx !in depSet) continue
                val q = ArrayDeque<Int>()
                val seen = HashSet<Int>()
                q.add(handlerIdx)
                seen.add(handlerIdx)
                while (q.isNotEmpty()) {
                    val cur = q.removeFirst()
                    if (cur in 0 until n && inScope[cur]) {
                        out.add(cur)
                        cd[cur]?.forEach { nested -> depSet.add(nested) }
                        for (s in succEdges[cur]) {
                            if (s in depSet && seen.add(s)) q.add(s)
                        }
                    }
                }
            }
            out
        }

        return HeapTaintResult(
            taintedRegsAt = unionTainted,
            fieldWrites = fieldWrites.toList(),
            taintedReflectedArgs = taintedReflectedArgs,
            taintedExceptionControlInstrs = taintedExceptionControlInstrs
        )
    }

    companion object {
        private const val MAX_PARTITIONS = 6
        private const val MAX_VISITS_PER_INSTR = 48
        private const val THIS_OBJ_ID = -1
        private const val LAZY_ID_START = -100_000
        private const val FORMATTER_OUT_SLOT = "<formatter_out>"
        private const val BUFFER_TAINT_SLOT = "<buf_taint>"
        private const val CANON_ORIGIN_SLOT = "<canon_origin>"
        private const val ARRAY_LENGTH_TAINT_SLOT = "<arr_len_taint>"
        private const val CANON_REG_BASE = -50_000

        private val EMPTY_PTS_KEY = PtsKey(emptyMap())

        private val FILE_PROP_METHODS = setOf("getPath", "getAbsolutePath", "getCanonicalPath", "toString")
        private val URI_PROP_METHODS = setOf(
            "fromFile", "parse", "decode", "toString",
            "getPath", "getEncodedPath", "getLastPathSegment",
            "getQueryParameter", "getFragment", "getSchemeSpecificPart"
        )

        private val MEMORY_WRITER_STREAM_CLASSES = setOf(
            "Ljava/io/ByteArrayOutputStream;",
            "Ljava/io/StringWriter;",
            "Ljava/io/CharArrayWriter;"
        )

        private val APPENDABLE_CLASSES = setOf(
            "Ljava/lang/Appendable;",
            "Ljava/lang/StringBuffer;",
            "Ljava/lang/StringBuilder;",
            "Ljava/io/Writer;",
            "Ljava/io/StringWriter;"
        )

        val HANDLER_SEND_METHODS = setOf(
            "dispatchMessage",
            "sendMessage",
            "sendMessageDelayed",
            "sendMessageAtTime",
            "sendMessageAtFrontOfQueue"
        )

        private fun computeSeedSlice(
            n: Int,
            succEdges: Array<IntArray>,
            reachable: BooleanArray,
            seedIndices: Set<Int>
        ): BooleanArray {
            val fwd = BooleanArray(n)
            val queue = IntArray(n)
            var head = 0
            var tail = 0
            for (s in seedIndices) {
                if (s in 0 until n && reachable[s] && !fwd[s]) {
                    fwd[s] = true
                    queue[tail++] = s
                }
            }
            while (head < tail) {
                val u = queue[head++]
                for (v in succEdges[u]) {
                    if (v in 0 until n && reachable[v] && !fwd[v]) {
                        fwd[v] = true
                        queue[tail++] = v
                    }
                }
            }

            // Build reverse adjacency strictly over feasible reachable nodes
            val inDeg = IntArray(n)
            for (u in 0 until n) {
                if (!reachable[u]) continue
                for (v in succEdges[u]) {
                    if (v in 0 until n && reachable[v]) inDeg[v]++
                }
            }
            val revAdj = Array(n) { i -> if (inDeg[i] == 0) IntArray(0) else IntArray(inDeg[i]) }
            val cursor = IntArray(n)
            for (u in 0 until n) {
                if (!reachable[u]) continue
                for (v in succEdges[u]) {
                    if (v in 0 until n && reachable[v]) {
                        revAdj[v][cursor[v]++] = u
                    }
                }
            }

            val bwd = BooleanArray(n)
            head = 0
            tail = 0
            for (s in seedIndices) {
                if (s in 0 until n && reachable[s] && !bwd[s]) {
                    bwd[s] = true
                    queue[tail++] = s
                }
            }
            while (head < tail) {
                val u = queue[head++]
                for (p in revAdj[u]) {
                    if (!bwd[p]) {
                        bwd[p] = true
                        queue[tail++] = p
                    }
                }
            }

            if (!bwd[0] && !fwd[0]) return reachable
            return BooleanArray(n) { i -> fwd[i] || bwd[i] }
        }

        private fun computeRpoRank(
            n: Int,
            succEdges: Array<IntArray>,
            inScope: BooleanArray
        ): IntArray {
            val rank = IntArray(n) { n }
            if (n == 0 || !inScope[0]) return rank
            val visited = BooleanArray(n)
            val stackNode = IntArray(n)
            val stackEdge = IntArray(n)
            val postOrder = IntArray(n)
            var sp = 0
            var postLen = 0
            visited[0] = true
            stackNode[sp] = 0
            stackEdge[sp] = 0
            sp++
            while (sp > 0) {
                val u = stackNode[sp - 1]
                val edges = succEdges[u]
                var ei = stackEdge[sp - 1]
                var pushed = false
                while (ei < edges.size) {
                    val v = edges[ei++]
                    if (v in 0 until n && inScope[v] && !visited[v]) {
                        stackEdge[sp - 1] = ei
                        visited[v] = true
                        stackNode[sp] = v
                        stackEdge[sp] = 0
                        sp++
                        pushed = true
                        break
                    }
                }
                if (!pushed) {
                    sp--
                    postOrder[postLen++] = u
                }
            }
            for (i in 0 until postLen) {
                rank[postOrder[i]] = postLen - 1 - i
            }
            return rank
        }

        private fun <T> joinSets(a: Set<T>, b: Set<T>): Set<T> {
            if (a === b || b.isEmpty()) return a
            if (a.isEmpty()) return b
            if (a.size >= b.size && a.containsAll(b)) return a
            val out = HashSet<T>(a.size + b.size)
            out.addAll(a)
            out.addAll(b)
            return out
        }

        private fun <K, V> joinSetMaps(a: Map<K, Set<V>>, b: Map<K, Set<V>>): Map<K, Set<V>> {
            if (a === b || b.isEmpty()) return a
            if (a.isEmpty()) return b
            var changed = false
            for ((k, bv) in b) {
                val av = a[k]
                if (av == null || (av !== bv && !(av.size >= bv.size && av.containsAll(bv)))) {
                    changed = true
                    break
                }
            }
            if (!changed) return a
            val out = HashMap<K, Set<V>>(a.size + b.size)
            out.putAll(a)
            for ((k, bv) in b) {
                val av = out[k]
                out[k] = if (av == null) bv else joinSets(av, bv)
            }
            return out
        }

        private fun joinObjTags(a: Map<Int, Int>, b: Map<Int, Int>): Map<Int, Int> {
            if (a === b || a.isEmpty()) return a
            if (b.isEmpty()) return emptyMap()
            var allMatch = true
            for ((k, v) in a) {
                if (b[k] != v) {
                    allMatch = false
                    break
                }
            }
            if (allMatch) return a
            val out = HashMap<Int, Int>()
            for ((k, v) in a) {
                if (b[k] == v) out[k] = v
            }
            return if (out.isEmpty()) emptyMap() else out
        }

        private fun joinIndexMaps(a: Map<Int, IndexTaint>, b: Map<Int, IndexTaint>): Map<Int, IndexTaint> {
            if (a === b || b.isEmpty()) return a
            if (a.isEmpty()) return b
            var changed = false
            for ((k, bv) in b) {
                val av = a[k]
                if (av == null || (av !== bv && !((av.wildcard || !bv.wildcard) && av.indices.containsAll(bv.indices)))) {
                    changed = true
                    break
                }
            }
            if (!changed) return a
            val out = HashMap<Int, IndexTaint>(a.size + b.size)
            out.putAll(a)
            for ((k, bv) in b) {
                val av = out[k]
                out[k] = if (av == null) bv else av.join(bv)
            }
            return out
        }

        private fun joinListMaps(a: Map<Int, ListTaint>, b: Map<Int, ListTaint>): Map<Int, ListTaint> {
            if (a === b || b.isEmpty()) return a
            if (a.isEmpty()) return b
            var changed = false
            for ((k, bv) in b) {
                val av = a[k]
                if (av == null) {
                    changed = true
                    break
                }
                if (av !== bv) {
                    val mergedNext = if (av.nextIdx == bv.nextIdx) av.nextIdx else -1
                    val mergedWild = av.wildcard || bv.wildcard ||
                        (mergedNext < 0 && (av.indices.isNotEmpty() || bv.indices.isNotEmpty()))
                    if (mergedNext != av.nextIdx || mergedWild != av.wildcard || !av.indices.containsAll(bv.indices)) {
                        changed = true
                        break
                    }
                }
            }
            if (!changed) return a
            val out = HashMap<Int, ListTaint>(a.size + b.size)
            out.putAll(a)
            for ((k, bv) in b) {
                val av = out[k]
                out[k] = if (av == null) bv else av.join(bv)
            }
            return out
        }

        private fun joinKeyMaps(a: Map<Int, KeyTaint>, b: Map<Int, KeyTaint>): Map<Int, KeyTaint> {
            if (a === b || b.isEmpty()) return a
            if (a.isEmpty()) return b
            var changed = false
            for ((k, bv) in b) {
                val av = a[k]
                if (av == null || (av !== bv && !((av.wildcard || !bv.wildcard) && av.keys.containsAll(bv.keys)))) {
                    changed = true
                    break
                }
            }
            if (!changed) return a
            val out = HashMap<Int, KeyTaint>(a.size + b.size)
            out.putAll(a)
            for ((k, bv) in b) {
                val av = out[k]
                out[k] = if (av == null) bv else av.join(bv)
            }
            return out
        }

        private val APACHE_HTTP_ENTITY_OR_REQ_CLASSES = setOf(
            "Lorg/apache/http/entity/StringEntity;",
            "Lorg/apache/http/entity/ByteArrayEntity;",
            "Lorg/apache/http/entity/InputStreamEntity;",
            "Lorg/apache/http/entity/BasicHttpEntity;",
            "Lorg/apache/http/client/entity/UrlEncodedFormEntity;",
            "Lorg/apache/http/message/BasicNameValuePair;",
            "Lorg/apache/http/client/methods/HttpGet;",
            "Lorg/apache/http/client/methods/HttpPost;",
            "Lorg/apache/http/client/methods/HttpPut;",
            "Lorg/apache/http/client/methods/HttpDelete;",
            "Lorg/apache/http/entity/mime/content/StringBody;",
            "Lorg/apache/http/entity/mime/content/FileBody;",
            "Lorg/apache/http/entity/mime/content/ByteArrayBody;"
        )

        private val APACHE_HTTP_MUTATOR_CLASSES = setOf(
            "Lorg/apache/http/client/methods/HttpPost;",
            "Lorg/apache/http/client/methods/HttpPut;",
            "Lorg/apache/http/client/methods/HttpEntityEnclosingRequestBase;",
            "Lorg/apache/http/client/methods/HttpRequestBase;",
            "Lorg/apache/http/client/methods/HttpUriRequest;",
            "Lorg/apache/http/HttpEntityEnclosingRequest;",
            "Lorg/apache/http/HttpMessage;",
            "Lorg/apache/http/message/AbstractHttpMessage;"
        )

        private val RECEIVER_ESCAPE_FRAMEWORK_METHODS = setOf(
            "start",
            "execute",
            "executeOnExecutor",
            "run",
            "show",
            "enqueue",
            "register",
            "subscribe"
        )

        private fun joinPathConds(
            a: Map<SymPredKey, Int>,
            b: Map<SymPredKey, Int>
        ): Map<SymPredKey, Int> {
            if (a === b) return a
            if (a.isEmpty() || b.isEmpty()) return emptyMap()
            var out: MutableMap<SymPredKey, Int>? = null
            var keptAllFromA = true
            for ((k, av) in a) {
                val bv = b[k]
                if (bv == null) {
                    keptAllFromA = false
                    continue
                }
                val merged = av or bv
                if (merged == k.fullMask) {
                    keptAllFromA = false
                    continue
                }
                if (merged != av) keptAllFromA = false
                if (out == null) out = HashMap()
                out[k] = merged
            }
            if (keptAllFromA && out != null && out.size == a.size) return a
            return out ?: emptyMap()
        }

        private fun killPathCondsForReg(
            conds: Map<SymPredKey, Int>,
            reg: Int,
            wideWrite: Boolean
        ): Map<SymPredKey, Int> {
            var anyHit = false
            for (k in conds.keys) {
                if (k.referencesReg(reg, wideWrite)) {
                    anyHit = true
                    break
                }
            }
            if (!anyHit) return conds
            val out = HashMap<SymPredKey, Int>(conds.size)
            for ((k, v) in conds) {
                if (!k.referencesReg(reg, wideWrite)) out[k] = v
            }
            return if (out.isEmpty()) emptyMap() else out
        }

        /**
         * Identify correlated conditional branches in [inScope] that test the same canonical
         * symbolic comparison (including IEEE-754 `cmpl`/`cmpg` float/double and `cmp-long`).
         * Returns `null` in O(n) whenever no predicate is tested at >= 2 conditional branches.
         */
        private fun computeCorrelatedBranchGuards(
            instructions: List<Instruction>,
            cfg: MethodCFG,
            feasibleFlow: MethodCFG.FeasibleFlowResult,
            inScope: BooleanArray
        ): Array<BranchGuardInfo?>? {
            val n = instructions.size
            val condIndices = ArrayList<Int>()
            for (i in 0 until n) {
                if (!inScope[i]) continue
                when (instructions[i].opcode) {
                    Opcode.IF_EQZ, Opcode.IF_NEZ, Opcode.IF_LTZ, Opcode.IF_GEZ, Opcode.IF_GTZ, Opcode.IF_LEZ,
                    Opcode.IF_EQ, Opcode.IF_NE, Opcode.IF_LT, Opcode.IF_GE, Opcode.IF_GT, Opcode.IF_LE -> condIndices.add(i)
                    else -> {}
                }
            }
            if (condIndices.size < 2) return null

            fun resolveOperand(atIdx: Int, startReg: Int, isWide: Boolean): SymOperand? {
                if (!isWide) {
                    feasibleFlow.intervals.getOrNull(atIdx)?.get(startReg)?.constVal()?.let { c ->
                        return SymOperand(isConst = true, value = c.toLong())
                    }
                }
                var curIdx = atIdx
                var curReg = startReg
                var hops = 0
                while (hops < 4) {
                    hops++
                    val defs = cfg.findReachingDefs(curIdx, curReg)
                    if (defs.isEmpty()) {
                        return SymOperand(isConst = false, value = -(curReg + 1).toLong(), reg = startReg, isWide = isWide)
                    }
                    if (defs.size != 1) return null
                    val d = defs.first()
                    val dIns = instructions[d]
                    val dOp = dIns.opcode
                    when {
                        dIns is WideLiteralInstruction -> return SymOperand(isConst = true, value = dIns.wideLiteral)
                        dIns is NarrowLiteralInstruction && (dOp == Opcode.CONST_4 || dOp == Opcode.CONST_16 ||
                            dOp == Opcode.CONST || dOp == Opcode.CONST_HIGH16) ->
                            return SymOperand(isConst = true, value = dIns.narrowLiteral.toLong())
                        (DexUtils.isMoveObject(dOp) || DexUtils.isMoveInt(dOp) || isMoveWide(dOp)) &&
                            dIns is TwoRegisterInstruction -> {
                            curIdx = d
                            curReg = dIns.registerB
                        }
                        else -> return SymOperand(isConst = false, value = d.toLong(), reg = startReg, isWide = isWide)
                    }
                }
                return null
            }

            // 4-bit IEEE-754 masks: LT=1, EQ=2, GT=4, NAN=8
            fun masksForBranch(op: Opcode, cmpOp: Opcode?): Pair<Int, Int>? {
                val isCmpg = cmpOp == Opcode.CMPG_FLOAT || cmpOp == Opcode.CMPG_DOUBLE
                val isCmpl = cmpOp == Opcode.CMPL_FLOAT || cmpOp == Opcode.CMPL_DOUBLE
                val full = if (isCmpg || isCmpl) 15 else 7
                val taken = when (op) {
                    Opcode.IF_EQZ, Opcode.IF_EQ -> 2 // EQ
                    Opcode.IF_NEZ, Opcode.IF_NE -> full and 2.inv()
                    Opcode.IF_LTZ, Opcode.IF_LT -> if (isCmpl) 1 or 8 else 1 // LT (| NAN for cmpl)
                    Opcode.IF_GEZ, Opcode.IF_GE -> if (isCmpg) 2 or 4 or 8 else 2 or 4 // EQ|GT (| NAN for cmpg)
                    Opcode.IF_GTZ, Opcode.IF_GT -> if (isCmpg) 4 or 8 else 4 // GT (| NAN for cmpg)
                    Opcode.IF_LEZ, Opcode.IF_LE -> if (isCmpl) 1 or 2 or 8 else 1 or 2 // LT|EQ (| NAN for cmpl)
                    else -> return null
                }
                return taken to (full and taken.inv())
            }

            fun swapLtGt(mask: Int): Int {
                val lt = (mask and 1) != 0
                val gt = (mask and 4) != 0
                var out = mask and (1 or 4).inv()
                if (lt) out = out or 4
                if (gt) out = out or 1
                return out
            }

            val rawGuards = ArrayList<Pair<Int, BranchGuardInfo>>(condIndices.size)
            val counts = HashMap<SymPredKey, Int>()
            for (idx in condIndices) {
                val ins = instructions[idx]
                val op = ins.opcode
                val isZeroBranch = op == Opcode.IF_EQZ || op == Opcode.IF_NEZ ||
                    op == Opcode.IF_LTZ || op == Opcode.IF_GEZ || op == Opcode.IF_GTZ || op == Opcode.IF_LEZ

                var lhs: SymOperand? = null
                var rhs: SymOperand? = null
                var cmpOp: Opcode? = null

                if (isZeroBranch && ins is OneRegisterInstruction) {
                    val defs = cfg.findReachingDefs(idx, ins.registerA)
                    val singleDef = if (defs.size == 1) defs.first() else -1
                    val defIns = if (singleDef >= 0) instructions[singleDef] else null
                    val defOp = defIns?.opcode
                    if (defIns is ThreeRegisterInstruction && (defOp == Opcode.CMP_LONG ||
                            defOp == Opcode.CMPL_FLOAT || defOp == Opcode.CMPG_FLOAT ||
                            defOp == Opcode.CMPL_DOUBLE || defOp == Opcode.CMPG_DOUBLE)
                    ) {
                        val isWide = defOp == Opcode.CMP_LONG || defOp == Opcode.CMPL_DOUBLE || defOp == Opcode.CMPG_DOUBLE
                        lhs = resolveOperand(singleDef, defIns.registerB, isWide)
                        rhs = resolveOperand(singleDef, defIns.registerC, isWide)
                        cmpOp = defOp
                    } else {
                        lhs = resolveOperand(idx, ins.registerA, isWide = false)
                        rhs = SymOperand(isConst = true, value = 0L)
                    }
                } else if (!isZeroBranch && ins is TwoRegisterInstruction) {
                    lhs = resolveOperand(idx, ins.registerA, isWide = false)
                    rhs = resolveOperand(idx, ins.registerB, isWide = false)
                }

                if (lhs == null || rhs == null || (lhs.isConst && rhs.isConst)) continue
                val (rawTaken, rawFall) = masksForBranch(op, cmpOp) ?: continue
                val isFloatOrDouble = cmpOp == Opcode.CMPL_FLOAT || cmpOp == Opcode.CMPG_FLOAT ||
                    cmpOp == Opcode.CMPL_DOUBLE || cmpOp == Opcode.CMPG_DOUBLE

                // Normalize operand order so `const op var` matches `var op const`
                val swap = lhs.isConst && !rhs.isConst
                val key = if (swap) {
                    SymPredKey(rhs, lhs, isFloatOrDouble)
                } else {
                    SymPredKey(lhs, rhs, isFloatOrDouble)
                }
                val takenMask = if (swap) swapLtGt(rawTaken) else rawTaken
                val fallMask = if (swap) swapLtGt(rawFall) else rawFall

                rawGuards.add(idx to BranchGuardInfo(key, takenMask, fallMask))
                counts[key] = (counts[key] ?: 0) + 1
            }

            var anyCorrelated = false
            for (c in counts.values) {
                if (c >= 2) {
                    anyCorrelated = true
                    break
                }
            }
            if (!anyCorrelated) return null

            val result = arrayOfNulls<BranchGuardInfo>(n)
            for ((idx, g) in rawGuards) {
                if ((counts[g.key] ?: 0) >= 2) {
                    result[idx] = g
                }
            }
            return result
        }

        private fun isCondBranchOpcode(op: Opcode): Boolean = when (op) {
            Opcode.IF_EQ, Opcode.IF_NE, Opcode.IF_LT, Opcode.IF_GE, Opcode.IF_GT, Opcode.IF_LE,
            Opcode.IF_EQZ, Opcode.IF_NEZ, Opcode.IF_LTZ, Opcode.IF_GEZ, Opcode.IF_GTZ, Opcode.IF_LEZ -> true
            else -> false
        }

        private fun isStrictPrimitiveDefOpcode(op: Opcode): Boolean = when (op) {
            Opcode.MOVE_RESULT, Opcode.MOVE_RESULT_WIDE,
            Opcode.AGET, Opcode.AGET_WIDE, Opcode.AGET_BOOLEAN, Opcode.AGET_BYTE, Opcode.AGET_CHAR, Opcode.AGET_SHORT,
            Opcode.IGET, Opcode.IGET_WIDE, Opcode.IGET_BOOLEAN, Opcode.IGET_BYTE, Opcode.IGET_CHAR, Opcode.IGET_SHORT,
            Opcode.SGET, Opcode.SGET_WIDE, Opcode.SGET_BOOLEAN, Opcode.SGET_BYTE, Opcode.SGET_CHAR, Opcode.SGET_SHORT,
            Opcode.CMP_LONG, Opcode.CMPL_FLOAT, Opcode.CMPG_FLOAT, Opcode.CMPL_DOUBLE, Opcode.CMPG_DOUBLE -> true
            else -> DexUtils.isMoveInt(op) || isMoveWide(op) || isNumericCastOpcode(op) || isNumericArithOpcode(op)
        }

        private fun isPrimitiveOrConstOpcode(op: Opcode): Boolean =
            isStrictPrimitiveDefOpcode(op) ||
                op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST || op == Opcode.CONST_HIGH16 ||
                op == Opcode.CONST_WIDE_16 || op == Opcode.CONST_WIDE_32 || op == Opcode.CONST_WIDE ||
                op == Opcode.CONST_WIDE_HIGH16

        /**
         * True iff [reg] at branch [idx] holds a tainted primitive value (never an object reference
         * tested for nullness or reference identity).
         */
        private fun isTaintedPrimitiveAtBranch(
            instructions: List<Instruction>,
            cfg: MethodCFG,
            idx: Int,
            reg: Int,
            state: HeapState
        ): Boolean {
            if (reg !in state.taintedRegs || !state.pts[reg].isNullOrEmpty()) return false
            val defs = cfg.findReachingDefs(idx, reg)
            if (defs.isEmpty()) return false
            var anyStrict = false
            for (d in defs) {
                val dOp = instructions[d].opcode
                if (!isPrimitiveOrConstOpcode(dOp)) return false
                if (isStrictPrimitiveDefOpcode(dOp)) anyStrict = true
            }
            return anyStrict
        }
    }
}
