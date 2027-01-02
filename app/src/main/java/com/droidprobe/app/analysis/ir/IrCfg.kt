package com.droidprobe.app.analysis.ir

/**
 * Intraprocedural control-flow graph over [IrMethod] instructions, providing:
 * - Exact [normalSuccessors] (fallthrough, jumps, branches, switches, and explicit `THROW` handlers)
 * - Exact [allSuccessors] (including implicit `canThrow` edges into covering catch handlers)
 * - Reverse-post-order ([rpoRank], [normalRpoRank]) and post-order ([postOrderRank]) priorities
 * - Zero-boxing priority-ordered [IntMinHeap] worklists (zero FIFO queues anywhere!)
 */
class IrCfg(
    private val instructions: Array<IrInstr>,
    switchTables: List<IrSwitchTable>,
    tryBlocks: List<IrTryBlock>
) {
    val size: Int = instructions.size

    /** Successors including implicit exception edges into try/catch handlers. */
    val allSuccessors: Array<IntArray>

    /** Successors excluding implicit `canThrow` edges (keeping explicit `THROW` -> handler edges). */
    val normalSuccessors: Array<IntArray>

    /** Reverse edges of [allSuccessors]. */
    val predecessors: Array<IntArray>

    /** In-degree per instruction over [normalSuccessors] (entry instruction 0 has in-degree >= 1). */
    val normalInDegree: IntArray

    /** Handlers covering each instruction index. */
    val handlersAt: Array<List<IrCatchHandler>>

    init {
        val n = instructions.size
        val hAt = Array<MutableList<IrCatchHandler>?>(n) { null }
        for (tb in tryBlocks) {
            val lo = tb.startIdx.coerceAtLeast(0)
            val hi = tb.endIdxExclusive.coerceAtMost(n)
            for (i in lo until hi) {
                val list = hAt[i] ?: ArrayList<IrCatchHandler>(tb.handlers.size).also { hAt[i] = it }
                list.addAll(tb.handlers)
            }
        }
        handlersAt = Array(n) { hAt[it] ?: emptyList() }

        val normLists = Array(n) { IntArrayBuilder() }
        val allLists = Array(n) { IntArrayBuilder() }
        val predLists = Array(n) { IntArrayBuilder() }
        val normIn = IntArray(n)
        if (n > 0) normIn[0] = 1

        fun addNormal(from: Int, to: Int) {
            if (to !in 0 until n) return
            if (normLists[from].addUnique(to)) {
                normIn[to]++
            }
            if (allLists[from].addUnique(to)) {
                predLists[to].addUnique(from)
            }
        }

        fun addException(from: Int, to: Int) {
            if (to !in 0 until n) return
            if (allLists[from].addUnique(to)) {
                predLists[to].addUnique(from)
            }
        }

        for (i in 0 until n) {
            val ins = instructions[i]
            when (ins.op) {
                IrOp.RETURN_VOID, IrOp.RETURN -> Unit
                IrOp.THROW -> {
                    for (h in handlersAt[i]) addNormal(i, h.handlerIdx)
                }
                IrOp.GOTO -> {
                    addNormal(i, ins.targetIdx)
                }
                IrOp.IF_CMP, IrOp.IF_ZERO -> {
                    addNormal(i, i + 1)
                    addNormal(i, ins.targetIdx)
                }
                IrOp.SWITCH -> {
                    addNormal(i, i + 1) // default fallthrough
                    val tbl = switchTables.getOrNull(ins.targetIdx)
                    if (tbl != null) {
                        for (t in tbl.targets) addNormal(i, t)
                    }
                }
                else -> {
                    addNormal(i, i + 1)
                }
            }
            if (ins.canThrow && ins.op != IrOp.THROW) {
                for (h in handlersAt[i]) addException(i, h.handlerIdx)
            }
        }

        normalSuccessors = Array(n) { normLists[it].toArray() }
        allSuccessors = Array(n) { allLists[it].toArray() }
        predecessors = Array(n) { predLists[it].toArray() }
        normalInDegree = normIn
    }

    /** Zero-boxing binary min-heap over instruction indices `0 until n` with built-in O(1) dedup. */
    class IntMinHeap(
        private val priority: IntArray,
        n: Int = priority.size
    ) {
        private var heap = IntArray(minOf(maxOf(n, 8), 64))
        private val inHeap = BooleanArray(n)
        var size: Int = 0
            private set

        fun isEmpty(): Boolean = size == 0
        fun isNotEmpty(): Boolean = size > 0

        fun add(node: Int): Boolean {
            if (node !in inHeap.indices || inHeap[node]) return false
            inHeap[node] = true
            if (size == heap.size) heap = heap.copyOf(heap.size * 2)
            var pos = size++
            val rank = priority[node]
            while (pos > 0) {
                val parent = (pos - 1) ushr 1
                val pNode = heap[parent]
                if (priority[pNode] <= rank) break
                heap[pos] = pNode
                pos = parent
            }
            heap[pos] = node
            return true
        }

        fun poll(): Int {
            val top = heap[0]
            inHeap[top] = false
            val last = heap[--size]
            if (size > 0) {
                val rank = priority[last]
                var pos = 0
                val half = size ushr 1
                while (pos < half) {
                    var child = (pos shl 1) + 1
                    val right = child + 1
                    if (right < size && priority[heap[right]] < priority[heap[child]]) {
                        child = right
                    }
                    val cNode = heap[child]
                    if (rank <= priority[cNode]) break
                    heap[pos] = cNode
                    pos = child
                }
                heap[pos] = last
            }
            return top
        }
    }

    /** True for instructions that start a basic block (entry 0, join points, branch/switch/catch targets). */
    val isBlockLeader: BooleanArray by lazy(LazyThreadSafetyMode.NONE) {
        val leaders = BooleanArray(size)
        if (size > 0) leaders[0] = true
        for (i in 0 until size) {
            if (predecessors[i].size > 1) leaders[i] = true
            val ins = instructions[i]
            when (ins.op) {
                IrOp.GOTO -> if (ins.targetIdx in 0 until size) leaders[ins.targetIdx] = true
                IrOp.IF_CMP, IrOp.IF_ZERO -> {
                    if (ins.targetIdx in 0 until size) leaders[ins.targetIdx] = true
                    if (i + 1 < size) leaders[i + 1] = true
                }
                IrOp.SWITCH -> {
                    if (i + 1 < size) leaders[i + 1] = true
                    for (s in normalSuccessors[i]) if (s in 0 until size) leaders[s] = true
                }
                else -> Unit
            }
            for (h in handlersAt[i]) {
                if (h.handlerIdx in 0 until size) leaders[h.handlerIdx] = true
            }
        }
        leaders
    }

    /**
     * True for instructions where distinct paths can converge or a loop can cycle:
     * CFG merge points (`predecessors.size > 1`), back-edge targets (`pred >= i`), and catch handlers.
     */
    val isMergeOrLoopHeader: BooleanArray by lazy(LazyThreadSafetyMode.NONE) {
        val marks = BooleanArray(size)
        for (i in 0 until size) {
            val preds = predecessors[i]
            if (preds.size > 1) {
                marks[i] = true
            } else if (preds.size == 1 && preds[0] >= i) {
                marks[i] = true
            }
            for (h in handlersAt[i]) {
                if (h.handlerIdx in 0 until size) marks[h.handlerIdx] = true
            }
        }
        marks
    }

    /** Reverse post-order rank over [allSuccessors]. */
    val rpoRank: IntArray by lazy(LazyThreadSafetyMode.NONE) {
        computeRpoRank(allSuccessors)
    }

    /** Reverse post-order rank over [normalSuccessors]. */
    val normalRpoRank: IntArray by lazy(LazyThreadSafetyMode.NONE) {
        computeRpoRank(normalSuccessors)
    }

    /** Post-order rank over [allSuccessors] (for backward worklists). */
    val postOrderRank: IntArray by lazy(LazyThreadSafetyMode.NONE) {
        val rpo = rpoRank
        IntArray(rpo.size) { i -> rpo.size - rpo[i] }
    }

    fun newForwardWorklist(): IntMinHeap = IntMinHeap(rpoRank, size)
    fun newNormalForwardWorklist(): IntMinHeap = IntMinHeap(normalRpoRank, size)
    fun newBackwardWorklist(): IntMinHeap = IntMinHeap(postOrderRank, size)

    private fun computeRpoRank(edges: Array<IntArray>): IntArray {
        val n = size
        if (n == 0) return IntArray(0)
        val visited = BooleanArray(n)
        val postOrder = IntArray(n)
        var postCount = 0
        val stackNode = IntArray(n)
        val stackEdge = IntArray(n)

        fun dfsFrom(start: Int) {
            var top = 0
            visited[start] = true
            stackNode[0] = start
            stackEdge[0] = 0
            while (top >= 0) {
                val u = stackNode[top]
                val succs = edges[u]
                val ei = stackEdge[top]
                if (ei < succs.size) {
                    stackEdge[top] = ei + 1
                    val v = succs[ei]
                    if (v in 0 until n && !visited[v]) {
                        visited[v] = true
                        top++
                        stackNode[top] = v
                        stackEdge[top] = 0
                    }
                } else {
                    postOrder[postCount++] = u
                    top--
                }
            }
        }

        dfsFrom(0)
        for (i in 0 until n) {
            if (!visited[i]) dfsFrom(i)
        }
        val rank = IntArray(n)
        for (i in 0 until postCount) {
            rank[postOrder[i]] = postCount - 1 - i
        }
        return rank
    }

    private class IntArrayBuilder {
        private var arr = IntArray(2)
        private var len = 0

        fun addUnique(v: Int): Boolean {
            for (i in 0 until len) if (arr[i] == v) return false
            if (len == arr.size) arr = arr.copyOf(arr.size * 2)
            arr[len++] = v
            return true
        }

        fun toArray(): IntArray = if (len == 0) EMPTY_INT_ARRAY else arr.copyOf(len)
    }

    companion object {
        private val EMPTY_INT_ARRAY = IntArray(0)
    }
}
