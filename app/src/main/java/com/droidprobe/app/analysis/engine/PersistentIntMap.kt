package com.droidprobe.app.analysis.engine

/**
 * 128-bit structural fingerprint utilities (SplitMix64-based dual-lane mixing) used for
 * collision-free, zero-retention visited-state deduplication and O(1) cycle detection.
 */
object Hash128 {
    const val SEED_HI: Long = -0x61c8864680b583ebL // 0x9e3779b97f4a7c15
    const val SEED_LO: Long = 0x517cc1b727220a95L

    fun mix64(z0: Long): Long {
        var z = z0
        z = (z xor (z ushr 30)) * -0x40a7b892e31b1a47L // 0xbf58476d1ce4e5b9
        z = (z xor (z ushr 27)) * -0x6b2fb644ecceee15L // 0x94d049bb133111eb
        return z xor (z ushr 31)
    }

    fun combineHi(acc: Long, value: Long): Long = mix64(acc xor value)

    fun combineLo(acc: Long, value: Long): Long = mix64((acc * -0x61c8864680b583ebL) xor (value + SEED_LO))

    fun stringHi(s: String?): Long {
        if (s == null) return 0L
        val len = s.length
        var h = SEED_HI xor len.toLong()
        if (len <= 64) {
            for (i in 0 until len) {
                h = (h * 0x100000001b3L) xor s[i].code.toLong()
            }
        } else {
            h = mix64(h xor (s.hashCode().toLong() * 0x9e3779b97f4a7c15uL.toLong()))
            for (i in 0 until 24) h = (h * 0x100000001b3L) xor s[i].code.toLong()
            val step = maxOf(1, (len - 48) / 16)
            var pos = 24
            for (k in 0 until 16) {
                h = (h * 0x100000001b3L) xor s[pos].code.toLong()
                pos += step
            }
            for (i in (len - 24) until len) h = (h * 0x100000001b3L) xor s[i].code.toLong()
        }
        return mix64(h)
    }

    fun stringLo(s: String?): Long {
        if (s == null) return 0L
        val len = s.length
        var h = SEED_LO xor (len.toLong() shl 32)
        if (len <= 64) {
            for (i in 0 until len) {
                h = (h * 0x9e3779b185ebca87uL.toLong()) + s[i].code.toLong() + 1L
            }
        } else {
            h = mix64(h xor (s.hashCode().toLong() * 0x517cc1b727220a95L))
            for (i in 0 until 24) h = (h * 0x9e3779b185ebca87uL.toLong()) + s[i].code.toLong() + 1L
            val step = maxOf(1, (len - 48) / 16)
            var pos = 24
            for (k in 0 until 16) {
                h = (h * 0x9e3779b185ebca87uL.toLong()) + s[pos].code.toLong() + 1L
                pos += step
            }
            for (i in (len - 24) until len) h = (h * 0x9e3779b185ebca87uL.toLong()) + s[i].code.toLong() + 1L
        }
        return mix64(h)
    }
}

/** Value providing O(1) cached 128-bit structural fingerprint lanes. */
interface Fingerprint128 {
    val fpHi: Long
    val fpLo: Long
}

/**
 * Lightweight immutable persistent integer-keyed map (32-bit binary radix trie / Patricia-style
 * bit-partitioned trie) with O(1) structural sharing on path forks, O(log32 N) point updates/lookups,
 * O(1) cached 32-bit [hashCode] and 128-bit structural fingerprint ([fpHi]/[fpLo]), and fast
 * subtree-short-circuited [equals].
 */
class PersistentIntMap<V : Any> private constructor(
    private val root: Node<V>?,
    val size: Int
) : Fingerprint128 {
    private sealed interface Node<V : Any> {
        val hash: Int
        val hi: Long
        val lo: Long
    }

    private class Leaf<V : Any>(
        val key: Int,
        val value: V
    ) : Node<V> {
        override val hash: Int
        override val hi: Long
        override val lo: Long

        init {
            val k = key.toLong()
            if (value is Fingerprint128) {
                hi = Hash128.mix64((k * -0x61c8864680b583ebL) xor value.fpHi)
                lo = Hash128.mix64((k * 0x517cc1b727220a95L) xor value.fpLo)
                hash = (hi xor (hi ushr 32) xor lo xor (lo ushr 32)).toInt()
            } else {
                val vh = value.hashCode()
                val vhl = vh.toLong()
                hi = Hash128.mix64((k shl 32) xor vhl)
                lo = Hash128.mix64((vhl shl 32) xor (k * 0x517cc1b727220a95L))
                hash = (key * 31) xor vh
            }
        }
    }

    private class Branch<V : Any>(
        val bitmap: Int,
        val children: Array<Node<V>>,
        override val hash: Int,
        override val hi: Long,
        override val lo: Long
    ) : Node<V>

    override val fpHi: Long get() = root?.hi ?: 0L
    override val fpLo: Long get() = root?.lo ?: 0L

    fun isEmpty(): Boolean = size == 0

    fun isNotEmpty(): Boolean = size > 0

    operator fun get(key: Int): V? {
        var cur = root ?: return null
        var shift = 0
        while (true) {
            when (cur) {
                is Leaf -> return if (cur.key == key) cur.value else null
                is Branch -> {
                    val bit = 1 shl ((key ushr shift) and 0x1F)
                    if ((cur.bitmap and bit) == 0) return null
                    val idx = Integer.bitCount(cur.bitmap and (bit - 1))
                    cur = cur.children[idx]
                    shift += 5
                }
            }
        }
    }

    operator fun contains(key: Int): Boolean = get(key) != null

    fun put(key: Int, value: V): PersistentIntMap<V> {
        val added = BooleanArray(1)
        val newRoot = insert(root, key, value, 0, added)
        if (newRoot === root) return this
        return PersistentIntMap(newRoot, if (added[0]) size + 1 else size)
    }

    fun putAll(entries: Map<Int, V>): PersistentIntMap<V> {
        var cur = this
        for ((k, v) in entries) cur = cur.put(k, v)
        return cur
    }

    fun forEach(action: (Int, V) -> Unit) {
        if (root != null) visit(root, action)
    }

    /**
     * Invokes [action] for every key present in both [prev] and `this` whose value changed.
     * Short-circuits shared subtrees via pointer identity (`===`) in O(log32 N) per updated key
     * and skips newly inserted subtrees in O(1).
     */
    fun forEachUpdatedSince(prev: PersistentIntMap<V>, action: (key: Int, oldVal: V, newVal: V) -> Unit) {
        val pRoot = prev.root
        val nRoot = this.root
        if (pRoot === nRoot || pRoot == null || nRoot == null) return
        diffUpdated(pRoot, nRoot, 0, action)
    }

    fun values(): List<V> {
        if (root == null) return emptyList()
        val out = ArrayList<V>(size)
        visit(root) { _, v -> out.add(v) }
        return out
    }

    fun toMap(): Map<Int, V> {
        if (root == null) return emptyMap()
        val out = HashMap<Int, V>(size * 2)
        visit(root) { k, v -> out[k] = v }
        return out
    }

    override fun hashCode(): Int = root?.hash ?: 0

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PersistentIntMap<*>) return false
        if (size != other.size) return false
        if (hashCode() != other.hashCode()) return false
        if (fpHi != other.fpHi || fpLo != other.fpLo) return false
        return nodesEqual(root, other.root)
    }

    private fun visit(node: Node<V>, action: (Int, V) -> Unit) {
        when (node) {
            is Leaf -> action(node.key, node.value)
            is Branch -> {
                for (c in node.children) visit(c, action)
            }
        }
    }

    private fun getFrom(start: Node<V>, key: Int, startShift: Int): V? {
        var cur = start
        var shift = startShift
        while (true) {
            when (cur) {
                is Leaf -> return if (cur.key == key) cur.value else null
                is Branch -> {
                    val bit = 1 shl ((key ushr shift) and 0x1F)
                    if ((cur.bitmap and bit) == 0) return null
                    val idx = Integer.bitCount(cur.bitmap and (bit - 1))
                    cur = cur.children[idx]
                    shift += 5
                }
            }
        }
    }

    private fun diffUpdated(
        prev: Node<V>,
        next: Node<V>,
        shift: Int,
        action: (Int, V, V) -> Unit
    ) {
        if (prev === next) return
        when {
            prev is Leaf -> {
                val nv = getFrom(next, prev.key, shift)
                if (nv != null && nv !== prev.value && nv != prev.value) {
                    action(prev.key, prev.value, nv)
                }
            }
            next is Leaf -> {
                val pv = getFrom(prev, next.key, shift)
                if (pv != null && pv !== next.value && pv != next.value) {
                    action(next.key, pv, next.value)
                }
            }
            prev is Branch && next is Branch -> {
                var rem = prev.bitmap
                var pIdx = 0
                while (rem != 0) {
                    val bit = rem and -rem
                    rem = rem xor bit
                    val pChild = prev.children[pIdx++]
                    if ((next.bitmap and bit) != 0) {
                        val nIdx = Integer.bitCount(next.bitmap and (bit - 1))
                        val nChild = next.children[nIdx]
                        if (pChild !== nChild) {
                            diffUpdated(pChild, nChild, shift + 5, action)
                        }
                    }
                }
            }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun insert(
        node: Node<V>?,
        key: Int,
        value: V,
        shift: Int,
        added: BooleanArray
    ): Node<V> {
        if (node == null) {
            added[0] = true
            return Leaf(key, value)
        }
        return when (node) {
            is Leaf -> {
                if (node.key == key) {
                    if (node.value == value) node else Leaf(key, value)
                } else {
                    added[0] = true
                    mergeLeaves(node, Leaf(key, value), shift)
                }
            }
            is Branch -> {
                val bit = 1 shl ((key ushr shift) and 0x1F)
                val idx = Integer.bitCount(node.bitmap and (bit - 1))
                if ((node.bitmap and bit) != 0) {
                    val oldChild = node.children[idx]
                    val newChild = insert(oldChild, key, value, shift + 5, added)
                    if (newChild === oldChild) return node
                    val nextChildren = node.children.copyOf()
                    nextChildren[idx] = newChild
                    Branch(
                        node.bitmap,
                        nextChildren,
                        node.hash - oldChild.hash + newChild.hash,
                        node.hi - oldChild.hi + newChild.hi,
                        node.lo - oldChild.lo + newChild.lo
                    )
                } else {
                    added[0] = true
                    val leaf = Leaf(key, value)
                    val oldLen = node.children.size
                    val nextChildren = arrayOfNulls<Node<V>>(oldLen + 1)
                    System.arraycopy(node.children, 0, nextChildren, 0, idx)
                    nextChildren[idx] = leaf
                    System.arraycopy(node.children, idx, nextChildren, idx + 1, oldLen - idx)
                    Branch(
                        node.bitmap or bit,
                        nextChildren as Array<Node<V>>,
                        node.hash + leaf.hash,
                        node.hi + leaf.hi,
                        node.lo + leaf.lo
                    )
                }
            }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun mergeLeaves(a: Leaf<V>, b: Leaf<V>, shift: Int): Node<V> {
        val segA = (a.key ushr shift) and 0x1F
        val segB = (b.key ushr shift) and 0x1F
        if (segA == segB) {
            val child = mergeLeaves(a, b, shift + 5)
            val arr = arrayOf<Node<*>>(child) as Array<Node<V>>
            return Branch(1 shl segA, arr, child.hash, child.hi, child.lo)
        }
        val bitA = 1 shl segA
        val bitB = 1 shl segB
        val arr = if (segA < segB) {
            arrayOf<Node<*>>(a, b) as Array<Node<V>>
        } else {
            arrayOf<Node<*>>(b, a) as Array<Node<V>>
        }
        return Branch(bitA or bitB, arr, a.hash + b.hash, a.hi + b.hi, a.lo + b.lo)
    }

    private fun nodesEqual(a: Node<*>?, b: Node<*>?): Boolean {
        if (a === b) return true
        if (a == null || b == null) return false
        if (a.hash != b.hash || a.hi != b.hi || a.lo != b.lo) return false
        return when {
            a is Leaf<*> && b is Leaf<*> -> a.key == b.key && a.value == b.value
            a is Branch<*> && b is Branch<*> -> {
                if (a.bitmap != b.bitmap || a.children.size != b.children.size) return false
                for (i in a.children.indices) {
                    if (!nodesEqual(a.children[i], b.children[i])) return false
                }
                true
            }
            else -> false
        }
    }

    companion object {
        private val EMPTY = PersistentIntMap<Any>(null, 0)

        @Suppress("UNCHECKED_CAST")
        fun <V : Any> empty(): PersistentIntMap<V> = EMPTY as PersistentIntMap<V>
    }
}
