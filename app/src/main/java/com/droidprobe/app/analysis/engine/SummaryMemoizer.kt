package com.droidprobe.app.analysis.engine

import com.droidprobe.app.analysis.ir.DexBytecodeSource

/**
 * Exact, un-widened demand-driven memoization support for [UnifiedEngine]:
 * 1. Global `<clinit>` static-field + reachable-heap template memoization ([ClinitSummary]).
 * 2. Guarded, multi-path reactive interprocedural summary tabulation ([SummaryEntry] /
 *    [MethodReturnSummary]) applied uniformly to ALL DEX bytecode with zero library blocklists,
 *    zero widening, zero CFG merging, and zero arbitrary caps.
 *
 * Soundness guarantees:
 * - Receiver subgraphs are hashed structurally (alpha-equivalent to allocation IDs) over fields
 *   accessible to the callee's class hierarchy.
 * - Every virtual/interface dispatch and `instanceof`/`check-cast` on the receiver is recorded
 *   and verified against any reusing caller's concrete receiver class before applying a summary.
 * - Multi-path callees publish every distinct return summary reactively to all waiting callers.
 */
internal object SummaryMemoizer {
    const val TEMPLATE_THIS_ID: Int = -2
    private const val TEMPLATE_STATIC_BASE: Int = -10
    private val EMPTY_INTS = IntArray(0)

    const val FORBIDDEN_SUMMARY_TAINT: Long =
        TaintBits.ATTACKER_MASK or TaintBits.SENSITIVE_DATA_MASK or TaintBits.SENSITIVE_KEY_LITERAL

    const val FORBIDDEN_SUMMARY_FLAGS: Int =
        ObjFlags.INTENT_INCOMING or ObjFlags.URI_INCOMING

    data class SummaryKey(
        val methodId: Int,
        val nonRecvArgsFpHi: Long,
        val nonRecvArgsFpLo: Long,
        val recvSubgraphFpHi: Long,
        val recvSubgraphFpLo: Long
    ) {
        override fun hashCode(): Int {
            var h = methodId
            h = 31 * h + (nonRecvArgsFpHi xor (nonRecvArgsFpHi ushr 32)).toInt()
            h = 31 * h + (nonRecvArgsFpLo xor (nonRecvArgsFpLo ushr 32)).toInt()
            h = 31 * h + (recvSubgraphFpHi xor (recvSubgraphFpHi ushr 32)).toInt()
            h = 31 * h + (recvSubgraphFpLo xor (recvSubgraphFpLo ushr 32)).toInt()
            return h
        }
    }

    class ClinitSummary(
        val staticEntries: List<Pair<Int, SymVal>>,
        val templateObjs: Array<HeapObj>,
        val initClasses: IntArray
    )

    class MethodReturnSummary(
        val dispatchedSigs: IntArray,
        val expectedTargets: IntArray,
        val instanceOfClassIds: IntArray,
        val instanceOfExpected: BooleanArray,
        val returnVal: SymVal,
        val thisFieldsWritten: Map<String, SymVal>,
        val writtenStatics: List<Pair<Int, SymVal>>,
        val templateObjs: Array<HeapObj>,
        val staticRefFids: IntArray,
        val initClasses: IntArray,
        val fpHi: Long,
        val fpLo: Long
    ) {
        fun matchesReceiver(source: DexBytecodeSource, receiverClassId: Int): Boolean {
            if (receiverClassId < 0) {
                return dispatchedSigs.isEmpty() && instanceOfClassIds.isEmpty()
            }
            for (i in dispatchedSigs.indices) {
                val resolved = source.resolveConcreteMethod(receiverClassId, dispatchedSigs[i])
                if (resolved != expectedTargets[i]) return false
            }
            for (i in instanceOfClassIds.indices) {
                val actual = source.isSubclassOfId(receiverClassId, instanceOfClassIds[i])
                if (actual != instanceOfExpected[i]) return false
            }
            return true
        }

        fun matchesCaller(
            source: DexBytecodeSource,
            receiverClassId: Int,
            baseStatics: PersistentIntMap<SymVal>,
            baseHeap: PersistentIntMap<HeapObj>
        ): Boolean {
            if (!matchesReceiver(source, receiverClassId)) return false
            for (fid in staticRefFids) {
                val sv = baseStatics[fid] ?: return false
                if (sv.objId < 0 || sv.objId !in baseHeap) return false
            }
            return true
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is MethodReturnSummary) return false
            return fpHi == other.fpHi && fpLo == other.fpLo
        }

        override fun hashCode(): Int = (fpHi xor (fpHi ushr 32) xor fpLo xor (fpLo ushr 32)).toInt()
    }

    class SummaryEntry(
        val key: SummaryKey,
        val ownerEpId: Long,
        val ownerGroupOrdinal: Int,
        val thisObjId: Int,
        val entryNextAllocId: Int,
        val entryChannelHops: Int,
        val initialThisFields: Map<String, SymVal>,
        val entryInitClasses: PersistentIntMap<Unit>,
        val entryCryptoState: PathCryptoState = PathCryptoState.EMPTY
    ) {
        var uncacheable: Boolean = false
        var forkedOrPending: Boolean = false
        var isCompleteSinglePure: Boolean = false
        val dispatchedVirtualSigs = HashMap<Int, Int>(4)
        val instanceOfChecks = HashMap<Int, Boolean>(2)
        val writtenStaticFids = HashSet<Int>(4)
        val returns = ArrayList<MethodReturnSummary>(2)
        private val seenReturnFps = HashSet<MethodReturnSummary>(4)
        val waiters = ArrayList<Any>(4)
        val yieldedPathIds = HashSet<Long>(4)

        fun recordVirtualOnThis(sigId: Int, resolvedTargetMid: Int) {
            val prev = dispatchedVirtualSigs[sigId]
            if (prev == null) {
                dispatchedVirtualSigs[sigId] = resolvedTargetMid
            } else if (prev != resolvedTargetMid) {
                uncacheable = true
            }
        }

        fun recordInstanceOfOnThis(targetClassId: Int, result: Boolean) {
            val prev = instanceOfChecks[targetClassId]
            if (prev == null) {
                instanceOfChecks[targetClassId] = result
            } else if (prev != result) {
                uncacheable = true
            }
        }

        fun addReturnIfNew(summary: MethodReturnSummary): Boolean {
            if (!seenReturnFps.add(summary)) return false
            returns.add(summary)
            return true
        }
    }

    /** Computes an alpha-equivalent 128-bit fingerprint of `rootObjId`'s reachable heap subgraph. */
    fun computeReceiverSubgraphFp(
        allowedFieldNames: Set<String>,
        rootObjId: Int,
        heap: PersistentIntMap<HeapObj>
    ): Pair<Long, Long>? {
        val rootObj = heap[rootObjId] ?: return null
        if ((rootObj.taint and FORBIDDEN_SUMMARY_TAINT) != 0L) return null
        if ((rootObj.flags and FORBIDDEN_SUMMARY_FLAGS) != 0) return null

        val canonMap = HashMap<Int, Int>(16)
        canonMap[rootObjId] = TEMPLATE_THIS_ID
        val queue = ArrayList<Int>(16)
        var qHead = 0
        var nextCanon = 0

        fun canonId(oid: Int): Int {
            if (oid < 0) return oid
            val existing = canonMap[oid]
            if (existing != null) return existing
            val c = nextCanon++
            canonMap[oid] = c
            queue.add(oid)
            return c
        }

        var h1 = Hash128.SEED_HI
        var h2 = Hash128.SEED_LO

        fun mixSymVal(v: SymVal): Boolean {
            if ((v.taint and FORBIDDEN_SUMMARY_TAINT) != 0L) return false
            val cid = canonId(v.objId)
            val norm = if (cid == v.objId) v else v.copy(objId = cid)
            h1 = Hash128.combineHi(h1, norm.fpHi)
            h2 = Hash128.combineLo(h2, norm.fpLo)
            return true
        }

        // Hash root object's hierarchy-accessible fields (scalar entries commutatively, object refs canonically sorted)
        if (rootObj.fields.isNotEmpty()) {
            var scalarHi = 0L
            var scalarLo = 0L
            var objEntries: ArrayList<Map.Entry<String, SymVal>>? = null
            for (e in rootObj.fields.entries) {
                if (e.key !in allowedFieldNames) continue
                val fv = e.value
                if ((fv.taint and FORBIDDEN_SUMMARY_TAINT) != 0L) return null
                if (fv.objId >= 0) {
                    (objEntries ?: ArrayList<Map.Entry<String, SymVal>>(4).also { objEntries = it }).add(e)
                } else {
                    scalarHi += Hash128.mix64(Hash128.stringHi(e.key) xor fv.fpHi)
                    scalarLo += Hash128.mix64(Hash128.stringLo(e.key) xor fv.fpLo)
                }
            }
            if (scalarHi != 0L || scalarLo != 0L) {
                h1 = Hash128.combineHi(h1, scalarHi)
                h2 = Hash128.combineLo(h2, scalarLo)
            }
            if (objEntries != null) {
                if (objEntries!!.size > 1) objEntries!!.sortBy { it.key }
                for (e in objEntries!!) {
                    h1 = Hash128.combineHi(h1, Hash128.stringHi(e.key))
                    h2 = Hash128.combineLo(h2, Hash128.stringLo(e.key))
                    if (!mixSymVal(e.value)) return null
                }
            }
        }

        // Traverse reachable child heap objects in canonical discovery order (no FIFO: indexed cursor)
        while (qHead < queue.size) {
            val oid = queue[qHead++]
            val obj = heap[oid] ?: continue
            if ((obj.taint and FORBIDDEN_SUMMARY_TAINT) != 0L) return null
            if ((obj.flags and FORBIDDEN_SUMMARY_FLAGS) != 0) return null
            val hdr = (obj.concreteClassId.toLong() shl 32) xor
                (obj.flags.toLong() shl 8) xor
                (obj.arrayLength?.toLong() ?: -1L)
            h1 = Hash128.combineHi(h1, hdr)
            h2 = Hash128.combineLo(h2, obj.taint)
            if (obj.stringContent != null) {
                h1 = Hash128.combineHi(h1, Hash128.stringHi(obj.stringContent))
                h2 = Hash128.combineLo(h2, Hash128.stringLo(obj.stringContent))
            }
            if (obj.fields.isNotEmpty()) {
                var scalarHi = 0L
                var scalarLo = 0L
                var objEntries: ArrayList<Map.Entry<String, SymVal>>? = null
                for (e in obj.fields.entries) {
                    val fv = e.value
                    if ((fv.taint and FORBIDDEN_SUMMARY_TAINT) != 0L) return null
                    if (fv.objId >= 0) {
                        (objEntries ?: ArrayList<Map.Entry<String, SymVal>>(4).also { objEntries = it }).add(e)
                    } else {
                        scalarHi += Hash128.mix64(Hash128.stringHi(e.key) xor fv.fpHi)
                        scalarLo += Hash128.mix64(Hash128.stringLo(e.key) xor fv.fpLo)
                    }
                }
                if (scalarHi != 0L || scalarLo != 0L) {
                    h1 = Hash128.combineHi(h1, scalarHi)
                    h2 = Hash128.combineLo(h2, scalarLo)
                }
                if (objEntries != null) {
                    if (objEntries!!.size > 1) objEntries!!.sortBy { it.key }
                    for (e in objEntries!!) {
                        h1 = Hash128.combineHi(h1, Hash128.stringHi(e.key))
                        h2 = Hash128.combineLo(h2, Hash128.stringLo(e.key))
                        if (!mixSymVal(e.value)) return null
                    }
                }
            }
            if (!obj.arrayElems.isEmpty()) {
                var ok = true
                obj.arrayElems.forEach { idx, ev ->
                    if (ok) {
                        h1 = Hash128.combineHi(h1, idx.toLong())
                        if (!mixSymVal(ev)) ok = false
                    }
                }
                if (!ok) return null
            }
            obj.arrayUnknown?.let { if (!mixSymVal(it)) return null }
            if (obj.mapEntries.isNotEmpty()) {
                var scalarHi = 0L
                var scalarLo = 0L
                var objKeySumHi = 0L
                var objKeySumLo = 0L
                var objValEntries: ArrayList<Map.Entry<String, SymVal>>? = null
                for (e in obj.mapEntries.entries) {
                    val mk = e.key
                    val mv = e.value
                    if ((mv.taint and FORBIDDEN_SUMMARY_TAINT) != 0L) return null
                    if (mk.startsWith("\$obj:")) {
                        val kOid = mk.substring(5).toIntOrNull()
                        val kCanon = if (kOid != null) canonId(kOid) else -1
                        val vCid = canonId(mv.objId)
                        val vNorm = if (vCid == mv.objId) mv else mv.copy(objId = vCid)
                        objKeySumHi += Hash128.combineHi(kCanon.toLong(), vNorm.fpHi)
                        objKeySumLo += Hash128.combineLo(kCanon.toLong(), vNorm.fpLo)
                    } else if (mv.objId >= 0) {
                        (objValEntries ?: ArrayList<Map.Entry<String, SymVal>>(4).also { objValEntries = it }).add(e)
                    } else {
                        scalarHi += Hash128.mix64(Hash128.stringHi(mk) xor mv.fpHi)
                        scalarLo += Hash128.mix64(Hash128.stringLo(mk) xor mv.fpLo)
                    }
                }
                if (scalarHi != 0L || scalarLo != 0L) {
                    h1 = Hash128.combineHi(h1, scalarHi)
                    h2 = Hash128.combineLo(h2, scalarLo)
                }
                if (objValEntries != null) {
                    if (objValEntries!!.size > 1) objValEntries!!.sortBy { it.key }
                    for (e in objValEntries!!) {
                        h1 = Hash128.combineHi(h1, Hash128.stringHi(e.key))
                        h2 = Hash128.combineLo(h2, Hash128.stringLo(e.key))
                        if (!mixSymVal(e.value)) return null
                    }
                }
                if (objKeySumHi != 0L || objKeySumLo != 0L) {
                    h1 = Hash128.combineHi(h1, objKeySumHi)
                    h2 = Hash128.combineLo(h2, objKeySumLo)
                }
            }
            obj.mapUnknown?.let { if (!mixSymVal(it)) return null }
            for (lv in obj.listEntries) {
                if (!mixSymVal(lv)) return null
            }
            obj.listUnknown?.let { if (!mixSymVal(it)) return null }
        }
        return h1 to h2
    }

    fun collectHierarchyFieldNames(source: DexBytecodeSource, classId: Int): Set<String> {
        val out = HashSet<String>(16)
        var cur = classId
        val visited = HashSet<Int>(8)
        while (cur >= 0 && visited.add(cur) && source.isDefinedInDex(cur)) {
            val meta = source.classMeta(cur)
            for (fid in meta.fieldIds) {
                val fm = source.fieldMeta(fid)
                if (!fm.isStatic) out.add(fm.name)
            }
            cur = meta.superClassId
        }
        return out
    }

    /**
     * Extracts a compact template subgraph remapping `pinnedThisObjId -> TEMPLATE_THIS_ID` and
     * newly allocated objects (`oid >= entryNextAllocId`) to `0..n-1`.
     * Returns `null` if the template would need to clone a pre-existing external object
     * (`0 <= oid < entryNextAllocId && oid != pinnedThisObjId`), which would violate Java
     * reference identity (`==`) and aliasing (e.g. static `Enum` constants or singletons).
     */
    fun extractTemplate(
        heap: PersistentIntMap<HeapObj>,
        pinnedThisObjId: Int,
        returnVal: SymVal,
        thisFieldsWritten: Map<String, SymVal>,
        writtenStatics: List<Pair<Int, SymVal>>,
        entryNextAllocId: Int = 0,
        statics: PersistentIntMap<SymVal> = PersistentIntMap.empty()
    ): ExtractedTemplate? {
        val oidToLocal = HashMap<Int, Int>(16)
        if (pinnedThisObjId >= 0) oidToLocal[pinnedThisObjId] = TEMPLATE_THIS_ID
        val orderedOldIds = ArrayList<Int>(16)
        var preExistingOidToFid: HashMap<Int, Int>? = null
        val staticRefFids = ArrayList<Int>(4)
        val fidToStaticLocal = HashMap<Int, Int>(4)
        var escapedPreExisting = false

        fun remapId(oid: Int): Int {
            if (oid < 0) return oid
            val existing = oidToLocal[oid]
            if (existing != null) return existing
            if (oid < entryNextAllocId) {
                if (preExistingOidToFid == null) {
                    val map = HashMap<Int, Int>(16)
                    statics.forEach { fid, sv ->
                        if (sv.objId in 0 until entryNextAllocId && sv.objId != pinnedThisObjId) {
                            map.putIfAbsent(sv.objId, fid)
                        }
                    }
                    preExistingOidToFid = map
                }
                val staticFid = preExistingOidToFid!![oid]
                if (staticFid != null) {
                    val localStatic = fidToStaticLocal.getOrPut(staticFid) {
                        val idx = staticRefFids.size
                        staticRefFids.add(staticFid)
                        TEMPLATE_STATIC_BASE - idx
                    }
                    oidToLocal[oid] = localStatic
                    return localStatic
                }
                escapedPreExisting = true
                return -1
            }
            if (oid !in heap) return -1
            val idx = orderedOldIds.size
            oidToLocal[oid] = idx
            orderedOldIds.add(oid)
            return idx
        }

        fun remapVal(v: SymVal): SymVal {
            if (v.objId < 0) return v
            val nr = remapId(v.objId)
            return if (nr == v.objId) v else v.copy(objId = nr)
        }

        val remappedRet = remapVal(returnVal)
        if (escapedPreExisting) return null
        val remappedThisFields = if (thisFieldsWritten.isEmpty()) {
            emptyMap()
        } else {
            val m = HashMap<String, SymVal>(thisFieldsWritten.size * 2)
            for ((k, v) in thisFieldsWritten) m[k] = remapVal(v)
            m
        }
        val remappedStatics = if (writtenStatics.isEmpty()) {
            emptyList()
        } else {
            writtenStatics.map { (fid, v) -> fid to remapVal(v) }
        }

        // Expand transitive closure of template objects (indexed cursor, zero FIFO)
        val rawObjs = ArrayList<HeapObj>(16)
        var cursor = 0
        while (cursor < orderedOldIds.size) {
            val oldId = orderedOldIds[cursor++]
            val obj = heap[oldId]!!
            val nextFields = if (obj.fields.isEmpty()) emptyMap() else obj.fields.mapValues { (_, v) -> remapVal(v) }
            var nextArr = PersistentIntMap.empty<SymVal>()
            obj.arrayElems.forEach { k, v -> nextArr = nextArr.put(k, remapVal(v)) }
            val nextArrUnk = obj.arrayUnknown?.let { remapVal(it) }
            val nextMap = if (obj.mapEntries.isEmpty()) emptyMap() else {
                val m = HashMap<String, SymVal>(obj.mapEntries.size * 2)
                for ((k, v) in obj.mapEntries) {
                    val nk = if (k.startsWith("\$obj:")) {
                        val kOid = k.substring(5).toIntOrNull()
                        if (kOid != null) "\$obj:${remapId(kOid)}" else k
                    } else k
                    m[nk] = remapVal(v)
                }
                m
            }
            val nextMapUnk = obj.mapUnknown?.let { remapVal(it) }
            val nextList = if (obj.listEntries.isEmpty()) emptyList() else obj.listEntries.map { remapVal(it) }
            val nextListUnk = obj.listUnknown?.let { remapVal(it) }
            rawObjs.add(
                obj.copy(
                    fields = nextFields,
                    arrayElems = nextArr,
                    arrayUnknown = nextArrUnk,
                    mapEntries = nextMap,
                    mapUnknown = nextMapUnk,
                    listEntries = nextList,
                    listUnknown = nextListUnk
                )
            )
            if (escapedPreExisting) return null
        }
        if (escapedPreExisting) return null
        return ExtractedTemplate(
            returnVal = remappedRet,
            thisFieldsWritten = remappedThisFields,
            writtenStatics = remappedStatics,
            templateObjs = rawObjs.toTypedArray(),
            staticRefFids = if (staticRefFids.isEmpty()) EMPTY_INTS else staticRefFids.toIntArray()
        )
    }

    class ExtractedTemplate(
        val returnVal: SymVal,
        val thisFieldsWritten: Map<String, SymVal>,
        val writtenStatics: List<Pair<Int, SymVal>>,
        val templateObjs: Array<HeapObj>,
        val staticRefFids: IntArray = EMPTY_INTS
    )

    class InstantiatedTemplate(
        val returnVal: SymVal,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val nextAllocId: Int
    )

    /** Instantiates a template into a caller's `(heap, statics, nextAllocId, callerThisObjId)`. */
    fun instantiateTemplate(
        baseHeap: PersistentIntMap<HeapObj>,
        baseStatics: PersistentIntMap<SymVal>,
        baseNextAllocId: Int,
        callerThisObjId: Int,
        returnVal: SymVal,
        thisFieldsWritten: Map<String, SymVal>,
        writtenStatics: List<Pair<Int, SymVal>>,
        templateObjs: Array<HeapObj>,
        staticRefFids: IntArray = EMPTY_INTS
    ): InstantiatedTemplate {
        val base = baseNextAllocId
        fun mapId(localId: Int): Int = when {
            localId == TEMPLATE_THIS_ID -> callerThisObjId
            localId <= TEMPLATE_STATIC_BASE -> {
                val fid = staticRefFids[TEMPLATE_STATIC_BASE - localId]
                baseStatics[fid]?.objId ?: -1
            }
            localId >= 0 -> base + localId
            else -> localId
        }

        fun mapVal(v: SymVal): SymVal {
            if (v.objId == -1) return v
            val nr = mapId(v.objId)
            return if (nr == v.objId) v else v.copy(objId = nr)
        }

        var h = baseHeap
        for (i in templateObjs.indices) {
            val obj = templateObjs[i]
            val nextFields = if (obj.fields.isEmpty()) emptyMap() else obj.fields.mapValues { (_, v) -> mapVal(v) }
            var nextArr = PersistentIntMap.empty<SymVal>()
            obj.arrayElems.forEach { k, v -> nextArr = nextArr.put(k, mapVal(v)) }
            val nextArrUnk = obj.arrayUnknown?.let { mapVal(it) }
            val nextMap = if (obj.mapEntries.isEmpty()) emptyMap() else {
                val m = HashMap<String, SymVal>(obj.mapEntries.size * 2)
                for ((k, v) in obj.mapEntries) {
                    val nk = if (k.startsWith("\$obj:")) {
                        val kLocal = k.substring(5).toIntOrNull()
                        if (kLocal != null) "\$obj:${mapId(kLocal)}" else k
                    } else k
                    m[nk] = mapVal(v)
                }
                m
            }
            val nextMapUnk = obj.mapUnknown?.let { mapVal(it) }
            val nextList = if (obj.listEntries.isEmpty()) emptyList() else obj.listEntries.map { mapVal(it) }
            val nextListUnk = obj.listUnknown?.let { mapVal(it) }
            h = h.put(
                base + i,
                obj.copy(
                    fields = nextFields,
                    arrayElems = nextArr,
                    arrayUnknown = nextArrUnk,
                    mapEntries = nextMap,
                    mapUnknown = nextMapUnk,
                    listEntries = nextList,
                    listUnknown = nextListUnk
                )
            )
        }

        if (callerThisObjId >= 0 && thisFieldsWritten.isNotEmpty()) {
            val curThis = h[callerThisObjId]
            if (curThis != null) {
                val merged = HashMap<String, SymVal>(curThis.fields.size + thisFieldsWritten.size)
                merged.putAll(curThis.fields)
                for ((k, v) in thisFieldsWritten) merged[k] = mapVal(v)
                h = h.put(callerThisObjId, curThis.copy(fields = merged))
            }
        }

        var st = baseStatics
        for ((fid, sv) in writtenStatics) {
            st = st.put(fid, mapVal(sv))
        }

        return InstantiatedTemplate(
            returnVal = mapVal(returnVal),
            heap = h,
            statics = st,
            nextAllocId = base + templateObjs.size
        )
    }

    fun buildMethodReturnSummary(
        entry: SummaryEntry,
        returnVal: SymVal,
        heap: PersistentIntMap<HeapObj>,
        statics: PersistentIntMap<SymVal>,
        initClasses: PersistentIntMap<Unit>
    ): MethodReturnSummary? {
        val thisFieldsWritten = HashMap<String, SymVal>()
        if (entry.thisObjId >= 0) {
            val curFields = heap[entry.thisObjId]?.fields.orEmpty()
            for ((k, v) in curFields) {
                if (entry.initialThisFields[k] != v) {
                    thisFieldsWritten[k] = v
                }
            }
        }
        val staticsList = if (entry.writtenStaticFids.isEmpty()) {
            emptyList()
        } else {
            val out = ArrayList<Pair<Int, SymVal>>(entry.writtenStaticFids.size)
            for (fid in entry.writtenStaticFids) {
                statics[fid]?.let { out.add(fid to it) }
            }
            out
        }
        val tpl = extractTemplate(
            heap = heap,
            pinnedThisObjId = entry.thisObjId,
            returnVal = returnVal,
            thisFieldsWritten = thisFieldsWritten,
            writtenStatics = staticsList,
            entryNextAllocId = entry.entryNextAllocId,
            statics = statics
        ) ?: return null
        val sigKeys = entry.dispatchedVirtualSigs.keys.toIntArray().also { it.sort() }
        val sigVals = IntArray(sigKeys.size) { entry.dispatchedVirtualSigs[sigKeys[it]]!! }
        val instKeys = entry.instanceOfChecks.keys.toIntArray().also { it.sort() }
        val instVals = BooleanArray(instKeys.size) { entry.instanceOfChecks[instKeys[it]]!! }
        val newlyInit = ArrayList<Int>(4)
        initClasses.forEach { c, _ ->
            if (c !in entry.entryInitClasses) newlyInit.add(c)
        }
        val initArr = newlyInit.toIntArray().also { it.sort() }

        var h1 = Hash128.combineHi(Hash128.SEED_HI, tpl.returnVal.fpHi)
        var h2 = Hash128.combineLo(Hash128.SEED_LO, tpl.returnVal.fpLo)
        for ((k, v) in tpl.thisFieldsWritten.entries.sortedBy { it.key }) {
            h1 = Hash128.combineHi(h1, Hash128.stringHi(k))
            h1 = Hash128.combineHi(h1, v.fpHi)
            h2 = Hash128.combineLo(h2, Hash128.stringLo(k))
            h2 = Hash128.combineLo(h2, v.fpLo)
        }
        for (obj in tpl.templateObjs) {
            h1 = Hash128.combineHi(h1, obj.fpHi)
            h2 = Hash128.combineLo(h2, obj.fpLo)
        }
        for (fid in tpl.staticRefFids) {
            h1 = Hash128.combineHi(h1, fid.toLong())
            h2 = Hash128.combineLo(h2, fid.toLong() xor 0x5555_AAAAL)
        }
        return MethodReturnSummary(
            dispatchedSigs = sigKeys,
            expectedTargets = sigVals,
            instanceOfClassIds = instKeys,
            instanceOfExpected = instVals,
            returnVal = tpl.returnVal,
            thisFieldsWritten = tpl.thisFieldsWritten,
            writtenStatics = tpl.writtenStatics,
            templateObjs = tpl.templateObjs,
            staticRefFids = tpl.staticRefFids,
            initClasses = initArr,
            fpHi = h1,
            fpLo = h2
        )
    }
}
