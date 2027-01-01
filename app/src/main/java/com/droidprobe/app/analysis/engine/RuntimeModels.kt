package com.droidprobe.app.analysis.engine

import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.analysis.observers.ApkResourceContext
import com.droidprobe.app.analysis.observers.ObserverEvent
import java.net.URI

/** Result of modeling a bootclasspath (Android OS / JDK) API call along an exact fair-BFS path. */
sealed interface ModelOutcome {
    data object NotModeled : ModelOutcome

    class Handled(
        val returnVals: List<SymVal>,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val cryptoState: PathCryptoState,
        val publishedChannels: List<Pair<ChannelStore.ChannelKey, SymVal>> = emptyList(),
        val readChannelKeys: List<ChannelStore.ChannelKey> = emptyList(),
        val readBaseTaint: Long = 0L,
        val readBaseTag: String? = null,
        val readExtraKey: String? = null,
        val readOwnerClassId: Int = -1,
        val readAsIncomingParcelable: Boolean = false,
        val wakeupPrefListeners: Set<Int> = emptySet(),
        val registeredDynamicReceiverClassId: Int = -1,
        val mayThrowArrayOob: Boolean = false,
        val channelBridges: List<Pair<ChannelStore.ChannelKey, ChannelStore.ChannelKey>> = emptyList()
    ) : ModelOutcome

    class DispatchDex(
        val targetMethodIds: IntArray,
        val callArgs: List<SymVal>,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val cryptoState: PathCryptoState,
        val overrideReturnVal: SymVal? = null,
        val publishedChannels: List<Pair<ChannelStore.ChannelKey, SymVal>> = emptyList()
    ) : ModelOutcome

    class Throws(
        val exceptionClassId: Int,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val cryptoState: PathCryptoState
    ) : ModelOutcome
}

/**
 * Exact semantic models for **Android OS / JDK bootclasspath APIs absent from the APK's DEX**
 * (plus Android `BootClassLoader` parent-first delegation for core OS packages).
 *
 * Strictly obeys AGENTS.md Rule 2: never intercepts or skips any DEX-defined app or library class
 * (`androidx.*`, `android.support.*`, GMS, Kotlin stdlib, OkHttp, Retrofit, etc. are always traced
 * directly through their DEX bytecode).
 */
class RuntimeModels(
    private val source: DexBytecodeSource,
    private val resources: ApkResourceContext,
    private val channels: ChannelStore,
    private val emitEvent: (ObserverEvent) -> Unit
) {

    fun tryModelInvoke(
        callerMethodId: Int,
        callerClassId: Int,
        rootMethodId: Int,
        rootClassId: Int,
        instrIdx: Int,
        calleeMethodId: Int,
        isStaticInvoke: Boolean,
        args: List<SymVal>,
        heap: PersistentIntMap<HeapObj>,
        statics: PersistentIntMap<SymVal>,
        cryptoState: PathCryptoState,
        emitSinks: Boolean,
        allocSiteId: () -> Int
    ): ModelOutcome {
        val mMeta = source.methodMeta(calleeMethodId)
        val ownerId = mMeta.definingClassId
        val dc = source.classDescriptor(ownerId)
        val mn = mMeta.name
        val params = mMeta.paramDescriptors
        val retDesc = mMeta.returnDescriptor

        // Android BootClassLoader parent-first delegation: true OS/JDK packages shadow any DEX stub
        // (e.g. DroidBench Obfuscation1 bundling a stub android.telephony.TelephonyManager).
        // However, for polymorphic JDK interfaces/collections (Map$Entry, Iterator, List, Map,
        // Comparable, etc.) invoked on a concrete DEX class that implements the method in DEX
        // (e.g. SafeIterableMap$Entry.getValue(), SafeIterableMap$ListIterator.next(), ArrayMap),
        // JVM virtual/interface dispatch MUST run the concrete DEX implementation.
        if (isBootClassLoaderOwner(dc)) {
            if (!isStaticInvoke && dc in POLYMORPHIC_JDK_INTERFACES) {
                val recvCid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { heap[it]?.concreteClassId } ?: -1
                if (recvCid >= 0 && source.isDefinedInDex(recvCid) && !isBootClassLoaderOwner(source.classDescriptor(recvCid))) {
                    val dexImpl = source.resolveConcreteMethod(recvCid, source.methodSigId(calleeMethodId))
                    if (dexImpl >= 0) return ModelOutcome.NotModeled
                }
            }
            val res = modelBootclasspathSpecific(
                callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc,
                isStaticInvoke, args, heap, statics, cryptoState, emitSinks, allocSiteId
            )
            if (res != null) return res
            if (!source.isDefinedInDex(ownerId)) {
                return modelBootclasspathFallback(
                    callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc,
                    args, heap, statics, cryptoState, emitSinks
                )
            }
        }

        // Never intercept DEX-defined classes EXCEPT inherited bootclasspath methods
        // that are NOT overridden with an implementation in DEX.
        if (source.isDefinedInDex(ownerId)) {
            if (!isStaticInvoke && mn == "getClass" && params.isEmpty()) {
                val res = modelBootclasspathSpecific(
                    callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                    "Ljava/lang/Object;", mn, params, retDesc, false,
                    args, heap, statics, cryptoState, emitSinks, allocSiteId
                )
                if (res != null) return res
            }
            val concrete = source.resolveConcreteMethod(ownerId, source.methodSigId(calleeMethodId))
            if (concrete >= 0) return ModelOutcome.NotModeled
            val ancestors = orderedBootclasspathAncestors(ownerId)
            if (ancestors.isEmpty()) return ModelOutcome.NotModeled
            for (bootOwner in ancestors) {
                val res = modelBootclasspathSpecific(
                    callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, bootOwner, mn, params, retDesc,
                    isStaticInvoke, args, heap, statics, cryptoState, emitSinks, allocSiteId
                )
                if (res != null) return res
            }
            return modelBootclasspathFallback(
                callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, ancestors.first(), mn, params, retDesc,
                args, heap, statics, cryptoState, emitSinks
            )
        }

        return modelBootclasspathSpecific(
            callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc,
            isStaticInvoke, args, heap, statics, cryptoState, emitSinks, allocSiteId
        ) ?: modelBootclasspathFallback(
            callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc,
            args, heap, statics, cryptoState, emitSinks
        )
    }

    /** True Android OS / JDK bootclasspath packages resolved parent-first by BootClassLoader. */
    private fun isBootClassLoaderOwner(dc: String): Boolean {
        if (dc.startsWith("Landroid/support/") ||
            dc.startsWith("Landroid/arch/") ||
            dc.startsWith("Landroid/databinding/")
        ) {
            return false
        }
        return dc.startsWith("[") ||
            dc.startsWith("Ljava/") ||
            dc.startsWith("Ljavax/") ||
            dc.startsWith("Landroid/") ||
            dc.startsWith("Ldalvik/") ||
            dc.startsWith("Lorg/apache/http/") ||
            dc.startsWith("Lorg/json/")
    }

    private fun orderedBootclasspathAncestors(dexClassId: Int): List<String> {
        val out = ArrayList<String>(4)
        val seen = HashSet<Int>(8)
        var cur = source.classMeta(dexClassId).superClassId
        while (cur >= 0 && seen.add(cur)) {
            val meta = source.classMeta(cur)
            if (!meta.isDefinedInDex && meta.descriptor != "Ljava/lang/Object;") {
                out.add(meta.descriptor)
            }
            cur = meta.superClassId
        }
        for (ancId in source.ancestorIds(dexClassId)) {
            if (seen.add(ancId) && !source.isDefinedInDex(ancId)) {
                val desc = source.classDescriptor(ancId)
                if (desc != "Ljava/lang/Object;") out.add(desc)
            }
        }
        return out
    }

    private class CallCtx(
        var heap: PersistentIntMap<HeapObj>,
        var statics: PersistentIntMap<SymVal>,
        var crypto: PathCryptoState,
        val published: MutableList<Pair<ChannelStore.ChannelKey, SymVal>> = ArrayList(),
        val readKeys: MutableList<ChannelStore.ChannelKey> = ArrayList(),
        var readBaseTaint: Long = 0L,
        var readBaseTag: String? = null,
        var readExtraKey: String? = null,
        var readOwnerClassId: Int = -1,
        var readAsIncomingParcelable: Boolean = false,
        val wakeupPrefListeners: MutableSet<Int> = LinkedHashSet(),
        var registeredDynamicReceiverClassId: Int = -1,
        var mayThrowArrayOob: Boolean = false,
        val channelBridges: MutableList<Pair<ChannelStore.ChannelKey, ChannelStore.ChannelKey>> = ArrayList()
    ) {
        fun updateObj(objId: Int, fn: (HeapObj) -> HeapObj) {
            if (objId < 0) return
            val prev = heap[objId] ?: return
            heap = heap.put(objId, fn(prev))
        }

        fun updateOrCreateObj(objId: Int, defaultClassId: Int, fn: (HeapObj) -> HeapObj) {
            if (objId < 0) return
            val prev = heap[objId] ?: HeapObj(concreteClassId = defaultClassId)
            heap = heap.put(objId, fn(prev))
        }
    }

    private fun modelBootclasspathSpecific(
        callerMethodId: Int,
        callerClassId: Int,
        rootMethodId: Int,
        rootClassId: Int,
        instrIdx: Int,
        dc: String,
        mn: String,
        params: Array<String>,
        retDesc: String,
        isStaticInvoke: Boolean,
        args: List<SymVal>,
        heap: PersistentIntMap<HeapObj>,
        statics: PersistentIntMap<SymVal>,
        cryptoState: PathCryptoState,
        emitSinks: Boolean,
        allocSiteId: () -> Int
    ): ModelOutcome? {
        val ctx = CallCtx(heap, statics, cryptoState)

        fun emitOne(ret: SymVal): ModelOutcome.Handled {
            emitEvent(
                ObserverEvent.InvokeEvent(
                    callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                    dc, mn, params, retDesc, args, ctx.heap, ret, emitSinks
                )
            )
            return ModelOutcome.Handled(
                returnVals = listOf(ret),
                heap = ctx.heap,
                statics = ctx.statics,
                cryptoState = ctx.crypto,
                publishedChannels = ctx.published,
                readChannelKeys = ctx.readKeys,
                readBaseTaint = ctx.readBaseTaint,
                readBaseTag = ctx.readBaseTag,
                readExtraKey = ctx.readExtraKey,
                readOwnerClassId = ctx.readOwnerClassId,
                readAsIncomingParcelable = ctx.readAsIncomingParcelable,
                wakeupPrefListeners = ctx.wakeupPrefListeners,
                registeredDynamicReceiverClassId = ctx.registeredDynamicReceiverClassId,
                mayThrowArrayOob = ctx.mayThrowArrayOob,
                channelBridges = ctx.channelBridges
            )
        }

        fun emitMany(rets: List<SymVal>): ModelOutcome.Handled {
            val list = if (rets.isEmpty()) listOf(SymVal.UNKNOWN) else rets
            emitEvent(
                ObserverEvent.InvokeEvent(
                    callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                    dc, mn, params, retDesc, args, ctx.heap, list.first(), emitSinks
                )
            )
            return ModelOutcome.Handled(
                returnVals = list,
                heap = ctx.heap,
                statics = ctx.statics,
                cryptoState = ctx.crypto,
                publishedChannels = ctx.published,
                readChannelKeys = ctx.readKeys,
                readBaseTaint = ctx.readBaseTaint,
                readBaseTag = ctx.readBaseTag,
                readExtraKey = ctx.readExtraKey,
                readOwnerClassId = ctx.readOwnerClassId,
                readAsIncomingParcelable = ctx.readAsIncomingParcelable,
                wakeupPrefListeners = ctx.wakeupPrefListeners,
                registeredDynamicReceiverClassId = ctx.registeredDynamicReceiverClassId,
                mayThrowArrayOob = ctx.mayThrowArrayOob,
                channelBridges = ctx.channelBridges
            )
        }

        // ==================== 1. String & CharSequence ====================
        if (dc == "Ljava/lang/String;" || dc == "Ljava/lang/CharSequence;") {
            val res = modelString(callerMethodId, callerClassId, mn, isStaticInvoke, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }

        // ==================== 2. StringBuilder / StringBuffer ====================
        if (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") {
            val res = modelStringBuilder(dc, mn, args, ctx)
            if (res != null) return emitOne(res)
        }

        // ==================== 3. Object, Enum & Boxed Primitives ====================
        if (!isStaticInvoke && mn == "clone" && params.isEmpty()) {
            val recv = args.firstOrNull()
            val srcObj = if (recv != null && recv.objId >= 0) ctx.heap[recv.objId] else null
            if (srcObj != null) {
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, srcObj.copy())
                return emitOne(SymVal.obj(id, srcObj.taint).copy(sourceTags = srcObj.sourceTags))
            }
            return emitOne(recv ?: SymVal.UNKNOWN)
        }
        if (dc == "Ljava/lang/Object;" && mn == "getClass" && args.isNotEmpty()) {
            val recv = args[0]
            val cid = when {
                recv.objId >= 0 -> ctx.heap[recv.objId]?.concreteClassId ?: -1
                recv.strVal != null -> source.classIdOf("Ljava/lang/String;")
                else -> -1
            }
            return emitOne(if (cid >= 0) SymVal.classConst(cid) else SymVal.NON_NULL_UNKNOWN)
        }
        if (dc == "Ljava/lang/Object;" && mn == "toString" && !isStaticInvoke && args.isNotEmpty()) {
            val recv = args[0]
            val recvCid = if (recv.objId >= 0) ctx.heap[recv.objId]?.concreteClassId ?: -1 else -1
            if (recvCid >= 0 && source.isDefinedInDex(recvCid) && !isBootClassLoaderOwner(source.classDescriptor(recvCid))) {
                val dexImpl = source.resolveConcreteMethod(recvCid, source.internSignature("toString", emptyList(), "Ljava/lang/String;"))
                if (dexImpl >= 0) return ModelOutcome.NotModeled
            }
            val t = DomainOps.combinedTaint(recv, ctx.heap)
            val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
            val s = DomainOps.stringOf(recv, ctx.heap)
            val out = if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags)
            else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
            return emitOne(out.withExtraProvenance(recv.extraKeyTag, recv.extraOwnerClassId))
        }
        if (dc == "Ljava/lang/Object;" && mn == "equals" && args.size >= 2) {
            val a0 = args[0]
            val a1 = args[1]
            if (a0.extraKeyTag != null || a1.extraKeyTag != null || a0.strVal != null || a1.strVal != null ||
                "Intent.getAction()" in a0.sourceTags || "Intent.getAction()" in a1.sourceTags
            ) {
                emitEvent(ObserverEvent.StringCompareEvent(callerMethodId, callerClassId, a0, a1))
            }
            val eq = evalExactEquals(a0, a1, ctx.heap, nullSafe = false)
            return emitOne(if (eq != null) SymVal.intConst(if (eq) 1L else 0L) else SymVal.INT_UNKNOWN)
        }
        if (dc == "Ljava/lang/Comparable;" && mn == "compareTo" && args.size >= 2) {
            val a0 = args[0]
            val a1 = args[1]
            val o0 = a0.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal")?.intVal }
            val o1 = a1.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal")?.intVal }
            if (o0 != null && o1 != null) return emitOne(SymVal.intConst(o0 - o1))
            val s0 = DomainOps.exactStringOf(a0, ctx.heap)
            val s1 = DomainOps.exactStringOf(a1, ctx.heap)
            if (s0 != null && s1 != null) return emitOne(SymVal.intConst(s0.compareTo(s1).toLong()))
            val i0 = a0.intVal
            val i1 = a1.intVal
            if (i0 != null && i1 != null) return emitOne(SymVal.intConst(i0.compareTo(i1).toLong()))
            return emitOne(SymVal.INT_UNKNOWN)
        }
        if (dc == "Ljava/lang/Enum;") {
            when (mn) {
                "<init>" -> {
                    if (args.size >= 3 && args[0].objId >= 0) {
                        ctx.updateObj(args[0].objId) {
                            it.copy(fields = it.fields + ("\$enumName" to args[1]) + ("\$enumOrdinal" to args[2]))
                        }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "ordinal" -> {
                    val ord = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal") }
                    return emitOne(ord ?: SymVal.INT_UNKNOWN)
                }
                "name", "toString" -> {
                    val nm = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumName") }
                    return emitOne(nm ?: SymVal.NON_NULL_UNKNOWN)
                }
                "compareTo" -> {
                    if (args.size >= 2) {
                        val o0 = args[0].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal")?.intVal }
                        val o1 = args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal")?.intVal }
                        if (o0 != null && o1 != null) return emitOne(SymVal.intConst(o0 - o1))
                    }
                    return emitOne(SymVal.INT_UNKNOWN)
                }
                "equals" -> {
                    if (args.size >= 2) {
                        val eq = evalExactEquals(args[0], args[1], ctx.heap, nullSafe = false)
                        if (eq != null) return emitOne(SymVal.intConst(if (eq) 1L else 0L))
                    }
                    return emitOne(SymVal.INT_UNKNOWN)
                }
            }
        }
        if (dc in BOXED_CLASSES) {
            if (mn == "<init>" && args.size >= 2) {
                val v = args[1]
                val t = DomainOps.combinedTaint(v, ctx.heap)
                ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + ("\$val" to v), taint = it.taint or t) }
                return emitOne(SymVal.UNKNOWN)
            }
            if (mn == "valueOf" && args.isNotEmpty()) {
                val arg = args[0]
                if (dc == "Ljava/lang/String;") return emitOne(arg)
                return emitOne(arg.copy(nullness = Nullness.NON_NULL))
            }
            if (mn in UNBOX_METHODS && args.isNotEmpty()) {
                val a0 = args[0]
                val fv = if (a0.objId >= 0) ctx.heap[a0.objId]?.fields?.get("\$val") else null
                return emitOne(fv ?: a0)
            }
            if (mn == "toString" && args.isNotEmpty()) {
                val v = args[0]
                val fv = if (v.objId >= 0) ctx.heap[v.objId]?.fields?.get("\$val") else null
                val eff = fv ?: v
                val s = eff.intVal?.toString() ?: DomainOps.stringOf(eff, ctx.heap)
                val out = if (s != null) SymVal.strConst(s, eff.taint).copy(sourceTags = eff.sourceTags)
                else SymVal(nullness = Nullness.NON_NULL, taint = eff.taint, sourceTags = eff.sourceTags)
                return emitOne(out.withExtraProvenance(eff.extraKeyTag, eff.extraOwnerClassId))
            }
            if (mn == "parseInt" || mn == "parseLong" || mn == "parseShort" || mn == "parseByte" ||
                mn == "parseBoolean" || mn == "parseFloat" || mn == "parseDouble"
            ) {
                val a0 = args.getOrNull(0)
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                val parsed = when (mn) {
                    "parseBoolean" -> s?.let { if (it.equals("true", ignoreCase = true)) 1L else 0L }
                    "parseInt", "parseLong", "parseShort", "parseByte" -> s?.toLongOrNull()
                    else -> null
                }
                val base = if (parsed != null) {
                    SymVal.intConst(parsed, t, tags)
                } else {
                    SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                }
                return emitOne(base.withExtraProvenance(a0?.extraKeyTag, a0?.extraOwnerClassId ?: -1))
            }
        }

        // ==================== 4. Arrays / reflect.Array / System.arraycopy / ByteBuffer / Base64 ====================
        if (dc == "Ljava/lang/reflect/Array;" && mn == "newInstance") {
            val outerId = allocSiteId()
            val innerId = allocSiteId()
            ctx.heap = ctx.heap
                .put(innerId, HeapObj(source.classIdOf("[Ljava/lang/Object;")))
                .put(
                    outerId,
                    HeapObj(
                        concreteClassId = source.classIdOf("[[Ljava/lang/Object;"),
                        arrayElems = PersistentIntMap.empty<SymVal>().put(0, SymVal.obj(innerId)),
                        arrayUnknown = SymVal.obj(innerId)
                    )
                )
            return emitOne(SymVal.obj(outerId))
        }
        if (dc == "Ljava/lang/System;" && mn == "arraycopy" && args.size >= 5) {
            val src = args[0]
            val srcPos = args[1].intVal?.toInt()
            val dst = args[2]
            val dstPos = args[3].intVal?.toInt()
            val len = args[4].intVal?.toInt()
            val srcObj = if (src.objId >= 0) ctx.heap[src.objId] else null
            val srcTaint = DomainOps.combinedTaint(src, ctx.heap)
            val srcTags = DomainOps.combinedSourceTags(src, ctx.heap)
            if (dst.objId >= 0) {
                ctx.updateObj(dst.objId) { dstObj ->
                    var nextElems = dstObj.arrayElems
                    var nextUnknown = dstObj.arrayUnknown
                    if (srcObj != null && srcPos != null && dstPos != null && len != null && srcPos >= 0 && dstPos >= 0 && len >= 0) {
                        for (k in 0 until len) {
                            val ev = srcObj.arrayElems[srcPos + k] ?: srcObj.arrayUnknown ?: continue
                            nextElems = nextElems.put(dstPos + k, ev)
                        }
                    } else if (srcObj != null) {
                        nextUnknown = SymVal(taint = srcTaint, sourceTags = srcTags)
                    }
                    dstObj.copy(
                        arrayElems = nextElems,
                        arrayUnknown = nextUnknown,
                        taint = (dstObj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or srcTaint,
                        sourceTags = dstObj.sourceTags + srcTags,
                        stringContent = srcObj?.stringContent ?: dstObj.stringContent
                    )
                }
            }
            ctx.mayThrowArrayOob = srcPos == null || dstPos == null || len == null
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc == "Ljava/util/Arrays;") {
            when (mn) {
                "copyOf", "copyOfRange" -> {
                    val src = args.getOrNull(0)
                    val srcObj = if (src != null && src.objId >= 0) ctx.heap[src.objId] else null
                    val id = allocSiteId()
                    if (srcObj != null) {
                        ctx.heap = ctx.heap.put(id, srcObj.copy())
                        return emitOne(SymVal.obj(id, srcObj.taint).copy(sourceTags = srcObj.sourceTags))
                    }
                    val t = DomainOps.combinedTaint(src, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(src, ctx.heap)
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), taint = t, sourceTags = tags))
                    return emitOne(SymVal.obj(id, t).copy(sourceTags = tags))
                }
                "fill" -> {
                    val arr = args.getOrNull(0)
                    val fillVal = args.lastOrNull()
                    val t = DomainOps.combinedTaint(fillVal, ctx.heap)
                    val origin = if (fillVal?.intVal != null) TaintBits.BYTE_CONSTANT else TaintBits.byteOriginOf(t)
                    if (arr != null && arr.objId >= 0) {
                        ctx.updateObj(arr.objId) {
                            it.copy(
                                arrayUnknown = fillVal ?: it.arrayUnknown,
                                taint = (it.taint and TaintBits.BYTE_ZERO_INIT.inv()) or t or origin
                            )
                        }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "asList" -> {
                    val arr = args.getOrNull(0)
                    val arrObj = if (arr != null && arr.objId >= 0) ctx.heap[arr.objId] else null
                    val entries = ArrayList<SymVal>()
                    if (arrObj != null) {
                        val n = arrObj.arrayLength ?: arrObj.arrayElems.size
                        for (k in 0 until n) {
                            arrObj.arrayElems[k]?.let { entries.add(it) }
                        }
                    }
                    val id = allocSiteId()
                    val t = DomainOps.combinedTaint(arr, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(arr, ctx.heap)
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/List;"),
                            listEntries = entries,
                            listUnknown = arrObj?.arrayUnknown,
                            taint = t,
                            sourceTags = tags
                        )
                    )
                    return emitOne(SymVal.obj(id, t).copy(sourceTags = tags))
                }
                "toString" -> {
                    val src = args.getOrNull(0)
                    return emitOne(
                        SymVal(
                            nullness = Nullness.NON_NULL,
                            taint = DomainOps.combinedTaint(src, ctx.heap),
                            sourceTags = DomainOps.combinedSourceTags(src, ctx.heap)
                        )
                    )
                }
            }
        }
        if (dc == "Ljava/nio/ByteBuffer;" || dc == "Ljava/nio/CharBuffer;") {
            val res = modelByteBuffer(dc, mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }
        if (dc == "Landroid/util/Base64;" || dc == "Ljava/util/Base64\$Decoder;" || dc == "Ljava/util/Base64\$Encoder;") {
            val dataArg = if (isStaticInvoke) args.getOrNull(0) else args.getOrNull(1)
            val t = DomainOps.combinedTaint(dataArg, ctx.heap)
            val tags = DomainOps.combinedSourceTags(dataArg, ctx.heap)
            if (retDesc == "[B") {
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), taint = t, sourceTags = tags))
                return emitOne(SymVal.obj(id, t).copy(sourceTags = tags))
            }
            return emitOne(SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
        }

        // ==================== 5. Collections, Maps & Iterators ====================
        if (dc in LIST_CLASSES) {
            val res = modelList(dc, mn, params, args, ctx, allocSiteId)
            if (res != null) return emitMany(res)
        }
        if (dc == "Ljava/util/Iterator;" || dc == "Ljava/util/ListIterator;") {
            val recv = args.firstOrNull()
            val obj = if (recv != null && recv.objId >= 0) ctx.heap[recv.objId] else null
            return when (mn) {
                "hasNext" -> {
                    if (obj == null) return emitOne(SymVal.INT_UNKNOWN)
                    val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                    when {
                        idx < obj.listEntries.size -> emitOne(SymVal.intConst(1L))
                        obj.listUnknown != null -> emitOne(SymVal.INT_UNKNOWN)
                        else -> emitOne(SymVal.intConst(0L))
                    }
                }
                "next" -> {
                    if (obj != null) {
                        val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                        if (idx < obj.listEntries.size) {
                            val elem = obj.listEntries[idx]
                            ctx.updateObj(recv!!.objId) {
                                it.copy(fields = it.fields + ("\$iterIdx" to SymVal.intConst((idx + 1).toLong())))
                            }
                            return emitOne(elem)
                        }
                        obj.listUnknown?.let { return emitOne(it) }
                        return emitOne(SymVal(taint = obj.taint, sourceTags = obj.sourceTags))
                    }
                    emitOne(SymVal.UNKNOWN)
                }
                "hasPrevious" -> {
                    if (obj == null) return emitOne(SymVal.INT_UNKNOWN)
                    val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                    emitOne(SymVal.intConst(if (idx > 0) 1L else 0L))
                }
                "previous" -> {
                    if (obj != null) {
                        val idx = (obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0) - 1
                        if (idx in obj.listEntries.indices) {
                            val elem = obj.listEntries[idx]
                            ctx.updateObj(recv!!.objId) {
                                it.copy(fields = it.fields + ("\$iterIdx" to SymVal.intConst(idx.toLong())))
                            }
                            return emitOne(elem)
                        }
                        obj.listUnknown?.let { return emitOne(it) }
                    }
                    emitOne(SymVal.UNKNOWN)
                }
                else -> emitOne(SymVal.UNKNOWN)
            }
        }
        if (dc in MAP_CLASSES) {
            val res = modelMap(mn, params, args, ctx, allocSiteId)
            if (res != null) return emitMany(res)
        }
        if (dc == "Ljava/util/Map\$Entry;") {
            val obj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            return when (mn) {
                "getKey" -> emitOne(obj?.fields?.get("\$key") ?: SymVal(taint = obj?.taint ?: 0L, sourceTags = obj?.sourceTags.orEmpty()))
                "getValue" -> emitOne(obj?.fields?.get("\$val") ?: SymVal(taint = obj?.taint ?: 0L, sourceTags = obj?.sourceTags.orEmpty()))
                else -> null
            }
        }
        if (dc == "Ljava/util/Collections;") {
            when (mn) {
                "emptyList", "emptySet" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(if (mn == "emptySet") "Ljava/util/Set;" else "Ljava/util/List;")))
                    return emitOne(SymVal.obj(id))
                }
                "emptyMap" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/util/Map;")))
                    return emitOne(SymVal.obj(id))
                }
                "emptyIterator", "emptyListIterator" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/Iterator;"),
                            fields = mapOf("\$iterIdx" to SymVal.intConst(0L))
                        )
                    )
                    return emitOne(SymVal.obj(id))
                }
                "singletonList", "singleton" -> {
                    val elem = args.getOrNull(0) ?: SymVal.UNKNOWN
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf(if (mn == "singleton") "Ljava/util/Set;" else "Ljava/util/List;"),
                            listEntries = listOf(elem),
                            taint = DomainOps.combinedTaint(elem, ctx.heap),
                            sourceTags = DomainOps.combinedSourceTags(elem, ctx.heap)
                        )
                    )
                    return emitOne(SymVal.obj(id))
                }
                "singletonMap" -> {
                    val k = mapKeyOf(args.getOrNull(0), ctx.heap)
                    val v = args.getOrNull(1) ?: SymVal.UNKNOWN
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/Map;"),
                            mapEntries = if (k != null) mapOf(k to v) else emptyMap(),
                            mapUnknown = if (k == null) v else null,
                            taint = DomainOps.combinedTaint(v, ctx.heap),
                            sourceTags = DomainOps.combinedSourceTags(v, ctx.heap)
                        )
                    )
                    return emitOne(SymVal.obj(id))
                }
                "unmodifiableList", "unmodifiableSet", "unmodifiableCollection", "unmodifiableMap",
                "synchronizedList", "synchronizedSet", "synchronizedCollection", "synchronizedMap" -> {
                    return emitOne(args.getOrNull(0) ?: SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/util/Arrays;" && mn == "asList" && args.isNotEmpty()) {
            val arrVal = args[0]
            val arrObj = if (arrVal.objId >= 0) ctx.heap[arrVal.objId] else null
            val id = allocSiteId()
            val entries = ArrayList<SymVal>()
            if (arrObj != null && arrObj.arrayLength != null && arrObj.arrayLength >= 0) {
                for (i in 0 until arrObj.arrayLength) {
                    entries.add(arrObj.arrayElems[i] ?: arrObj.arrayUnknown ?: SymVal.NULL)
                }
            } else if (arrObj != null) {
                arrObj.arrayElems.forEach { _, v -> entries.add(v) }
            }
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.classIdOf("Ljava/util/List;"),
                    listEntries = entries,
                    listUnknown = if (arrObj == null || arrObj.arrayLength == null) arrObj?.arrayUnknown ?: SymVal.UNKNOWN else null,
                    taint = DomainOps.combinedTaint(arrVal, ctx.heap),
                    sourceTags = DomainOps.combinedSourceTags(arrVal, ctx.heap)
                )
            )
            return emitOne(SymVal.obj(id))
        }

        // ==================== 6. Reflection (Class / Method / Field / Constructor) ====================
        if (dc == "Ljava/lang/Class;" || dc == "Ljava/lang/ClassLoader;" ||
            dc == "Ldalvik/system/DexClassLoader;" || dc == "Ldalvik/system/PathClassLoader;" ||
            dc == "Ljava/lang/reflect/Method;" || dc == "Ljava/lang/reflect/Field;" ||
            dc == "Ljava/lang/reflect/Constructor;"
        ) {
            val res = modelReflection(
                callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                dc, mn, params, retDesc, isStaticInvoke, args, ctx, emitSinks, allocSiteId
            )
            if (res != null) return res
        }

        // ==================== 7. Reference / Atomic / ThreadLocal / Thread / Executor / AsyncTask / Handler / Messenger ====================
        if (dc == "Ljava/lang/ref/Reference;" ||
            dc == "Ljava/lang/ref/WeakReference;" ||
            dc == "Ljava/lang/ref/SoftReference;" ||
            dc == "Ljava/lang/ref/PhantomReference;"
        ) {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    val referent = args.getOrNull(1) ?: SymVal.NULL
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$referent" to referent)) }
                    return emitOne(SymVal.UNKNOWN)
                }
                "get" -> {
                    val ref = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$referent") }
                    return emitOne(ref ?: SymVal.NULL)
                }
                "clear" -> {
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$referent" to SymVal.NULL)) }
                    return emitOne(SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/util/concurrent/atomic/AtomicReference;" ||
            dc == "Ljava/util/concurrent/atomic/AtomicInteger;" ||
            dc == "Ljava/util/concurrent/atomic/AtomicLong;" ||
            dc == "Ljava/util/concurrent/atomic/AtomicBoolean;"
        ) {
            val isRef = dc.endsWith("AtomicReference;")
            val defVal = if (isRef) SymVal.NULL else SymVal.intConst(0L)
            val recv = args.firstOrNull()
            val curVal = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$atomicVal") } ?: defVal
            when (mn) {
                "<init>" -> {
                    val initV = args.getOrNull(1) ?: defVal
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$atomicVal" to initV)) }
                    return emitOne(SymVal.UNKNOWN)
                }
                "get" -> return emitOne(curVal)
                "set", "lazySet" -> {
                    val nv = args.getOrNull(1) ?: defVal
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$atomicVal" to nv)) }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getAndSet" -> {
                    val nv = args.getOrNull(1) ?: defVal
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$atomicVal" to nv)) }
                    return emitOne(curVal)
                }
                "compareAndSet", "weakCompareAndSet" -> {
                    val exp = args.getOrNull(1) ?: SymVal.UNKNOWN
                    val upd = args.getOrNull(2) ?: defVal
                    val eq = exactAtomicEquals(curVal, exp)
                    return when (eq) {
                        true -> {
                            ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$atomicVal" to upd)) }
                            emitOne(SymVal.intConst(1L))
                        }
                        false -> emitOne(SymVal.intConst(0L))
                        null -> {
                            ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$atomicVal" to upd)) }
                            emitOne(SymVal.intConst(1L))
                        }
                    }
                }
                "incrementAndGet", "decrementAndGet", "addAndGet", "getAndIncrement", "getAndDecrement", "getAndAdd" -> {
                    val delta = when (mn) {
                        "incrementAndGet", "getAndIncrement" -> 1L
                        "decrementAndGet", "getAndDecrement" -> -1L
                        else -> args.getOrNull(1)?.intVal
                    }
                    val nv = if (curVal.intVal != null && delta != null) SymVal.intConst(curVal.intVal + delta) else SymVal.INT_UNKNOWN
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$atomicVal" to nv)) }
                    return emitOne(if (mn.startsWith("get")) curVal else nv)
                }
            }
        }
        if (dc == "Ljava/util/concurrent/atomic/AtomicReferenceFieldUpdater;" ||
            dc == "Ljava/util/concurrent/atomic/AtomicIntegerFieldUpdater;" ||
            dc == "Ljava/util/concurrent/atomic/AtomicLongFieldUpdater;"
        ) {
            val isRef = dc.endsWith("AtomicReferenceFieldUpdater;")
            val defVal = if (isRef) SymVal.NULL else SymVal.intConst(0L)
            if (mn == "newUpdater" && isStaticInvoke) {
                val fieldName = args.lastOrNull()?.let { DomainOps.exactStringOf(it, ctx.heap) }
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(concreteClassId = source.classIdOf(dc), stringContent = fieldName)
                )
                return emitOne(SymVal.obj(id))
            }
            val updater = args.firstOrNull()
            val fieldName = updater?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
            val target = args.getOrNull(1)
            val targetOid = target?.objId ?: -1
            if (fieldName != null && targetOid >= 0) {
                val curVal = ctx.heap[targetOid]?.fields?.get(fieldName) ?: defVal
                when (mn) {
                    "get" -> return emitOne(curVal)
                    "set", "lazySet" -> {
                        val nv = args.getOrNull(2) ?: defVal
                        ctx.updateObj(targetOid) { it.copy(fields = it.fields + (fieldName to nv)) }
                        return emitOne(SymVal.UNKNOWN)
                    }
                    "getAndSet" -> {
                        val nv = args.getOrNull(2) ?: defVal
                        ctx.updateObj(targetOid) { it.copy(fields = it.fields + (fieldName to nv)) }
                        return emitOne(curVal)
                    }
                    "compareAndSet", "weakCompareAndSet" -> {
                        val exp = args.getOrNull(2) ?: SymVal.UNKNOWN
                        val upd = args.getOrNull(3) ?: defVal
                        val eq = exactAtomicEquals(curVal, exp)
                        return when (eq) {
                            true -> {
                                ctx.updateObj(targetOid) { it.copy(fields = it.fields + (fieldName to upd)) }
                                emitOne(SymVal.intConst(1L))
                            }
                            false -> emitOne(SymVal.intConst(0L))
                            null -> {
                                ctx.updateObj(targetOid) { it.copy(fields = it.fields + (fieldName to upd)) }
                                emitOne(SymVal.intConst(1L))
                            }
                        }
                    }
                    "incrementAndGet", "decrementAndGet", "addAndGet", "getAndIncrement", "getAndDecrement", "getAndAdd" -> {
                        val delta = when (mn) {
                            "incrementAndGet", "getAndIncrement" -> 1L
                            "decrementAndGet", "getAndDecrement" -> -1L
                            else -> args.getOrNull(2)?.intVal
                        }
                        val nv = if (curVal.intVal != null && delta != null) SymVal.intConst(curVal.intVal + delta) else SymVal.INT_UNKNOWN
                        ctx.updateObj(targetOid) { it.copy(fields = it.fields + (fieldName to nv)) }
                        return emitOne(if (mn.startsWith("get")) curVal else nv)
                    }
                }
            }
        }
        if (dc == "Ljava/util/concurrent/atomic/AtomicReferenceArray;" ||
            dc == "Ljava/util/concurrent/atomic/AtomicIntegerArray;" ||
            dc == "Ljava/util/concurrent/atomic/AtomicLongArray;"
        ) {
            val isRef = dc.endsWith("AtomicReferenceArray;")
            val defVal = if (isRef) SymVal.NULL else SymVal.intConst(0L)
            val recv = args.firstOrNull()
            val recvOid = recv?.objId ?: -1
            when (mn) {
                "<init>" -> {
                    val a1 = args.getOrNull(1)
                    val arrLen = when {
                        a1?.intVal != null -> a1.intVal.toInt().coerceAtLeast(0)
                        a1 != null && a1.objId >= 0 -> ctx.heap[a1.objId]?.arrayLength
                        else -> null
                    }
                    val initElems = if (a1 != null && a1.objId >= 0) ctx.heap[a1.objId]?.arrayElems ?: PersistentIntMap.empty() else PersistentIntMap.empty()
                    ctx.updateObj(recvOid) { it.copy(arrayLength = arrLen, arrayElems = initElems) }
                    return emitOne(SymVal.UNKNOWN)
                }
                "length" -> {
                    val len = recvOid.takeIf { it >= 0 }?.let { ctx.heap[it]?.arrayLength }
                    return emitOne(if (len != null) SymVal.intConst(len.toLong()) else SymVal.INT_UNKNOWN)
                }
                "get" -> {
                    val idx = args.getOrNull(1)?.intVal?.toInt()
                    val obj = if (recvOid >= 0) ctx.heap[recvOid] else null
                    val out = when {
                        obj == null -> if (isRef) SymVal.UNKNOWN else SymVal.INT_UNKNOWN
                        idx != null -> obj.arrayElems[idx] ?: obj.arrayUnknown ?: defVal
                        else -> obj.arrayUnknown ?: if (obj.arrayElems.isEmpty()) defVal else SymVal.UNKNOWN
                    }
                    return emitOne(out)
                }
                "set", "lazySet" -> {
                    val idx = args.getOrNull(1)?.intVal?.toInt()
                    val nv = args.getOrNull(2) ?: defVal
                    ctx.updateObj(recvOid) { obj ->
                        if (idx != null) obj.copy(arrayElems = obj.arrayElems.put(idx, nv))
                        else obj.copy(arrayUnknown = nv)
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getAndSet" -> {
                    val idx = args.getOrNull(1)?.intVal?.toInt()
                    val nv = args.getOrNull(2) ?: defVal
                    val obj = if (recvOid >= 0) ctx.heap[recvOid] else null
                    val cur = if (obj != null && idx != null) obj.arrayElems[idx] ?: obj.arrayUnknown ?: defVal else defVal
                    ctx.updateObj(recvOid) { o ->
                        if (idx != null) o.copy(arrayElems = o.arrayElems.put(idx, nv))
                        else o.copy(arrayUnknown = nv)
                    }
                    return emitOne(cur)
                }
                "compareAndSet", "weakCompareAndSet" -> {
                    val idx = args.getOrNull(1)?.intVal?.toInt()
                    val exp = args.getOrNull(2) ?: SymVal.UNKNOWN
                    val upd = args.getOrNull(3) ?: defVal
                    val obj = if (recvOid >= 0) ctx.heap[recvOid] else null
                    val cur = if (obj != null && idx != null) obj.arrayElems[idx] ?: obj.arrayUnknown ?: defVal else SymVal.UNKNOWN
                    return when (exactAtomicEquals(cur, exp)) {
                        true -> {
                            ctx.updateObj(recvOid) { o ->
                                if (idx != null) o.copy(arrayElems = o.arrayElems.put(idx, upd))
                                else o.copy(arrayUnknown = upd)
                            }
                            emitOne(SymVal.intConst(1L))
                        }
                        false -> emitOne(SymVal.intConst(0L))
                        null -> {
                            ctx.updateObj(recvOid) { o ->
                                if (idx != null) o.copy(arrayElems = o.arrayElems.put(idx, upd))
                                else o.copy(arrayUnknown = upd)
                            }
                            emitOne(SymVal.intConst(1L))
                        }
                    }
                }
                "incrementAndGet", "decrementAndGet", "addAndGet", "getAndIncrement", "getAndDecrement", "getAndAdd" -> {
                    val idx = args.getOrNull(1)?.intVal?.toInt()
                    val delta = when (mn) {
                        "incrementAndGet", "getAndIncrement" -> 1L
                        "decrementAndGet", "getAndDecrement" -> -1L
                        else -> args.getOrNull(2)?.intVal
                    }
                    val obj = if (recvOid >= 0) ctx.heap[recvOid] else null
                    val cur = if (obj != null && idx != null) obj.arrayElems[idx] ?: obj.arrayUnknown ?: defVal else SymVal.INT_UNKNOWN
                    val nv = if (cur.intVal != null && delta != null) SymVal.intConst(cur.intVal + delta) else SymVal.INT_UNKNOWN
                    ctx.updateObj(recvOid) { o ->
                        if (idx != null) o.copy(arrayElems = o.arrayElems.put(idx, nv))
                        else o.copy(arrayUnknown = nv)
                    }
                    return emitOne(if (mn.startsWith("get")) cur else nv)
                }
            }
        }
        if (dc == "Ljava/lang/ThreadLocal;") {
            val recv = args.firstOrNull()
            when (mn) {
                "set" -> {
                    val v = args.getOrNull(1) ?: SymVal.UNKNOWN
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$tl" to v)) }
                    return emitOne(SymVal.UNKNOWN)
                }
                "get" -> {
                    val fv = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$tl") else null }
                    return emitOne(fv ?: SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/os/Looper;") {
            val isBgRoot = source.methodMeta(rootMethodId).name in BACKGROUND_ROOT_METHODS
            when (mn) {
                "getMainLooper" -> {
                    val existing = ctx.statics[SYNTH_MAIN_LOOPER_FID]
                    if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                        return emitOne(existing)
                    }
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/os/Looper;")))
                    val v = SymVal.obj(id)
                    ctx.statics = ctx.statics.put(SYNTH_MAIN_LOOPER_FID, v)
                    return emitOne(v)
                }
                "myLooper" -> {
                    if (!isBgRoot) {
                        val existing = ctx.statics[SYNTH_MAIN_LOOPER_FID]
                        if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                            return emitOne(existing)
                        }
                        val id = allocSiteId()
                        ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/os/Looper;")))
                        val v = SymVal.obj(id)
                        ctx.statics = ctx.statics.put(SYNTH_MAIN_LOOPER_FID, v)
                        return emitOne(v)
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getThread" -> {
                    val recv = args.firstOrNull()
                    val mainLooper = ctx.statics[SYNTH_MAIN_LOOPER_FID]
                    if (mainLooper != null && recv != null && recv.objId == mainLooper.objId) {
                        val existing = ctx.statics[SYNTH_MAIN_THREAD_FID]
                        if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                            return emitOne(existing)
                        }
                        val id = allocSiteId()
                        ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Ljava/lang/Thread;")))
                        val v = SymVal.obj(id)
                        ctx.statics = ctx.statics.put(SYNTH_MAIN_THREAD_FID, v)
                        return emitOne(v)
                    }
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Ljava/lang/Thread;")))
                    return emitOne(SymVal.obj(id))
                }
                "isCurrentThread" -> {
                    val recv = args.firstOrNull()
                    val mainLooper = ctx.statics[SYNTH_MAIN_LOOPER_FID]
                    if (mainLooper != null && recv != null && recv.objId == mainLooper.objId) {
                        return emitOne(SymVal.intConst(if (isBgRoot) 0L else 1L))
                    }
                    return emitOne(SymVal.INT_UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/lang/Thread;" && mn == "currentThread") {
            val isBgRoot = source.methodMeta(rootMethodId).name in BACKGROUND_ROOT_METHODS
            if (!isBgRoot) {
                val existing = ctx.statics[SYNTH_MAIN_THREAD_FID]
                if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                    return emitOne(existing)
                }
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Ljava/lang/Thread;")))
                val v = SymVal.obj(id)
                ctx.statics = ctx.statics.put(SYNTH_MAIN_THREAD_FID, v)
                return emitOne(v)
            }
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Ljava/lang/Thread;")))
            return emitOne(SymVal.obj(id))
        }
        if (dc == "Ljava/lang/Thread;" && mn == "getStackTrace") {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(concreteClassId = source.classIdOf("[Ljava/lang/StackTraceElement;"), arrayLength = 0)
            )
            return emitOne(SymVal.obj(id))
        }
        if (dc == "Ljava/lang/Thread;" && mn == "<init>") {
            val recv = args.firstOrNull()
            val target = args.getOrNull(1)
            if (recv != null && target != null && target.objId >= 0) {
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$target" to target)) }
            }
            return emitOne(SymVal.UNKNOWN)
        }
        if ((dc == "Ljava/lang/Thread;" && mn == "start") ||
            (dc == "Ljava/util/concurrent/Executor;" && mn == "execute") ||
            (dc == "Ljava/util/concurrent/ExecutorService;" && (mn == "execute" || mn == "submit")) ||
            (dc == "Ljava/util/Timer;" && (mn == "schedule" || mn == "scheduleAtFixedRate")) ||
            ((dc == "Landroid/os/Handler;" || dc == "Landroid/view/View;" || dc == "Landroid/app/Activity;") &&
                (mn == "post" || mn == "postDelayed" || mn == "postAtFrontOfQueue" || mn == "runOnUiThread"))
        ) {
            val candidate = if (dc == "Ljava/lang/Thread;") {
                val r = args.firstOrNull()
                val tgt = r?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$target") else null }
                tgt ?: r
            } else {
                args.getOrNull(1)
            }
            val targets = resolveDexTargetsOnReceiver(candidate, "run", ctx.heap)
            if (targets.isNotEmpty() && candidate != null) {
                return ModelOutcome.DispatchDex(targets, listOf(candidate), ctx.heap, ctx.statics, ctx.crypto)
            }
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc == "Landroid/os/AsyncTask;" && (mn == "execute" || mn == "executeOnExecutor")) {
            val recv = args.firstOrNull()
            val targets = resolveDexTargetsOnReceiver(recv, "doInBackground", ctx.heap)
            if (targets.isNotEmpty() && recv != null) {
                val callArgs = ArrayList<SymVal>(2)
                callArgs.add(recv)
                args.lastOrNull()?.takeIf { it != recv }?.let { callArgs.add(it) }
                return ModelOutcome.DispatchDex(targets, callArgs, ctx.heap, ctx.statics, ctx.crypto)
            }
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc == "Landroid/os/Handler;" && (mn == "sendMessage" || mn == "sendMessageDelayed" || mn == "dispatchMessage")) {
            val recv = args.firstOrNull()
            val msg = args.getOrNull(1) ?: SymVal.UNKNOWN
            if (msg.objId >= 0) {
                ctx.updateObj(msg.objId) { it.copy(flags = it.flags or ObjFlags.CARRY_FIELDS) }
            }
            val hcid = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.concreteClassId ?: -1 else -1 } ?: -1
            if (hcid >= 0 && source.isDefinedInDex(hcid)) {
                ctx.published.add(ChannelStore.handlerMsgKey(hcid) to msg)
                val targets = source.findMethodsByName(hcid, "handleMessage")
                if (targets.isNotEmpty() && recv != null) {
                    return ModelOutcome.DispatchDex(targets, listOf(recv, msg), ctx.heap, ctx.statics, ctx.crypto, publishedChannels = ctx.published)
                }
            }
            return emitOne(SymVal.intConst(1L))
        }
        if (dc == "Landroid/os/Messenger;") {
            when (mn) {
                "<init>" -> {
                    val hArg = args.getOrNull(1)
                    val isHandlerCtor = params.firstOrNull() == "Landroid/os/Handler;"
                    val hcid = hArg?.let { if (it.objId >= 0) ctx.heap[it.objId]?.concreteClassId ?: -1 else -1 } ?: -1
                    if (hcid >= 0 && (isHandlerCtor || source.isSubclassOf(hcid, "Landroid/os/Handler;"))) {
                        val owners = enclosingOwnerClassIds(callerClassId, rootClassId)
                        for (ownerId in owners) {
                            channels.recordMessengerHandler(ownerId, hcid)
                            ctx.channelBridges.add(ChannelStore.messengerServiceKey(ownerId) to ChannelStore.messengerKey(hcid))
                        }
                        ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + ("\$handler" to hArg!!)) }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getBinder" -> {
                    val recv = args.firstOrNull()
                    return emitOne(recv ?: SymVal.UNKNOWN)
                }
                "send" -> {
                    val msg = args.getOrNull(1) ?: SymVal.UNKNOWN
                    if (msg.objId >= 0) {
                        ctx.updateObj(msg.objId) { it.copy(flags = it.flags or ObjFlags.CARRY_FIELDS) }
                    }
                    val recv = args.firstOrNull()
                    val hArg = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$handler") else null }
                    val hcid = hArg?.let { if (it.objId >= 0) ctx.heap[it.objId]?.concreteClassId ?: -1 else -1 } ?: -1
                    if (hcid >= 0) {
                        ctx.published.add(ChannelStore.messengerKey(hcid) to msg)
                    }
                    val owners = enclosingOwnerClassIds(callerClassId, rootClassId)
                    for (ownerId in owners) {
                        ctx.published.add(ChannelStore.messengerCallerKey(ownerId) to msg)
                        for (svcId in channels.boundServicesFor(ownerId)) {
                            ctx.published.add(ChannelStore.messengerServiceKey(svcId) to msg)
                            for (hid in channels.messengerHandlersFor(svcId)) {
                                ctx.published.add(ChannelStore.messengerKey(hid) to msg)
                            }
                        }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
            }
        }

        if (dc == "Landroid/os/IBinder;" && mn == "queryLocalInterface" && args.size >= 2) {
            val ifaceName = DomainOps.stringOf(args[1], ctx.heap)
            if (!ifaceName.isNullOrEmpty()) {
                val ifaceCid = source.classIdOf(DexBytecodeSource.javaToSmali(ifaceName))
                if (ifaceCid >= 0 && source.isDefinedInDex(ifaceCid)) {
                    val implVals = ArrayList<SymVal>(2)
                    for (cid in source.dexClassIds) {
                        val meta = source.classMeta(cid)
                        if ((meta.accessFlags and 0x0600) != 0) continue
                        if (!source.isSubclassOfId(cid, ifaceCid)) continue
                        if (!source.isSubclassOf(cid, "Landroid/os/Binder;")) continue
                        val oid = allocSiteId()
                        var fields = emptyMap<String, SymVal>()
                        val this0Fid = meta.fieldIds.firstOrNull {
                            val fm = source.fieldMeta(it)
                            !fm.isStatic && fm.name == "this\$0" && source.isDefinedInDex(fm.typeId)
                        }
                        if (this0Fid != null) {
                            val outerCid = source.fieldMeta(this0Fid).typeId
                            val outerOid = allocSiteId()
                            ctx.heap = ctx.heap.put(outerOid, HeapObj(concreteClassId = outerCid))
                            fields = mapOf("this\$0" to SymVal.obj(outerOid))
                        }
                        ctx.heap = ctx.heap.put(oid, HeapObj(concreteClassId = cid, fields = fields))
                        implVals.add(SymVal.obj(oid))
                    }
                    if (implVals.isNotEmpty()) return emitMany(implVals)
                }
            }
            return emitOne(SymVal.NULL)
        }

        // ==================== 8. Android Intent & Bundle ====================
        if (dc == "Landroid/content/Intent;") {
            val res = modelIntent(rootClassId, callerClassId, mn, params, retDesc, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }
        if (dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") {
            val res = modelBundle(rootClassId, callerMethodId, callerClassId, mn, retDesc, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }

        // ==================== 9. Uri / Uri.Builder / UriMatcher ====================
        if (dc == "Landroid/net/Uri;" || dc == "Landroid/net/Uri\$Builder;") {
            val res = modelUri(callerClassId, dc, mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }
        if (dc == "Landroid/content/UriMatcher;") {
            if (mn == "match" && args.size >= 2) {
                return emitOne(SymVal(nullness = Nullness.NON_NULL, taint = DomainOps.combinedTaint(args[1], ctx.heap)))
            }
            return emitOne(SymVal.UNKNOWN)
        }

        // ==================== 10. Android Context / Activity / BroadcastReceiver ====================
        if (dc in CONTEXT_OR_ACTIVITY_CLASSES && mn == "registerActivityLifecycleCallbacks" && args.size >= 2) {
            val cb = args[1]
            if (cb.objId >= 0) {
                ctx.updateObj(cb.objId) { it.copy(flags = it.flags and ObjFlags.FRESH_LOCAL_NEW.inv()) }
            }
            val targets = ArrayList<Int>(7)
            for (cbMethod in ACTIVITY_LIFECYCLE_CALLBACK_METHODS) {
                for (mid in resolveDexTargetsOnReceiver(cb, cbMethod, ctx.heap)) {
                    targets.add(mid)
                }
            }
            if (targets.isNotEmpty()) {
                val actId = allocSiteId()
                ctx.heap = ctx.heap.put(actId, HeapObj(concreteClassId = source.classIdOf("Landroid/app/Activity;")))
                val bId = allocSiteId()
                ctx.heap = ctx.heap.put(bId, HeapObj(concreteClassId = source.classIdOf("Landroid/os/Bundle;")))
                return ModelOutcome.DispatchDex(
                    targets.toIntArray(),
                    listOf(cb, SymVal.obj(actId), SymVal.obj(bId)),
                    ctx.heap,
                    ctx.statics,
                    ctx.crypto
                )
            }
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc in CONTEXT_OR_ACTIVITY_CLASSES && mn == "registerComponentCallbacks" && args.size >= 2) {
            val cb = args[1]
            if (cb.objId >= 0) {
                ctx.updateObj(cb.objId) { it.copy(flags = it.flags and ObjFlags.FRESH_LOCAL_NEW.inv()) }
            }
            val targets = ArrayList<Int>(3)
            for (cbMethod in COMPONENT_CALLBACK_METHODS) {
                for (mid in resolveDexTargetsOnReceiver(cb, cbMethod, ctx.heap)) {
                    targets.add(mid)
                }
            }
            if (targets.isNotEmpty()) {
                return ModelOutcome.DispatchDex(targets.toIntArray(), listOf(cb), ctx.heap, ctx.statics, ctx.crypto)
            }
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc in CONTEXT_OR_ACTIVITY_CLASSES) {
            val res = modelContextOrActivity(rootClassId, callerClassId, mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }
        if (dc == "Landroid/content/BroadcastReceiver;") {
            when (mn) {
                "getResultData" -> {
                    val acts = resources.receiverActionsByClassId[rootClassId]
                        ?: resources.receiverActionsByClassId[callerClassId].orEmpty()
                    for (a in acts) ctx.readKeys.add(ChannelStore.orderedBroadcastKey(a))
                    ctx.readBaseTaint = TaintBits.INTENT_EXTRA
                    ctx.readBaseTag = "BroadcastReceiver.getResultData()"
                    return emitOne(SymVal.tainted(TaintBits.INTENT_EXTRA, "BroadcastReceiver.getResultData()"))
                }
                "setResultData" -> {
                    val v = args.getOrNull(1) ?: SymVal.UNKNOWN
                    val acts = resources.receiverActionsByClassId[rootClassId]
                        ?: resources.receiverActionsByClassId[callerClassId].orEmpty()
                    for (a in acts) ctx.published.add(ChannelStore.orderedBroadcastKey(a) to v)
                    return emitOne(SymVal.UNKNOWN)
                }
                "setResultCode", "setResultExtras", "setResult", "abortBroadcast" -> return emitOne(SymVal.UNKNOWN)
            }
        }

        // ==================== 11. SharedPreferences / ContentValues / ContentResolver / Cursor ====================
        if (dc == "Landroid/content/SharedPreferences;" || dc == "Landroid/content/SharedPreferences\$Editor;") {
            val res = modelSharedPrefs(dc, mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }
        if (dc == "Landroid/content/ContentValues;") {
            if (mn == "put" && args.size >= 3) {
                val key = DomainOps.stringOf(args[1], ctx.heap)
                val v = args[2]
                val t = DomainOps.combinedTaint(v, ctx.heap)
                val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                ctx.updateObj(args[0].objId) { obj ->
                    val nextMap = if (key != null) obj.mapEntries + (key to v) else obj.mapEntries
                    obj.copy(
                        mapEntries = nextMap,
                        mapUnknown = if (key == null) v else obj.mapUnknown,
                        taint = obj.taint or t,
                        sourceTags = obj.sourceTags + tags
                    )
                }
            }
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc == "Landroid/content/ContentResolver;") {
            val res = modelContentResolver(mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }
        if (dc == "Landroid/database/Cursor;" || dc == "Landroid/database/MatrixCursor;") {
            if (mn == "getString" || mn == "getInt" || mn == "getLong" || mn == "getBlob") {
                val recv = args.firstOrNull()
                val t = DomainOps.combinedTaint(recv, ctx.heap)
                val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                return emitOne(SymVal(nullness = if (mn == "getInt" || mn == "getLong") Nullness.NON_NULL else Nullness.MAYBE_NULL, taint = t, sourceTags = tags))
            }
            return emitOne(if (isIntReturn(retDesc)) SymVal.INT_UNKNOWN else SymVal.UNKNOWN)
        }

        // ==================== 12. File / Streams / Environment ====================
        if (dc == "Ljava/io/File;" || dc == "Landroid/os/Environment;" || dc == "Landroidx/core/content/FileProvider;" || dc == "Landroid/support/v4/content/FileProvider;") {
            val res = modelFileApis(dc, mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }

        // ==================== 13. UI Views ====================
        if (dc in VIEW_CLASSES) {
            val res = modelViewApis(callerClassId, mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }

        // ==================== 14. WebView & WebSettings ====================
        if (dc == "Landroid/webkit/WebView;" || dc == "Landroid/webkit/WebSettings;") {
            val res = modelWebView(dc, mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }

        // ==================== 15. Sensitive Device / User Sources ====================
        classifySensitiveSource(dc, mn)?.let { (bits, tag) ->
            return emitOne(SymVal.tainted(bits, tag))
        }

        // ==================== 16. Cryptographic & PRNG APIs ====================
        val cryptoRes = modelCryptoAndPrng(callerMethodId, callerClassId, dc, mn, args, ctx, emitSinks, allocSiteId)
        if (cryptoRes != null) return emitOne(cryptoRes)

        // ==================== 17. Streams / Formatter / JSON / Apache HTTP / Throwable / Network / File IO ====================
        if (dc == "Ljava/io/ByteArrayOutputStream;") {
            val recv = args.firstOrNull()
            when (mn) {
                "write" -> {
                    val data = args.getOrNull(1)
                    val t = DomainOps.combinedTaint(data, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(data, ctx.heap)
                    val s = DomainOps.stringOf(data, ctx.heap)
                    ctx.updateObj(recv?.objId ?: -1) {
                        it.copy(stringContent = s ?: it.stringContent, taint = it.taint or t, sourceTags = it.sourceTags + tags)
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "toByteArray" -> {
                    val id = allocSiteId()
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), taint = t, sourceTags = tags, stringContent = DomainOps.stringOf(recv, ctx.heap)))
                    return emitOne(SymVal.obj(id, t).copy(sourceTags = tags))
                }
                "toString" -> {
                    val s = DomainOps.stringOf(recv, ctx.heap)
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    return emitOne(if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags) else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
                }
            }
        }
        if (dc == "Ljava/util/Formatter;") {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    val app = args.getOrNull(1)
                    if (app != null) ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$appendable" to app)) }
                    return emitOne(SymVal.UNKNOWN)
                }
                "format" -> {
                    var t = 0L
                    val tags = LinkedHashSet<String>()
                    for (k in 1 until args.size) {
                        t = t or DomainOps.combinedTaint(args[k], ctx.heap)
                        tags.addAll(DomainOps.combinedSourceTags(args[k], ctx.heap))
                    }
                    if (recv != null && recv.objId >= 0) {
                        ctx.updateObj(recv.objId) { it.copy(taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                        val appObj = ctx.heap[recv.objId]?.fields?.get("\$appendable")
                        if (appObj != null && appObj.objId >= 0) {
                            ctx.updateObj(appObj.objId) { it.copy(taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                        }
                    }
                    return emitOne(recv ?: SymVal.UNKNOWN)
                }
                "toString" -> return emitOne(
                    SymVal(nullness = Nullness.NON_NULL, taint = DomainOps.combinedTaint(recv, ctx.heap), sourceTags = DomainOps.combinedSourceTags(recv, ctx.heap))
                )
            }
        }
        if (dc == "Ljava/net/Socket;" && mn == "getOutputStream") {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/io/OutputStream;"), flags = ObjFlags.FILE_EXTERNAL))
            return emitOne(SymVal.obj(id))
        }
        if (dc == "Lorg/json/JSONObject;" || dc == "Lorg/json/JSONArray;") {
            val recv = args.firstOrNull()
            when {
                mn == "<init>" && args.size >= 2 -> {
                    val t = DomainOps.combinedTaint(args[1], ctx.heap)
                    val tags = DomainOps.combinedSourceTags(args[1], ctx.heap)
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                    return emitOne(SymVal.UNKNOWN)
                }
                (mn == "put" || mn == "putOpt" || mn == "accumulate") && args.size >= 2 -> {
                    val v = args.last()
                    val t = DomainOps.combinedTaint(v, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                    val key = if (dc.endsWith("JSONObject;") && args.size >= 3) DomainOps.stringOf(args[1], ctx.heap) else null
                    ctx.updateObj(recv?.objId ?: -1) { obj ->
                        val m = if (key != null) obj.mapEntries + (key to v) else obj.mapEntries
                        obj.copy(mapEntries = m, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                    }
                    return emitOne(recv ?: SymVal.UNKNOWN)
                }
                (mn.startsWith("get") || mn.startsWith("opt")) && args.size >= 2 -> {
                    val key = DomainOps.stringOf(args[1], ctx.heap)
                    val obj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val mv = if (key != null) obj?.mapEntries?.get(key) else null
                    return emitOne(mv ?: SymVal(taint = obj?.taint ?: 0L, sourceTags = obj?.sourceTags.orEmpty()))
                }
                mn == "toString" -> return emitOne(
                    SymVal(nullness = Nullness.NON_NULL, taint = DomainOps.combinedTaint(recv, ctx.heap), sourceTags = DomainOps.combinedSourceTags(recv, ctx.heap))
                )
            }
        }
        if (dc.startsWith("Lorg/apache/http/")) {
            val recv = args.firstOrNull()
            when {
                dc == "Lorg/apache/http/message/BasicNameValuePair;" && mn == "<init>" && args.size >= 3 -> {
                    val t = DomainOps.combinedTaint(args[1], ctx.heap) or DomainOps.combinedTaint(args[2], ctx.heap)
                    val tags = DomainOps.combinedSourceTags(args[1], ctx.heap) + DomainOps.combinedSourceTags(args[2], ctx.heap)
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                    return emitOne(SymVal.UNKNOWN)
                }
                (dc == "Lorg/apache/http/client/entity/UrlEncodedFormEntity;" ||
                    dc == "Lorg/apache/http/entity/StringEntity;" ||
                    dc == "Lorg/apache/http/entity/ByteArrayEntity;") && mn == "<init>" && args.size >= 2 -> {
                    val src = args[1]
                    val t = DomainOps.combinedTaint(src, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(src, ctx.heap)
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                    return emitOne(SymVal.UNKNOWN)
                }
                (dc.endsWith("HttpPost;") || dc.endsWith("HttpGet;") || dc.endsWith("HttpPut;") ||
                    dc.endsWith("HttpDelete;") || dc.endsWith("HttpEntityEnclosingRequestBase;") ||
                    dc.endsWith("HttpRequestBase;") || dc.endsWith("HttpUriRequest;")) &&
                    (mn == "<init>" || mn == "setEntity" || mn == "setHeader" || mn == "addHeader" || mn == "setURI") && args.size >= 2 -> {
                    val arg = args.last()
                    val t = DomainOps.combinedTaint(arg, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(arg, ctx.heap)
                    val urlStr = if (mn == "<init>" || mn == "setURI") DomainOps.stringOf(args[1], ctx.heap) else null
                    ctx.updateObj(recv?.objId ?: -1) {
                        it.copy(stringContent = urlStr ?: it.stringContent, taint = it.taint or t, sourceTags = it.sourceTags + tags)
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/lang/Throwable;" || dc == "Ljava/lang/Exception;" || dc == "Ljava/lang/RuntimeException;" ||
            dc == "Ljava/io/IOException;" || dc == "Ljava/lang/IllegalArgumentException;" ||
            dc == "Ljava/lang/IllegalStateException;" || dc == "Ljava/lang/NullPointerException;" ||
            dc == "Ljava/lang/Error;" || dc == "Ljava/lang/SecurityException;"
        ) {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    val msgArg = args.getOrNull(1)
                    if (msgArg != null) {
                        val t = DomainOps.combinedTaint(msgArg, ctx.heap)
                        val tags = DomainOps.combinedSourceTags(msgArg, ctx.heap)
                        val s = DomainOps.stringOf(msgArg, ctx.heap)
                        ctx.updateObj(recv?.objId ?: -1) {
                            it.copy(
                                fields = it.fields + ("\$msg" to msgArg),
                                stringContent = s ?: it.stringContent,
                                taint = it.taint or t,
                                sourceTags = it.sourceTags + tags
                            )
                        }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getStackTrace" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(concreteClassId = source.classIdOf("[Ljava/lang/StackTraceElement;"), arrayLength = 0)
                    )
                    return emitOne(SymVal.obj(id))
                }
                "setStackTrace", "fillInStackTrace" -> {
                    return emitOne(if (mn == "fillInStackTrace") (recv ?: SymVal.UNKNOWN) else SymVal.UNKNOWN)
                }
                "getMessage", "getLocalizedMessage", "toString" -> {
                    val msgVal = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$msg") else null }
                    if (msgVal != null) return emitOne(msgVal)
                    val s = DomainOps.stringOf(recv, ctx.heap)
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    return emitOne(if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags) else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
                }
            }
        }
        if ((dc == "Landroid/graphics/PointF;" || dc == "Landroid/graphics/Point;") && mn == "<init>" && args.size >= 3) {
            val t = DomainOps.combinedTaint(args[1], ctx.heap) or DomainOps.combinedTaint(args[2], ctx.heap)
            val tags = DomainOps.combinedSourceTags(args[1], ctx.heap) + DomainOps.combinedSourceTags(args[2], ctx.heap)
            ctx.updateObj(args[0].objId) {
                it.copy(fields = it.fields + ("x" to args[1]) + ("y" to args[2]), taint = it.taint or t, sourceTags = it.sourceTags + tags)
            }
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc == "Landroid/util/Pair;" && mn == "<init>" && args.size >= 3) {
            ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + ("first" to args[1]) + ("second" to args[2])) }
            return emitOne(SymVal.UNKNOWN)
        }
        if (isObservableSinkOrApi(dc, mn)) {
            val ret = when {
                dc == "Ljava/net/URL;" && mn == "<init>" && args.size >= 2 -> {
                    val url = DomainOps.stringOf(args[1], ctx.heap)
                    val t = DomainOps.combinedTaint(args[1], ctx.heap)
                    val tags = DomainOps.combinedSourceTags(args[1], ctx.heap)
                    ctx.updateObj(args[0].objId) {
                        it.copy(stringContent = url ?: it.stringContent, taint = it.taint or t, sourceTags = it.sourceTags + tags)
                    }
                    SymVal.UNKNOWN
                }
                dc == "Ljava/net/URL;" && mn == "openConnection" -> {
                    val id = allocSiteId()
                    val srcObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val connObj = HeapObj(
                        concreteClassId = source.classIdOf("Ljava/net/HttpURLConnection;"),
                        stringContent = srcObj?.stringContent,
                        taint = srcObj?.taint ?: 0L,
                        sourceTags = srcObj?.sourceTags.orEmpty(),
                        flags = ObjFlags.HTTP_CONNECTION
                    )
                    ctx.heap = ctx.heap.put(id, connObj)
                    SymVal.obj(id, connObj.taint).copy(sourceTags = connObj.sourceTags)
                }
                dc == "Ljava/net/URLConnection;" || dc == "Ljava/net/HttpURLConnection;" || dc == "Ljavax/net/ssl/HttpsURLConnection;" -> {
                    if (mn == "getOutputStream") {
                        val id = allocSiteId()
                        val srcObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                        val osObj = HeapObj(
                            concreteClassId = source.classIdOf("Ljava/io/OutputStream;"),
                            stringContent = srcObj?.stringContent,
                            taint = srcObj?.taint ?: 0L,
                            flags = ObjFlags.FILE_EXTERNAL
                        )
                        ctx.heap = ctx.heap.put(id, osObj)
                        SymVal.obj(id, osObj.taint)
                    } else SymVal.UNKNOWN
                }
                dc == "Ljava/io/FileOutputStream;" || dc == "Ljava/io/FileWriter;" || dc == "Ljava/io/OutputStreamWriter;" ||
                    dc == "Ljava/io/BufferedWriter;" || dc == "Ljava/io/OutputStream;" || dc == "Ljava/io/PrintWriter;" ||
                    dc == "Ljava/io/DataOutputStream;" || dc == "Ljava/io/BufferedOutputStream;" -> {
                    if (mn == "<init>" && args.size >= 2) {
                        val target = args[1]
                        val t = DomainOps.combinedTaint(target, ctx.heap)
                        val pathStr = DomainOps.stringOf(target, ctx.heap)
                        val targetObj = if (target.objId >= 0) ctx.heap[target.objId] else null
                        val isExt = ((targetObj?.flags ?: 0) and ObjFlags.FILE_EXTERNAL) != 0 ||
                            (pathStr != null && isExternalStoragePath(pathStr))
                        val appFile = targetObj?.fields?.get("\$appFile")
                        ctx.updateObj(args[0].objId) { obj ->
                            val f = if (appFile != null) obj.fields + ("\$appFile" to appFile) else obj.fields
                            obj.copy(
                                fields = f,
                                stringContent = pathStr ?: obj.stringContent,
                                taint = obj.taint or t,
                                flags = obj.flags or (if (isExt) ObjFlags.FILE_EXTERNAL else 0)
                            )
                        }
                    } else if ((mn == "write" || mn == "writeBytes" || mn == "writeUTF" || mn == "writeChars" || mn == "print" || mn == "println") && args.size >= 2) {
                        val recvObj = if (args[0].objId >= 0) ctx.heap[args[0].objId] else null
                        val appFile = recvObj?.fields?.get("\$appFile")?.strVal
                        if (appFile != null) {
                            ctx.published.add(ChannelStore.appFileKey(appFile) to args[1])
                        }
                    }
                    SymVal.UNKNOWN
                }
                dc == "Ljava/io/FileInputStream;" || dc == "Ljava/io/InputStream;" || dc == "Ljava/io/BufferedInputStream;" ||
                    dc == "Ljava/io/InputStreamReader;" || dc == "Ljava/io/BufferedReader;" || dc == "Ljava/io/ObjectInputStream;" -> {
                    if (mn == "<init>" && args.size >= 2) {
                        val src = args[1]
                        val t = DomainOps.combinedTaint(src, ctx.heap)
                        val tags = DomainOps.combinedSourceTags(src, ctx.heap)
                        val srcObj = if (src.objId >= 0) ctx.heap[src.objId] else null
                        val isExt = ((srcObj?.flags ?: 0) and ObjFlags.FILE_EXTERNAL) != 0
                        val extraBits = if (isExt) TaintBits.EXTERNAL_STORAGE_DATA else 0L
                        ctx.updateObj(args[0].objId) { obj ->
                            obj.copy(
                                taint = obj.taint or t or extraBits,
                                sourceTags = obj.sourceTags + tags,
                                flags = obj.flags or (if (isExt) ObjFlags.FILE_EXTERNAL else 0)
                            )
                        }
                    } else if (mn == "readLine" || mn == "read") {
                        val src = args.firstOrNull()
                        val st = DomainOps.combinedTaint(src, ctx.heap)
                        val sTags = DomainOps.combinedSourceTags(src, ctx.heap)
                        val bufArg = args.getOrNull(1)
                        if (bufArg != null && bufArg.objId >= 0 && st != 0L) {
                            ctx.updateObj(bufArg.objId) { bObj ->
                                bObj.copy(
                                    taint = (bObj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or st,
                                    sourceTags = bObj.sourceTags + sTags
                                )
                            }
                        }
                        return emitOne(SymVal(nullness = if (mn == "read") Nullness.NON_NULL else Nullness.MAYBE_NULL, taint = st, sourceTags = sTags))
                    }
                    SymVal.UNKNOWN
                }
                else -> SymVal.UNKNOWN
            }
            return emitOne(ret)
        }

        // ==================== 18. ComponentName / IntentFilter / Message / PreferenceManager / TextUtils / Objects / URI ====================
        if (dc == "Landroid/content/ComponentName;" && mn == "<init>" && args.size >= 3) {
            ctx.updateOrCreateObj(args[0].objId, source.classIdOf(dc)) { obj ->
                obj.copy(fields = obj.fields + ("\$pkg" to args[1]) + ("\$cls" to args[2]))
            }
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc == "Landroid/content/IntentFilter;") {
            when {
                mn == "<init>" && args.size >= 2 && params.firstOrNull() == "Ljava/lang/String;" -> {
                    ctx.updateOrCreateObj(args[0].objId, source.classIdOf(dc)) {
                        it.copy(listEntries = it.listEntries + args[1])
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                mn == "addAction" && args.size >= 2 -> {
                    ctx.updateOrCreateObj(args[0].objId, source.classIdOf(dc)) {
                        it.copy(listEntries = it.listEntries + args[1])
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                mn == "addCategory" -> return emitOne(SymVal.UNKNOWN)
            }
        }
        if (dc == "Landroid/os/Message;") {
            val recv = args.firstOrNull()
            when (mn) {
                "obtain" -> {
                    val id = allocSiteId()
                    val fields = HashMap<String, SymVal>()
                    var t = 0L
                    val tags = LinkedHashSet<String>()
                    var startIdx = 0
                    if (args.isNotEmpty() && params.firstOrNull() == "Landroid/os/Handler;") {
                        fields["\$target"] = args[0]
                        startIdx = 1
                    }
                    val remParams = params.drop(startIdx)
                    val remArgs = args.drop(startIdx)
                    for (k in remParams.indices) {
                        val a = remArgs.getOrNull(k) ?: continue
                        t = t or DomainOps.combinedTaint(a, ctx.heap)
                        tags.addAll(DomainOps.combinedSourceTags(a, ctx.heap))
                        when {
                            remParams[k] == "Ljava/lang/Object;" -> fields["obj"] = a
                            k == 0 && remParams[k] == "I" -> fields["what"] = a
                            k == 1 && remParams[k] == "I" -> fields["arg1"] = a
                            k == 2 && remParams[k] == "I" -> fields["arg2"] = a
                        }
                    }
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf(dc),
                            fields = fields,
                            taint = t,
                            sourceTags = tags,
                            flags = ObjFlags.CARRY_FIELDS
                        )
                    )
                    return emitOne(SymVal.obj(id, t).copy(sourceTags = tags))
                }
                "setData" -> {
                    val b = args.getOrNull(1) ?: SymVal.UNKNOWN
                    val bObj = if (b.objId >= 0) ctx.heap[b.objId] else null
                    val t = DomainOps.combinedTaint(b, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(b, ctx.heap)
                    ctx.updateObj(recv?.objId ?: -1) { obj ->
                        obj.copy(
                            fields = obj.fields + ("\$data" to b),
                            mapEntries = if (bObj != null && bObj.mapEntries.isNotEmpty()) obj.mapEntries + bObj.mapEntries else obj.mapEntries,
                            mapUnknown = bObj?.mapUnknown ?: obj.mapUnknown,
                            taint = obj.taint or t,
                            sourceTags = obj.sourceTags + tags,
                            flags = obj.flags or ObjFlags.CARRY_FIELDS
                        )
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getData" -> {
                    val recvObj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val dataField = recvObj?.fields?.get("\$data")
                    if (dataField != null && (dataField.objId < 0 || dataField.objId in ctx.heap)) {
                        return emitOne(dataField)
                    }
                    val id = allocSiteId()
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Landroid/os/Bundle;"),
                            mapEntries = recvObj?.mapEntries.orEmpty(),
                            mapUnknown = recvObj?.mapUnknown,
                            taint = t,
                            sourceTags = tags
                        )
                    )
                    return emitOne(SymVal.obj(id, t).copy(sourceTags = tags))
                }
            }
        }
        if (dc == "Landroid/preference/PreferenceManager;" && mn == "getDefaultSharedPreferences") {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/content/SharedPreferences;"), stringContent = "default_prefs", flags = ObjFlags.SHARED_PREFS))
            return emitOne(SymVal.obj(id))
        }
        if (dc == "Landroid/text/TextUtils;") {
            when (mn) {
                "isEmpty" -> {
                    val a0 = args.getOrNull(0)
                    if (a0?.isDefNull == true) return emitOne(SymVal.intConst(1L))
                    val s = DomainOps.exactStringOf(a0, ctx.heap)
                    return emitOne(if (s != null) SymVal.intConst(if (s.isEmpty()) 1L else 0L) else SymVal.INT_UNKNOWN)
                }
                "equals" -> {
                    val a0 = args.getOrNull(0)
                    val a1 = args.getOrNull(1)
                    if (a0 != null && a1 != null) {
                        emitEvent(ObserverEvent.StringCompareEvent(callerMethodId, callerClassId, a0, a1))
                        val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                        val s1 = DomainOps.exactStringOf(a1, ctx.heap)
                        if (s0 != null && s1 != null) return emitOne(SymVal.intConst(if (s0 == s1) 1L else 0L))
                    }
                    return emitOne(SymVal.INT_UNKNOWN)
                }
                "join" -> {
                    var t = 0L
                    val tags = LinkedHashSet<String>()
                    for (a in args) {
                        t = t or DomainOps.combinedTaint(a, ctx.heap)
                        tags.addAll(DomainOps.combinedSourceTags(a, ctx.heap))
                    }
                    return emitOne(SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
                }
            }
        }
        if (dc == "Ljava/util/Objects;") {
            when (mn) {
                "requireNonNull" -> return emitOne((args.getOrNull(0) ?: SymVal.UNKNOWN).copy(nullness = Nullness.NON_NULL))
                "equals" -> {
                    val a0 = args.getOrNull(0)
                    val a1 = args.getOrNull(1)
                    if (a0 != null && a1 != null) {
                        emitEvent(ObserverEvent.StringCompareEvent(callerMethodId, callerClassId, a0, a1))
                        val eq = evalExactEquals(a0, a1, ctx.heap, nullSafe = true)
                        if (eq != null) return emitOne(SymVal.intConst(if (eq) 1L else 0L))
                    }
                    return emitOne(SymVal.INT_UNKNOWN)
                }
                "toString" -> {
                    val a0 = args.getOrNull(0)
                    val s = DomainOps.stringOf(a0, ctx.heap)
                    val t = DomainOps.combinedTaint(a0, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                    return emitOne(if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags) else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
                }
            }
        }
        if (dc == "Ljava/net/URI;" && mn == "create") {
            val a0 = args.getOrNull(0)
            val s = DomainOps.stringOf(a0, ctx.heap)
            val t = DomainOps.combinedTaint(a0, ctx.heap)
            val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), stringContent = s, taint = t, sourceTags = tags))
            return emitOne(SymVal.obj(id, t).copy(strVal = s, sourceTags = tags))
        }
        if (dc == "Landroid/os/Parcel;") {
            val recv = args.firstOrNull()
            when {
                mn.startsWith("write") && args.size >= 2 -> {
                    val v = args[1]
                    val t = DomainOps.combinedTaint(v, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                    ctx.updateObj(recv?.objId ?: -1) {
                        it.copy(listEntries = it.listEntries + v, taint = it.taint or t, sourceTags = it.sourceTags + tags)
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                mn.startsWith("read") -> {
                    val obj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    if (obj != null && obj.listEntries.isNotEmpty()) {
                        return emitMany(obj.listEntries.distinct())
                    }
                    return emitOne(SymVal(taint = DomainOps.combinedTaint(recv, ctx.heap), sourceTags = DomainOps.combinedSourceTags(recv, ctx.heap)))
                }
                mn == "obtain" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc)))
                    return emitOne(SymVal.obj(id))
                }
            }
        }
        if (dc == "Landroid/content/ClipboardManager;" || dc == "Landroid/text/ClipboardManager;") {
            when (mn) {
                "setPrimaryClip", "setText" -> {
                    val v = args.getOrNull(1) ?: SymVal.UNKNOWN
                    ctx.published.add(ChannelStore.clipboardKey() to v)
                    return emitOne(SymVal.UNKNOWN)
                }
                "getPrimaryClip", "getText" -> {
                    ctx.readKeys.add(ChannelStore.clipboardKey())
                    ctx.readBaseTaint = TaintBits.CLIPBOARD_INPUT
                    ctx.readBaseTag = "ClipboardManager.$mn()"
                    return emitOne(SymVal.tainted(TaintBits.CLIPBOARD_INPUT, "ClipboardManager.$mn()"))
                }
            }
        }
        if (dc == "Landroid/content/ClipData;") {
            when (mn) {
                "newPlainText" -> {
                    val v = args.getOrNull(1) ?: SymVal.UNKNOWN
                    val id = allocSiteId()
                    val t = DomainOps.combinedTaint(v, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), fields = mapOf("\$text" to v), taint = t, sourceTags = tags))
                    return emitOne(SymVal.obj(id, t).copy(sourceTags = tags))
                }
                "getItemAt" -> {
                    val recv = args.firstOrNull()
                    return emitOne(recv ?: SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/content/ClipData\$Item;" && (mn == "getText" || mn == "coerceToText")) {
            val recv = args.firstOrNull()
            val fv = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$text") else null }
            return emitOne(fv ?: SymVal(taint = DomainOps.combinedTaint(recv, ctx.heap), sourceTags = DomainOps.combinedSourceTags(recv, ctx.heap)))
        }
        if (dc == "Landroid/util/SparseArray;") {
            val recv = args.firstOrNull()
            when (mn) {
                "put", "append" -> {
                    val idx = args.getOrNull(1)?.intVal?.toInt()
                    val v = args.getOrNull(2) ?: SymVal.UNKNOWN
                    val t = DomainOps.combinedTaint(v, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                    ctx.updateObj(recv?.objId ?: -1) { obj ->
                        obj.copy(
                            arrayElems = if (idx != null) obj.arrayElems.put(idx, v) else obj.arrayElems,
                            arrayUnknown = if (idx == null) v else obj.arrayUnknown,
                            taint = obj.taint or t,
                            sourceTags = obj.sourceTags + tags
                        )
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "get" -> {
                    val idx = args.getOrNull(1)?.intVal?.toInt()
                    val obj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    if (obj != null && idx != null) {
                        obj.arrayElems[idx]?.let { return emitOne(it) }
                    }
                    return emitOne(args.getOrNull(2) ?: obj?.arrayUnknown ?: SymVal.UNKNOWN)
                }
            }
        }

        return null
    }

    private fun isIntReturn(retDesc: String): Boolean =
        retDesc.length == 1 && retDesc[0] in charArrayOf('Z', 'B', 'S', 'C', 'I', 'J')

    private fun modelBootclasspathFallback(
        callerMethodId: Int,
        callerClassId: Int,
        rootMethodId: Int,
        rootClassId: Int,
        instrIdx: Int,
        dc: String,
        mn: String,
        params: Array<String>,
        retDesc: String,
        args: List<SymVal>,
        heap: PersistentIntMap<HeapObj>,
        statics: PersistentIntMap<SymVal>,
        cryptoState: PathCryptoState,
        emitSinks: Boolean
    ): ModelOutcome.Handled {
        var curHeap = heap
        var curCrypto = cryptoState
        val isPureByteReader = isPureFrameworkByteReader(dc, mn)
        var unionTaint = 0L
        val unionTags = LinkedHashSet<String>()
        for (a in args) {
            unionTaint = unionTaint or DomainOps.combinedTaint(a, curHeap)
            unionTags.addAll(DomainOps.combinedSourceTags(a, curHeap))
            if (a.objId >= 0) {
                curCrypto = curCrypto.markCipherEscaped(a.objId).markDigestEscaped(a.objId)
                if (!isPureByteReader) {
                    val obj = curHeap[a.objId]
                    if (obj != null && obj.concreteClassId >= 0) {
                        val d = source.classDescriptor(obj.concreteClassId)
                        if (d == "[B" || d == "[C") {
                            curHeap = curHeap.put(
                                a.objId,
                                obj.copy(taint = (obj.taint and TaintBits.BYTE_ORIGIN_MASK.inv()) or TaintBits.BYTE_UNKNOWN)
                            )
                        }
                    }
                }
            }
        }
        val ret = if (retDesc == "V") SymVal.UNKNOWN else SymVal(
            nullness = if (isIntReturn(retDesc)) Nullness.NON_NULL else Nullness.MAYBE_NULL,
            taint = unionTaint and (TaintBits.ATTACKER_MASK or TaintBits.SENSITIVE_DATA_MASK or TaintBits.SENSITIVE_KEY_LITERAL),
            sourceTags = unionTags
        )
        emitEvent(
            ObserverEvent.InvokeEvent(
                callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                dc, mn, params, retDesc, args, curHeap, ret, emitSinks
            )
        )
        return ModelOutcome.Handled(listOf(ret), curHeap, statics, curCrypto)
    }

    // ==================== Specific Bootclasspath Models ====================

    private fun modelString(
        callerMethodId: Int,
        callerClassId: Int,
        mn: String,
        isStatic: Boolean,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? {
        val a0 = args.getOrNull(0)
        val a1 = args.getOrNull(1)
        return when (mn) {
            "<init>" -> {
                if (a0 != null && a1 != null && a0.objId >= 0) {
                    val s = DomainOps.stringOf(a1, ctx.heap)
                    val t = DomainOps.combinedTaint(a1, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(a1, ctx.heap)
                    ctx.updateObj(a0.objId) {
                        it.copy(stringContent = s ?: it.stringContent, taint = it.taint or t, sourceTags = it.sourceTags + tags)
                    }
                }
                SymVal.UNKNOWN
            }
            "toString" -> a0 ?: SymVal.UNKNOWN
            "valueOf" -> {
                val v = a0 ?: return SymVal.UNKNOWN
                val t = DomainOps.combinedTaint(v, ctx.heap)
                val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                val s = DomainOps.stringOf(v, ctx.heap) ?: v.intVal?.toString()
                if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags)
                else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
            }
            "concat" -> {
                val t = DomainOps.combinedTaint(a0, ctx.heap) or DomainOps.combinedTaint(a1, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap) + DomainOps.combinedSourceTags(a1, ctx.heap)
                val s0 = DomainOps.stringOf(a0, ctx.heap)
                val s1 = DomainOps.stringOf(a1, ctx.heap)
                if (s0 != null && s1 != null) {
                    SymVal.strConst(s0 + s1, t).copy(sourceTags = tags)
                } else {
                    SymVal(nullness = Nullness.NON_NULL, strVal = s0 ?: s1, taint = t, sourceTags = tags)
                }
            }
            "substring", "subSequence", "trim", "toLowerCase", "toUpperCase", "replace", "replaceAll", "replaceFirst" -> {
                val t = DomainOps.combinedTaint(a0, ctx.heap) or
                    DomainOps.combinedTaint(a1, ctx.heap) or
                    DomainOps.combinedTaint(args.getOrNull(2), ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap) + DomainOps.combinedSourceTags(args.getOrNull(2), ctx.heap)
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val transformed = if (s0 != null) {
                    when (mn) {
                        "trim" -> s0.trim()
                        "toLowerCase" -> s0.lowercase()
                        "toUpperCase" -> s0.uppercase()
                        "substring", "subSequence" -> {
                            val start = a1?.intVal?.toInt()
                            val end = args.getOrNull(2)?.intVal?.toInt()
                            when {
                                start != null && end != null && start in 0..end && end <= s0.length -> s0.substring(start, end)
                                start != null && end == null && start in 0..s0.length -> s0.substring(start)
                                else -> null
                            }
                        }
                        "replace" -> {
                            val oldS = DomainOps.exactStringOf(a1, ctx.heap)
                            val newS = DomainOps.exactStringOf(args.getOrNull(2), ctx.heap)
                            if (oldS != null && newS != null) s0.replace(oldS, newS)
                            else {
                                val oldC = a1?.intVal?.toInt()?.toChar()
                                val newC = args.getOrNull(2)?.intVal?.toInt()?.toChar()
                                if (oldC != null && newC != null) s0.replace(oldC, newC) else null
                            }
                        }
                        else -> null
                    }
                } else null
                if (transformed != null) SymVal.strConst(transformed, t).copy(sourceTags = tags)
                else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
            }
            "split" -> {
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                val id = allocSiteId()
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val delim = DomainOps.exactStringOf(a1, ctx.heap)
                var elems = PersistentIntMap.empty<SymVal>()
                var len: Int? = null
                if (s0 != null && delim != null && delim.isNotEmpty() && delim.none { it in "\\^$.|?*+()[{" }) {
                    val parts = s0.split(delim)
                    len = parts.size
                    for (k in parts.indices) elems = elems.put(k, SymVal.strConst(parts[k], t).copy(sourceTags = tags))
                }
                val obj = HeapObj(
                    concreteClassId = source.classIdOf("[Ljava/lang/String;"),
                    arrayElems = elems,
                    arrayUnknown = if (len == null) SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags) else null,
                    arrayLength = len,
                    taint = t,
                    sourceTags = tags
                )
                ctx.heap = ctx.heap.put(id, obj)
                SymVal.obj(id, t).copy(sourceTags = tags)
            }
            "charAt" -> {
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val idx = a1?.intVal?.toInt()
                if (s0 != null && idx != null && idx in s0.indices) {
                    SymVal.intConst(s0[idx].code.toLong(), t, tags)
                } else {
                    SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                }
            }
            "getChars" -> {
                val dst = args.getOrNull(3)
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                val s0 = DomainOps.stringOf(a0, ctx.heap)
                val origin = if (s0 != null && TaintBits.byteOriginOf(t) == 0L) TaintBits.BYTE_CONSTANT else TaintBits.byteOriginOf(t)
                if (dst != null && dst.objId >= 0) {
                    ctx.updateObj(dst.objId) {
                        it.copy(
                            stringContent = s0 ?: it.stringContent,
                            taint = (it.taint and TaintBits.BYTE_ZERO_INIT.inv()) or t or origin,
                            sourceTags = it.sourceTags + tags
                        )
                    }
                }
                SymVal.UNKNOWN
            }
            "getBytes", "toCharArray" -> {
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                val s = DomainOps.stringOf(a0, ctx.heap)
                val origin = when {
                    TaintBits.byteOriginOf(t) != 0L -> TaintBits.byteOriginOf(t)
                    s != null -> TaintBits.BYTE_CONSTANT
                    else -> TaintBits.BYTE_UNKNOWN
                }
                val id = allocSiteId()
                val arrType = if (mn == "getBytes") "[B" else "[C"
                var elems = PersistentIntMap.empty<SymVal>()
                if (s != null) {
                    for (k in s.indices) elems = elems.put(k, SymVal.intConst(s[k].code.toLong(), t, tags))
                }
                val obj = HeapObj(
                    concreteClassId = source.classIdOf(arrType),
                    arrayElems = elems,
                    arrayLength = s?.length,
                    taint = t or origin,
                    sourceTags = tags,
                    stringContent = s
                )
                ctx.heap = ctx.heap.put(id, obj)
                SymVal.obj(id, obj.taint).copy(sourceTags = tags)
            }
            "equals", "equalsIgnoreCase" -> {
                if (a0 != null && a1 != null) {
                    emitEvent(ObserverEvent.StringCompareEvent(callerMethodId, callerClassId, a0, a1))
                    val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                    val s1 = DomainOps.exactStringOf(a1, ctx.heap)
                    if (s0 != null && s1 != null) {
                        val eq = if (mn == "equals") s0 == s1 else s0.equals(s1, ignoreCase = true)
                        return SymVal.intConst(if (eq) 1L else 0L)
                    }
                }
                SymVal.INT_UNKNOWN
            }
            "startsWith", "endsWith", "contains" -> {
                if (a0 != null && a1 != null) {
                    emitEvent(ObserverEvent.StringCompareEvent(callerMethodId, callerClassId, a0, a1))
                    val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                    val s1 = DomainOps.exactStringOf(a1, ctx.heap)
                    if (s0 != null && s1 != null) {
                        val b = when (mn) {
                            "startsWith" -> s0.startsWith(s1)
                            "endsWith" -> s0.endsWith(s1)
                            else -> s0.contains(s1)
                        }
                        return SymVal.intConst(if (b) 1L else 0L)
                    }
                }
                SymVal.INT_UNKNOWN
            }
            "format" -> {
                val fmtIdx = if (isStatic && args.size >= 2 && a0?.strVal == null && a1?.strVal != null) 1 else 0
                val fmtVal = args.getOrNull(fmtIdx)
                var t = DomainOps.combinedTaint(fmtVal, ctx.heap)
                val tags = LinkedHashSet(DomainOps.combinedSourceTags(fmtVal, ctx.heap))
                val arrArg = args.getOrNull(fmtIdx + 1)
                if (arrArg != null) {
                    t = t or DomainOps.combinedTaint(arrArg, ctx.heap)
                    tags.addAll(DomainOps.combinedSourceTags(arrArg, ctx.heap))
                }
                val fmtStr = DomainOps.stringOf(fmtVal, ctx.heap)
                SymVal(nullness = Nullness.NON_NULL, strVal = fmtStr, taint = t, sourceTags = tags)
            }
            "isEmpty", "length" -> {
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                if (s != null) {
                    SymVal.intConst(if (mn == "isEmpty") (if (s.isEmpty()) 1L else 0L) else s.length.toLong())
                } else SymVal.INT_UNKNOWN
            }
            else -> null
        }
    }

    private fun modelStringBuilder(dc: String, mn: String, args: List<SymVal>, ctx: CallCtx): SymVal? {
        val recv = args.firstOrNull() ?: return null
        return when (mn) {
            "<init>" -> {
                val initArg = args.getOrNull(1)
                val initStr = if (initArg != null) DomainOps.stringOf(initArg, ctx.heap) else ""
                val t = DomainOps.combinedTaint(initArg, ctx.heap)
                val tags = DomainOps.combinedSourceTags(initArg, ctx.heap)
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) {
                    it.copy(stringContent = initStr, taint = it.taint or t, sourceTags = it.sourceTags + tags)
                }
                SymVal.UNKNOWN
            }
            "append" -> {
                val a1 = args.getOrNull(1)
                val appStr = DomainOps.stringOf(a1, ctx.heap) ?: a1?.intVal?.toString()
                val t = DomainOps.combinedTaint(a1, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a1, ctx.heap)
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                    val nextStr = if (obj.stringContent != null && appStr != null) obj.stringContent + appStr else null
                    obj.copy(stringContent = nextStr, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                }
                recv
            }
            "reverse" -> {
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                    obj.copy(stringContent = obj.stringContent?.reversed())
                }
                recv
            }
            "toString" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val t = DomainOps.combinedTaint(recv, ctx.heap)
                val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                val s = obj?.stringContent
                if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags)
                else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
            }
            else -> null
        }
    }

    private fun modelByteBuffer(
        dc: String,
        mn: String,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? = when (mn) {
        "allocate", "allocateDirect" -> {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), taint = TaintBits.BYTE_ZERO_INIT))
            SymVal.obj(id, TaintBits.BYTE_ZERO_INIT)
        }
        "wrap" -> {
            val src = args.getOrNull(0)
            val t = DomainOps.combinedTaint(src, ctx.heap)
            val tags = DomainOps.combinedSourceTags(src, ctx.heap)
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.classIdOf(dc),
                    fields = if (src != null) mapOf("\$backing" to src) else emptyMap(),
                    taint = t,
                    sourceTags = tags,
                    stringContent = DomainOps.stringOf(src, ctx.heap)
                )
            )
            SymVal.obj(id, t).copy(sourceTags = tags)
        }
        "put", "putInt", "putLong", "putShort", "putChar" -> {
            val recv = args.firstOrNull() ?: return SymVal.UNKNOWN
            val v = args.lastOrNull()
            val t = DomainOps.combinedTaint(v, ctx.heap)
            val tags = DomainOps.combinedSourceTags(v, ctx.heap)
            val origin = if (v?.intVal != null) TaintBits.BYTE_CONSTANT else TaintBits.byteOriginOf(t)
            ctx.updateObj(recv.objId) {
                it.copy(taint = (it.taint and TaintBits.BYTE_ZERO_INIT.inv()) or t or origin, sourceTags = it.sourceTags + tags)
            }
            recv
        }
        "array" -> {
            val recv = args.firstOrNull()
            val obj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            val backing = obj?.fields?.get("\$backing")
            if (backing != null) backing else {
                val id = allocSiteId()
                val t = DomainOps.combinedTaint(recv, ctx.heap)
                val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), taint = t, sourceTags = tags, stringContent = obj?.stringContent))
                SymVal.obj(id, t).copy(sourceTags = tags)
            }
        }
        "flip", "rewind", "clear", "duplicate", "slice" -> args.firstOrNull() ?: SymVal.UNKNOWN
        else -> null
    }

    private val identityEqualsCache = HashMap<Int, Boolean>(256)

    private fun usesIdentityEquals(classId: Int): Boolean {
        if (classId < 0) return false
        identityEqualsCache[classId]?.let { return it }
        var cur = classId
        val seen = HashSet<Int>(8)
        while (cur >= 0 && seen.add(cur) && source.isDefinedInDex(cur)) {
            val meta = source.classMeta(cur)
            for (mid in meta.methodIds) {
                val mm = source.methodMeta(mid)
                if (mm.name == "equals" && mm.hasImplementation &&
                    mm.paramDescriptors.size == 1 && mm.paramDescriptors[0] == "Ljava/lang/Object;" &&
                    mm.returnDescriptor == "Z"
                ) {
                    identityEqualsCache[classId] = false
                    return false
                }
            }
            cur = meta.superClassId
        }
        val supDesc = if (cur >= 0) source.classDescriptor(cur) else "Ljava/lang/Object;"
        val result = supDesc == "Ljava/lang/Object;" || supDesc == "Ljava/lang/Enum;"
        identityEqualsCache[classId] = result
        return result
    }

    private fun evalExactEquals(
        a0: SymVal,
        a1: SymVal,
        heap: PersistentIntMap<HeapObj>,
        nullSafe: Boolean
    ): Boolean? {
        if (nullSafe) {
            if (a0.isDefNull && a1.isDefNull) return true
            if ((a0.isDefNull && a1.isDefNonNull) || (a0.isDefNonNull && a1.isDefNull)) return false
        } else {
            if (a1.isDefNull) return false
        }
        if (a0.objId >= 0 && a0.objId == a1.objId) return true
        val s0 = DomainOps.exactStringOf(a0, heap)
        val s1 = DomainOps.exactStringOf(a1, heap)
        if (s0 != null && s1 != null) return s0 == s1
        if (a0.classId >= 0 && a1.classId >= 0) return a0.classId == a1.classId
        if (a0.intVal != null && a1.intVal != null && a0.objId < 0 && a1.objId < 0) return a0.intVal == a1.intVal
        val obj0 = if (a0.objId >= 0) heap[a0.objId] else null
        val obj1 = if (a1.objId >= 0) heap[a1.objId] else null
        if (obj0 != null && obj1 != null) {
            val o0 = obj0.fields["\$enumOrdinal"]?.intVal
            val o1 = obj1.fields["\$enumOrdinal"]?.intVal
            if (o0 != null) {
                if (obj0.concreteClassId != obj1.concreteClassId) return false
                if (o1 != null) return o0 == o1
            }
            if (obj0.concreteClassId >= 0 && usesIdentityEquals(obj0.concreteClassId)) {
                return false
            }
        }
        return null
    }

    private fun symValEqualsExact(a: SymVal, b: SymVal, heap: PersistentIntMap<HeapObj>): Boolean? =
        evalExactEquals(a, b, heap, nullSafe = true)

    private fun mapKeyOf(arg: SymVal?, heap: PersistentIntMap<HeapObj>): String? {
        if (arg == null) return null
        DomainOps.stringOf(arg, heap)?.let { return it }
        arg.intVal?.let { return it.toString() }
        if (arg.classId >= 0) return "\$cls:${arg.classId}"
        if (arg.objId >= 0) return "\$obj:${arg.objId}"
        return null
    }

    private fun mapKeyToSymVal(k: String): SymVal = when {
        k.startsWith("\$obj:") -> k.substring(5).toIntOrNull()?.let { SymVal.obj(it) } ?: SymVal.UNKNOWN
        k.startsWith("\$cls:") -> k.substring(5).toIntOrNull()?.let { SymVal(nullness = Nullness.NON_NULL, classId = it) } ?: SymVal.UNKNOWN
        else -> SymVal.strConst(k)
    }

    private fun modelList(
        dc: String,
        mn: String,
        params: Array<String>,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): List<SymVal>? {
        val recv = args.firstOrNull() ?: return null
        val isSet = dc in SET_CLASSES
        return when (mn) {
            "<init>" -> {
                if (params.size == 1 && params[0] == "Ljava/util/Collection;") {
                    val other = args.getOrNull(1)
                    val otherObj = other?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    ctx.updateObj(recv.objId) { obj ->
                        if (otherObj != null) {
                            obj.copy(
                                listEntries = otherObj.listEntries,
                                listUnknown = otherObj.listUnknown,
                                taint = obj.taint or otherObj.taint,
                                sourceTags = obj.sourceTags + otherObj.sourceTags
                            )
                        } else {
                            obj.copy(listUnknown = SymVal.UNKNOWN)
                        }
                    }
                }
                listOf(SymVal.UNKNOWN)
            }
            "add", "addFirst", "addLast", "push", "offer", "offerFirst", "offerLast" -> {
                val isIndexedAdd = mn == "add" && args.size >= 3
                val v = if (isIndexedAdd) args[2] else args.getOrNull(1) ?: SymVal.UNKNOWN
                val insertIdx = when {
                    isIndexedAdd -> args[1].intVal?.toInt()
                    mn == "addFirst" || mn == "push" || mn == "offerFirst" -> 0
                    else -> null
                }
                val t = DomainOps.combinedTaint(v, ctx.heap)
                val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                var added = true
                ctx.updateObj(recv.objId) { obj ->
                    if (isSet && obj.listEntries.any { symValEqualsExact(it, v, ctx.heap) == true }) {
                        added = false
                        obj
                    } else {
                        val nextList = ArrayList(obj.listEntries)
                        if (insertIdx != null && insertIdx in 0..nextList.size) nextList.add(insertIdx, v)
                        else nextList.add(v)
                        obj.copy(listEntries = nextList, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                    }
                }
                listOf(SymVal.intConst(if (added) 1L else 0L))
            }
            "set" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val v = args.getOrNull(2) ?: SymVal.UNKNOWN
                val t = DomainOps.combinedTaint(v, ctx.heap)
                val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                var prev = SymVal.UNKNOWN
                ctx.updateObj(recv.objId) { obj ->
                    val nextList = ArrayList(obj.listEntries)
                    if (idx != null && idx in nextList.indices) {
                        prev = nextList[idx]
                        nextList[idx] = v
                    } else {
                        nextList.add(v)
                    }
                    obj.copy(listEntries = nextList, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                }
                listOf(prev)
            }
            "addAll" -> {
                val other = args.lastOrNull()
                val otherObj = other?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                if (otherObj != null) {
                    ctx.updateObj(recv.objId) { obj ->
                        obj.copy(
                            listEntries = obj.listEntries + otherObj.listEntries,
                            listUnknown = otherObj.listUnknown ?: obj.listUnknown,
                            taint = obj.taint or otherObj.taint,
                            sourceTags = obj.sourceTags + otherObj.sourceTags
                        )
                    }
                }
                listOf(SymVal.intConst(1L))
            }
            "contains" -> {
                val target = args.getOrNull(1)
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null || target == null) return listOf(SymVal.INT_UNKNOWN)
                var maybeUnknown = obj.listUnknown != null
                for (e in obj.listEntries) {
                    when (symValEqualsExact(e, target, ctx.heap)) {
                        true -> return listOf(SymVal.intConst(1L))
                        null -> maybeUnknown = true
                        false -> {}
                    }
                }
                listOf(if (maybeUnknown) SymVal.INT_UNKNOWN else SymVal.intConst(0L))
            }
            "remove" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (params.size == 1 && params[0] == "Ljava/lang/Object;") {
                    val target = args.getOrNull(1)
                    if (obj == null || target == null) return listOf(SymVal.INT_UNKNOWN)
                    val matchIdx = obj.listEntries.indexOfFirst { symValEqualsExact(it, target, ctx.heap) == true }
                    if (matchIdx >= 0) {
                        val nextList = ArrayList(obj.listEntries)
                        nextList.removeAt(matchIdx)
                        ctx.heap = ctx.heap.put(recv.objId, obj.copy(listEntries = nextList))
                        return listOf(SymVal.intConst(1L))
                    }
                    val anyUnknown = obj.listUnknown != null || obj.listEntries.any { symValEqualsExact(it, target, ctx.heap) == null }
                    return listOf(if (anyUnknown) SymVal.INT_UNKNOWN else SymVal.intConst(0L))
                }
                if (obj == null) return listOf(SymVal.UNKNOWN)
                val idx = if (params.size == 1 && params[0] == "I") args.getOrNull(1)?.intVal?.toInt() else 0
                if (idx != null && idx in obj.listEntries.indices) {
                    val elem = obj.listEntries[idx]
                    val nextList = ArrayList(obj.listEntries)
                    nextList.removeAt(idx)
                    ctx.heap = ctx.heap.put(recv.objId, obj.copy(listEntries = nextList))
                    return listOf(elem)
                }
                val distinct = LinkedHashSet<SymVal>()
                distinct.addAll(obj.listEntries)
                obj.listUnknown?.let { distinct.add(it) }
                if (distinct.isNotEmpty()) distinct.toList() else listOf(SymVal(taint = obj.taint, sourceTags = obj.sourceTags))
            }
            "get", "getFirst", "getLast", "peek", "peekFirst", "peekLast",
            "poll", "pollFirst", "pollLast", "pop", "removeFirst", "removeLast" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null) return listOf(SymVal.UNKNOWN)
                val isTail = mn == "getLast" || mn == "peekLast" || mn == "pollLast" || mn == "removeLast"
                val isMutating = mn == "poll" || mn == "pollFirst" || mn == "pollLast" ||
                    mn == "pop" || mn == "removeFirst" || mn == "removeLast"
                val isNullOnEmpty = mn == "peek" || mn == "peekFirst" || mn == "peekLast" ||
                    mn == "poll" || mn == "pollFirst" || mn == "pollLast"
                val idx = when {
                    mn == "get" -> args.getOrNull(1)?.intVal?.toInt()
                    isTail -> obj.listEntries.lastIndex
                    else -> 0
                }
                if (obj.listEntries.isEmpty() && obj.listUnknown == null && isNullOnEmpty) {
                    return listOf(SymVal.NULL)
                }
                if (idx != null && idx in obj.listEntries.indices) {
                    val elem = obj.listEntries[idx]
                    if (isMutating) {
                        val nextList = ArrayList(obj.listEntries)
                        nextList.removeAt(idx)
                        ctx.heap = ctx.heap.put(recv.objId, obj.copy(listEntries = nextList))
                    }
                    return listOf(elem)
                }
                val distinct = LinkedHashSet<SymVal>()
                distinct.addAll(obj.listEntries)
                obj.listUnknown?.let { distinct.add(it) }
                if (distinct.isNotEmpty()) distinct.toList() else listOf(SymVal(taint = obj.taint, sourceTags = obj.sourceTags))
            }
            "clear" -> {
                ctx.updateObj(recv.objId) { it.copy(listEntries = emptyList(), listUnknown = null, taint = TaintBits.NONE, sourceTags = emptySet()) }
                listOf(SymVal.UNKNOWN)
            }
            "size" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                listOf(if (obj != null && obj.listUnknown == null) SymVal.intConst(obj.listEntries.size.toLong()) else SymVal.INT_UNKNOWN)
            }
            "isEmpty" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                listOf(if (obj != null && obj.listUnknown == null) SymVal.intConst(if (obj.listEntries.isEmpty()) 1L else 0L) else SymVal.INT_UNKNOWN)
            }
            "iterator", "listIterator" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val startIdx = if (mn == "listIterator" && args.size >= 2) args[1].intVal?.toInt() ?: 0 else 0
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.classIdOf("Ljava/util/Iterator;"),
                        fields = mapOf("\$iterIdx" to SymVal.intConst(startIdx.toLong())),
                        listEntries = obj?.listEntries.orEmpty(),
                        listUnknown = if (obj == null) SymVal.UNKNOWN else obj.listUnknown,
                        taint = obj?.taint ?: 0L,
                        sourceTags = obj?.sourceTags.orEmpty()
                    )
                )
                listOf(SymVal.obj(id))
            }
            "toArray" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val id = allocSiteId()
                var elems = PersistentIntMap.empty<SymVal>()
                if (obj != null) {
                    for (k in obj.listEntries.indices) elems = elems.put(k, obj.listEntries[k])
                }
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.classIdOf("[Ljava/lang/Object;"),
                        arrayElems = elems,
                        arrayUnknown = obj?.listUnknown,
                        arrayLength = if (obj != null && obj.listUnknown == null) obj.listEntries.size else null,
                        taint = obj?.taint ?: 0L,
                        sourceTags = obj?.sourceTags.orEmpty()
                    )
                )
                listOf(SymVal.obj(id, obj?.taint ?: 0L).copy(sourceTags = obj?.sourceTags.orEmpty()))
            }
            else -> null
        }
    }

    private fun modelMap(
        mn: String,
        params: Array<String>,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): List<SymVal>? {
        val recv = args.firstOrNull() ?: return null
        return when (mn) {
            "<init>" -> {
                if (params.size == 1 && params[0] == "Ljava/util/Map;") {
                    val other = args.getOrNull(1)
                    val otherObj = other?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    ctx.updateObj(recv.objId) { obj ->
                        if (otherObj != null) {
                            obj.copy(
                                mapEntries = otherObj.mapEntries,
                                mapUnknown = otherObj.mapUnknown,
                                taint = obj.taint or otherObj.taint,
                                sourceTags = obj.sourceTags + otherObj.sourceTags
                            )
                        } else {
                            obj.copy(mapUnknown = SymVal.UNKNOWN)
                        }
                    }
                }
                listOf(SymVal.UNKNOWN)
            }
            "put" -> {
                val key = mapKeyOf(args.getOrNull(1), ctx.heap)
                val v = args.getOrNull(2) ?: SymVal.UNKNOWN
                val t = DomainOps.combinedTaint(v, ctx.heap)
                val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                var prev = SymVal.NULL
                ctx.updateObj(recv.objId) { obj ->
                    if (key != null) {
                        prev = obj.mapEntries[key] ?: obj.mapUnknown ?: SymVal.NULL
                        obj.copy(mapEntries = obj.mapEntries + (key to v), taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                    } else {
                        prev = obj.mapUnknown ?: SymVal.UNKNOWN
                        obj.copy(mapUnknown = v, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                    }
                }
                listOf(prev)
            }
            "putIfAbsent" -> {
                val key = mapKeyOf(args.getOrNull(1), ctx.heap)
                val v = args.getOrNull(2) ?: SymVal.UNKNOWN
                val t = DomainOps.combinedTaint(v, ctx.heap)
                val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                var prev = SymVal.NULL
                ctx.updateObj(recv.objId) { obj ->
                    if (key != null) {
                        val existing = obj.mapEntries[key]
                        if (existing != null) {
                            prev = existing
                            obj
                        } else {
                            prev = obj.mapUnknown ?: SymVal.NULL
                            obj.copy(mapEntries = obj.mapEntries + (key to v), taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                        }
                    } else {
                        prev = obj.mapUnknown ?: SymVal.UNKNOWN
                        obj.copy(mapUnknown = v, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                    }
                }
                listOf(prev)
            }
            "putAll" -> {
                val other = args.getOrNull(1)
                val otherObj = other?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                if (otherObj != null) {
                    ctx.updateObj(recv.objId) { obj ->
                        obj.copy(
                            mapEntries = obj.mapEntries + otherObj.mapEntries,
                            mapUnknown = otherObj.mapUnknown ?: obj.mapUnknown,
                            taint = obj.taint or otherObj.taint,
                            sourceTags = obj.sourceTags + otherObj.sourceTags
                        )
                    }
                }
                listOf(SymVal.UNKNOWN)
            }
            "containsKey" -> {
                val key = mapKeyOf(args.getOrNull(1), ctx.heap)
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null) return listOf(SymVal.INT_UNKNOWN)
                if (key != null) {
                    when {
                        key in obj.mapEntries -> return listOf(SymVal.intConst(1L))
                        obj.mapUnknown != null -> return listOf(SymVal.INT_UNKNOWN)
                        else -> return listOf(SymVal.intConst(0L))
                    }
                }
                if (obj.mapEntries.isEmpty() && obj.mapUnknown == null) return listOf(SymVal.intConst(0L))
                listOf(SymVal.INT_UNKNOWN)
            }
            "containsValue" -> {
                val target = args.getOrNull(1)
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null || target == null) return listOf(SymVal.INT_UNKNOWN)
                var maybeUnknown = obj.mapUnknown != null
                for (mv in obj.mapEntries.values) {
                    when (symValEqualsExact(mv, target, ctx.heap)) {
                        true -> return listOf(SymVal.intConst(1L))
                        null -> maybeUnknown = true
                        false -> {}
                    }
                }
                listOf(if (maybeUnknown) SymVal.INT_UNKNOWN else SymVal.intConst(0L))
            }
            "size" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                listOf(if (obj != null && obj.mapUnknown == null) SymVal.intConst(obj.mapEntries.size.toLong()) else SymVal.INT_UNKNOWN)
            }
            "isEmpty" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                listOf(if (obj != null && obj.mapUnknown == null) SymVal.intConst(if (obj.mapEntries.isEmpty()) 1L else 0L) else SymVal.INT_UNKNOWN)
            }
            "get", "getOrDefault" -> {
                val key = mapKeyOf(args.getOrNull(1), ctx.heap)
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null) return listOf(args.getOrNull(2) ?: SymVal.UNKNOWN)
                if (key != null) {
                    obj.mapEntries[key]?.let { return listOf(it) }
                    obj.mapUnknown?.let { return listOf(it) }
                    return listOf(args.getOrNull(2) ?: SymVal.NULL)
                }
                val distinct = LinkedHashSet<SymVal>()
                distinct.addAll(obj.mapEntries.values)
                obj.mapUnknown?.let { distinct.add(it) }
                if (distinct.isNotEmpty()) distinct.toList() else listOf(args.getOrNull(2) ?: SymVal.NULL)
            }
            "remove" -> {
                val key = mapKeyOf(args.getOrNull(1), ctx.heap)
                var prev = SymVal.NULL
                ctx.updateObj(recv.objId) { obj ->
                    if (key != null) {
                        prev = obj.mapEntries[key] ?: obj.mapUnknown ?: SymVal.NULL
                        obj.copy(mapEntries = obj.mapEntries - key)
                    } else obj
                }
                listOf(prev)
            }
            "clear" -> {
                ctx.updateObj(recv.objId) { it.copy(mapEntries = emptyMap(), mapUnknown = null, taint = TaintBits.NONE, sourceTags = emptySet()) }
                listOf(SymVal.UNKNOWN)
            }
            "values", "keySet", "entrySet" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val entries = ArrayList<SymVal>()
                if (obj != null) {
                    when (mn) {
                        "values" -> entries.addAll(obj.mapEntries.values)
                        "keySet" -> for (k in obj.mapEntries.keys) entries.add(mapKeyToSymVal(k))
                        "entrySet" -> {
                            for ((k, v) in obj.mapEntries) {
                                val eid = allocSiteId()
                                ctx.heap = ctx.heap.put(
                                    eid,
                                    HeapObj(
                                        concreteClassId = source.classIdOf("Ljava/util/Map\$Entry;"),
                                        fields = mapOf("\$key" to mapKeyToSymVal(k), "\$val" to v),
                                        taint = DomainOps.combinedTaint(v, ctx.heap),
                                        sourceTags = DomainOps.combinedSourceTags(v, ctx.heap)
                                    )
                                )
                                entries.add(SymVal.obj(eid))
                            }
                        }
                    }
                }
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.classIdOf("Ljava/util/Set;"),
                        listEntries = entries,
                        listUnknown = if (obj == null) SymVal.UNKNOWN else obj.mapUnknown,
                        taint = obj?.taint ?: 0L,
                        sourceTags = obj?.sourceTags.orEmpty()
                    )
                )
                listOf(SymVal.obj(id))
            }
            else -> null
        }
    }

    private fun modelReflection(
        callerMethodId: Int,
        callerClassId: Int,
        rootMethodId: Int,
        rootClassId: Int,
        instrIdx: Int,
        dc: String,
        mn: String,
        params: Array<String>,
        retDesc: String,
        isStatic: Boolean,
        args: List<SymVal>,
        ctx: CallCtx,
        emitSinks: Boolean,
        allocSiteId: () -> Int
    ): ModelOutcome? {
        fun handled(ret: SymVal): ModelOutcome.Handled {
            emitEvent(ObserverEvent.InvokeEvent(callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc, args, ctx.heap, ret, emitSinks))
            return ModelOutcome.Handled(listOf(ret), ctx.heap, ctx.statics, ctx.crypto)
        }
        return when {
            (dc == "Ljava/lang/Class;" && mn == "forName") ||
                ((dc == "Ljava/lang/ClassLoader;" || dc == "Ldalvik/system/DexClassLoader;" || dc == "Ldalvik/system/PathClassLoader;") && mn == "loadClass") -> {
                val nameArg = args.getOrNull(if (isStatic) 0 else 1)
                val rawName = DomainOps.stringOf(nameArg, ctx.heap)
                val smali = rawName?.let { DexBytecodeSource.javaToSmali(it) }
                val cid = smali?.let { source.classIdOf(it) } ?: -1
                val t = DomainOps.combinedTaint(nameArg, ctx.heap)
                val tags = DomainOps.combinedSourceTags(nameArg, ctx.heap)
                if (rawName != null && smali != null && t == 0L &&
                    (cid < 0 || !source.isDefinedInDex(cid)) && !isBootClassLoaderOwner(smali)
                ) {
                    emitEvent(
                        ObserverEvent.InvokeEvent(
                            callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                            dc, mn, params, retDesc, args, ctx.heap, SymVal.UNKNOWN, emitSinks
                        )
                    )
                    return ModelOutcome.Throws(
                        exceptionClassId = source.classIdOf("Ljava/lang/ClassNotFoundException;"),
                        heap = ctx.heap,
                        statics = ctx.statics,
                        cryptoState = ctx.crypto
                    )
                }
                handled(SymVal(nullness = Nullness.NON_NULL, strVal = rawName, classId = cid, taint = t, sourceTags = tags))
            }
            dc == "Ljava/lang/Class;" && (mn == "getName" || mn == "getCanonicalName" || mn == "getSimpleName") -> {
                val recv = args.firstOrNull()
                val raw = when {
                    recv != null && recv.classId >= 0 -> DexBytecodeSource.smaliToJava(source.classDescriptor(recv.classId))
                    else -> DomainOps.stringOf(recv, ctx.heap)
                }
                val out = raw?.let { if (mn == "getSimpleName") it.substringAfterLast('.').substringAfterLast('$') else it }
                handled(if (out != null) SymVal.strConst(out) else SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "isArray" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) SymVal.intConst(if (source.classDescriptor(cid).startsWith("[")) 1L else 0L) else SymVal.INT_UNKNOWN
                handled(res)
            }
            dc == "Ljava/lang/Class;" && mn == "isPrimitive" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) SymVal.intConst(if (source.classDescriptor(cid).length == 1) 1L else 0L) else SymVal.INT_UNKNOWN
                handled(res)
            }
            dc == "Ljava/lang/Class;" && mn == "isInterface" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0 && source.isDefinedInDex(cid)) {
                    SymVal.intConst(if ((source.classMeta(cid).accessFlags and 0x0200) != 0) 1L else 0L)
                } else SymVal.INT_UNKNOWN
                handled(res)
            }
            dc == "Ljava/lang/Class;" && (mn == "isAnonymousClass" || mn == "isLocalClass") -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    val simple = desc.substringAfterLast('/').removeSuffix(";")
                    val lastSeg = simple.substringAfterLast('$', "")
                    val isAnon = lastSeg.isNotEmpty() && lastSeg.all { it.isDigit() }
                    SymVal.intConst(if (mn == "isAnonymousClass" && isAnon) 1L else 0L)
                } else SymVal.INT_UNKNOWN
                handled(res)
            }
            dc == "Ljava/lang/Class;" && (mn == "getEnclosingClass" || mn == "getDeclaringClass") -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    val idx = desc.lastIndexOf('$')
                    if (idx > 0 && !desc.startsWith("[")) {
                        val encDesc = desc.substring(0, idx) + ";"
                        val encId = source.classIdOf(encDesc)
                        if (encId >= 0) return handled(SymVal.classConst(encId))
                    }
                    return handled(SymVal.NULL)
                }
                handled(SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "getEnclosingMethod" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val simple = source.classDescriptor(cid).substringAfterLast('/').removeSuffix(";")
                    val lastSeg = simple.substringAfterLast('$', "")
                    if (lastSeg.isEmpty() || !lastSeg.all { it.isDigit() }) return handled(SymVal.NULL)
                }
                handled(SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "getEnclosingConstructor" -> handled(SymVal.NULL)
            dc == "Ljava/lang/Class;" && mn == "getSuperclass" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0 && source.isDefinedInDex(cid)) {
                    val sup = source.classMeta(cid).superClassId
                    return handled(if (sup >= 0) SymVal.classConst(sup) else SymVal.NULL)
                }
                handled(SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "getComponentType" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    if (!desc.startsWith("[")) return handled(SymVal.NULL)
                    val compCid = source.classIdOf(desc.substring(1))
                    if (compCid >= 0) return handled(SymVal.classConst(compCid))
                }
                handled(SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "isAssignableFrom" -> {
                val recvCid = args.firstOrNull()?.classId ?: -1
                val otherCid = args.getOrNull(1)?.classId ?: -1
                val res = if (recvCid >= 0 && otherCid >= 0) {
                    SymVal.intConst(if (source.isSubclassOfId(otherCid, recvCid)) 1L else 0L)
                } else SymVal.INT_UNKNOWN
                handled(res)
            }
            dc == "Ljava/lang/Class;" && mn == "isInstance" -> {
                val recvCid = args.firstOrNull()?.classId ?: -1
                val target = args.getOrNull(1)
                val res = when {
                    target == null -> SymVal.INT_UNKNOWN
                    target.isDefNull -> SymVal.intConst(0L)
                    recvCid >= 0 && target.objId >= 0 -> {
                        val objCid = ctx.heap[target.objId]?.concreteClassId ?: -1
                        if (objCid >= 0) SymVal.intConst(if (source.isSubclassOfId(objCid, recvCid)) 1L else 0L) else SymVal.INT_UNKNOWN
                    }
                    else -> SymVal.INT_UNKNOWN
                }
                handled(res)
            }
            dc == "Ljava/lang/Class;" && mn == "newInstance" -> {
                val recv = args.firstOrNull()
                val cid = recv?.classId?.takeIf { it >= 0 }
                    ?: DomainOps.stringOf(recv, ctx.heap)?.let { source.classIdOf(DexBytecodeSource.javaToSmali(it)) }?.takeIf { it >= 0 }
                if (cid != null) {
                    channels.recordInstantiated(cid)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = cid, flags = ObjFlags.FRESH_LOCAL_NEW))
                    val initMid = source.getNoArgInitMethodId(cid)
                    if (initMid >= 0) {
                        return ModelOutcome.DispatchDex(
                            targetMethodIds = intArrayOf(initMid),
                            callArgs = listOf(SymVal.obj(id)),
                            heap = ctx.heap,
                            statics = ctx.statics,
                            cryptoState = ctx.crypto,
                            overrideReturnVal = SymVal.obj(id)
                        )
                    }
                    return handled(SymVal.obj(id))
                }
                val rawName = DomainOps.stringOf(recv, ctx.heap)
                if (rawName != null) {
                    val id = allocSiteId()
                    val desc = DexBytecodeSource.javaToSmali(rawName)
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf(desc), stringContent = desc))
                    return handled(SymVal.obj(id))
                }
                handled(SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && (mn == "getMethod" || mn == "getDeclaredMethod") -> {
                val recv = args.firstOrNull()
                val mName = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                val paramTypesArg = args.getOrNull(2)
                val pTypesObj = paramTypesArg?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val paramCount = pTypesObj?.arrayLength ?: pTypesObj?.arrayElems?.size
                val id = allocSiteId()
                val t = DomainOps.combinedTaint(recv, ctx.heap) or DomainOps.combinedTaint(args.getOrNull(1), ctx.heap)
                val fields = HashMap<String, SymVal>()
                if (recv != null) fields["\$cls"] = recv
                if (mName != null) fields["\$name"] = SymVal.strConst(mName)
                if (paramTypesArg != null) fields["\$paramTypes"] = paramTypesArg
                if (paramCount != null) fields["\$paramCount"] = SymVal.intConst(paramCount.toLong())
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/lang/reflect/Method;"), fields = fields, taint = t))
                handled(SymVal.obj(id, t))
            }
            dc == "Ljava/lang/reflect/Method;" && mn == "getDeclaringClass" -> {
                val mObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                handled(mObj?.fields?.get("\$cls") ?: SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/reflect/Method;" && mn == "getName" -> {
                val mObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                handled(mObj?.fields?.get("\$name") ?: SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/reflect/Method;" && mn == "getParameterTypes" -> {
                val mObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                handled(mObj?.fields?.get("\$paramTypes") ?: SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/reflect/Method;" && mn == "invoke" -> {
                val methodObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val clsField = methodObj?.fields?.get("\$cls")
                val recvVal = args.getOrNull(1) ?: SymVal.UNKNOWN
                val recvObj = if (recvVal.objId >= 0) ctx.heap[recvVal.objId] else null

                val targetClsId = when {
                    recvObj != null && recvObj.concreteClassId >= 0 -> recvObj.concreteClassId
                    clsField != null && clsField.classId >= 0 -> clsField.classId
                    clsField?.strVal != null -> source.classIdOf(DexBytecodeSource.javaToSmali(clsField.strVal))
                    else -> -1
                }
                val targetClsDesc = when {
                    targetClsId >= 0 -> source.classDescriptor(targetClsId)
                    clsField?.strVal != null -> DexBytecodeSource.javaToSmali(clsField.strVal)
                    recvObj?.stringContent?.startsWith("L") == true -> recvObj.stringContent
                    else -> null
                }
                val mName = methodObj?.fields?.get("\$name")?.strVal
                val varArgsObj = args.getOrNull(2)?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val expectedCount = methodObj?.fields?.get("\$paramCount")?.intVal?.toInt()
                    ?: varArgsObj?.arrayLength
                    ?: varArgsObj?.arrayElems?.size

                val unpackedArgs = ArrayList<SymVal>()
                if (varArgsObj != null) {
                    val cnt = expectedCount ?: varArgsObj.arrayElems.size
                    for (k in 0 until cnt) {
                        unpackedArgs.add(varArgsObj.arrayElems[k] ?: varArgsObj.arrayUnknown ?: SymVal.UNKNOWN)
                    }
                }

                // 1. Try DEX-defined targets first
                if (targetClsId >= 0 && source.isDefinedInDex(targetClsId) && mName != null) {
                    val allMatches = source.findMethodsByName(targetClsId, mName)
                    val exact = if (expectedCount != null) {
                        allMatches.filter { source.methodMeta(it).paramDescriptors.size == expectedCount }.toIntArray()
                    } else EMPTY_INTS
                    val targets = if (exact.isNotEmpty()) exact else allMatches
                    if (targets.isNotEmpty()) {
                        val firstMeta = source.methodMeta(targets[0])
                        val callArgs = ArrayList<SymVal>()
                        if (!firstMeta.isStatic) callArgs.add(recvVal)
                        for (k in 0 until firstMeta.paramDescriptors.size) {
                            callArgs.add(unpackedArgs.getOrNull(k) ?: varArgsObj?.arrayElems?.get(k) ?: varArgsObj?.arrayUnknown ?: SymVal.UNKNOWN)
                        }
                        emitEvent(ObserverEvent.InvokeEvent(callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc, args, ctx.heap, SymVal.UNKNOWN, emitSinks))
                        return ModelOutcome.DispatchDex(targets, callArgs, ctx.heap, ctx.statics, ctx.crypto)
                    }
                }

                // 2. Reflective call on Android OS / JDK bootclasspath class
                if (targetClsDesc != null && mName != null) {
                    val isStaticCall = recvVal.isDefNull
                    val reflArgs = ArrayList<SymVal>()
                    if (!isStaticCall) reflArgs.add(recvVal)
                    reflArgs.addAll(unpackedArgs)
                    val synthParams = Array(unpackedArgs.size) { "Ljava/lang/Object;" }
                    val bootRes = modelBootclasspathSpecific(
                        callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                        targetClsDesc, mName, synthParams, "Ljava/lang/Object;",
                        isStaticCall, reflArgs, ctx.heap, ctx.statics, ctx.crypto, emitSinks, allocSiteId
                    )
                    if (bootRes != null) return bootRes
                }
                handled(SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && (mn == "getField" || mn == "getDeclaredField") -> {
                val recv = args.firstOrNull()
                val fName = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                val id = allocSiteId()
                val fields = HashMap<String, SymVal>()
                if (recv != null) fields["\$cls"] = recv
                if (fName != null) fields["\$name"] = SymVal.strConst(fName)
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/lang/reflect/Field;"), fields = fields))
                handled(SymVal.obj(id))
            }
            dc == "Ljava/lang/reflect/Field;" && mn == "get" -> {
                val fObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val fName = fObj?.fields?.get("\$name")?.strVal
                val targetArg = args.getOrNull(1)
                val targetObj = targetArg?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                if (fName != null) {
                    if (targetObj != null) {
                        targetObj.fields[fName]?.let { return handled(it) }
                    } else {
                        val clsField = fObj.fields["\$cls"]
                        val clsDesc = when {
                            clsField != null && clsField.classId >= 0 -> source.classDescriptor(clsField.classId)
                            clsField?.strVal != null -> DexBytecodeSource.javaToSmali(clsField.strVal)
                            else -> null
                        }
                        if (clsDesc == "Landroid/os/Build\$VERSION;" && fName == "SDK_INT") {
                            return handled(SymVal.intConst(maxOf(34, resources.manifest.targetSdkVersion).toLong()))
                        }
                        if (clsField != null && clsField.classId >= 0 && source.isDefinedInDex(clsField.classId)) {
                            val meta = source.classMeta(clsField.classId)
                            for (fid in meta.fieldIds) {
                                val fm = source.fieldMeta(fid)
                                if (fm.isStatic && fm.name == fName) {
                                    ctx.statics[fid]?.let { return handled(it) }
                                    meta.staticInitialValues[fid]?.let { enc ->
                                        val sv = when (enc) {
                                            is Long -> SymVal.intConst(enc)
                                            is String -> SymVal.strConst(enc)
                                            is Boolean -> SymVal.intConst(if (enc) 1L else 0L)
                                            else -> null
                                        }
                                        if (sv != null) return handled(sv)
                                    }
                                }
                            }
                        }
                    }
                }
                handled(SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/reflect/Field;" && mn == "set" -> {
                val fObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val fName = fObj?.fields?.get("\$name")?.strVal
                val target = args.getOrNull(1)
                val newVal = args.getOrNull(2) ?: SymVal.UNKNOWN
                if (fName != null && target != null && target.objId >= 0) {
                    ctx.updateObj(target.objId) { it.copy(fields = it.fields + (fName to newVal)) }
                }
                handled(SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && (mn == "getConstructor" || mn == "getDeclaredConstructor") -> {
                val recv = args.firstOrNull()
                val id = allocSiteId()
                val fields = if (recv != null) mapOf("\$cls" to recv) else emptyMap()
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/lang/reflect/Constructor;"), fields = fields))
                handled(SymVal.obj(id))
            }
            dc == "Ljava/lang/reflect/Constructor;" && mn == "newInstance" -> {
                val cObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val clsField = cObj?.fields?.get("\$cls")
                val cid = clsField?.classId?.takeIf { it >= 0 }
                    ?: clsField?.strVal?.let { source.classIdOf(DexBytecodeSource.javaToSmali(it)) }?.takeIf { it >= 0 }
                if (cid != null) {
                    channels.recordInstantiated(cid)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = cid, flags = ObjFlags.FRESH_LOCAL_NEW))
                    val varArgsObj = args.getOrNull(1)?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val inits = source.findMethodsByName(cid, "<init>")
                    if (inits.isNotEmpty()) {
                        val expectedArgs = varArgsObj?.arrayLength ?: varArgsObj?.arrayElems?.size
                        val matched = if (expectedArgs != null) {
                            inits.filter { source.methodMeta(it).paramDescriptors.size == expectedArgs }.toIntArray()
                        } else EMPTY_INTS
                        val targets = if (matched.isNotEmpty()) matched else inits
                        val firstMeta = source.methodMeta(targets[0])
                        val callArgs = ArrayList<SymVal>()
                        callArgs.add(SymVal.obj(id))
                        for (k in 0 until firstMeta.paramDescriptors.size) {
                            callArgs.add(varArgsObj?.arrayElems?.get(k) ?: varArgsObj?.arrayUnknown ?: SymVal.UNKNOWN)
                        }
                        return ModelOutcome.DispatchDex(targets, callArgs, ctx.heap, ctx.statics, ctx.crypto, overrideReturnVal = SymVal.obj(id))
                    }
                    return handled(SymVal.obj(id))
                }
                handled(SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/reflect/Method;" || dc == "Ljava/lang/reflect/Field;" || dc == "Ljava/lang/reflect/Constructor;" ->
                if (mn == "setAccessible") handled(SymVal.UNKNOWN) else null
            else -> null
        }
    }

    private fun modelIntent(
        rootClassId: Int,
        callerClassId: Int,
        mn: String,
        params: Array<String>,
        retDesc: String,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? {
        val recv = args.firstOrNull() ?: return null
        return when {
            mn == "<init>" -> {
                ctx.updateOrCreateObj(recv.objId, source.classIdOf("Landroid/content/Intent;")) { obj ->
                    val f = HashMap(obj.fields)
                    var flags = obj.flags
                    when {
                        params.size == 1 && params[0] == "Ljava/lang/String;" -> f["\$action"] = args[1]
                        params.size == 2 && params[0] == "Ljava/lang/String;" && params[1] == "Landroid/net/Uri;" -> {
                            f["\$action"] = args[1]
                            f["\$data"] = args[2]
                        }
                        params.size == 2 && params[1] == "Ljava/lang/Class;" -> {
                            f["\$compClass"] = args[2]
                            flags = flags or ObjFlags.INTENT_EXPLICIT
                        }
                        params.size == 4 && params[3] == "Ljava/lang/Class;" -> {
                            f["\$action"] = args[1]
                            f["\$data"] = args[2]
                            f["\$compClass"] = args[4]
                            flags = flags or ObjFlags.INTENT_EXPLICIT
                        }
                        params.size == 1 && params[0] == "Landroid/content/Intent;" -> {
                            val srcObj = if (args[1].objId >= 0) ctx.heap[args[1].objId] else null
                            if (srcObj != null) {
                                return@updateOrCreateObj obj.copy(
                                    fields = obj.fields + srcObj.fields,
                                    mapEntries = srcObj.mapEntries,
                                    mapUnknown = srcObj.mapUnknown,
                                    taint = obj.taint or srcObj.taint,
                                    sourceTags = obj.sourceTags + srcObj.sourceTags,
                                    flags = flags or srcObj.flags
                                )
                            }
                        }
                    }
                    obj.copy(fields = f, flags = flags)
                }
                SymVal.UNKNOWN
            }
            mn == "setAction" -> {
                updateIntentField(recv, "\$action", args.getOrNull(1), ctx)
                recv
            }
            mn == "setPackage" -> {
                updateIntentField(recv, "\$pkg", args.getOrNull(1), ctx, ObjFlags.INTENT_EXPLICIT)
                recv
            }
            mn == "setClass" -> {
                updateIntentField(recv, "\$compClass", args.lastOrNull(), ctx, ObjFlags.INTENT_EXPLICIT)
                recv
            }
            mn == "setClassName" -> {
                updateIntentField(recv, "\$pkg", args.getOrNull(1), ctx, ObjFlags.INTENT_EXPLICIT)
                updateIntentField(recv, "\$compClass", args.getOrNull(2), ctx, ObjFlags.INTENT_EXPLICIT)
                recv
            }
            mn == "setComponent" -> {
                val cnArg = args.getOrNull(1)
                if (cnArg != null && !cnArg.isDefNull) {
                    val cnObj = if (cnArg.objId >= 0) ctx.heap[cnArg.objId] else null
                    cnObj?.fields?.get("\$pkg")?.let { updateIntentField(recv, "\$pkg", it, ctx, ObjFlags.INTENT_EXPLICIT) }
                    val clsVal = cnObj?.fields?.get("\$cls") ?: cnArg
                    updateIntentField(recv, "\$compClass", clsVal, ctx, ObjFlags.INTENT_EXPLICIT)
                }
                recv
            }
            mn == "setFlags" || mn == "addFlags" -> {
                val cur = args.getOrNull(1)?.intVal
                if (cur != null) {
                    ctx.updateObj(recv.objId) { obj ->
                        val prev = obj.fields["\$flags"]?.intVal ?: 0L
                        val next = if (mn == "addFlags") prev or cur else cur
                        obj.copy(fields = obj.fields + ("\$flags" to SymVal.intConst(next)))
                    }
                }
                recv
            }
            mn == "createChooser" -> args.getOrNull(0) ?: SymVal.UNKNOWN
            mn == "parseUri" -> {
                val uriArg = args.getOrNull(0)
                val id = allocSiteId()
                val t = DomainOps.combinedTaint(uriArg, ctx.heap)
                val tags = DomainOps.combinedSourceTags(uriArg, ctx.heap)
                val isInc = TaintBits.hasAttackerInput(t)
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.classIdOf("Landroid/content/Intent;"),
                        taint = t,
                        sourceTags = tags,
                        flags = if (isInc) ObjFlags.INTENT_INCOMING else 0
                    )
                )
                SymVal.obj(id, t).copy(sourceTags = tags)
            }
            mn == "setData" -> {
                updateIntentField(recv, "\$data", args.getOrNull(1), ctx)
                recv
            }
            mn == "setType" -> {
                updateIntentField(recv, "\$mime", args.getOrNull(1), ctx)
                recv
            }
            mn == "setDataAndType" -> {
                updateIntentField(recv, "\$data", args.getOrNull(1), ctx)
                updateIntentField(recv, "\$mime", args.getOrNull(2), ctx)
                recv
            }
            mn == "addCategory" -> {
                updateIntentField(recv, "\$cat", args.getOrNull(1), ctx)
                recv
            }
            mn == "putExtra" && args.size >= 3 -> {
                val key = DomainOps.stringOf(args[1], ctx.heap)
                val v = args[2]
                val t = DomainOps.combinedTaint(v, ctx.heap)
                val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                ctx.updateObj(recv.objId) { obj ->
                    val m = if (key != null) obj.mapEntries + (key to v) else obj.mapEntries
                    obj.copy(
                        mapEntries = m,
                        mapUnknown = if (key == null) v else obj.mapUnknown,
                        taint = obj.taint or t,
                        sourceTags = obj.sourceTags + tags
                    )
                }
                recv.withTaint(t, tags)
            }
            mn == "putExtras" && args.size >= 2 -> {
                val srcObj = if (args[1].objId >= 0) ctx.heap[args[1].objId] else null
                if (srcObj != null) {
                    ctx.updateObj(recv.objId) { obj ->
                        obj.copy(
                            mapEntries = obj.mapEntries + srcObj.mapEntries,
                            mapUnknown = srcObj.mapUnknown ?: obj.mapUnknown,
                            taint = obj.taint or srcObj.taint,
                            sourceTags = obj.sourceTags + srcObj.sourceTags
                        )
                    }
                }
                recv
            }
            mn in INTENT_EXTRA_GETTERS -> {
                val key = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                val recvObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val isIncoming = recvObj == null || (recvObj.flags and ObjFlags.INTENT_INCOMING) != 0
                val baseTaint = (if (isIncoming) TaintBits.INTENT_EXTRA else 0L) or DomainOps.combinedTaint(recv, ctx.heap)
                val tag = "Intent.$mn(${key ?: "*"})"

                // Local in-method Intent map hit (e.g., Intent created and read on the same path)
                val localVal = if (recvObj != null) {
                    if (key != null) recvObj.mapEntries[key] ?: recvObj.mapUnknown else recvObj.mapUnknown
                } else null
                if (localVal != null && !isIncoming) {
                    return localVal.withExtraProvenance(key, callerClassId)
                }

                // Subscribe to intra-app channels for this component & action
                val compCid = if (rootClassId in resources.componentNameByClassId) rootClassId else callerClassId
                val compName = resources.componentNameByClassId[compCid] ?: DexBytecodeSource.smaliToJava(source.classDescriptor(compCid))
                if (key != null) {
                    ctx.readKeys.add(ChannelStore.intentExtraKey(compName, key))
                    ctx.readKeys.add(ChannelStore.activityResultKey(compCid, key))
                    for (act in resources.receiverActionsByClassId[compCid].orEmpty()) {
                        ctx.readKeys.add(ChannelStore.actionExtraKey(act, key))
                    }
                }
                ctx.readKeys.add(ChannelStore.intentExtraKey(compName, "*"))
                ctx.readBaseTaint = baseTaint
                ctx.readBaseTag = tag
                ctx.readExtraKey = key
                ctx.readOwnerClassId = callerClassId
                ctx.readAsIncomingParcelable = (mn == "getParcelableExtra" && (isIncoming || TaintBits.hasAttackerInput(baseTaint)))

                if (mn == "getParcelableExtra" && (isIncoming || TaintBits.hasAttackerInput(baseTaint))) {
                    val id = allocSiteId()
                    val cid = if (retDesc == "Landroid/content/Intent;") source.classIdOf(retDesc) else -1
                    ctx.heap = ctx.heap.put(id, HeapObj(cid, taint = baseTaint, sourceTags = setOf(tag), flags = ObjFlags.INTENT_INCOMING))
                    return SymVal.obj(id, baseTaint, tag).withExtraProvenance(key, callerClassId)
                }
                localVal?.withTaint(baseTaint, setOf(tag))?.withExtraProvenance(key, callerClassId)
                    ?: SymVal.tainted(baseTaint, tag, extraKey = key, ownerClassId = callerClassId)
            }
            mn == "getExtras" -> {
                val id = allocSiteId()
                val recvObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val isInc = recvObj == null || (recvObj.flags and ObjFlags.INTENT_INCOMING) != 0
                val bObj = HeapObj(
                    concreteClassId = source.classIdOf("Landroid/os/Bundle;"),
                    mapEntries = recvObj?.mapEntries.orEmpty(),
                    mapUnknown = recvObj?.mapUnknown,
                    taint = (recvObj?.taint ?: 0L) or (if (isInc) TaintBits.INTENT_EXTRA else 0L),
                    sourceTags = recvObj?.sourceTags.orEmpty(),
                    flags = if (isInc) ObjFlags.INTENT_INCOMING else 0
                )
                ctx.heap = ctx.heap.put(id, bObj)
                SymVal.obj(id, bObj.taint).copy(sourceTags = bObj.sourceTags)
            }
            mn == "getData" || mn == "getDataString" -> {
                val recvObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val isInc = recvObj == null || (recvObj.flags and ObjFlags.INTENT_INCOMING) != 0
                val t = DomainOps.combinedTaint(recv, ctx.heap) or (if (isInc) (TaintBits.INTENT_EXTRA or TaintBits.URI_INPUT) else 0L)
                if (mn == "getData") {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/net/Uri;"), taint = t, sourceTags = setOf("Intent.getData()"), flags = ObjFlags.URI_INCOMING))
                    SymVal.obj(id, t, "Intent.getData()")
                } else {
                    SymVal.tainted(t, "Intent.getDataString()")
                }
            }
            mn == "getAction" -> {
                val localAct = if (recv.objId >= 0) ctx.heap[recv.objId]?.fields?.get("\$action") else null
                localAct ?: SymVal.tainted(TaintBits.INTENT_EXTRA, "Intent.getAction()")
            }
            else -> null
        }
    }

    private fun updateIntentField(recv: SymVal, fieldName: String, value: SymVal?, ctx: CallCtx, extraFlags: Int = 0) {
        if (value == null || recv.objId < 0) return
        val t = DomainOps.combinedTaint(value, ctx.heap)
        val tags = DomainOps.combinedSourceTags(value, ctx.heap)
        ctx.updateObj(recv.objId) {
            it.copy(
                fields = it.fields + (fieldName to value),
                taint = it.taint or t,
                sourceTags = it.sourceTags + tags,
                flags = it.flags or extraFlags
            )
        }
    }

    private fun modelBundle(
        rootClassId: Int,
        callerMethodId: Int,
        callerClassId: Int,
        mn: String,
        retDesc: String,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? {
        val recv = args.firstOrNull() ?: return null
        val callerName = source.methodMeta(callerMethodId).name
        return when {
            mn.startsWith("put") && args.size >= 3 -> {
                val key = DomainOps.stringOf(args[1], ctx.heap)
                val v = args[2]
                val t = DomainOps.combinedTaint(v, ctx.heap)
                val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                ctx.updateObj(recv.objId) { obj ->
                    val m = if (key != null) obj.mapEntries + (key to v) else obj.mapEntries
                    obj.copy(
                        mapEntries = m,
                        mapUnknown = if (key == null) v else obj.mapUnknown,
                        taint = obj.taint or t,
                        sourceTags = obj.sourceTags + tags
                    )
                }
                if (callerName == "onSaveInstanceState" && key != null) {
                    ctx.published.add(ChannelStore.savedStateKey(callerClassId, key) to v)
                }
                SymVal.UNKNOWN
            }
            mn.startsWith("get") && args.size >= 2 -> {
                val key = DomainOps.stringOf(args[1], ctx.heap)
                val recvObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val isInc = ((recvObj?.flags ?: 0) and ObjFlags.INTENT_INCOMING) != 0
                val localVal = if (recvObj != null) {
                    if (key != null) recvObj.mapEntries[key] ?: recvObj.mapUnknown else recvObj.mapUnknown
                } else null
                if (localVal != null && !isInc) return localVal

                val baseTaint = if (isInc) TaintBits.INTENT_EXTRA else 0L
                val tag = "Bundle.$mn(${key ?: "*"})"
                if (key != null) {
                    if (isInc) {
                        val compCid = if (rootClassId in resources.componentNameByClassId) rootClassId else callerClassId
                        val compName = resources.componentNameByClassId[compCid] ?: DexBytecodeSource.smaliToJava(source.classDescriptor(compCid))
                        ctx.readKeys.add(ChannelStore.intentExtraKey(compName, key))
                        ctx.readKeys.add(ChannelStore.activityResultKey(compCid, key))
                        for (act in resources.receiverActionsByClassId[compCid].orEmpty()) {
                            ctx.readKeys.add(ChannelStore.actionExtraKey(act, key))
                        }
                    }
                    if (callerName == "onCreate" || callerName == "onRestoreInstanceState") {
                        ctx.readKeys.add(ChannelStore.savedStateKey(callerClassId, key))
                    }
                }
                ctx.readBaseTaint = baseTaint
                ctx.readBaseTag = if (isInc) tag else null
                ctx.readExtraKey = key
                ctx.readOwnerClassId = callerClassId
                val isParcelGet = (mn == "getParcelable" || mn == "get") && (isInc || TaintBits.hasAttackerInput(baseTaint))
                ctx.readAsIncomingParcelable = isParcelGet

                if (isParcelGet && localVal == null) {
                    val id = allocSiteId()
                    val cid = if (retDesc == "Landroid/content/Intent;") source.classIdOf(retDesc) else -1
                    ctx.heap = ctx.heap.put(id, HeapObj(cid, taint = baseTaint, sourceTags = setOf(tag), flags = ObjFlags.INTENT_INCOMING))
                    return SymVal.obj(id, baseTaint, tag).withExtraProvenance(key, callerClassId)
                }
                localVal ?: if (isInc) SymVal.tainted(baseTaint, tag, extraKey = key, ownerClassId = callerClassId) else SymVal.UNKNOWN
            }
            mn == "containsKey" && args.size >= 2 -> {
                val key = DomainOps.stringOf(args[1], ctx.heap)
                val recvObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val isInc = ((recvObj?.flags ?: 0) and ObjFlags.INTENT_INCOMING) != 0
                when {
                    recvObj != null && key != null && key in recvObj.mapEntries -> SymVal.intConst(1L)
                    recvObj != null && !isInc && recvObj.mapUnknown == null &&
                        ((recvObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 ||
                            (callerName == "onCreate" && key != null && channels.readFacts(ChannelStore.savedStateKey(callerClassId, key)).isEmpty())) ->
                        SymVal.intConst(0L)
                    else -> SymVal.INT_UNKNOWN
                }
            }
            else -> null
        }
    }

    private fun modelUri(
        callerClassId: Int,
        dc: String,
        mn: String,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? = when {
        dc == "Landroid/net/Uri;" && mn == "parse" -> {
            val a0 = args.getOrNull(0)
            val id = allocSiteId()
            val t = DomainOps.combinedTaint(a0, ctx.heap)
            val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
            val s = DomainOps.stringOf(a0, ctx.heap)
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/net/Uri;"), stringContent = s, taint = t, sourceTags = tags))
            SymVal.obj(id, t).copy(strVal = s, sourceTags = tags)
        }
        dc == "Landroid/net/Uri;" && mn == "withAppendedPath" -> {
            val baseStr = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
            val seg = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
            val combined = if (baseStr != null && seg != null) "${baseStr.trimEnd('/')}/${seg.trimStart('/')}" else baseStr
            val t = DomainOps.combinedTaint(args.getOrNull(0), ctx.heap) or DomainOps.combinedTaint(args.getOrNull(1), ctx.heap)
            val tags = DomainOps.combinedSourceTags(args.getOrNull(0), ctx.heap) + DomainOps.combinedSourceTags(args.getOrNull(1), ctx.heap)
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/net/Uri;"), stringContent = combined, taint = t, sourceTags = tags))
            SymVal.obj(id, t).copy(strVal = combined, sourceTags = tags)
        }
        dc == "Landroid/net/Uri;" && mn == "fromFile" -> {
            val fArg = args.getOrNull(0)
            val id = allocSiteId()
            val t = DomainOps.combinedTaint(fArg, ctx.heap)
            val tags = DomainOps.combinedSourceTags(fArg, ctx.heap)
            val s = DomainOps.stringOf(fArg, ctx.heap)
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/net/Uri;"), stringContent = s, taint = t, sourceTags = tags))
            SymVal.obj(id, t).copy(strVal = s, sourceTags = tags)
        }
        dc == "Landroid/net/Uri;" && (mn == "getLastPathSegment" || mn == "getPath" || mn == "getQueryParameter" || mn == "getBooleanQueryParameter" || mn == "getHost" || mn == "getScheme" || mn == "toString") -> {
            val recv = args.firstOrNull()
            val t = DomainOps.combinedTaint(recv, ctx.heap)
            val tags = DomainOps.combinedSourceTags(recv, ctx.heap) + "Uri.$mn()"
            val s = if (mn == "toString") DomainOps.stringOf(recv, ctx.heap) else null
            val qKey = if (mn == "getQueryParameter" || mn == "getBooleanQueryParameter") DomainOps.stringOf(args.getOrNull(1), ctx.heap) else null
            SymVal(nullness = if (mn == "getBooleanQueryParameter") Nullness.NON_NULL else Nullness.MAYBE_NULL, strVal = s, taint = t, sourceTags = tags)
                .withExtraProvenance(qKey, callerClassId)
        }
        dc == "Landroid/net/Uri;" && mn == "buildUpon" -> {
            val recv = args.firstOrNull()
            val id = allocSiteId()
            val s = DomainOps.stringOf(recv, ctx.heap)
            val t = DomainOps.combinedTaint(recv, ctx.heap)
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/net/Uri\$Builder;"), stringContent = s, taint = t))
            SymVal.obj(id, t)
        }
        dc == "Landroid/net/Uri\$Builder;" -> {
            val recv = args.firstOrNull() ?: return null
            when (mn) {
                "scheme", "authority", "encodedAuthority", "path", "appendPath", "appendEncodedPath" -> {
                    val seg = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                    val t = DomainOps.combinedTaint(args.getOrNull(1), ctx.heap)
                    if (seg != null) {
                        ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                            val cur = obj.stringContent ?: ""
                            val next = when (mn) {
                                "scheme" -> "$seg://"
                                "authority", "encodedAuthority" -> if (cur.endsWith("://")) "$cur$seg" else "$cur//$seg"
                                else -> if (cur.isEmpty()) seg else "${cur.trimEnd('/')}/${seg.trimStart('/')}"
                            }
                            obj.copy(stringContent = next, taint = obj.taint or t)
                        }
                    }
                    recv
                }
                "appendQueryParameter" -> {
                    val t = DomainOps.combinedTaint(args.getOrNull(1), ctx.heap) or DomainOps.combinedTaint(args.getOrNull(2), ctx.heap)
                    ctx.updateObj(recv.objId) { it.copy(taint = it.taint or t) }
                    recv
                }
                "build" -> {
                    val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/net/Uri;"), stringContent = obj?.stringContent, taint = obj?.taint ?: 0L, sourceTags = obj?.sourceTags.orEmpty()))
                    SymVal.obj(id, obj?.taint ?: 0L).copy(strVal = obj?.stringContent, sourceTags = obj?.sourceTags.orEmpty())
                }
                else -> null
            }
        }
        else -> null
    }

    private fun modelContextOrActivity(
        rootClassId: Int,
        callerClassId: Int,
        mn: String,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? = when (mn) {
        "getPackageName" -> {
            val pkg = resources.manifest.packageName
            if (pkg.isNotEmpty()) SymVal.strConst(pkg) else SymVal.UNKNOWN
        }
        "getApplication", "getApplicationContext" -> {
            val existing = ctx.statics[SYNTH_APPLICATION_FID]
            if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                existing
            } else {
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/app/Application;")))
                val v = SymVal.obj(id)
                ctx.statics = ctx.statics.put(SYNTH_APPLICATION_FID, v)
                v
            }
        }
        "getResources" -> {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/content/res/Resources;")))
            SymVal.obj(id)
        }
        "getPackageManager" -> {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/content/pm/PackageManager;")))
            SymVal.obj(id)
        }
        "getLayoutInflater" -> {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/view/LayoutInflater;")))
            SymVal.obj(id)
        }
        "getString" -> {
            val resId = args.getOrNull(1)?.intVal?.toInt()
            val resolved = resId?.let { resources.resolveStringResource(it) }
            if (resolved != null) SymVal.strConst(resolved) else SymVal.UNKNOWN
        }
        "getIntent" -> {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/content/Intent;"), taint = TaintBits.INTENT_EXTRA, flags = ObjFlags.INTENT_INCOMING))
            SymVal.obj(id, TaintBits.INTENT_EXTRA, "Activity.getIntent()")
        }
        "getSharedPreferences", "getPreferences" -> {
            val fileName = if (mn == "getSharedPreferences") DomainOps.stringOf(args.getOrNull(1), ctx.heap) ?: "*" else "*"
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/content/SharedPreferences;"), stringContent = fileName, flags = ObjFlags.SHARED_PREFS))
            SymVal.obj(id)
        }
        "managedQuery" -> modelContentResolver("query", args, ctx, allocSiteId)
        "getFilesDir", "getCacheDir", "getExternalFilesDir", "getExternalCacheDir" -> {
            val hint = when (mn) {
                "getFilesDir" -> "files-path"
                "getCacheDir" -> "cache-path"
                "getExternalFilesDir" -> "external-files-path"
                else -> "external-cache-path"
            }
            val isExt = mn.contains("External")
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.classIdOf("Ljava/io/File;"),
                    fields = mapOf("\$root" to SymVal.strConst(hint)),
                    flags = if (isExt) ObjFlags.FILE_EXTERNAL else 0
                )
            )
            SymVal.obj(id)
        }
        "openFileOutput" -> {
            val fileName = DomainOps.stringOf(args.getOrNull(1), ctx.heap) ?: "*"
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.classIdOf("Ljava/io/FileOutputStream;"),
                    stringContent = fileName,
                    fields = mapOf("\$appFile" to SymVal.strConst(fileName))
                )
            )
            SymVal.obj(id)
        }
        "openFileInput" -> {
            val fileName = DomainOps.stringOf(args.getOrNull(1), ctx.heap) ?: "*"
            ctx.readKeys.add(ChannelStore.appFileKey(fileName))
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/io/FileInputStream;"), stringContent = fileName))
            SymVal.obj(id)
        }
        "startActivity", "startActivityForResult", "startService", "startForegroundService",
        "sendBroadcast", "sendOrderedBroadcast", "bindService" -> {
            val intentObj = args.getOrNull(1)?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            if (intentObj != null) {
                val targetNames = LinkedHashSet<String>()
                val targetCids = LinkedHashSet<Int>()
                val compField = intentObj.fields["\$compClass"]
                if (compField != null && compField.classId >= 0) {
                    val cid = compField.classId
                    targetNames.add(DexBytecodeSource.smaliToJava(source.classDescriptor(cid)))
                    targetCids.add(cid)
                }
                DomainOps.stringOf(compField, ctx.heap)?.let { clsName ->
                    targetNames.add(clsName)
                    val cid = source.classIdOf(DexBytecodeSource.javaToSmali(clsName))
                    if (cid >= 0) targetCids.add(cid)
                }
                val actionStr = DomainOps.stringOf(intentObj.fields["\$action"], ctx.heap)
                if (mn == "bindService" && actionStr != null) {
                    for (svc in resources.manifest.services) {
                        if (svc.intentFilters.any { actionStr in it.actions }) {
                            val svcCid = source.classIdOf(DexBytecodeSource.javaToSmali(svc.name))
                            if (svcCid >= 0) targetCids.add(svcCid)
                        }
                    }
                }
                if (mn == "bindService" && targetCids.isNotEmpty()) {
                    val connCid = args.getOrNull(2)?.let { if (it.objId >= 0) ctx.heap[it.objId]?.concreteClassId ?: -1 else -1 } ?: -1
                    val owners = enclosingOwnerClassIds(callerClassId, rootClassId, connCid)
                    for (ownerId in owners) {
                        val callerKey = ChannelStore.messengerCallerKey(ownerId)
                        for (svcCid in targetCids) {
                            channels.recordBoundService(ownerId, svcCid)
                            ctx.channelBridges.add(callerKey to ChannelStore.messengerServiceKey(svcCid))
                            for (hid in channels.messengerHandlersFor(svcCid)) {
                                ctx.channelBridges.add(callerKey to ChannelStore.messengerKey(hid))
                            }
                        }
                    }
                }
                if (mn == "startActivityForResult") {
                    for (cid in targetCids) channels.recordActivityResultTarget(callerClassId, cid)
                }
                for ((ek, ev) in intentObj.mapEntries) {
                    for (tName in targetNames) ctx.published.add(ChannelStore.intentExtraKey(tName, ek) to ev)
                    if (actionStr != null) ctx.published.add(ChannelStore.actionExtraKey(actionStr, ek) to ev)
                }
                intentObj.mapUnknown?.let { uv ->
                    for (tName in targetNames) ctx.published.add(ChannelStore.intentExtraKey(tName, "*") to uv)
                    if (actionStr != null) ctx.published.add(ChannelStore.actionExtraKey(actionStr, "*") to uv)
                }
            }
            SymVal.UNKNOWN
        }
        "setResult" -> {
            val intentObj = args.lastOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            if (intentObj != null) {
                for (callerCid in channels.activityResultCallersFor(callerClassId)) {
                    for ((ek, ev) in intentObj.mapEntries) {
                        ctx.published.add(ChannelStore.activityResultKey(callerCid, ek) to ev)
                    }
                }
            }
            SymVal.UNKNOWN
        }
        "getWindow" -> {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/view/Window;")))
            SymVal.obj(id)
        }
        "findViewById", "requireViewById" -> {
            val viewId = args.getOrNull(1)?.intVal?.toInt()
            val isPwd = viewId != null && viewId in resources.passwordViewIds
            val id = allocSiteId()
            val flags = ObjFlags.EDIT_TEXT_VIEW or (if (isPwd) ObjFlags.PASSWORD_VIEW else 0)
            val fields = if (viewId != null) mapOf("\$viewId" to SymVal.intConst(viewId.toLong())) else emptyMap()
            ctx.heap = ctx.heap.put(id, HeapObj(-1, fields = fields, flags = flags))
            SymVal.obj(id)
        }
        "registerReceiver" -> {
            val rcv = args.getOrNull(1)
            val cid = rcv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.concreteClassId ?: -1 else -1 } ?: -1
            if (cid >= 0 && source.isDefinedInDex(cid)) {
                ctx.registeredDynamicReceiverClassId = cid
            }
            SymVal.UNKNOWN
        }
        else -> null
    }

    private fun modelSharedPrefs(
        dc: String,
        mn: String,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? {
        val recv = args.firstOrNull() ?: return null
        val fileName = if (recv.objId >= 0) ctx.heap[recv.objId]?.stringContent ?: "*" else "*"
        return when {
            dc == "Landroid/content/SharedPreferences;" && mn == "edit" -> {
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/content/SharedPreferences\$Editor;"), stringContent = fileName, flags = ObjFlags.SHARED_PREFS))
                SymVal.obj(id)
            }
            dc == "Landroid/content/SharedPreferences;" && mn == "registerOnSharedPreferenceChangeListener" && args.size >= 2 -> {
                val lcid = if (args[1].objId >= 0) ctx.heap[args[1].objId]?.concreteClassId ?: -1 else -1
                if (lcid >= 0) channels.registerPrefChangeListener(fileName, lcid)
                SymVal.UNKNOWN
            }
            dc == "Landroid/content/SharedPreferences;" && mn.startsWith("get") && args.size >= 2 -> {
                val key = DomainOps.stringOf(args[1], ctx.heap) ?: "*"
                ctx.readKeys.add(ChannelStore.prefKey(fileName, key))
                if (fileName != "*") ctx.readKeys.add(ChannelStore.prefAnyKey(key))
                if (key == "*") {
                    ctx.readKeys.add(ChannelStore.prefKey(fileName, "*"))
                    ctx.readKeys.add(ChannelStore.prefAnyKey("*"))
                }
                args.getOrNull(2) ?: SymVal.UNKNOWN
            }
            dc == "Landroid/content/SharedPreferences\$Editor;" && mn.startsWith("put") && args.size >= 3 -> {
                val key = DomainOps.stringOf(args[1], ctx.heap) ?: "*"
                val v = args[2]
                ctx.published.add(ChannelStore.prefKey(fileName, key) to v)
                ctx.published.add(ChannelStore.prefAnyKey(key) to v)
                ctx.published.add(ChannelStore.prefKey(fileName, "*") to v)
                ctx.published.add(ChannelStore.prefAnyKey("*") to v)
                for (lcid in channels.prefChangeListenersFor(fileName)) {
                    ctx.published.add(ChannelStore.prefChangedKey(lcid) to SymVal.strConst(key))
                    ctx.wakeupPrefListeners.add(lcid)
                }
                recv
            }
            dc == "Landroid/content/SharedPreferences\$Editor;" && (mn == "apply" || mn == "commit") -> SymVal.intConst(1L)
            else -> null
        }
    }

    private fun modelContentResolver(
        mn: String,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? = when (mn) {
        "insert", "update" -> {
            val u = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
            val cvVal = args.getOrNull(2)
            val t = DomainOps.combinedTaint(cvVal, ctx.heap)
            val tags = DomainOps.combinedSourceTags(cvVal, ctx.heap)
            if (u != null && t != 0L) {
                val fact = SymVal(taint = t, sourceTags = tags)
                ctx.published.add(ChannelStore.contentUriKey(u) to fact)
                extractAuthority(u)?.let { ctx.published.add(ChannelStore.contentUriKey(it) to fact) }
            }
            SymVal.UNKNOWN
        }
        "query" -> {
            val u = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
            var t = 0L
            val tags = LinkedHashSet<String>()
            if (u != null) {
                classifySensitiveContentUri(u)?.let { (bits, lbl) ->
                    t = t or bits
                    tags.add(lbl)
                }
                ctx.readKeys.add(ChannelStore.contentUriKey(u))
                extractAuthority(u)?.let { ctx.readKeys.add(ChannelStore.contentUriKey(it)) }
            }
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/database/Cursor;"), taint = t, sourceTags = tags))
            ctx.readBaseTaint = t
            SymVal.obj(id, t).copy(sourceTags = tags)
        }
        "openInputStream" -> {
            val t = DomainOps.combinedTaint(args.getOrNull(1), ctx.heap) or TaintBits.URI_INPUT
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/io/InputStream;"), taint = t))
            SymVal.obj(id, t)
        }
        "openOutputStream", "delete", "call" -> SymVal.UNKNOWN
        else -> null
    }

    private fun modelFileApis(
        dc: String,
        mn: String,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? = when {
        dc == "Landroid/os/Environment;" && (mn == "getExternalStorageDirectory" || mn == "getExternalStoragePublicDirectory") -> {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/io/File;"), fields = mapOf("\$root" to SymVal.strConst("external-path")), flags = ObjFlags.FILE_EXTERNAL))
            SymVal.obj(id)
        }
        dc == "Ljava/io/File;" && mn == "<init>" -> {
            val recv = args.firstOrNull() ?: return SymVal.UNKNOWN
            val a1 = args.getOrNull(1)
            val a2 = args.getOrNull(2)
            val a1Obj = a1?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            val rootHint = a1Obj?.fields?.get("\$root")
            val parentExt = ((a1Obj?.flags ?: 0) and ObjFlags.FILE_EXTERNAL) != 0
            val nameStr = DomainOps.stringOf(a2 ?: a1, ctx.heap)
            val t = DomainOps.combinedTaint(a1, ctx.heap) or DomainOps.combinedTaint(a2, ctx.heap)
            val tags = DomainOps.combinedSourceTags(a1, ctx.heap) + DomainOps.combinedSourceTags(a2, ctx.heap)
            val isExt = parentExt || (nameStr != null && isExternalStoragePath(nameStr))
            ctx.updateOrCreateObj(recv.objId, source.classIdOf("Ljava/io/File;")) { obj ->
                val f = if (rootHint != null) obj.fields + ("\$root" to rootHint) else obj.fields
                obj.copy(
                    fields = f,
                    stringContent = nameStr ?: obj.stringContent,
                    taint = obj.taint or t,
                    sourceTags = obj.sourceTags + tags,
                    flags = obj.flags or (if (isExt) ObjFlags.FILE_EXTERNAL else 0)
                )
            }
            SymVal.UNKNOWN
        }
        dc == "Ljava/io/File;" && (mn == "getCanonicalPath" || mn == "getCanonicalFile") -> {
            val recv = args.firstOrNull()
            SymVal(taint = DomainOps.combinedTaint(recv, ctx.heap) or TaintBits.CANONICAL_PATH_CHECKED, sourceTags = DomainOps.combinedSourceTags(recv, ctx.heap))
        }
        dc == "Ljava/io/File;" && (mn == "getPath" || mn == "getAbsolutePath" || mn == "getName" || mn == "toString") -> {
            val recv = args.firstOrNull()
            SymVal(
                nullness = Nullness.NON_NULL,
                strVal = DomainOps.stringOf(recv, ctx.heap),
                taint = DomainOps.combinedTaint(recv, ctx.heap),
                sourceTags = DomainOps.combinedSourceTags(recv, ctx.heap)
            )
        }
        (dc == "Landroidx/core/content/FileProvider;" || dc == "Landroid/support/v4/content/FileProvider;") && mn == "getUriForFile" -> SymVal.UNKNOWN
        else -> null
    }

    private fun modelViewApis(
        callerClassId: Int,
        mn: String,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? {
        val recv = args.firstOrNull() ?: return null
        return when (mn) {
            "setOnClickListener" -> {
                val listener = args.getOrNull(1)
                ctx.updateObj(recv.objId) { obj ->
                    if (listener == null || listener.isDefNull) {
                        obj.fields["\$clickListener"]?.let { prev ->
                            if (prev.objId >= 0) {
                                ctx.heap[prev.objId]?.concreteClassId?.takeIf { it >= 0 }?.let { channels.markListenerCleared(it) }
                            }
                        }
                        obj.copy(fields = obj.fields - "\$clickListener")
                    } else {
                        obj.copy(fields = obj.fields + ("\$clickListener" to listener))
                    }
                }
                SymVal.UNKNOWN
            }
            "setInputType" -> {
                val inputType = args.getOrNull(1)?.intVal?.toInt() ?: 0
                val variation = inputType and 0x0FF0
                if (variation == 0x80 || variation == 0x90 || variation == 0xE0 || variation == 0x10) {
                    ctx.updateObj(recv.objId) { it.copy(flags = it.flags or ObjFlags.PASSWORD_VIEW) }
                }
                SymVal.UNKNOWN
            }
            "setText" -> {
                val v = args.getOrNull(1) ?: SymVal.UNKNOWN
                val vid = if (recv.objId >= 0) ctx.heap[recv.objId]?.fields?.get("\$viewId")?.intVal else null
                if (vid != null) ctx.published.add(ChannelStore.viewPropKey("$callerClassId#$vid") to v)
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$text" to v), taint = it.taint or DomainOps.combinedTaint(v, ctx.heap)) }
                SymVal.UNKNOWN
            }
            "getText" -> {
                val recvObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val isPwd = ((recvObj?.flags ?: 0) and ObjFlags.PASSWORD_VIEW) != 0
                val baseBits = if (isPwd) (TaintBits.SENSITIVE_CREDENTIAL or TaintBits.EDIT_TEXT_INPUT) else TaintBits.EDIT_TEXT_INPUT
                val tag = if (isPwd) "Password EditText.getText()" else "EditText.getText()"
                val localTxt = recvObj?.fields?.get("\$text")
                val vid = recvObj?.fields?.get("\$viewId")?.intVal
                if (vid != null) ctx.readKeys.add(ChannelStore.viewPropKey("$callerClassId#$vid"))
                ctx.readBaseTaint = baseBits
                ctx.readBaseTag = tag
                val t = baseBits or DomainOps.combinedTaint(localTxt, ctx.heap)
                val tags = DomainOps.combinedSourceTags(localTxt, ctx.heap) + tag
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/text/Editable;"), taint = t, sourceTags = tags, stringContent = DomainOps.stringOf(localTxt, ctx.heap)))
                SymVal.obj(id, t).copy(sourceTags = tags)
            }
            "setHint", "setTag" -> {
                val v = args.lastOrNull() ?: SymVal.UNKNOWN
                val prop = if (mn == "setHint") "hint" else "tag"
                ctx.published.add(ChannelStore.viewPropKey("$callerClassId#$prop") to v)
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$$prop" to v), taint = it.taint or DomainOps.combinedTaint(v, ctx.heap)) }
                SymVal.UNKNOWN
            }
            "getHint", "getTag" -> {
                val prop = if (mn == "getHint") "hint" else "tag"
                ctx.readKeys.add(ChannelStore.viewPropKey("$callerClassId#$prop"))
                val local = if (recv.objId >= 0) ctx.heap[recv.objId]?.fields?.get("\$$prop") else null
                local ?: SymVal.UNKNOWN
            }
            else -> null
        }
    }

    private fun modelWebView(
        dc: String,
        mn: String,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? = when {
        dc == "Landroid/webkit/WebView;" && mn == "getSettings" -> {
            val id = allocSiteId()
            val ownerWv = args.firstOrNull()
            val fields = if (ownerWv != null) mapOf("\$webView" to ownerWv) else emptyMap()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/webkit/WebSettings;"), fields = fields))
            SymVal.obj(id)
        }
        dc == "Landroid/webkit/WebSettings;" && (mn == "setJavaScriptEnabled" || mn == "setAllowFileAccess" || mn == "setAllowUniversalAccessFromFileURLs" || mn == "setAllowFileAccessFromFileURLs") -> {
            val enabled = args.getOrNull(1)?.intVal != 0L
            if (enabled) {
                val bit = when (mn) {
                    "setJavaScriptEnabled" -> ObjFlags.WEBVIEW_JS_ENABLED
                    "setAllowFileAccess" -> ObjFlags.WEBVIEW_FILE_ACCESS
                    else -> ObjFlags.WEBVIEW_UNIVERSAL_FILE
                }
                val recv = args.firstOrNull()
                if (recv != null && recv.objId >= 0) {
                    ctx.updateObj(recv.objId) { it.copy(flags = it.flags or bit) }
                    ctx.heap[recv.objId]?.fields?.get("\$webView")?.let { wv ->
                        ctx.updateObj(wv.objId) { it.copy(flags = it.flags or bit) }
                    }
                }
            }
            SymVal.UNKNOWN
        }
        dc == "Landroid/webkit/WebView;" && (mn == "loadUrl" || mn == "loadData" || mn == "loadDataWithBaseURL" || mn == "addJavascriptInterface") -> SymVal.UNKNOWN
        else -> null
    }

    private fun modelCryptoAndPrng(
        callerMethodId: Int,
        callerClassId: Int,
        dc: String,
        mn: String,
        args: List<SymVal>,
        ctx: CallCtx,
        emitSinks: Boolean,
        allocSiteId: () -> Int
    ): SymVal? {
        val mName = source.methodMeta(callerMethodId).name
        return when (dc) {
            "Ljavax/crypto/Cipher;" -> when (mn) {
                "getInstance" -> {
                    val algo = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), cryptoAlgo = algo))
                    if (emitSinks && algo != null) {
                        ctx.crypto = ctx.crypto.withCipher(id, PathCipherSite(callerClassId, mName, algo))
                    }
                    SymVal.obj(id)
                }
                "init" -> {
                    val mode = args.getOrNull(1)?.intVal
                    val isStrictlyDecrypt = mode == 2L
                    args.getOrNull(0)?.objId?.takeIf { it >= 0 }?.let { cid ->
                        ctx.crypto = ctx.crypto.markCipherUsed(cid)
                    }
                    for (k in 2 until args.size) {
                        val pid = args[k].objId
                        if (pid >= 0) ctx.crypto = ctx.crypto.markIvUsed(pid, isStrictlyDecrypt)
                    }
                    SymVal.UNKNOWN
                }
                "doFinal", "update", "wrap", "unwrap" -> {
                    args.getOrNull(0)?.objId?.takeIf { it >= 0 }?.let { cid ->
                        ctx.crypto = ctx.crypto.markCipherUsed(cid)
                    }
                    SymVal.UNKNOWN
                }
                else -> null
            }
            "Ljavax/crypto/spec/SecretKeySpec;" -> if (mn == "<init>") SymVal.UNKNOWN else null
            "Ljavax/crypto/spec/IvParameterSpec;", "Ljavax/crypto/spec/GCMParameterSpec;" -> {
                if (mn == "<init>") {
                    val ivArg = if (dc.endsWith("GCMParameterSpec;")) args.getOrNull(2) else args.getOrNull(1)
                    val origin = TaintBits.byteOriginOf(DomainOps.combinedTaint(ivArg, ctx.heap))
                    if (emitSinks) {
                        val apiName = if (dc.endsWith("GCMParameterSpec;")) "GCMParameterSpec" else "IvParameterSpec"
                        val id = args.getOrNull(0)?.objId ?: -1
                        if (id >= 0) ctx.crypto = ctx.crypto.withIv(id, PathIvSite(callerClassId, mName, apiName, origin))
                    }
                    SymVal.UNKNOWN
                } else null
            }
            "Ljavax/crypto/spec/PBEParameterSpec;", "Ljavax/crypto/spec/PBEKeySpec;" -> if (mn == "<init>") SymVal.UNKNOWN else null
            "Ljavax/crypto/SecretKeyFactory;" -> when (mn) {
                "getInstance" -> {
                    val algo = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), cryptoAlgo = algo))
                    SymVal.obj(id)
                }
                "generateSecret" -> {
                    val id = allocSiteId()
                    val t = DomainOps.combinedTaint(args.getOrNull(1), ctx.heap)
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/crypto/SecretKey;"), taint = t))
                    SymVal.obj(id, t)
                }
                else -> null
            }
            "Ljava/security/Key;", "Ljavax/crypto/SecretKey;" -> if (mn == "getEncoded") {
                val id = allocSiteId()
                val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap)
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), taint = t))
                SymVal.obj(id, t)
            } else null
            "Ljava/security/KeyPairGenerator;", "Ljavax/crypto/KeyGenerator;" -> when (mn) {
                "getInstance" -> {
                    val algo = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), cryptoAlgo = algo))
                    SymVal.obj(id)
                }
                "initialize", "init", "generateKey", "generateKeyPair" -> SymVal.UNKNOWN
                else -> null
            }
            "Ljava/security/MessageDigest;" -> when (mn) {
                "getInstance" -> {
                    val algo = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), cryptoAlgo = algo))
                    if (emitSinks && algo != null) {
                        ctx.crypto = ctx.crypto.withDigest(id, PathDigestSite(callerClassId, mName, algo))
                    }
                    SymVal.obj(id)
                }
                "update", "digest" -> {
                    args.getOrNull(0)?.objId?.takeIf { it >= 0 }?.let { did ->
                        ctx.crypto = ctx.crypto.markDigestUsed(did)
                    }
                    SymVal.UNKNOWN
                }
                else -> null
            }
            "Ljavax/crypto/Mac;", "Ljava/security/KeyStore;", "Ljavax/net/ssl/SSLContext;" ->
                if (mn == "getInstance" || mn == "load" || mn == "init") SymVal.UNKNOWN else null
            "Ljava/security/SecureRandom;" -> when (mn) {
                "<init>" -> {
                    val seedArg = args.getOrNull(1)
                    val isConst = seedArg != null && (TaintBits.byteOriginOf(DomainOps.combinedTaint(seedArg, ctx.heap)) and TaintBits.BYTE_CONSTANT) != 0L
                    val flag = if (isConst) ObjFlags.PRNG_PREDICTABLE else ObjFlags.PRNG_SECURE
                    ctx.updateOrCreateObj(args.getOrNull(0)?.objId ?: -1, source.classIdOf(dc)) {
                        it.copy(flags = (it.flags and (ObjFlags.PRNG_INSECURE or ObjFlags.PRNG_SECURE or ObjFlags.PRNG_PREDICTABLE).inv()) or flag)
                    }
                    SymVal.UNKNOWN
                }
                "getInstance", "getInstanceStrong" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), flags = ObjFlags.PRNG_SECURE))
                    SymVal.obj(id)
                }
                "setSeed" -> {
                    val seedArg = args.getOrNull(1)
                    val isConst = seedArg != null && (seedArg.intVal != null || (DomainOps.combinedTaint(seedArg, ctx.heap) and TaintBits.BYTE_CONSTANT) != 0L)
                    if (isConst) {
                        ctx.updateObj(args.getOrNull(0)?.objId ?: -1) {
                            it.copy(flags = (it.flags and ObjFlags.PRNG_SECURE.inv()) or ObjFlags.PRNG_PREDICTABLE)
                        }
                    }
                    SymVal.UNKNOWN
                }
                "nextBytes" -> {
                    val recvFlags = prngFlagsOf(args.getOrNull(0), ctx.heap, dc)
                    val byteBit = when {
                        (recvFlags and ObjFlags.PRNG_PREDICTABLE) != 0 -> TaintBits.BYTE_PREDICTABLE_SEED
                        (recvFlags and ObjFlags.PRNG_INSECURE) != 0 -> TaintBits.BYTE_INSECURE_RANDOM
                        else -> TaintBits.BYTE_SECURE_RANDOM
                    }
                    ctx.updateObj(args.getOrNull(1)?.objId ?: -1) {
                        it.copy(taint = (it.taint and TaintBits.BYTE_ORIGIN_MASK.inv()) or byteBit)
                    }
                    SymVal.UNKNOWN
                }
                in PRNG_NUMERIC_METHODS -> {
                    val f = prngFlagsOf(args.getOrNull(0), ctx.heap, dc)
                    val bit = when {
                        (f and ObjFlags.PRNG_PREDICTABLE) != 0 -> TaintBits.BYTE_PREDICTABLE_SEED
                        (f and ObjFlags.PRNG_INSECURE) != 0 -> TaintBits.BYTE_INSECURE_RANDOM
                        else -> TaintBits.BYTE_SECURE_RANDOM
                    }
                    val bound = if (mn == "nextInt" && args.size >= 2) args[1].intVal else null
                    if (bound != null && bound > 0L) SymVal.intRange(0L, bound - 1L, bit)
                    else SymVal(nullness = Nullness.NON_NULL, taint = bit)
                }
                else -> null
            }
            "Ljava/util/Random;", "Ljava/util/concurrent/ThreadLocalRandom;" -> when (mn) {
                "<init>" -> {
                    ctx.updateOrCreateObj(args.getOrNull(0)?.objId ?: -1, source.classIdOf(dc)) { obj ->
                        val isSec = obj.concreteClassId >= 0 && source.isSubclassOf(obj.concreteClassId, "Ljava/security/SecureRandom;")
                        val flag = if (isSec) ObjFlags.PRNG_SECURE else ObjFlags.PRNG_INSECURE
                        obj.copy(flags = (obj.flags and (ObjFlags.PRNG_INSECURE or ObjFlags.PRNG_SECURE).inv()) or flag)
                    }
                    SymVal.UNKNOWN
                }
                "current" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), flags = ObjFlags.PRNG_INSECURE))
                    SymVal.obj(id)
                }
                "nextBytes" -> {
                    val f = prngFlagsOf(args.getOrNull(0), ctx.heap, dc)
                    val bit = when {
                        (f and ObjFlags.PRNG_PREDICTABLE) != 0 -> TaintBits.BYTE_PREDICTABLE_SEED
                        (f and ObjFlags.PRNG_SECURE) != 0 -> TaintBits.BYTE_SECURE_RANDOM
                        else -> TaintBits.BYTE_INSECURE_RANDOM
                    }
                    ctx.updateObj(args.getOrNull(1)?.objId ?: -1) {
                        it.copy(taint = (it.taint and TaintBits.BYTE_ORIGIN_MASK.inv()) or bit)
                    }
                    SymVal.UNKNOWN
                }
                in PRNG_NUMERIC_METHODS -> {
                    val f = prngFlagsOf(args.getOrNull(0), ctx.heap, dc)
                    val bit = when {
                        (f and ObjFlags.PRNG_PREDICTABLE) != 0 -> TaintBits.BYTE_PREDICTABLE_SEED
                        (f and ObjFlags.PRNG_SECURE) != 0 -> TaintBits.BYTE_SECURE_RANDOM
                        else -> TaintBits.BYTE_INSECURE_RANDOM
                    }
                    val bound = if (mn == "nextInt" && args.size >= 2) args[1].intVal else null
                    if (bound != null && bound > 0L) SymVal.intRange(0L, bound - 1L, bit)
                    else SymVal(nullness = Nullness.NON_NULL, taint = bit)
                }
                else -> null
            }
            "Ljava/lang/Math;" -> if (mn == "random") SymVal(nullness = Nullness.NON_NULL, taint = TaintBits.BYTE_INSECURE_RANDOM) else null
            else -> null
        }
    }

    private fun prngFlagsOf(recv: SymVal?, heap: PersistentIntMap<HeapObj>, declared: String): Int {
        if (recv != null && recv.objId >= 0) {
            val o = heap[recv.objId]
            if (o != null) {
                val f = o.flags and (ObjFlags.PRNG_SECURE or ObjFlags.PRNG_INSECURE or ObjFlags.PRNG_PREDICTABLE)
                if (f != 0) return f
                if (o.concreteClassId >= 0 && source.isSubclassOf(o.concreteClassId, "Ljava/security/SecureRandom;")) {
                    return ObjFlags.PRNG_SECURE
                }
            }
        }
        return if (declared == "Ljava/security/SecureRandom;") ObjFlags.PRNG_SECURE else ObjFlags.PRNG_INSECURE
    }

    private fun resolveDexTargetsOnReceiver(
        recv: SymVal?,
        methodName: String,
        heap: PersistentIntMap<HeapObj>
    ): IntArray {
        if (recv == null || recv.objId < 0) return EMPTY_INTS
        val cid = heap[recv.objId]?.concreteClassId ?: -1
        if (cid >= 0 && source.isDefinedInDex(cid)) {
            return source.findMethodsByName(cid, methodName)
        }
        return EMPTY_INTS
    }

    private fun classifySensitiveSource(dc: String, mn: String): Pair<Long, String>? = when (dc) {
        "Landroid/telephony/TelephonyManager;" -> when (mn) {
            "getDeviceId", "getImei", "getMeid", "getSubscriberId", "getSimSerialNumber",
            "getLine1Number", "getNai", "getSimCountryIso", "getNetworkOperatorName",
            "getNetworkOperator", "getSimOperator", "getSimOperatorName", "getVoiceMailNumber" ->
                TaintBits.SENSITIVE_DEVICE_ID to "TelephonyManager.$mn()"
            "getCellLocation", "getAllCellInfo", "getNeighboringCellInfo" ->
                TaintBits.SENSITIVE_LOCATION to "TelephonyManager.$mn()"
            else -> null
        }
        "Landroid/telephony/SmsMessage;" -> when (mn) {
            "getMessageBody", "getDisplayMessageBody", "getOriginatingAddress", "getDisplayOriginatingAddress", "getUserData" ->
                TaintBits.SENSITIVE_SMS_CALL_LOG to "SmsMessage.$mn()"
            else -> null
        }
        "Landroid/telephony/gsm/GsmCellLocation;", "Landroid/telephony/cdma/CdmaCellLocation;" -> when (mn) {
            "getCid", "getLac", "getBaseStationId", "getBaseStationLatitude", "getBaseStationLongitude" ->
                TaintBits.SENSITIVE_LOCATION to "${DexBytecodeSource.shortClassName(dc)}.$mn()"
            else -> null
        }
        "Landroid/location/Location;" -> when (mn) {
            "getLatitude", "getLongitude", "getAltitude" -> TaintBits.SENSITIVE_LOCATION to "Location.$mn()"
            else -> null
        }
        "Landroid/location/LocationManager;" -> when (mn) {
            "getLastKnownLocation" -> TaintBits.SENSITIVE_LOCATION to "LocationManager.getLastKnownLocation()"
            else -> null
        }
        "Landroid/accounts/AccountManager;" -> when (mn) {
            "getPassword", "blockingGetAuthToken", "peekAuthToken" -> TaintBits.SENSITIVE_CREDENTIAL to "AccountManager.$mn()"
            "getAccounts", "getAccountsByType" -> TaintBits.SENSITIVE_ACCOUNT to "AccountManager.$mn()"
            else -> null
        }
        "Landroid/net/wifi/WifiInfo;" -> when (mn) {
            "getMacAddress", "getSSID", "getBSSID" -> TaintBits.SENSITIVE_DEVICE_ID to "WifiInfo.$mn()"
            else -> null
        }
        "Landroid/provider/Settings\$Secure;" -> if (mn == "getString") TaintBits.SENSITIVE_DEVICE_ID to "Settings.Secure.getString()" else null
        "Landroid/os/Build;" -> if (mn == "getSerial") TaintBits.SENSITIVE_DEVICE_ID to "Build.getSerial()" else null
        "Landroid/bluetooth/BluetoothAdapter;" -> if (mn == "getAddress") TaintBits.SENSITIVE_DEVICE_ID to "BluetoothAdapter.getAddress()" else null
        "Landroid/content/pm/PackageManager;" -> when (mn) {
            "getInstalledPackages", "getInstalledApplications" -> TaintBits.SENSITIVE_DEVICE_ID to "PackageManager.$mn()"
            else -> null
        }
        else -> null
    }

    private fun classifySensitiveContentUri(uri: String): Pair<Long, String>? {
        val low = uri.lowercase()
        return when {
            "sms" in low || "mms" in low -> TaintBits.SENSITIVE_SMS_CALL_LOG to "ContentResolver.query($uri)"
            "call_log" in low -> TaintBits.SENSITIVE_SMS_CALL_LOG to "ContentResolver.query($uri)"
            "contacts" in low || "com.android.contacts" in low -> TaintBits.SENSITIVE_CONTACTS to "ContentResolver.query($uri)"
            "calendar" in low -> TaintBits.SENSITIVE_CONTACTS to "ContentResolver.query($uri)"
            "browser" in low || "bookmarks" in low -> TaintBits.SENSITIVE_ACCOUNT to "ContentResolver.query($uri)"
            else -> null
        }
    }

    private fun isObservableSinkOrApi(dc: String, mn: String): Boolean = when (dc) {
        "Landroid/util/Log;", "Landroid/telephony/SmsManager;",
        "Ljava/net/URL;", "Ljava/net/URLConnection;", "Ljava/net/HttpURLConnection;", "Ljavax/net/ssl/HttpsURLConnection;",
        "Landroid/database/sqlite/SQLiteDatabase;", "Landroid/database/sqlite/SQLiteQueryBuilder;",
        "Ljava/io/FileOutputStream;", "Ljava/io/FileWriter;", "Ljava/io/OutputStreamWriter;",
        "Ljava/io/BufferedWriter;", "Ljava/io/OutputStream;", "Ljava/io/PrintWriter;",
        "Ljava/io/DataOutputStream;", "Ljava/io/BufferedOutputStream;",
        "Ljava/io/FileInputStream;", "Ljava/io/InputStream;", "Ljava/io/BufferedInputStream;",
        "Ljava/io/InputStreamReader;", "Ljava/io/BufferedReader;", "Ljava/io/ObjectInputStream;",
        "Landroid/os/ParcelFileDescriptor;",
        "Ljava/lang/Runtime;", "Ljava/lang/ProcessBuilder;" -> true
        else -> dc.startsWith("Lorg/apache/http/") && mn == "execute"
    }

    private fun isPureFrameworkByteReader(dc: String, mn: String): Boolean = when (dc) {
        "Ljava/util/Arrays;" -> mn == "equals" || mn == "hashCode" || mn == "toString" || mn == "copyOf" || mn == "copyOfRange"
        "Ljava/security/MessageDigest;" -> mn == "update" || mn == "digest"
        "Ljavax/crypto/Cipher;" -> mn == "update" || mn == "doFinal"
        "Ljavax/crypto/Mac;" -> mn == "update" || mn == "doFinal"
        "Ljava/io/OutputStream;", "Ljava/io/FileOutputStream;", "Ljava/io/ByteArrayOutputStream;" -> mn == "write"
        "Ljava/lang/String;" -> mn == "<init>"
        else -> false
    }

    private fun isExternalStoragePath(path: String): Boolean =
        path.startsWith("/sdcard") || path.startsWith("/storage/emulated") || path.startsWith("/mnt/sdcard")

    private fun exactAtomicEquals(a: SymVal, b: SymVal): Boolean? = when {
        a.isDefNull && b.isDefNull -> true
        (a.isDefNull && b.isDefNonNull) || (a.isDefNonNull && b.isDefNull) -> false
        a.intVal != null && b.intVal != null -> a.intVal == b.intVal
        a.objId >= 0 && b.objId >= 0 -> a.objId == b.objId
        else -> null
    }

    private fun extractAuthority(uri: String): String? {
        if (!uri.startsWith("content://")) return null
        val rest = uri.substring("content://".length)
        val auth = rest.substringBefore('/').substringBefore('?').substringBefore('#')
        return auth.takeIf { it.isNotEmpty() }
    }

    private fun enclosingOwnerClassIds(vararg cids: Int): LinkedHashSet<Int> {
        val out = LinkedHashSet<Int>(6)
        for (cid in cids) {
            if (cid < 0) continue
            out.add(cid)
            val desc = source.classDescriptor(cid)
            if ('$' in desc) {
                val outerCid = source.classIdOf(desc.substringBefore('$') + ";")
                if (outerCid >= 0) out.add(outerCid)
            }
        }
        return out
    }

    companion object {
        private const val SYNTH_MAIN_LOOPER_FID = -1001
        private const val SYNTH_MAIN_THREAD_FID = -1002
        private const val SYNTH_APPLICATION_FID = -1003
        private val ACTIVITY_LIFECYCLE_CALLBACK_METHODS = arrayOf(
            "onActivityCreated", "onActivityStarted", "onActivityResumed",
            "onActivityPaused", "onActivityStopped", "onActivitySaveInstanceState", "onActivityDestroyed"
        )
        private val COMPONENT_CALLBACK_METHODS = arrayOf(
            "onLowMemory", "onTrimMemory", "onConfigurationChanged"
        )
        private val BACKGROUND_ROOT_METHODS = setOf("run", "call", "doInBackground", "onHandleIntent", "onHandleWork")
        private val EMPTY_INTS = IntArray(0)
        private val BOXED_CLASSES = setOf(
            "Ljava/lang/Byte;", "Ljava/lang/Short;", "Ljava/lang/Integer;",
            "Ljava/lang/Long;", "Ljava/lang/Character;", "Ljava/lang/Boolean;",
            "Ljava/lang/Float;", "Ljava/lang/Double;"
        )
        private val UNBOX_METHODS = setOf(
            "byteValue", "shortValue", "intValue", "longValue",
            "charValue", "booleanValue", "floatValue", "doubleValue"
        )
        private val SET_CLASSES = setOf(
            "Ljava/util/Set;", "Ljava/util/HashSet;", "Ljava/util/LinkedHashSet;",
            "Ljava/util/TreeSet;", "Ljava/util/AbstractSet;",
            "Ljava/util/concurrent/CopyOnWriteArraySet;", "Landroid/util/ArraySet;"
        )
        private val LIST_CLASSES = setOf(
            "Ljava/lang/Iterable;", "Ljava/util/Collection;", "Ljava/util/AbstractCollection;",
            "Ljava/util/List;", "Ljava/util/AbstractList;", "Ljava/util/ArrayList;",
            "Ljava/util/LinkedList;", "Ljava/util/Vector;", "Ljava/util/Stack;",
            "Ljava/util/ArrayDeque;", "Ljava/util/Queue;", "Ljava/util/Deque;",
            "Ljava/util/concurrent/CopyOnWriteArrayList;", "Ljava/util/concurrent/ConcurrentLinkedQueue;",
            "Ljava/util/concurrent/LinkedBlockingQueue;"
        ) + SET_CLASSES
        private val MAP_CLASSES = setOf(
            "Ljava/util/Map;", "Ljava/util/AbstractMap;", "Ljava/util/HashMap;",
            "Ljava/util/LinkedHashMap;", "Ljava/util/WeakHashMap;", "Ljava/util/IdentityHashMap;",
            "Ljava/util/TreeMap;", "Ljava/util/SortedMap;", "Ljava/util/NavigableMap;",
            "Ljava/util/Hashtable;", "Ljava/util/concurrent/ConcurrentMap;",
            "Ljava/util/concurrent/ConcurrentHashMap;", "Landroid/util/ArrayMap;"
        )
        private val POLYMORPHIC_JDK_INTERFACES = setOf(
            "Ljava/util/Map\$Entry;", "Ljava/util/Iterator;", "Ljava/util/ListIterator;",
            "Ljava/lang/Comparable;", "Ljava/lang/CharSequence;"
        ) + LIST_CLASSES + MAP_CLASSES
        private val CONTEXT_OR_ACTIVITY_CLASSES = setOf(
            "Landroid/content/Context;", "Landroid/content/ContextWrapper;",
            "Landroid/app/Activity;", "Landroid/app/Service;", "Landroid/app/Application;",
            "Landroid/app/Fragment;", "Landroid/view/Window;", "Landroid/app/Dialog;"
        )
        private val VIEW_CLASSES = setOf(
            "Landroid/view/View;", "Landroid/widget/TextView;", "Landroid/widget/EditText;",
            "Landroid/widget/Button;", "Landroid/widget/CompoundButton;", "Landroid/widget/ImageView;",
            "Landroid/text/Editable;"
        )
        private val INTENT_EXTRA_GETTERS = setOf(
            "getStringExtra", "getIntExtra", "getLongExtra", "getBooleanExtra",
            "getFloatExtra", "getDoubleExtra", "getShortExtra", "getByteExtra",
            "getCharExtra", "getCharSequenceExtra", "getParcelableExtra",
            "getSerializableExtra", "getBundleExtra", "getStringArrayExtra",
            "getStringArrayListExtra", "getIntArrayExtra", "getIntegerArrayListExtra",
            "getByteArrayExtra", "getParcelableArrayExtra", "getParcelableArrayListExtra"
        )
        private val PRNG_NUMERIC_METHODS = setOf(
            "nextInt", "nextLong", "nextDouble", "nextFloat", "nextBoolean", "nextGaussian", "nextBits"
        )
    }
}
