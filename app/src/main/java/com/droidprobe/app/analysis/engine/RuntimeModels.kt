package com.droidprobe.app.analysis.engine

import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.analysis.ir.InvokeKind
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
        val registeredJsBridgeClassId: Int = -1,
        val registeredJsBridgeObjId: Int = -1,
        val registeredLifecycleCallbackClassId: Int = -1,
        val registeredLifecycleCallbackObjId: Int = -1,
        val registeredCallbacks: List<RegisteredCallback> = emptyList(),
        val mayThrow: Boolean = true,
        val mayThrowArrayOob: Boolean = false,
        val channelBridges: List<Pair<ChannelStore.ChannelKey, ChannelStore.ChannelKey>> = emptyList(),
        val attachedFragments: List<AttachedFragment> = emptyList()
    ) : ModelOutcome

    data class RegisteredCallback(
        val classId: Int,
        val objId: Int,
        val methodName: String
    )

    data class AttachedFragment(
        val classId: Int,
        val hostActivityVal: SymVal,
        val existingObjId: Int = -1
    )

    class DispatchDex(
        val targetMethodIds: IntArray,
        val callArgs: List<SymVal>,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val cryptoState: PathCryptoState,
        val overrideReturnVal: SymVal? = null,
        val publishedChannels: List<Pair<ChannelStore.ChannelKey, SymVal>> = emptyList(),
        val preInitMethodId: Int = -1,
        val isThreadStart: Boolean = false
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
    private val locationClassId = source.classIdOf("Landroid/location/Location;")

    private fun isLocationObject(v: SymVal?, heap: PersistentIntMap<HeapObj>): Boolean {
        if (v == null || v.objId < 0 || locationClassId < 0) return false
        val cid = heap[v.objId]?.concreteClassId ?: -1
        return cid >= 0 && source.isSubclassOfId(cid, locationClassId)
    }

    fun tryModelInvoke(
        callerMethodId: Int,
        callerClassId: Int,
        rootMethodId: Int,
        rootClassId: Int,
        instrIdx: Int,
        calleeMethodId: Int,
        invokeKind: InvokeKind,
        args: List<SymVal>,
        heap: PersistentIntMap<HeapObj>,
        statics: PersistentIntMap<SymVal>,
        cryptoState: PathCryptoState,
        emitSinks: Boolean,
        allocSiteId: () -> Int
    ): ModelOutcome {
        val isStaticInvoke = invokeKind == InvokeKind.STATIC
        val mMeta = source.methodMeta(calleeMethodId)
        val ownerId = mMeta.definingClassId
        val dc = source.classDescriptor(ownerId)
        val mn = mMeta.name
        val params = mMeta.paramDescriptors
        val retDesc = mMeta.returnDescriptor

        // Android BootClassLoader parent-first delegation: true OS/JDK packages shadow any DEX stub
        // (e.g. DroidBench Obfuscation1 bundling a stub android.telephony.TelephonyManager).
        // For virtual/interface calls on a concrete non-bootclasspath DEX class that implements the
        // target method in DEX (e.g. Runnable.run, Iterator.next, Map$Entry.getValue,
        // OnClickListener.onClick, Fragment/Activity overrides), JVM dispatch MUST run the DEX code.
        if (isBootClassLoaderOwner(dc)) {
            if (invokeKind == InvokeKind.VIRTUAL || invokeKind == InvokeKind.INTERFACE) {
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
            val sigId = source.methodSigId(calleeMethodId)
            val hasDexImpl: Boolean
            val bootLookupCid: Int
            when (invokeKind) {
                InvokeKind.SUPER -> {
                    val superId = source.classMeta(callerClassId).superClassId
                    hasDexImpl = superId >= 0 && source.resolveConcreteMethod(superId, sigId) >= 0
                    bootLookupCid = if (superId >= 0 && source.isDefinedInDex(superId)) superId else ownerId
                }
                InvokeKind.VIRTUAL, InvokeKind.INTERFACE -> {
                    val recvCid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { heap[it]?.concreteClassId } ?: -1
                    if (recvCid >= 0 && source.isDefinedInDex(recvCid)) {
                        val isConcrete = (source.classMeta(recvCid).accessFlags and 0x0600) == 0
                        hasDexImpl = if (isConcrete) {
                            source.resolveConcreteMethod(recvCid, sigId) >= 0
                        } else {
                            source.resolveAllConcreteImplementations(recvCid, sigId).isNotEmpty()
                        }
                        bootLookupCid = recvCid
                    } else {
                        hasDexImpl = source.resolveAllConcreteImplementations(ownerId, sigId).isNotEmpty()
                        bootLookupCid = ownerId
                    }
                }
                InvokeKind.DIRECT, InvokeKind.STATIC -> {
                    hasDexImpl = source.resolveConcreteMethod(ownerId, sigId) >= 0
                    bootLookupCid = ownerId
                }
            }
            if (hasDexImpl) return ModelOutcome.NotModeled
            val ancestors = orderedBootclasspathAncestors(bootLookupCid)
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
        var registeredJsBridgeClassId: Int = -1,
        var registeredJsBridgeObjId: Int = -1,
        var registeredLifecycleCallbackClassId: Int = -1,
        var registeredLifecycleCallbackObjId: Int = -1,
        val registeredCallbacks: MutableList<ModelOutcome.RegisteredCallback> = ArrayList(),
        var mayThrow: Boolean = true,
        var mayThrowArrayOob: Boolean = false,
        val channelBridges: MutableList<Pair<ChannelStore.ChannelKey, ChannelStore.ChannelKey>> = ArrayList(),
        val attachedFragments: MutableList<ModelOutcome.AttachedFragment> = ArrayList()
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
                    dc, mn, params, retDesc, args, ctx.heap, ret, emitSinks, ctx.crypto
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
                registeredJsBridgeClassId = ctx.registeredJsBridgeClassId,
                registeredJsBridgeObjId = ctx.registeredJsBridgeObjId,
                registeredLifecycleCallbackClassId = ctx.registeredLifecycleCallbackClassId,
                registeredLifecycleCallbackObjId = ctx.registeredLifecycleCallbackObjId,
                registeredCallbacks = ctx.registeredCallbacks,
                mayThrow = ctx.mayThrow,
                mayThrowArrayOob = ctx.mayThrowArrayOob,
                channelBridges = ctx.channelBridges,
                attachedFragments = ctx.attachedFragments
            )
        }

        fun emitMany(rets: List<SymVal>): ModelOutcome.Handled {
            val list = if (rets.isEmpty()) listOf(SymVal.UNKNOWN) else rets
            emitEvent(
                ObserverEvent.InvokeEvent(
                    callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                    dc, mn, params, retDesc, args, ctx.heap, list.first(), emitSinks, ctx.crypto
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
                registeredJsBridgeClassId = ctx.registeredJsBridgeClassId,
                registeredJsBridgeObjId = ctx.registeredJsBridgeObjId,
                registeredLifecycleCallbackClassId = ctx.registeredLifecycleCallbackClassId,
                registeredLifecycleCallbackObjId = ctx.registeredLifecycleCallbackObjId,
                registeredCallbacks = ctx.registeredCallbacks,
                mayThrow = ctx.mayThrow,
                mayThrowArrayOob = ctx.mayThrowArrayOob,
                channelBridges = ctx.channelBridges,
                attachedFragments = ctx.attachedFragments
            )
        }

        // ==================== 1. String & CharSequence ====================
        if (dc == "Ljava/lang/String;" || dc == "Ljava/lang/CharSequence;") {
            val res = modelString(callerMethodId, callerClassId, mn, isStaticInvoke, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }

        // ==================== 2. StringBuilder / StringBuffer ====================
        if (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") {
            val res = modelStringBuilder(dc, mn, params, args, ctx)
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
        if (dc == "Ljava/lang/Object;" && mn == "<init>") {
            ctx.mayThrow = false
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc == "Ljava/lang/Object;" && mn == "getClass" && args.isNotEmpty()) {
            ctx.mayThrow = false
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
            var t = DomainOps.combinedTaint(recv, ctx.heap)
            var tags = DomainOps.combinedSourceTags(recv, ctx.heap)
            if (isLocationObject(recv, ctx.heap)) {
                t = t or TaintBits.SENSITIVE_LOCATION
                tags = tags + "Location.toString()"
            }
            val s = DomainOps.stringOf(recv, ctx.heap)
            val out = if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags)
            else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
            return emitOne(out.withExtraProvenance(recv.extraKeyTag, recv.extraOwnerClassId))
        }
        if (dc == "Ljava/lang/Object;" && mn == "equals" && args.size >= 2) {
            val a0 = args[0]
            val a1 = args[1]
            if (a0.isDefNonNull) ctx.mayThrow = false
            if (a0.extraKeyTag != null || a1.extraKeyTag != null || a0.strVal != null || a1.strVal != null ||
                "Intent.getAction()" in a0.sourceTags || "Intent.getAction()" in a1.sourceTags
            ) {
                emitEvent(ObserverEvent.StringCompareEvent(callerMethodId, callerClassId, a0, a1))
            }
            val eq = evalExactEquals(a0, a1, ctx.heap, nullSafe = false)
            return emitOne(if (eq != null) SymVal.intConst(if (eq) 1L else 0L) else SymVal.BOOL_UNKNOWN)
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
            val i0 = a0.intVal ?: a0.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$val")?.intVal }
            val i1 = a1.intVal ?: a1.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$val")?.intVal }
            if (i0 != null && i1 != null) return emitOne(SymVal.intConst(i0.compareTo(i1).toLong()))
            return emitOne(SymVal.INT_UNKNOWN)
        }
        if (dc == "Ljava/lang/Enum;") {
            when (mn) {
                "<init>" -> {
                    ctx.mayThrow = false
                    if (args.size >= 3 && args[0].objId >= 0) {
                        ctx.updateObj(args[0].objId) {
                            it.copy(fields = it.fields + ("\$enumName" to args[1]) + ("\$enumOrdinal" to args[2]))
                        }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "ordinal" -> {
                    ctx.mayThrow = false
                    val ord = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal") }
                    return emitOne(ord ?: SymVal.INT_UNKNOWN)
                }
                "name", "toString" -> {
                    ctx.mayThrow = false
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
                    ctx.mayThrow = false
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
                val p0 = params.firstOrNull()
                val innerVal = if (p0 == "Ljava/lang/String;") {
                    val s = DomainOps.exactStringOf(arg, ctx.heap)
                    val t = DomainOps.combinedTaint(arg, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(arg, ctx.heap)
                    val parsed = when (dc) {
                        "Ljava/lang/Boolean;" -> s?.let { if (it.equals("true", ignoreCase = true)) 1L else 0L }
                        "Ljava/lang/Integer;", "Ljava/lang/Long;", "Ljava/lang/Short;", "Ljava/lang/Byte;" -> s?.toLongOrNull()
                        else -> null
                    }
                    if (parsed != null) SymVal.intConst(parsed, t, tags)
                    else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                } else {
                    arg.copy(nullness = Nullness.NON_NULL)
                }
                val id = allocSiteId()
                val t = DomainOps.combinedTaint(innerVal, ctx.heap)
                val tags = DomainOps.combinedSourceTags(innerVal, ctx.heap)
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.classIdOf(dc),
                        fields = mapOf("\$val" to innerVal),
                        taint = t,
                        sourceTags = tags,
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                ctx.mayThrow = p0 == "Ljava/lang/String;" && dc != "Ljava/lang/Boolean;"
                return emitOne(SymVal.obj(id, t).copy(sourceTags = tags).withExtraProvenance(arg.extraKeyTag, arg.extraOwnerClassId))
            }
            if (mn == "equals" && args.size >= 2) {
                ctx.mayThrow = false
                val eq = evalExactEquals(args[0], args[1], ctx.heap, nullSafe = false)
                return emitOne(if (eq != null) SymVal.intConst(if (eq) 1L else 0L) else SymVal.BOOL_UNKNOWN)
            }
            if (mn == "compareTo" && args.size >= 2) {
                val i0 = args[0].intVal ?: args[0].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$val")?.intVal }
                val i1 = args[1].intVal ?: args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$val")?.intVal }
                if (i0 != null && i1 != null) return emitOne(SymVal.intConst(i0.compareTo(i1).toLong()))
                return emitOne(SymVal.INT_UNKNOWN)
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
            if (dc == "Ljava/lang/Character;" && isStaticInvoke && args.isNotEmpty()) {
                val a0 = args[0]
                val cp = a0.intVal?.toInt()
                when (mn) {
                    "isLetter", "isDigit", "isLetterOrDigit", "isAlphabetic",
                    "isWhitespace", "isUpperCase", "isLowerCase",
                    "isJavaIdentifierStart", "isJavaIdentifierPart" -> {
                        if (cp != null) {
                            val b = when (mn) {
                                "isLetter" -> Character.isLetter(cp)
                                "isDigit" -> Character.isDigit(cp)
                                "isLetterOrDigit" -> Character.isLetterOrDigit(cp)
                                "isAlphabetic" -> Character.isAlphabetic(cp)
                                "isWhitespace" -> Character.isWhitespace(cp)
                                "isUpperCase" -> Character.isUpperCase(cp)
                                "isLowerCase" -> Character.isLowerCase(cp)
                                "isJavaIdentifierStart" -> Character.isJavaIdentifierStart(cp)
                                "isJavaIdentifierPart" -> Character.isJavaIdentifierPart(cp)
                                else -> false
                            }
                            return emitOne(SymVal.intConst(if (b) 1L else 0L, a0.taint, a0.sourceTags))
                        }
                        return emitOne(SymVal.BOOL_UNKNOWN.withTaint(a0.taint, a0.sourceTags))
                    }
                    "toLowerCase", "toUpperCase" -> {
                        if (cp != null) {
                            val converted = if (mn == "toLowerCase") Character.toLowerCase(cp) else Character.toUpperCase(cp)
                            return emitOne(SymVal.intConst(converted.toLong(), a0.taint, a0.sourceTags))
                        }
                        return emitOne(SymVal(nullness = Nullness.NON_NULL, intMin = 0L, intMax = 65535L, taint = a0.taint, sourceTags = a0.sourceTags))
                    }
                }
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
        if (dc == "Ljava/lang/System;") {
            if (mn == "currentTimeMillis" || mn == "nanoTime") {
                ctx.mayThrow = false
                return emitOne(SymVal(nullness = Nullness.NON_NULL, taint = TaintBits.BYTE_PREDICTABLE_SEED))
            }
            if (mn == "getProperty" && args.isNotEmpty()) {
                ctx.mayThrow = false
                val key = DomainOps.stringOf(args[0], ctx.heap)
                val defVal = args.getOrNull(1) ?: SymVal.NULL
                val known = when (key) {
                    "line.separator" -> "\n"
                    "file.separator" -> "/"
                    "path.separator" -> ":"
                    "os.name" -> "Linux"
                    "java.vm.name" -> "Dalvik"
                    "java.specification.version" -> "0.9"
                    else -> null
                }
                return emitOne(if (known != null) SymVal.strConst(known) else defVal)
            }
            if (mn == "arraycopy" && args.size >= 5) {
            val src = args[0]
            val srcPos = args[1].intVal?.toInt()
            val dst = args[2]
            val dstPos = args[3].intVal?.toInt()
            val len = args[4].intVal?.toInt()
            val srcObj = if (src.objId >= 0) ctx.heap[src.objId] else null
            val srcTaint = DomainOps.combinedTaint(src, ctx.heap)
            val srcTags = DomainOps.combinedSourceTags(src, ctx.heap)
            if (dst.objId >= 0) {
                val srcFresh = srcObj != null && (srcObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0
                ctx.updateObj(dst.objId) { dstObj ->
                    var nextElems = dstObj.arrayElems
                    var nextUnknown = dstObj.arrayUnknown
                    if (srcObj != null && srcPos != null && dstPos != null && len != null && srcPos >= 0 && dstPos >= 0 && len >= 0) {
                        for (k in 0 until len) {
                            val ev = srcObj.arrayElems[srcPos + k] ?: srcObj.arrayUnknown ?: continue
                            nextElems = nextElems.put(dstPos + k, ev)
                        }
                    } else {
                        nextUnknown = SymVal(taint = srcTaint, sourceTags = srcTags)
                    }
                    val nextFlags = if (srcFresh && srcPos != null && dstPos != null && len != null) {
                        dstObj.flags
                    } else {
                        dstObj.flags and ObjFlags.FRESH_LOCAL_NEW.inv()
                    }
                    dstObj.copy(
                        arrayElems = nextElems,
                        arrayUnknown = nextUnknown,
                        taint = (dstObj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or srcTaint,
                        sourceTags = dstObj.sourceTags + srcTags,
                        stringContent = srcObj?.stringContent ?: dstObj.stringContent,
                        flags = nextFlags
                    )
                }
            }
            ctx.mayThrowArrayOob = srcPos == null || dstPos == null || len == null
            return emitOne(SymVal.UNKNOWN)
            }
        }
        if (dc == "Ljava/lang/Runtime;") {
            when (mn) {
                "getRuntime" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf(dc)))
                    return emitOne(SymVal.obj(id))
                }
                "availableProcessors" -> {
                    ctx.mayThrow = false
                    return emitOne(SymVal.intConst(2L))
                }
            }
        }
        if (dc == "Ljava/util/Date;" || dc == "Ljava/sql/Date;" || dc == "Ljava/sql/Timestamp;" || dc == "Ljava/sql/Time;") {
            when (mn) {
                "<init>" -> {
                    val argTaint = DomainOps.combinedTaint(args.getOrNull(1), ctx.heap)
                    val argTags = DomainOps.combinedSourceTags(args.getOrNull(1), ctx.heap)
                    ctx.updateOrCreateObj(args.getOrNull(0)?.objId ?: -1, source.classIdOf(dc)) {
                        it.copy(
                            taint = it.taint or argTaint or TaintBits.BYTE_PREDICTABLE_SEED,
                            sourceTags = it.sourceTags + argTags
                        )
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getTime" -> {
                    val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap) or TaintBits.BYTE_PREDICTABLE_SEED
                    return emitOne(SymVal(nullness = Nullness.NON_NULL, taint = t))
                }
                "toString" -> {
                    val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap) or TaintBits.BYTE_PREDICTABLE_SEED
                    val tags = DomainOps.combinedSourceTags(args.firstOrNull(), ctx.heap)
                    return emitOne(SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
                }
            }
        }
        if (dc == "Ljava/util/Calendar;" || dc == "Ljava/util/GregorianCalendar;") {
            when (mn) {
                "getInstance" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), taint = TaintBits.BYTE_PREDICTABLE_SEED))
                    return emitOne(SymVal.obj(id, TaintBits.BYTE_PREDICTABLE_SEED))
                }
                "getTime" -> {
                    val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap) or TaintBits.BYTE_PREDICTABLE_SEED
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/util/Date;"), taint = t))
                    return emitOne(SymVal.obj(id, t))
                }
                "getTimeInMillis" -> {
                    val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap) or TaintBits.BYTE_PREDICTABLE_SEED
                    return emitOne(SymVal(nullness = Nullness.NON_NULL, taint = t))
                }
            }
        }
        if ((dc == "Ljava/text/DateFormat;" || dc == "Ljava/text/SimpleDateFormat;" || dc == "Ljava/text/Format;") &&
            mn == "format" && args.size >= 2
        ) {
            val t = DomainOps.combinedTaint(args[1], ctx.heap) or DomainOps.combinedTaint(args[0], ctx.heap)
            val tags = DomainOps.combinedSourceTags(args[1], ctx.heap) + DomainOps.combinedSourceTags(args[0], ctx.heap)
            if (args.size >= 3 && args[2].objId >= 0) {
                ctx.updateObj(args[2].objId) {
                    it.copy(taint = it.taint or t, sourceTags = it.sourceTags + tags, stringContent = null)
                }
                return emitOne(args[2])
            }
            return emitOne(SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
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
        if (dc == "Ljava/util/Iterator;" || dc == "Ljava/util/ListIterator;" || dc == "Ljava/util/Enumeration;") {
            val recv = args.firstOrNull()
            val obj = if (recv != null && recv.objId >= 0) ctx.heap[recv.objId] else null
            return when (mn) {
                "hasNext", "hasMoreElements" -> {
                    if (obj == null) return emitOne(SymVal.INT_UNKNOWN)
                    val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                    when {
                        idx < obj.listEntries.size -> emitOne(SymVal.intConst(1L))
                        obj.listUnknown != null -> emitOne(SymVal.INT_UNKNOWN)
                        else -> emitOne(SymVal.intConst(0L))
                    }
                }
                "next", "nextElement" -> {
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
        if (dc == "Ljava/util/StringTokenizer;") {
            val recv = args.firstOrNull()
            val obj = if (recv != null && recv.objId >= 0) ctx.heap[recv.objId] else null
            return when (mn) {
                "<init>" -> {
                    val strArg = args.getOrNull(1)
                    val delimArg = args.getOrNull(2)
                    val retDelims = args.getOrNull(3)?.intVal?.let { it != 0L } ?: false
                    val s = DomainOps.stringOf(strArg, ctx.heap)
                    val delim = if (delimArg != null) DomainOps.stringOf(delimArg, ctx.heap) else " \t\n\r\u000C"
                    val t = DomainOps.combinedTaint(strArg, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(strArg, ctx.heap)
                    if (recv != null && recv.objId >= 0) {
                        if (s != null && delim != null) {
                            val tokens = ArrayList<SymVal>()
                            val st = java.util.StringTokenizer(s, delim, retDelims)
                            while (st.hasMoreTokens()) {
                                tokens.add(SymVal.strConst(st.nextToken(), t).copy(sourceTags = tags))
                            }
                            ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) {
                                it.copy(
                                    listEntries = tokens,
                                    listUnknown = null,
                                    fields = it.fields + ("\$iterIdx" to SymVal.intConst(0L)),
                                    taint = t,
                                    sourceTags = tags
                                )
                            }
                        } else {
                            val symTok = SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                            ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) {
                                it.copy(
                                    listEntries = listOf(symTok),
                                    listUnknown = symTok,
                                    fields = it.fields + ("\$iterIdx" to SymVal.intConst(0L)),
                                    taint = t,
                                    sourceTags = tags
                                )
                            }
                        }
                    }
                    emitOne(SymVal.UNKNOWN)
                }
                "hasMoreTokens", "hasMoreElements" -> {
                    if (obj == null) return emitOne(SymVal.BOOL_UNKNOWN)
                    val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                    when {
                        obj.listUnknown == null -> emitOne(SymVal.intConst(if (idx < obj.listEntries.size) 1L else 0L))
                        idx < obj.listEntries.size -> emitOne(SymVal.BOOL_UNKNOWN)
                        else -> emitOne(SymVal.intConst(0L))
                    }
                }
                "nextToken", "nextElement" -> {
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
                        return emitOne(SymVal(nullness = Nullness.NON_NULL, taint = obj.taint, sourceTags = obj.sourceTags))
                    }
                    emitOne(SymVal.UNKNOWN)
                }
                "countTokens" -> {
                    if (obj != null && obj.listUnknown == null) {
                        val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                        emitOne(SymVal.intConst((obj.listEntries.size - idx).coerceAtLeast(0).toLong()))
                    } else {
                        emitOne(SymVal.INT_UNKNOWN)
                    }
                }
                else -> emitOne(SymVal.UNKNOWN)
            }
        }
        if (dc == "Ljava/net/URLEncoder;" && mn == "encode" && args.isNotEmpty()) {
            val src = args[0]
            val t = DomainOps.combinedTaint(src, ctx.heap)
            val tags = DomainOps.combinedSourceTags(src, ctx.heap)
            val encTaint = (t and TaintBits.ATTACKER_MASK.inv()) or
                if ((t and TaintBits.ATTACKER_MASK) != 0L) TaintBits.URL_ENCODED_ATTACKER else 0L
            val rawStr = DomainOps.stringOf(src, ctx.heap)
            val encStr = if (rawStr != null) {
                val cs = DomainOps.stringOf(args.getOrNull(1), ctx.heap) ?: "UTF-8"
                if (java.nio.charset.Charset.isSupported(cs)) {
                    java.net.URLEncoder.encode(rawStr, cs)
                } else null
            } else null
            val out = if (encStr != null) SymVal.strConst(encStr, encTaint).copy(sourceTags = tags)
            else SymVal(nullness = Nullness.NON_NULL, taint = encTaint, sourceTags = tags)
            return emitOne(out)
        }
        if (dc == "Ljava/net/URLDecoder;" && mn == "decode" && args.isNotEmpty()) {
            val src = args[0]
            val t = DomainOps.combinedTaint(src, ctx.heap)
            val tags = DomainOps.combinedSourceTags(src, ctx.heap)
            val decTaint = if ((t and TaintBits.URL_ENCODED_ATTACKER) != 0L) {
                (t and TaintBits.URL_ENCODED_ATTACKER.inv()) or TaintBits.URI_INPUT
            } else t
            val rawStr = DomainOps.stringOf(src, ctx.heap)
            val decStr = if (rawStr != null) {
                val cs = DomainOps.stringOf(args.getOrNull(1), ctx.heap) ?: "UTF-8"
                if (java.nio.charset.Charset.isSupported(cs)) {
                    runCatching { java.net.URLDecoder.decode(rawStr, cs) }.getOrNull()
                } else null
            } else null
            val out = if (decStr != null) SymVal.strConst(decStr, decTaint).copy(sourceTags = tags)
            else SymVal(nullness = Nullness.NON_NULL, taint = decTaint, sourceTags = tags)
            return emitOne(out)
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
            ctx.mayThrow = recv?.isDefNonNull != true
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
            ctx.mayThrow = recv?.isDefNonNull != true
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
                    val eq = exactAtomicEquals(curVal, exp, isRef)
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
                if (fieldName != null) ctx.mayThrow = false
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
                if (updater.isDefNonNull && target?.isDefNonNull == true) ctx.mayThrow = false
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
                        val eq = exactAtomicEquals(curVal, exp, isRef)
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
            val arrObj = if (recvOid >= 0) ctx.heap[recvOid] else null
            val idxVal = args.getOrNull(1)?.intVal?.toInt()
            val idxProvenInBounds = arrObj != null && idxVal != null && arrObj.arrayLength != null && idxVal in 0 until arrObj.arrayLength
            when (mn) {
                "<init>" -> {
                    val a1 = args.getOrNull(1)
                    val arrLen = when {
                        a1?.intVal != null -> a1.intVal.toInt().coerceAtLeast(0)
                        a1 != null && a1.objId >= 0 -> ctx.heap[a1.objId]?.arrayLength
                        else -> null
                    }
                    if (recv?.isDefNonNull == true && arrLen != null && arrLen >= 0) ctx.mayThrow = false
                    val initElems = if (a1 != null && a1.objId >= 0) ctx.heap[a1.objId]?.arrayElems ?: PersistentIntMap.empty() else PersistentIntMap.empty()
                    ctx.updateObj(recvOid) { it.copy(arrayLength = arrLen, arrayElems = initElems) }
                    return emitOne(SymVal.UNKNOWN)
                }
                "length" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val len = arrObj?.arrayLength
                    return emitOne(if (len != null) SymVal.intConst(len.toLong()) else SymVal.INT_UNKNOWN)
                }
                "get" -> {
                    if (recv?.isDefNonNull == true && idxProvenInBounds) ctx.mayThrow = false
                    val out = when {
                        arrObj == null -> if (isRef) SymVal.UNKNOWN else SymVal.INT_UNKNOWN
                        idxVal != null -> arrObj.arrayElems[idxVal] ?: arrObj.arrayUnknown ?: defVal
                        else -> arrObj.arrayUnknown ?: if (arrObj.arrayElems.isEmpty()) defVal else SymVal.UNKNOWN
                    }
                    return emitOne(out)
                }
                "set", "lazySet" -> {
                    if (recv?.isDefNonNull == true && idxProvenInBounds) ctx.mayThrow = false
                    val nv = args.getOrNull(2) ?: defVal
                    ctx.updateObj(recvOid) { obj ->
                        if (idxVal != null) obj.copy(arrayElems = obj.arrayElems.put(idxVal, nv))
                        else obj.copy(arrayUnknown = nv)
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getAndSet" -> {
                    if (recv?.isDefNonNull == true && idxProvenInBounds) ctx.mayThrow = false
                    val nv = args.getOrNull(2) ?: defVal
                    val cur = if (arrObj != null && idxVal != null) arrObj.arrayElems[idxVal] ?: arrObj.arrayUnknown ?: defVal else defVal
                    ctx.updateObj(recvOid) { o ->
                        if (idxVal != null) o.copy(arrayElems = o.arrayElems.put(idxVal, nv))
                        else o.copy(arrayUnknown = nv)
                    }
                    return emitOne(cur)
                }
                "compareAndSet", "weakCompareAndSet" -> {
                    if (recv?.isDefNonNull == true && idxProvenInBounds) ctx.mayThrow = false
                    val exp = args.getOrNull(2) ?: SymVal.UNKNOWN
                    val upd = args.getOrNull(3) ?: defVal
                    val cur = if (arrObj != null && idxVal != null) arrObj.arrayElems[idxVal] ?: arrObj.arrayUnknown ?: defVal else SymVal.UNKNOWN
                    return when (exactAtomicEquals(cur, exp, isRef)) {
                        true -> {
                            ctx.updateObj(recvOid) { o ->
                                if (idxVal != null) o.copy(arrayElems = o.arrayElems.put(idxVal, upd))
                                else o.copy(arrayUnknown = upd)
                            }
                            emitOne(SymVal.intConst(1L))
                        }
                        false -> emitOne(SymVal.intConst(0L))
                        null -> {
                            ctx.updateObj(recvOid) { o ->
                                if (idxVal != null) o.copy(arrayElems = o.arrayElems.put(idxVal, upd))
                                else o.copy(arrayUnknown = upd)
                            }
                            emitOne(SymVal.intConst(1L))
                        }
                    }
                }
                "incrementAndGet", "decrementAndGet", "addAndGet", "getAndIncrement", "getAndDecrement", "getAndAdd" -> {
                    if (recv?.isDefNonNull == true && idxProvenInBounds) ctx.mayThrow = false
                    val delta = when (mn) {
                        "incrementAndGet", "getAndIncrement" -> 1L
                        "decrementAndGet", "getAndDecrement" -> -1L
                        else -> args.getOrNull(2)?.intVal
                    }
                    val cur = if (arrObj != null && idxVal != null) arrObj.arrayElems[idxVal] ?: arrObj.arrayUnknown ?: defVal else SymVal.INT_UNKNOWN
                    val nv = if (cur.intVal != null && delta != null) SymVal.intConst(cur.intVal + delta) else SymVal.INT_UNKNOWN
                    ctx.updateObj(recvOid) { o ->
                        if (idxVal != null) o.copy(arrayElems = o.arrayElems.put(idxVal, nv))
                        else o.copy(arrayUnknown = nv)
                    }
                    return emitOne(if (mn.startsWith("get")) cur else nv)
                }
            }
        }
        if (dc == "Ljava/lang/ThreadLocal;") {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    ctx.mayThrow = false
                    return emitOne(SymVal.UNKNOWN)
                }
                "set" -> {
                    ctx.mayThrow = false
                    val v = args.getOrNull(1) ?: SymVal.NULL
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$tl" to v)) }
                    return emitOne(SymVal.UNKNOWN)
                }
                "remove" -> {
                    ctx.mayThrow = false
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields - "\$tl") }
                    return emitOne(SymVal.UNKNOWN)
                }
                "get" -> {
                    ctx.mayThrow = false
                    val recvObj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    if (recvObj != null) {
                        val fv = recvObj.fields["\$tl"]
                        if (fv != null) return emitOne(fv)
                        val initTargets = resolveDexTargetsOnReceiver(recv, "initialValue", ctx.heap)
                        if (initTargets.isNotEmpty()) {
                            return ModelOutcome.DispatchDex(initTargets, listOf(recv), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        return emitOne(SymVal.NULL)
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/util/concurrent/locks/LockSupport;") {
            ctx.mayThrow = false
            return emitOne(if (mn == "getBlocker") SymVal.NULL else SymVal.UNKNOWN)
        }
        if (dc == "Landroid/os/Looper;") {
            val isBgRoot = source.methodMeta(rootMethodId).name in BACKGROUND_ROOT_METHODS
            when (mn) {
                "getMainLooper" -> {
                    ctx.mayThrow = false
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
                    ctx.mayThrow = false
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
                    ctx.mayThrow = false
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
                    ctx.mayThrow = false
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
            ctx.mayThrow = false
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
            ctx.mayThrow = false
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(concreteClassId = source.classIdOf("[Ljava/lang/StackTraceElement;"), arrayLength = 0)
            )
            return emitOne(SymVal.obj(id))
        }
        if (dc == "Ljava/lang/Thread;" && (mn == "interrupted" || mn == "isInterrupted")) {
            ctx.mayThrow = false
            return emitOne(SymVal.intConst(0L))
        }
        if (dc == "Ljava/lang/Thread;" && mn == "<init>") {
            ctx.mayThrow = false
            val recv = args.firstOrNull()
            val target = args.getOrNull(1)
            if (recv != null && target != null && target.objId >= 0) {
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$target" to target)) }
            }
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc == "Ljava/lang/Thread;" &&
            (mn == "setDaemon" || mn == "setName" || mn == "setPriority" || mn == "setContextClassLoader" ||
                mn == "setUncaughtExceptionHandler" || mn == "getName" || mn == "getId" ||
                mn == "getContextClassLoader" || mn == "isDaemon" || mn == "isAlive")
        ) {
            ctx.mayThrow = false
            return emitOne(
                when (mn) {
                    "getName" -> SymVal.strConst("Thread")
                    "getId" -> SymVal.intConst(1L)
                    "isDaemon", "isAlive" -> SymVal.BOOL_UNKNOWN
                    else -> SymVal.UNKNOWN
                }
            )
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
                val isAsyncThread = dc == "Ljava/lang/Thread;" || dc == "Ljava/util/concurrent/Executor;" || dc == "Ljava/util/concurrent/ExecutorService;"
                return ModelOutcome.DispatchDex(targets, listOf(candidate), ctx.heap, ctx.statics, ctx.crypto, isThreadStart = isAsyncThread)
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
        if (dc == "Landroid/os/Handler;") {
            when (mn) {
                "<init>" -> {
                    ctx.mayThrow = false
                    val recv = args.firstOrNull()
                    val looperArg = if (params.firstOrNull() == "Landroid/os/Looper;") args.getOrNull(1) else null
                    if (recv != null && recv.objId >= 0 && looperArg != null) {
                        ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$looper" to looperArg)) }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getLooper" -> {
                    ctx.mayThrow = false
                    val recv = args.firstOrNull()
                    val stored = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$looper") }
                    if (stored != null) return emitOne(stored)
                    val isBgRoot = source.methodMeta(rootMethodId).name in BACKGROUND_ROOT_METHODS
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
            }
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

        if (dc == "Landroid/location/LocationManager;") {
            if (mn == "getLastKnownLocation") {
                val locCid = if (locationClassId >= 0) locationClassId else source.classIdOf("Landroid/location/Location;")
                val oid = allocSiteId()
                ctx.heap = ctx.heap.put(oid, HeapObj(concreteClassId = locCid))
                return emitOne(SymVal.obj(oid))
            }
            if (mn == "requestLocationUpdates" || mn == "requestSingleUpdate") {
                if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                for (i in 1 until args.size) {
                    val pDesc = params.getOrNull(i - 1) ?: continue
                    if (pDesc == "Landroid/location/LocationListener;") {
                        val listener = args[i]
                        if (!listener.isDefNull && listener.objId >= 0) {
                            val lcid = ctx.heap[listener.objId]?.concreteClassId ?: -1
                            if (lcid >= 0 && source.isDefinedInDex(lcid)) {
                                ctx.registeredCallbacks.add(ModelOutcome.RegisteredCallback(lcid, listener.objId, "onLocationChanged"))
                            }
                        }
                    }
                }
                return emitOne(SymVal.UNKNOWN)
            }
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
        if (dc in CONTEXT_OR_ACTIVITY_CLASSES &&
            (mn == "registerActivityLifecycleCallbacks" || mn == "registerComponentCallbacks") &&
            args.size >= 2
        ) {
            ctx.mayThrow = false
            val cb = args[1]
            if (cb.objId >= 0) {
                ctx.updateObj(cb.objId) { it.copy(flags = it.flags and ObjFlags.FRESH_LOCAL_NEW.inv()) }
                val cbCid = ctx.heap[cb.objId]?.concreteClassId ?: -1
                if (cbCid >= 0 && source.isDefinedInDex(cbCid)) {
                    ctx.registeredLifecycleCallbackClassId = cbCid
                    ctx.registeredLifecycleCallbackObjId = cb.objId
                }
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
            when (mn) {
                "put" -> if (args.size >= 3) {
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
                "keySet" -> {
                    val obj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val entries = obj?.mapEntries?.keys?.map { SymVal.strConst(it) }.orEmpty()
                    val unk = if (entries.isEmpty()) {
                        obj?.mapUnknown ?: SymVal(nullness = Nullness.NON_NULL, taint = obj?.taint ?: 0L, sourceTags = obj?.sourceTags.orEmpty())
                    } else obj?.mapUnknown
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/Set;"),
                            listEntries = entries,
                            listUnknown = unk,
                            taint = obj?.taint ?: 0L,
                            sourceTags = obj?.sourceTags.orEmpty()
                        )
                    )
                    return emitOne(SymVal.obj(id))
                }
                "get", "getAsString", "getAsInteger", "getAsLong", "getAsBoolean", "getAsByteArray" -> {
                    val obj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val key = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                    val found = if (obj != null && key != null) obj.mapEntries[key] else null
                    val out = found ?: obj?.mapUnknown ?: SymVal(taint = obj?.taint ?: 0L, sourceTags = obj?.sourceTags.orEmpty())
                    return emitOne(out)
                }
            }
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc == "Landroid/content/res/Resources;" && (mn == "getString" || mn == "getText") && args.size >= 2) {
            val resId = args[1].intVal?.toInt()
            val resolved = resId?.let { resources.resolveStringResource(it) }
            if (resolved != null) return emitOne(SymVal.strConst(resolved))
            return emitOne(SymVal.NON_NULL_UNKNOWN)
        }
        if (dc == "Landroid/content/res/Resources;" && (mn == "getXml" || mn == "getLayout" || mn == "getAnimation")) {
            val oid = allocSiteId()
            ctx.heap = ctx.heap.put(
                oid,
                HeapObj(
                    concreteClassId = source.internClassId("Landroid/content/res/XmlResourceParser;"),
                    fields = mapOf("\$xmlRes" to SymVal.intConst(1L))
                )
            )
            return emitOne(SymVal.obj(oid))
        }
        if (dc == "Landroid/content/res/Resources;" && mn == "getConfiguration") {
            ctx.mayThrow = false
            val locId = allocSiteId()
            ctx.heap = ctx.heap.put(
                locId,
                HeapObj(
                    concreteClassId = source.internClassId("Landroid/os/LocaleList;"),
                    stringContent = "en-US",
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
            )
            val oid = allocSiteId()
            ctx.heap = ctx.heap.put(
                oid,
                HeapObj(
                    concreteClassId = source.internClassId("Landroid/content/res/Configuration;"),
                    fields = mapOf(
                        "uiMode" to SymVal.intConst(17L),
                        "densityDpi" to SymVal.intConst(420L),
                        "screenLayout" to SymVal.intConst(0L),
                        "orientation" to SymVal.intConst(1L),
                        "locale" to SymVal.NULL,
                        "\$locales" to SymVal.obj(locId)
                    ),
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
            )
            return emitOne(SymVal.obj(oid))
        }
        if (dc == "Landroid/content/res/Configuration;") {
            when (mn) {
                "<init>" -> {
                    ctx.mayThrow = false
                    val otherFields = args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields }
                    if (args.isNotEmpty() && args[0].objId >= 0) {
                        val initFields = otherFields ?: mapOf(
                            "uiMode" to SymVal.intConst(0L),
                            "densityDpi" to SymVal.intConst(0L),
                            "screenLayout" to SymVal.intConst(0L),
                            "orientation" to SymVal.intConst(0L),
                            "locale" to SymVal.NULL
                        )
                        ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + initFields) }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getLocales" -> {
                    ctx.mayThrow = false
                    val existing = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$locales") }
                    if (existing != null) return emitOne(existing)
                    val locId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        locId,
                        HeapObj(
                            concreteClassId = source.internClassId("Landroid/os/LocaleList;"),
                            stringContent = "",
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(SymVal.obj(locId))
                }
                "setLocales" -> {
                    ctx.mayThrow = false
                    val loc = args.getOrNull(1)
                    if (loc != null && args[0].objId >= 0) {
                        ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + ("\$locales" to loc)) }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/os/LocaleList;") {
            when (mn) {
                "forLanguageTags" -> {
                    ctx.mayThrow = false
                    val tags = DomainOps.stringOf(args.firstOrNull(), ctx.heap) ?: ""
                    val locId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        locId,
                        HeapObj(
                            concreteClassId = source.internClassId("Landroid/os/LocaleList;"),
                            stringContent = tags,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(SymVal.obj(locId))
                }
                "getEmptyLocaleList", "getAdjustedDefault", "getDefault" -> {
                    ctx.mayThrow = false
                    val tags = if (mn == "getEmptyLocaleList") "" else "en-US"
                    val locId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        locId,
                        HeapObj(
                            concreteClassId = source.internClassId("Landroid/os/LocaleList;"),
                            stringContent = tags,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(SymVal.obj(locId))
                }
                "toLanguageTags" -> {
                    ctx.mayThrow = false
                    val tags = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent } ?: ""
                    return emitOne(SymVal.strConst(tags))
                }
                "isEmpty" -> {
                    ctx.mayThrow = false
                    val tags = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                    return emitOne(if (tags != null) SymVal.intConst(if (tags.isEmpty()) 1L else 0L) else SymVal.INT_UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/view/LayoutInflater;") {
            when (mn) {
                "from" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    val hostCtx = args.firstOrNull()
                    val fields = if (hostCtx != null) mapOf("\$context" to hostCtx) else emptyMap()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId("Landroid/view/LayoutInflater;"),
                            fields = fields,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(SymVal.obj(id))
                }
                "inflate" -> {
                    ctx.mayThrow = false
                    val resId = args.getOrNull(1)?.intVal?.toInt()
                    val recvObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                    val hostVal = recvObj?.fields?.get("\$context") ?: recvObj?.fields?.get("\$getFactory")
                    recordInflatedLayoutFragments(resId, hostVal, ctx)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(concreteClassId = -1, flags = ObjFlags.FRESH_LOCAL_NEW)
                    )
                    return emitOne(SymVal.obj(id))
                }
                "getFactory", "getFactory2" -> {
                    ctx.mayThrow = false
                    val f = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$$mn") }
                    return emitOne(f ?: SymVal.NULL)
                }
                "setFactory", "setFactory2" -> {
                    ctx.mayThrow = false
                    val f = args.getOrNull(1)
                    if (f != null && args[0].objId >= 0) {
                        val key = if (mn == "setFactory2") "\$getFactory2" else "\$getFactory"
                        ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + (key to f)) }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/content/ComponentName;" && mn == "<init>") {
            ctx.mayThrow = false
            return emitOne(SymVal.UNKNOWN)
        }
        if (dc == "Landroid/view/Window;") {
            val recv = args.firstOrNull()
            when (mn) {
                "setCallback" -> {
                    ctx.mayThrow = false
                    val cb = args.getOrNull(1)
                    if (cb != null) {
                        ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + ("\$callback" to cb)) }
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "getCallback" -> {
                    ctx.mayThrow = false
                    val cb = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$callback") }
                    return emitOne(cb ?: SymVal.NULL)
                }
                "getDecorView", "peekDecorView" -> {
                    ctx.mayThrow = false
                    val existing = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$decorView") }
                    if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                        return emitOne(existing)
                    }
                    val vid = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        vid,
                        HeapObj(concreteClassId = -1, flags = ObjFlags.FRESH_LOCAL_NEW)
                    )
                    val v = SymVal.obj(vid)
                    if (recv != null && recv.objId >= 0) {
                        ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$decorView" to v)) }
                    }
                    return emitOne(v)
                }
                "getInsetsController" -> {
                    ctx.mayThrow = false
                    val cid = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        cid,
                        HeapObj(
                            concreteClassId = source.internClassId("Landroid/view/WindowInsetsController;"),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(SymVal.obj(cid))
                }
                "getAttributes" -> {
                    ctx.mayThrow = false
                    val aid = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        aid,
                        HeapObj(
                            concreteClassId = source.internClassId("Landroid/view/WindowManager\$LayoutParams;"),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(SymVal.obj(aid))
                }
                "hasFeature" -> {
                    ctx.mayThrow = false
                    return emitOne(SymVal.intConst(0L))
                }
                "setContentView" -> {
                    ctx.mayThrow = false
                    val resId = args.getOrNull(1)?.intVal?.toInt()
                    val hostVal = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$callback") }
                    recordInflatedLayoutFragments(resId, hostVal, ctx)
                    return emitOne(SymVal.UNKNOWN)
                }
                "setStatusBarColor", "setNavigationBarColor", "setDecorFitsSystemWindows",
                "setNavigationBarContrastEnforced", "setStatusBarContrastEnforced",
                "setAttributes", "addFlags", "clearFlags", "setFlags", "requestFeature" -> {
                    ctx.mayThrow = false
                    return emitOne(if (isIntReturn(retDesc)) SymVal.intConst(1L) else SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/view/WindowInsetsController;") {
            if (mn == "setSystemBarsAppearance" || mn == "show" || mn == "hide" || mn == "setSystemBarsBehavior") {
                ctx.mayThrow = false
                return emitOne(SymVal.UNKNOWN)
            }
        }
        if (dc == "Landroid/app/FragmentManager;") {
            val recv = args.firstOrNull()
            val fmObj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            when (mn) {
                "findFragmentByTag" -> {
                    ctx.mayThrow = false
                    val tag = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                    if (fmObj != null && tag != null) {
                        fmObj.mapEntries[tag]?.let { return emitOne(it) }
                        val xmlFrags = resources.layoutFragmentsByTag[tag]
                        if (!xmlFrags.isNullOrEmpty()) {
                            val hostAct = fmObj.fields["\$activity"]
                            val cands = ArrayList<SymVal>(xmlFrags.size + 1)
                            for (fcid in xmlFrags) {
                                val fid = allocSiteId()
                                val fields = if (hostAct != null) mapOf("\$activity" to hostAct, "mActivity" to hostAct) else emptyMap()
                                ctx.heap = ctx.heap.put(fid, HeapObj(concreteClassId = fcid, fields = fields))
                                cands.add(SymVal.obj(fid))
                            }
                            cands.add(SymVal.NULL)
                            return emitMany(cands)
                        }
                        if ((fmObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) return emitOne(SymVal.NULL)
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "findFragmentById" -> {
                    ctx.mayThrow = false
                    val viewIdInt = args.getOrNull(1)?.intVal?.toInt()
                    val viewId = viewIdInt?.toString()
                    if (fmObj != null && viewId != null) {
                        fmObj.mapEntries["#id:$viewId"]?.let { return emitOne(it) }
                        val xmlFrags = resources.layoutFragmentsByViewId[viewIdInt]
                        if (!xmlFrags.isNullOrEmpty()) {
                            val hostAct = fmObj.fields["\$activity"]
                            val cands = ArrayList<SymVal>(xmlFrags.size + 1)
                            for (fcid in xmlFrags) {
                                val fid = allocSiteId()
                                val fields = if (hostAct != null) mapOf("\$activity" to hostAct, "mActivity" to hostAct) else emptyMap()
                                ctx.heap = ctx.heap.put(fid, HeapObj(concreteClassId = fcid, fields = fields))
                                cands.add(SymVal.obj(fid))
                            }
                            cands.add(SymVal.NULL)
                            return emitMany(cands)
                        }
                        if ((fmObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) return emitOne(SymVal.NULL)
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                "beginTransaction" -> {
                    ctx.mayThrow = false
                    val txId = allocSiteId()
                    val fields = if (recv != null) mapOf("\$fm" to recv) else emptyMap()
                    ctx.heap = ctx.heap.put(
                        txId,
                        HeapObj(
                            concreteClassId = source.internClassId("Landroid/app/FragmentTransaction;"),
                            fields = fields,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(SymVal.obj(txId))
                }
                "executePendingTransactions" -> {
                    ctx.mayThrow = false
                    return emitOne(SymVal.intConst(1L))
                }
            }
        }
        if (dc == "Landroid/app/FragmentTransaction;") {
            val recv = args.firstOrNull()
            when (mn) {
                "add", "replace" -> {
                    ctx.mayThrow = false
                    if (recv != null && recv.objId >= 0) {
                        var frag: SymVal? = null
                        var tag: String? = null
                        var viewId: String? = null
                        for (i in 1 until args.size) {
                            val pDesc = params.getOrNull(i - 1) ?: continue
                            when (pDesc) {
                                "Landroid/app/Fragment;" -> frag = args[i]
                                "Ljava/lang/String;" -> tag = DomainOps.stringOf(args[i], ctx.heap)
                                "I" -> viewId = args[i].intVal?.toString()
                            }
                        }
                        if (frag != null) {
                            ctx.updateObj(recv.objId) { obj ->
                                var m = obj.mapEntries
                                if (tag != null) m = m + (tag to frag)
                                if (viewId != null) m = m + ("#id:$viewId" to frag)
                                obj.copy(mapEntries = m)
                            }
                        }
                    }
                    return emitOne(recv ?: SymVal.UNKNOWN)
                }
                "remove", "attach", "detach", "show", "hide", "addToBackStack", "setTransition", "setReorderingAllowed" -> {
                    ctx.mayThrow = false
                    return emitOne(recv ?: SymVal.UNKNOWN)
                }
                "commit", "commitAllowingStateLoss", "commitNow", "commitNowAllowingStateLoss" -> {
                    ctx.mayThrow = false
                    val txObj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                    val fmId = txObj?.fields?.get("\$fm")?.objId ?: -1
                    if (fmId >= 0 && txObj != null && txObj.mapEntries.isNotEmpty()) {
                        ctx.updateObj(fmId) { fm -> fm.copy(mapEntries = fm.mapEntries + txObj.mapEntries) }
                        val hostActVal = ctx.heap[fmId]?.fields?.get("\$activity")
                        if (hostActVal != null) {
                            val seenOids = HashSet<Int>(4)
                            for (frag in txObj.mapEntries.values) {
                                if (frag.objId >= 0 && seenOids.add(frag.objId)) {
                                    val fcid = ctx.heap[frag.objId]?.concreteClassId ?: -1
                                    if (fcid >= 0 && source.isDefinedInDex(fcid)) {
                                        ctx.attachedFragments.add(
                                            ModelOutcome.AttachedFragment(fcid, hostActVal, existingObjId = frag.objId)
                                        )
                                    }
                                }
                            }
                        }
                    }
                    return emitOne(SymVal.intConst(0L))
                }
            }
        }
        if (dc == "Landroid/window/OnBackInvokedDispatcher;") {
            if (mn == "registerOnBackInvokedCallback" || mn == "unregisterOnBackInvokedCallback") {
                ctx.mayThrow = false
                return emitOne(SymVal.UNKNOWN)
            }
        }
        if (dc == "Landroid/util/Xml;" && mn == "asAttributeSet" && args.isNotEmpty()) {
            return emitOne(args[0])
        }
        if (dc == "Lorg/xmlpull/v1/XmlPullParser;" || dc == "Landroid/content/res/XmlResourceParser;" || dc == "Landroid/util/AttributeSet;") {
            val recvObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            if (recvObj?.fields?.containsKey("\$xmlRes") == true) {
                when (mn) {
                    "next", "getEventType" -> return emitOne(SymVal.intConst(1L)) // XmlPullParser.END_DOCUMENT
                    "getDepth", "getAttributeCount" -> return emitOne(SymVal.intConst(0L))
                }
            }
        }
        if ((dc == "Landroid/content/res/Resources;" || dc == "Landroid/content/res/Resources\$Theme;") && mn == "obtainStyledAttributes") {
            ctx.mayThrow = false
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(concreteClassId = source.internClassId("Landroid/content/res/TypedArray;"), flags = ObjFlags.FRESH_LOCAL_NEW)
            )
            return emitOne(SymVal.obj(id))
        }
        if (dc == "Landroid/content/res/TypedArray;") {
            when (mn) {
                "hasValue", "getBoolean" -> {
                    ctx.mayThrow = false
                    return emitOne(SymVal.INT_UNKNOWN)
                }
                "getIndexCount", "getValue" -> {
                    ctx.mayThrow = false
                    return emitOne(SymVal.intConst(0L))
                }
                "getResourceId", "getInt", "getInteger", "getColor",
                "getDimensionPixelSize", "getDimensionPixelOffset", "getLayoutDimension" -> {
                    ctx.mayThrow = false
                    return emitOne(args.getOrNull(2) ?: SymVal.intConst(0L))
                }
                "getString", "getText", "getDrawable" -> {
                    ctx.mayThrow = false
                    return emitOne(SymVal.NULL)
                }
                "recycle" -> {
                    ctx.mayThrow = false
                    return emitOne(SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/content/pm/PackageManager;" && mn == "getActivityInfo") {
            ctx.mayThrow = false
            val metaId = allocSiteId()
            ctx.heap = ctx.heap.put(
                metaId,
                HeapObj(concreteClassId = source.internClassId("Landroid/os/Bundle;"), flags = ObjFlags.FRESH_LOCAL_NEW)
            )
            val infoId = allocSiteId()
            ctx.heap = ctx.heap.put(
                infoId,
                HeapObj(
                    concreteClassId = source.internClassId("Landroid/content/pm/ActivityInfo;"),
                    fields = mapOf(
                        "parentActivityName" to SymVal.NULL,
                        "metaData" to SymVal.obj(metaId),
                        "configChanges" to SymVal.intConst(0L)
                    ),
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
            )
            return emitOne(SymVal.obj(infoId))
        }
        if (dc == "Landroid/os/Binder;" && (mn == "getCallingPid" || mn == "getCallingUid")) {
            return emitOne(SymVal(nullness = Nullness.NON_NULL, sourceTags = setOf("Binder.$mn()")))
        }
        if (dc == "Landroid/app/PendingIntent;" &&
            (mn == "getActivity" || mn == "getService" || mn == "getForegroundService" || mn == "getBroadcast") &&
            args.size >= 4
        ) {
            val oid = allocSiteId()
            ctx.heap = ctx.heap.put(
                oid,
                HeapObj(
                    concreteClassId = source.classIdOf("Landroid/app/PendingIntent;"),
                    fields = mapOf("\$intent" to args[2], "\$flags" to args[3])
                )
            )
            return emitOne(SymVal.obj(oid))
        }
        if (dc == "Landroid/content/ContentProvider;" && mn == "getContext") {
            ctx.mayThrow = false
            val existing = ctx.statics[SYNTH_APPLICATION_FID]
            if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                return emitOne(existing)
            }
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/content/Context;")))
            return emitOne(SymVal.obj(id))
        }
        if (dc == "Landroid/content/ContentResolver;") {
            val dispatch = tryDispatchInAppProvider(
                callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                dc, mn, params, retDesc, args, ctx, emitSinks, allocSiteId
            )
            if (dispatch != null) return dispatch
            val res = modelContentResolver(mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(res)
        }
        if (dc == "Landroid/database/MatrixCursor\$RowBuilder;" && mn == "add") {
            ctx.mayThrow = false
            val recv = args.firstOrNull()
            val added = args.lastOrNull()
            val cursorObjId = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$cursor")?.objId } ?: -1
            if (cursorObjId >= 0 && added != null) {
                val t = DomainOps.combinedTaint(added, ctx.heap)
                val tags = DomainOps.combinedSourceTags(added, ctx.heap)
                ctx.updateObj(cursorObjId) { it.copy(taint = it.taint or t, sourceTags = it.sourceTags + tags) }
            }
            return emitOne(recv ?: SymVal.UNKNOWN)
        }
        if (dc == "Landroid/database/Cursor;" || dc == "Landroid/database/MatrixCursor;") {
            if (dc == "Landroid/database/MatrixCursor;" && mn == "addRow" && args.size >= 2) {
                ctx.mayThrow = false
                val recv = args[0]
                val rowArg = args[1]
                val t = DomainOps.combinedTaint(rowArg, ctx.heap)
                val tags = DomainOps.combinedSourceTags(rowArg, ctx.heap)
                ctx.updateObj(recv.objId) { it.copy(taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                return emitOne(SymVal.UNKNOWN)
            }
            if (dc == "Landroid/database/MatrixCursor;" && mn == "newRow") {
                ctx.mayThrow = false
                val recv = args.firstOrNull()
                val rbId = allocSiteId()
                val fields = if (recv != null) mapOf("\$cursor" to recv) else emptyMap()
                ctx.heap = ctx.heap.put(
                    rbId,
                    HeapObj(
                        concreteClassId = source.internClassId("Landroid/database/MatrixCursor\$RowBuilder;"),
                        fields = fields,
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                return emitOne(SymVal.obj(rbId))
            }
            if (mn == "getString" || mn == "getInt" || mn == "getLong" || mn == "getBlob" ||
                mn == "getDouble" || mn == "getFloat" || mn == "getShort"
            ) {
                ctx.mayThrow = false
                val recv = args.firstOrNull()
                val t = DomainOps.combinedTaint(recv, ctx.heap)
                val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                val isPrim = mn != "getString" && mn != "getBlob"
                return emitOne(SymVal(nullness = if (isPrim) Nullness.NON_NULL else Nullness.MAYBE_NULL, taint = t, sourceTags = tags))
            }
            if (mn == "moveToFirst" || mn == "moveToNext" || mn == "moveToPosition" || mn == "moveToLast" ||
                mn == "moveToPrevious" || mn == "getCount" || mn == "getColumnIndex" || mn == "getColumnIndexOrThrow" ||
                mn == "isAfterLast" || mn == "isBeforeFirst" || mn == "close"
            ) {
                ctx.mayThrow = false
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
            val res = modelWebView(callerMethodId, callerClassId, dc, mn, args, ctx, emitSinks, allocSiteId)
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
        if ((dc == "Ljava/net/Socket;" || dc == "Ljavax/net/ssl/SSLSocket;") && mn == "getOutputStream") {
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
                    ctx.updateObj(recv?.objId ?: -1) {
                        it.copy(
                            fields = it.fields + ("\$name" to args[1]) + ("\$value" to args[2]),
                            taint = it.taint or t,
                            sourceTags = it.sourceTags + tags
                        )
                    }
                    return emitOne(SymVal.UNKNOWN)
                }
                (dc == "Lorg/apache/http/NameValuePair;" || dc == "Lorg/apache/http/message/BasicNameValuePair;") &&
                    (mn == "getName" || mn == "getValue") -> {
                    val key = if (mn == "getName") "\$name" else "\$value"
                    val obj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val stored = obj?.fields?.get(key)
                    if (stored != null) return emitOne(stored)
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    return emitOne(if (t != 0L) SymVal(taint = t, sourceTags = tags) else SymVal.UNKNOWN)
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
                dc == "Ljava/net/URLConnection;" || dc == "Ljava/net/HttpURLConnection;" ||
                    dc == "Ljavax/net/ssl/HttpsURLConnection;" ||
                    dc == "Ljava/net/Socket;" || dc == "Ljavax/net/ssl/SSLSocket;" -> {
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
                    dc == "Ljava/io/BufferedWriter;" || dc == "Ljava/io/Writer;" || dc == "Ljava/io/OutputStream;" ||
                    dc == "Ljava/io/PrintWriter;" || dc == "Ljava/io/PrintStream;" || dc == "Ljava/io/DataOutputStream;" ||
                    dc == "Ljava/io/BufferedOutputStream;" -> {
                    if (mn == "<init>" && args.size >= 2) {
                        val target = args[1]
                        val t = DomainOps.combinedTaint(target, ctx.heap)
                        val pathStr = DomainOps.stringOf(target, ctx.heap)
                        val targetObj = if (target.objId >= 0) ctx.heap[target.objId] else null
                        val isExt = ((targetObj?.flags ?: 0) and ObjFlags.FILE_EXTERNAL) != 0 ||
                            (t and TaintBits.EXTERNAL_STORAGE_PATH) != 0L ||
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
                        SymVal.UNKNOWN
                    } else if ((mn == "write" || mn == "writeBytes" || mn == "writeUTF" || mn == "writeChars" ||
                            mn == "print" || mn == "println" || mn == "append") && args.size >= 2
                    ) {
                        val recvObj = if (args[0].objId >= 0) ctx.heap[args[0].objId] else null
                        val appFile = recvObj?.fields?.get("\$appFile")?.strVal
                        if (appFile != null) {
                            ctx.published.add(ChannelStore.appFileKey(appFile) to args[1])
                        }
                        if (mn == "append") args[0] else SymVal.UNKNOWN
                    } else SymVal.UNKNOWN
                }
                dc == "Ljava/io/FileInputStream;" || dc == "Ljava/io/InputStream;" || dc == "Ljava/io/BufferedInputStream;" ||
                    dc == "Ljava/io/ByteArrayInputStream;" || dc == "Ljava/io/DataInputStream;" || dc == "Ljava/io/FilterInputStream;" ||
                    dc == "Ljava/io/PushbackInputStream;" || dc == "Ljava/io/InputStreamReader;" || dc == "Ljava/io/BufferedReader;" ||
                    dc == "Ljava/io/LineNumberReader;" || dc == "Ljava/io/StringReader;" || dc == "Ljava/io/CharArrayReader;" ||
                    dc == "Ljava/io/ObjectInputStream;" -> {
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
                    } else if (mn == "readLine" || mn == "read" || mn == "readUTF") {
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
        for ((argIdx, a) in args.withIndex()) {
            unionTaint = unionTaint or DomainOps.combinedTaint(a, curHeap)
            unionTags.addAll(DomainOps.combinedSourceTags(a, curHeap))
            if (a.objId >= 0) {
                curCrypto = curCrypto.markCipherEscaped(a.objId).markDigestEscaped(a.objId)
                val isSocketSelfCall = argIdx == 0 && (dc == "Ljavax/net/ssl/SSLSocket;" || dc == "Ljava/net/Socket;")
                if (!isSocketSelfCall) {
                    curCrypto = curCrypto.markSslSocketEscaped(a.objId)
                }
                if (!isPureByteReader) {
                    val obj = curHeap[a.objId]
                    if (obj != null && obj.concreteClassId >= 0) {
                        val d = source.classDescriptor(obj.concreteClassId)
                        if (d == "[B" || d == "[C") {
                            curHeap = curHeap.put(
                                a.objId,
                                obj.copy(
                                    taint = (obj.taint and TaintBits.BYTE_ORIGIN_MASK.inv()) or TaintBits.BYTE_UNKNOWN,
                                    flags = obj.flags and ObjFlags.FRESH_LOCAL_NEW.inv()
                                )
                            )
                        } else if (d.startsWith("[") && (obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) {
                            curHeap = curHeap.put(
                                a.objId,
                                obj.copy(flags = obj.flags and ObjFlags.FRESH_LOCAL_NEW.inv())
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
                var t = DomainOps.combinedTaint(v, ctx.heap)
                var tags = DomainOps.combinedSourceTags(v, ctx.heap)
                if (isLocationObject(v, ctx.heap)) {
                    t = t or TaintBits.SENSITIVE_LOCATION
                    tags = tags + "Location.toString()"
                }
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
                    if (mn == "startsWith" && a0.objId >= 0) {
                        val canonFileId = ctx.heap[a0.objId]?.fields?.get("\$canonicalOf")?.intVal?.toInt()
                        if (canonFileId != null && canonFileId >= 0 &&
                            !TaintBits.hasAttackerInput(DomainOps.combinedTaint(a1, ctx.heap))
                        ) {
                            return SymVal.BOOL_UNKNOWN.copy(guardedCanonicalFileObjId = canonFileId)
                        }
                    }
                }
                SymVal.BOOL_UNKNOWN
            }
            "regionMatches" -> {
                if (a0 != null && a0.objId >= 0) {
                    val canonFileId = ctx.heap[a0.objId]?.fields?.get("\$canonicalOf")?.intVal?.toInt()
                    val isFiveArg = args.size >= 6
                    val tOff = args.getOrNull(if (isFiveArg) 2 else 1)?.intVal
                    val other = args.getOrNull(if (isFiveArg) 3 else 2)
                    val oOff = args.getOrNull(if (isFiveArg) 4 else 3)?.intVal
                    if (canonFileId != null && canonFileId >= 0 &&
                        tOff == 0L && oOff == 0L && other != null &&
                        !TaintBits.hasAttackerInput(DomainOps.combinedTaint(other, ctx.heap))
                    ) {
                        return SymVal.BOOL_UNKNOWN.copy(guardedCanonicalFileObjId = canonFileId)
                    }
                }
                SymVal.BOOL_UNKNOWN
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

    private fun modelStringBuilder(dc: String, mn: String, params: Array<String>, args: List<SymVal>, ctx: CallCtx): SymVal? {
        val recv = args.firstOrNull() ?: return null
        return when (mn) {
            "<init>" -> {
                val initArg = args.getOrNull(1)
                if (recv.isDefNonNull && (initArg == null || params.firstOrNull() != "I")) ctx.mayThrow = false
                val initStr = if (initArg != null) DomainOps.stringOf(initArg, ctx.heap) else ""
                val extBit = if (initStr != null && isExternalStoragePath(initStr)) TaintBits.EXTERNAL_STORAGE_PATH else 0L
                val t = DomainOps.combinedTaint(initArg, ctx.heap) or extBit
                val tags = DomainOps.combinedSourceTags(initArg, ctx.heap)
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) {
                    it.copy(stringContent = initStr, taint = it.taint or t, sourceTags = it.sourceTags + tags)
                }
                SymVal.UNKNOWN
            }
            "append" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val a1 = args.getOrNull(1)
                val p0 = params.firstOrNull()
                val appStr = DomainOps.stringOf(a1, ctx.heap) ?: a1?.intVal?.let { iv ->
                    when (p0) {
                        "C" -> iv.toInt().toChar().toString()
                        "Z" -> if (iv != 0L) "true" else "false"
                        else -> iv.toString()
                    }
                }
                var t = DomainOps.combinedTaint(a1, ctx.heap)
                var tags = DomainOps.combinedSourceTags(a1, ctx.heap)
                if (isLocationObject(a1, ctx.heap)) {
                    t = t or TaintBits.SENSITIVE_LOCATION
                    tags = tags + "Location.toString()"
                }
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                    val nextStr = if (obj.stringContent != null && appStr != null) obj.stringContent + appStr else null
                    val extBit = if (
                        (obj.stringContent != null && isExternalStoragePath(obj.stringContent)) ||
                        (nextStr != null && isExternalStoragePath(nextStr))
                    ) TaintBits.EXTERNAL_STORAGE_PATH else 0L
                    obj.copy(stringContent = nextStr, taint = obj.taint or t or extBit, sourceTags = obj.sourceTags + tags)
                }
                recv
            }
            "reverse" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                    obj.copy(stringContent = obj.stringContent?.reversed())
                }
                recv
            }
            "toString" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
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
            val bv0 = obj0.fields["\$val"]
            if (bv0 != null && obj0.concreteClassId >= 0) {
                if (obj0.concreteClassId != obj1.concreteClassId) return false
                val bv1 = obj1.fields["\$val"]
                val i0 = bv0.intVal
                val i1 = bv1?.intVal
                if (i0 != null && i1 != null) return i0 == i1
                return null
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
            "add", "addElement", "addFirst", "addLast", "push", "offer", "offerFirst", "offerLast" -> {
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
            "set", "setElementAt" -> {
                val idx = if (mn == "setElementAt") args.getOrNull(2)?.intVal?.toInt() else args.getOrNull(1)?.intVal?.toInt()
                val v = if (mn == "setElementAt") args.getOrNull(1) ?: SymVal.UNKNOWN else args.getOrNull(2) ?: SymVal.UNKNOWN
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
                for (elem in obj.listEntries) {
                    when (symValEqualsExact(elem, target, ctx.heap)) {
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
            "get", "elementAt", "getFirst", "firstElement", "getLast", "lastElement", "peek", "peekFirst", "peekLast",
            "poll", "pollFirst", "pollLast", "pop", "removeFirst", "removeLast" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null) return listOf(SymVal.UNKNOWN)
                val isTail = mn == "getLast" || mn == "lastElement" || mn == "peekLast" || mn == "pollLast" || mn == "removeLast"
                val isMutating = mn == "poll" || mn == "pollFirst" || mn == "pollLast" ||
                    mn == "pop" || mn == "removeFirst" || mn == "removeLast"
                val isNullOnEmpty = mn == "peek" || mn == "peekFirst" || mn == "peekLast" ||
                    mn == "poll" || mn == "pollFirst" || mn == "pollLast"
                val idx = when {
                    mn == "get" || mn == "elementAt" -> args.getOrNull(1)?.intVal?.toInt()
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
            "clear", "removeAllElements" -> {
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
            "iterator", "listIterator", "elements" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val startIdx = if (mn == "listIterator" && args.size >= 2) args[1].intVal?.toInt() ?: 0 else 0
                val id = allocSiteId()
                val iterCls = if (mn == "elements") "Ljava/util/Enumeration;" else "Ljava/util/Iterator;"
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.classIdOf(iterCls),
                        fields = mapOf("\$iterIdx" to SymVal.intConst(startIdx.toLong())),
                        listEntries = obj?.listEntries.orEmpty(),
                        listUnknown = if (obj == null) SymVal.UNKNOWN else obj.listUnknown,
                        taint = obj?.taint ?: 0L,
                        sourceTags = obj?.sourceTags.orEmpty()
                    )
                )
                listOf(SymVal.obj(id))
            }
            "toArray", "copyInto" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val size = obj?.listEntries?.size ?: 0
                val destVal = args.getOrNull(1)
                val destObj = if (destVal != null && destVal.objId >= 0) ctx.heap[destVal.objId] else null
                val fitsInPlace = destVal != null && destVal.objId >= 0 && destObj != null &&
                    (mn == "copyInto" || destObj.arrayLength == null || destObj.arrayLength >= size)
                if (fitsInPlace) {
                    var elems = destObj!!.arrayElems
                    if (obj != null) {
                        for (k in obj.listEntries.indices) elems = elems.put(k, obj.listEntries[k])
                        if (mn == "toArray" && obj.listUnknown == null && destObj.arrayLength != null && destObj.arrayLength > size) {
                            elems = elems.put(size, SymVal.NULL)
                        }
                    }
                    val mergedTaint = destObj.taint or (obj?.taint ?: 0L)
                    val mergedTags = destObj.sourceTags + (obj?.sourceTags.orEmpty())
                    val updated = destObj.copy(
                        arrayElems = elems,
                        arrayUnknown = obj?.listUnknown ?: destObj.arrayUnknown,
                        taint = mergedTaint,
                        sourceTags = mergedTags
                    )
                    ctx.heap = ctx.heap.put(destVal!!.objId, updated)
                    listOf(SymVal.obj(destVal.objId, mergedTaint).copy(sourceTags = mergedTags))
                } else {
                    val id = allocSiteId()
                    var elems = PersistentIntMap.empty<SymVal>()
                    if (obj != null) {
                        for (k in obj.listEntries.indices) elems = elems.put(k, obj.listEntries[k])
                    }
                    val arrCid = destObj?.concreteClassId?.takeIf { it >= 0 }
                        ?: source.classIdOf("[Ljava/lang/Object;")
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = arrCid,
                            arrayElems = elems,
                            arrayUnknown = obj?.listUnknown,
                            arrayLength = if (obj != null && obj.listUnknown == null) size else null,
                            taint = obj?.taint ?: 0L,
                            sourceTags = obj?.sourceTags.orEmpty(),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    listOf(SymVal.obj(id, obj?.taint ?: 0L).copy(sourceTags = obj?.sourceTags.orEmpty()))
                }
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
            "values", "keySet", "entrySet", "elements", "keys" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val entries = ArrayList<SymVal>()
                if (obj != null) {
                    when (mn) {
                        "values", "elements" -> entries.addAll(obj.mapEntries.values)
                        "keySet", "keys" -> for (k in obj.mapEntries.keys) entries.add(mapKeyToSymVal(k))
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
                val isEnum = mn == "elements" || mn == "keys"
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.classIdOf(if (isEnum) "Ljava/util/Enumeration;" else "Ljava/util/Set;"),
                        fields = if (isEnum) mapOf("\$iterIdx" to SymVal.intConst(0L)) else emptyMap(),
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
        fun handled(ret: SymVal, mayThrow: Boolean = true): ModelOutcome.Handled {
            emitEvent(ObserverEvent.InvokeEvent(callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc, args, ctx.heap, ret, emitSinks))
            return ModelOutcome.Handled(listOf(ret), ctx.heap, ctx.statics, ctx.crypto, mayThrow = mayThrow)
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
                val isConcreteConstant = rawName != null && smali != null && (t and TaintBits.ATTACKER_MASK) == 0L
                if (isConcreteConstant &&
                    (cid < 0 || !source.isDefinedInDex(cid)) && !isBootClassLoaderOwner(smali!!)
                ) {
                    emitEvent(
                        ObserverEvent.InvokeEvent(
                            callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                            dc, mn, params, retDesc, args, ctx.heap, SymVal.UNKNOWN, emitSinks
                        )
                    )
                    return ModelOutcome.Throws(
                        exceptionClassId = source.internClassId("Ljava/lang/ClassNotFoundException;"),
                        heap = ctx.heap,
                        statics = ctx.statics,
                        cryptoState = ctx.crypto
                    )
                }
                val definitelyFound = isConcreteConstant &&
                    ((cid >= 0 && source.isDefinedInDex(cid)) || isBootClassLoaderOwner(smali!!))
                handled(SymVal(nullness = Nullness.NON_NULL, strVal = rawName, classId = cid, taint = t, sourceTags = tags), mayThrow = !definitelyFound)
            }
            dc == "Ljava/lang/Class;" && mn == "getClassLoader" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = when {
                    cid >= 0 && source.isDefinedInDex(cid) ->
                        SymVal(nullness = Nullness.NON_NULL, classId = source.internClassId("Ldalvik/system/PathClassLoader;"))
                    cid >= 0 && isBootClassLoaderOwner(source.classDescriptor(cid)) -> SymVal.NULL
                    else -> SymVal.NON_NULL_UNKNOWN
                }
                handled(res, mayThrow = false)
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
            dc == "Ljava/lang/Class;" && mn == "getClassLoader" -> {
                ctx.mayThrow = false
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Ljava/lang/ClassLoader;")))
                handled(SymVal.obj(id))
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
            dc == "Ljava/lang/Class;" && (mn == "getMethods" || mn == "getDeclaredMethods") -> {
                val recv = args.firstOrNull()
                val targetCid = recv?.classId?.takeIf { it >= 0 }
                    ?: DomainOps.stringOf(recv, ctx.heap)?.let { source.classIdOf(DexBytecodeSource.javaToSmali(it)) }?.takeIf { it >= 0 }
                if (targetCid != null && source.isDefinedInDex(targetCid)) {
                    val mids = ArrayList<Int>()
                    if (mn == "getDeclaredMethods") {
                        for (mid in source.classMeta(targetCid).methodIds) {
                            val mm = source.methodMeta(mid)
                            if (!mm.isConstructor && !mm.isClinit) mids.add(mid)
                        }
                    } else {
                        val seenSigs = HashSet<String>()
                        var cur: Int = targetCid
                        val visitedCids = HashSet<Int>()
                        while (cur >= 0 && source.isDefinedInDex(cur) && visitedCids.add(cur)) {
                            val cm = source.classMeta(cur)
                            for (mid in cm.methodIds) {
                                val mm = source.methodMeta(mid)
                                if (mm.isPublic && !mm.isConstructor && !mm.isClinit && seenSigs.add(mm.signature)) {
                                    mids.add(mid)
                                }
                            }
                            cur = cm.superClassId
                        }
                    }
                    val methodClassId = source.classIdOf("Ljava/lang/reflect/Method;")
                    var elems = PersistentIntMap.empty<SymVal>()
                    for (k in mids.indices) {
                        val mid = mids[k]
                        val mm = source.methodMeta(mid)
                        val mObjId = allocSiteId()
                        val mFields = HashMap<String, SymVal>(4)
                        if (recv != null) mFields["\$cls"] = recv
                        mFields["\$name"] = SymVal.strConst(mm.name)
                        mFields["\$paramCount"] = SymVal.intConst(mm.paramDescriptors.size.toLong())
                        mFields["\$methodId"] = SymVal.intConst(mid.toLong())
                        ctx.heap = ctx.heap.put(mObjId, HeapObj(methodClassId, fields = mFields))
                        elems = elems.put(k, SymVal.obj(mObjId))
                    }
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        arrId,
                        HeapObj(
                            concreteClassId = source.classIdOf("[Ljava/lang/reflect/Method;"),
                            arrayElems = elems,
                            arrayLength = mids.size,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    handled(SymVal.obj(arrId))
                } else {
                    handled(SymVal.UNKNOWN)
                }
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
                val exactMid = methodObj?.fields?.get("\$methodId")?.intVal?.toInt()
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
                if (exactMid != null && exactMid >= 0 && source.methodMeta(exactMid).hasImplementation) {
                    val mm = source.methodMeta(exactMid)
                    val resolvedMid = if (!mm.isStatic && targetClsId >= 0 && source.isDefinedInDex(targetClsId)) {
                        source.resolveConcreteMethod(targetClsId, source.methodSigId(exactMid)).takeIf { it >= 0 } ?: exactMid
                    } else exactMid
                    val rm = source.methodMeta(resolvedMid)
                    val callArgs = ArrayList<SymVal>()
                    if (!rm.isStatic) callArgs.add(recvVal)
                    for (k in 0 until rm.paramDescriptors.size) {
                        callArgs.add(unpackedArgs.getOrNull(k) ?: varArgsObj?.arrayElems?.get(k) ?: varArgsObj?.arrayUnknown ?: SymVal.UNKNOWN)
                    }
                    emitEvent(ObserverEvent.InvokeEvent(callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc, args, ctx.heap, SymVal.UNKNOWN, emitSinks, ctx.crypto))
                    return ModelOutcome.DispatchDex(intArrayOf(resolvedMid), callArgs, ctx.heap, ctx.statics, ctx.crypto)
                }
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
                val recvDesc = when {
                    recv != null && recv.classId >= 0 -> source.classDescriptor(recv.classId)
                    recv?.strVal != null -> DexBytecodeSource.javaToSmali(recv.strVal)
                    else -> null
                }
                val definitelyExists = recvDesc == "Landroid/os/Build\$VERSION;" && fName == "SDK_INT"
                handled(SymVal.obj(id), mayThrow = !definitelyExists)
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
                            val sdkVal = SymVal.intConst(maxOf(34, resources.manifest.targetSdkVersion).toLong())
                            val boxId = allocSiteId()
                            ctx.heap = ctx.heap.put(
                                boxId,
                                HeapObj(
                                    concreteClassId = source.internClassId("Ljava/lang/Integer;"),
                                    fields = mapOf("\$val" to sdkVal)
                                )
                            )
                            return handled(SymVal.obj(boxId), mayThrow = false)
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
                val catArg = args.getOrNull(1)
                updateIntentField(recv, "\$cat", catArg, ctx)
                if (catArg != null && recv.objId >= 0) {
                    val catStr = DomainOps.stringOf(catArg, ctx.heap)
                    val entryVal = if (catStr != null) SymVal.strConst(catStr) else catArg
                    ctx.updateObj(recv.objId) { obj ->
                        if (entryVal in obj.listEntries) obj else obj.copy(listEntries = obj.listEntries + entryVal)
                    }
                }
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
                val compCid = resolveComponentClassId(rootClassId, callerClassId)
                val compName = resources.componentNameByClassId[compCid] ?: DexBytecodeSource.smaliToJava(source.classDescriptor(compCid))
                if (key != null) {
                    ctx.readKeys.add(ChannelStore.intentExtraKey(compName, key))
                    ctx.readKeys.add(ChannelStore.activityResultKey(compCid, key))
                    for (act in resources.receiverActionsByClassId[compCid].orEmpty()) {
                        ctx.readKeys.add(ChannelStore.actionExtraKey(act, key))
                    }
                }
                ctx.readKeys.add(ChannelStore.intentExtraKey(compName, "*"))
                ctx.readKeys.add(ChannelStore.activityResultKey(compCid, "*"))
                ctx.readBaseTaint = baseTaint
                ctx.readBaseTag = tag
                ctx.readExtraKey = key
                ctx.readOwnerClassId = callerClassId
                ctx.readAsIncomingParcelable = (mn == "getParcelableExtra" && (isIncoming || TaintBits.hasAttackerInput(baseTaint)))

                if (mn == "getParcelableExtra" && (isIncoming || TaintBits.hasAttackerInput(baseTaint))) {
                    val id = allocSiteId()
                    val argCid = args.getOrNull(2)?.classId?.takeIf { it >= 0 }
                    val cid = argCid ?: if (retDesc == "Landroid/content/Intent;") source.classIdOf(retDesc) else -1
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
                    val stateOwnerCid = resolveComponentClassId(rootClassId, callerClassId)
                    ctx.published.add(ChannelStore.savedStateKey(stateOwnerCid, key) to v)
                }
                SymVal.UNKNOWN
            }
            mn == "remove" && args.size >= 2 -> {
                val key = DomainOps.stringOf(args[1], ctx.heap)
                if (key != null) {
                    ctx.updateObj(recv.objId) { obj -> obj.copy(mapEntries = obj.mapEntries - key) }
                }
                SymVal.UNKNOWN
            }
            mn.startsWith("get") && args.size >= 2 -> {
                val key = DomainOps.stringOf(args[1], ctx.heap)
                val recvObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val isInc = ((recvObj?.flags ?: 0) and ObjFlags.INTENT_INCOMING) != 0
                val isSavedState = ((recvObj?.flags ?: 0) and ObjFlags.SAVED_STATE_BUNDLE) != 0
                val localVal = if (recvObj != null) {
                    if (key != null) recvObj.mapEntries[key] ?: recvObj.mapUnknown else recvObj.mapUnknown
                } else null
                if (localVal != null && !isInc) return localVal
                if (localVal == null && recvObj != null && !isInc &&
                    (recvObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 &&
                    recvObj.mapUnknown == null &&
                    (key != null || recvObj.mapEntries.isEmpty())
                ) {
                    return defaultAbsentBundleValue(args, retDesc)
                }

                val baseTaint = if (isInc) TaintBits.INTENT_EXTRA else 0L
                val tag = "Bundle.$mn(${key ?: "*"})"
                val compCid = resolveComponentClassId(rootClassId, callerClassId)
                if (key != null) {
                    if (isInc) {
                        val compName = resources.componentNameByClassId[compCid] ?: DexBytecodeSource.smaliToJava(source.classDescriptor(compCid))
                        ctx.readKeys.add(ChannelStore.intentExtraKey(compName, key))
                        ctx.readKeys.add(ChannelStore.activityResultKey(compCid, key))
                        for (act in resources.receiverActionsByClassId[compCid].orEmpty()) {
                            ctx.readKeys.add(ChannelStore.actionExtraKey(act, key))
                        }
                    }
                    if (isSavedState || callerName == "onCreate" || callerName == "onRestoreInstanceState") {
                        ctx.readKeys.add(ChannelStore.savedStateKey(compCid, key))
                    }
                }
                if (isInc) {
                    ctx.readKeys.add(ChannelStore.activityResultKey(compCid, "*"))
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
                if (localVal == null && isSavedState && !isInc && recvObj != null && recvObj.mapUnknown == null) {
                    return defaultAbsentBundleValue(args, retDesc)
                }
                localVal ?: if (isInc) SymVal.tainted(baseTaint, tag, extraKey = key, ownerClassId = callerClassId) else SymVal.UNKNOWN
            }
            mn == "containsKey" && args.size >= 2 -> {
                val key = DomainOps.stringOf(args[1], ctx.heap)
                val recvObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val isInc = ((recvObj?.flags ?: 0) and ObjFlags.INTENT_INCOMING) != 0
                val isSavedState = ((recvObj?.flags ?: 0) and ObjFlags.SAVED_STATE_BUNDLE) != 0
                val compCid = resolveComponentClassId(rootClassId, callerClassId)
                when {
                    recvObj != null && key != null && key in recvObj.mapEntries -> SymVal.intConst(1L)
                    recvObj != null && !isInc && recvObj.mapUnknown == null &&
                        ((recvObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 ||
                            ((isSavedState || callerName == "onCreate") && key != null &&
                                channels.readFacts(ChannelStore.savedStateKey(compCid, key)).isEmpty())) ->
                        SymVal.intConst(0L)
                    else -> SymVal.INT_UNKNOWN
                }
            }
            else -> null
        }
    }

    private fun defaultAbsentBundleValue(args: List<SymVal>, retDesc: String): SymVal = when {
        args.size >= 3 -> args[2]
        retDesc == "I" || retDesc == "J" || retDesc == "Z" || retDesc == "S" || retDesc == "B" || retDesc == "C" ->
            SymVal.intConst(0L)
        retDesc == "F" || retDesc == "D" -> SymVal.NON_NULL_UNKNOWN
        else -> SymVal.NULL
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
            val fFlags = (fArg?.let { if (it.objId >= 0) ctx.heap[it.objId]?.flags ?: 0 else 0 } ?: 0) and ObjFlags.FILE_EXTERNAL
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/net/Uri;"), stringContent = s, taint = t, sourceTags = tags, flags = fFlags))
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
            if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
            val pkg = resources.manifest.packageName
            if (pkg.isNotEmpty()) SymVal.strConst(pkg) else SymVal.UNKNOWN
        }
        "getComponentName" -> {
            if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
            val pkg = resources.manifest.packageName
            val cls = DexBytecodeSource.smaliToJava(source.classDescriptor(callerClassId))
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.internClassId("Landroid/content/ComponentName;"),
                    fields = mapOf("\$pkg" to SymVal.strConst(pkg), "\$cls" to SymVal.strConst(cls)),
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
            )
            SymVal.obj(id)
        }
        "getApplication", "getApplicationContext" -> {
            if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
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
            if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/content/res/Resources;")))
            SymVal.obj(id)
        }
        "getPackageManager" -> {
            if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/content/pm/PackageManager;")))
            SymVal.obj(id)
        }
        "getLayoutInflater" -> {
            val recv = args.firstOrNull()
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            val id = allocSiteId()
            val fields = if (recv != null) mapOf("\$context" to recv) else emptyMap()
            ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/view/LayoutInflater;"), fields = fields))
            SymVal.obj(id)
        }
        "getActivity" -> {
            val recv = args.firstOrNull()
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            val act = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$activity") }
            act ?: SymVal.NON_NULL_UNKNOWN
        }
        "setContentView" -> {
            val recv = args.firstOrNull()
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            val resId = args.getOrNull(1)?.intVal?.toInt()
            recordInflatedLayoutFragments(resId, recv, ctx)
            SymVal.UNKNOWN
        }
        "getLastNonConfigurationInstance" -> {
            val recv = args.firstOrNull()
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            val compCid = resolveComponentClassId(rootClassId, callerClassId)
            ctx.readKeys.add(ChannelStore.savedStateKey(compCid, "\$nonConfigInstance"))
            SymVal.NULL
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
        "startActivity", "startActivityForResult", "startActivityAsUser",
        "startService", "startForegroundService",
        "sendBroadcast", "sendOrderedBroadcast", "sendBroadcastAsUser", "sendOrderedBroadcastAsUser",
        "sendStickyBroadcast", "sendStickyOrderedBroadcast", "sendStickyBroadcastAsUser",
        "bindService" -> {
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
                if (mn == "startActivityForResult" && actionStr != null && targetCids.isEmpty()) {
                    for (act in resources.manifest.activities) {
                        if (act.isEnabled && act.intentFilters.any { actionStr in it.actions }) {
                            val actCid = source.classIdOf(DexBytecodeSource.javaToSmali(act.name))
                            if (actCid >= 0) {
                                targetCids.add(actCid)
                                targetNames.add(act.name)
                            }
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
                    val callerCompCid = resolveComponentClassId(rootClassId, callerClassId)
                    for (cid in targetCids) {
                        channels.recordActivityResultTarget(callerCompCid, cid)
                        for (ek in channels.activityResultTargetKeysFor(cid)) {
                            ctx.channelBridges.add(
                                ChannelStore.activityTargetResultKey(cid, ek) to ChannelStore.activityResultKey(callerCompCid, ek)
                            )
                        }
                        for ((ek, ev) in intentObj.mapEntries) {
                            val callKey = ChannelStore.activityCallExtraKey(callerCompCid, cid, ek)
                            ctx.published.add(callKey to ev)
                            channels.recordActivityResultSentExtra(callerCompCid, cid, ek)
                            if (channels.doesActivityResultBounceIncoming(cid)) {
                                ctx.channelBridges.add(callKey to ChannelStore.activityResultKey(callerCompCid, ek))
                            }
                        }
                        intentObj.mapUnknown?.let { uv ->
                            val callKey = ChannelStore.activityCallExtraKey(callerCompCid, cid, "*")
                            ctx.published.add(callKey to uv)
                            channels.recordActivityResultSentExtra(callerCompCid, cid, "*")
                            if (channels.doesActivityResultBounceIncoming(cid)) {
                                ctx.channelBridges.add(callKey to ChannelStore.activityResultKey(callerCompCid, "*"))
                            }
                        }
                    }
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
                val targetCompCid = resolveComponentClassId(rootClassId, callerClassId)
                val callers = channels.activityResultCallersFor(targetCompCid)
                for ((ek, ev) in intentObj.mapEntries) {
                    val tgtKey = ChannelStore.activityTargetResultKey(targetCompCid, ek)
                    ctx.published.add(tgtKey to ev)
                    channels.recordActivityResultTargetKey(targetCompCid, ek)
                    for (callerCid in callers) {
                        ctx.channelBridges.add(tgtKey to ChannelStore.activityResultKey(callerCid, ek))
                    }
                }
                intentObj.mapUnknown?.let { uv ->
                    val tgtKey = ChannelStore.activityTargetResultKey(targetCompCid, "*")
                    ctx.published.add(tgtKey to uv)
                    channels.recordActivityResultTargetKey(targetCompCid, "*")
                    for (callerCid in callers) {
                        ctx.channelBridges.add(tgtKey to ChannelStore.activityResultKey(callerCid, "*"))
                    }
                }
                if ((intentObj.flags and ObjFlags.INTENT_INCOMING) != 0) {
                    channels.recordActivityResultBouncesIncoming(targetCompCid)
                    for ((callerCid, ek) in channels.activityResultSentExtrasFor(targetCompCid)) {
                        ctx.channelBridges.add(
                            ChannelStore.activityCallExtraKey(callerCid, targetCompCid, ek) to
                                ChannelStore.activityResultKey(callerCid, ek)
                        )
                    }
                }
            }
            SymVal.UNKNOWN
        }
        "getWindow" -> {
            val recv = args.firstOrNull()
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            val id = allocSiteId()
            val fields = if (recv != null) mapOf("\$callback" to recv) else emptyMap()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/view/Window;"), fields = fields, flags = ObjFlags.FRESH_LOCAL_NEW))
            SymVal.obj(id)
        }
        "getFragmentManager" -> {
            val recv = args.firstOrNull()
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            val existing = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$fragmentManager") }
            if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                existing
            } else {
                val hostAct = recv?.objId?.takeIf { it >= 0 }?.let { oid ->
                    val obj = ctx.heap[oid]
                    if (obj != null && obj.concreteClassId >= 0 && source.isSubclassOf(obj.concreteClassId, "Landroid/app/Activity;")) recv
                    else obj?.fields?.get("\$activity")
                }
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.internClassId("Landroid/app/FragmentManager;"),
                        fields = if (hostAct != null) mapOf("\$activity" to hostAct) else emptyMap(),
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                val v = SymVal.obj(id)
                if (recv != null && recv.objId >= 0) {
                    ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$fragmentManager" to v)) }
                }
                v
            }
        }
        "getOnBackInvokedDispatcher" -> {
            if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.internClassId("Landroid/window/OnBackInvokedDispatcher;"),
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
            )
            SymVal.obj(id)
        }
        "getTheme" -> {
            if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(concreteClassId = source.internClassId("Landroid/content/res/Resources\$Theme;"), flags = ObjFlags.FRESH_LOCAL_NEW)
            )
            SymVal.obj(id)
        }
        "obtainStyledAttributes" -> {
            if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(concreteClassId = source.internClassId("Landroid/content/res/TypedArray;"), flags = ObjFlags.FRESH_LOCAL_NEW)
            )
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

    private fun resolveComponentClassId(rootClassId: Int, callerClassId: Int): Int {
        if (rootClassId in resources.componentNameByClassId) return rootClassId
        if (callerClassId in resources.componentNameByClassId) return callerClassId
        for (cid in intArrayOf(rootClassId, callerClassId)) {
            if (cid < 0) continue
            var desc = source.classDescriptor(cid)
            while ('$' in desc) {
                desc = desc.substring(0, desc.lastIndexOf('$')) + ";"
                val outerId = source.classIdOf(desc)
                if (outerId >= 0 && outerId in resources.componentNameByClassId) return outerId
            }
        }
        return if (rootClassId >= 0) rootClassId else callerClassId
    }

    private fun recordInflatedLayoutFragments(layoutResId: Int?, hostActVal: SymVal?, ctx: CallCtx) {
        if (layoutResId == null || hostActVal == null || hostActVal.objId < 0) return
        val fragCids = resources.layoutFragmentsByResId[layoutResId] ?: return
        val hostCid = ctx.heap[hostActVal.objId]?.concreteClassId ?: -1
        if (hostCid < 0 || !source.isSubclassOf(hostCid, "Landroid/app/Activity;")) return
        for (fcid in fragCids) {
            ctx.attachedFragments.add(ModelOutcome.AttachedFragment(fcid, hostActVal))
        }
    }

    private fun findInAppProviderClassId(authority: String): Int {
        for ((cid, prov) in resources.providerByClassId) {
            if (!prov.isEnabled || !source.isDefinedInDex(cid)) continue
            val auths = prov.authority ?: continue
            if (auths.split(';').any { it.trim() == authority }) return cid
        }
        return -1
    }

    private fun resolveProviderMethod(providerCid: Int, methodName: String, callParams: Array<String>): Int {
        var exact = -1
        var fallback5Query = -1
        var cur = providerCid
        val visited = HashSet<Int>(8)
        while (cur >= 0 && visited.add(cur) && source.isDefinedInDex(cur)) {
            for (mid in source.classMeta(cur).methodIds) {
                val mm = source.methodMeta(mid)
                if (mm.isStatic || !mm.hasImplementation || mm.name != methodName) continue
                if (mm.paramDescriptors.contentEquals(callParams)) {
                    exact = mid
                    break
                }
                if (methodName == "query" && callParams.size == 6 &&
                    callParams[5] == "Landroid/os/CancellationSignal;" &&
                    mm.paramDescriptors.size == 5 &&
                    (0 until 5).all { mm.paramDescriptors[it] == callParams[it] } &&
                    fallback5Query < 0
                ) {
                    fallback5Query = mid
                }
            }
            if (exact >= 0) return exact
            cur = source.classMeta(cur).superClassId
        }
        return fallback5Query
    }

    private fun tryDispatchInAppProvider(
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
        ctx: CallCtx,
        emitSinks: Boolean,
        allocSiteId: () -> Int
    ): ModelOutcome.DispatchDex? {
        if (mn != "insert" && mn != "update" && mn != "delete" && mn != "query") return null
        val u = DomainOps.stringOf(args.getOrNull(1), ctx.heap) ?: return null
        val auth = extractAuthority(u) ?: return null
        val provCid = findInAppProviderClassId(auth)
        if (provCid < 0 || provCid == callerClassId) return null
        val targetMid = resolveProviderMethod(provCid, mn, params)
        if (targetMid < 0) return null

        if (mn == "insert" || mn == "update") {
            val cvVal = args.getOrNull(2)
            val t = DomainOps.combinedTaint(cvVal, ctx.heap)
            val tags = DomainOps.combinedSourceTags(cvVal, ctx.heap)
            if (t != 0L) {
                val fact = SymVal(taint = t, sourceTags = tags)
                ctx.published.add(ChannelStore.contentUriKey(u) to fact)
                ctx.published.add(ChannelStore.contentUriKey(auth) to fact)
            }
        }
        emitEvent(
            ObserverEvent.InvokeEvent(
                callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                dc, mn, params, retDesc, args, ctx.heap, SymVal.UNKNOWN, emitSinks
            )
        )
        val provOid = allocSiteId()
        ctx.heap = ctx.heap.put(provOid, HeapObj(concreteClassId = provCid))
        val targetParamCount = source.methodMeta(targetMid).paramDescriptors.size
        val callArgs = ArrayList<SymVal>(targetParamCount + 1)
        callArgs.add(SymVal.obj(provOid))
        for (i in 0 until targetParamCount) {
            callArgs.add(args.getOrNull(i + 1) ?: SymVal.UNKNOWN)
        }
        val initMid = source.getNoArgInitMethodId(provCid)
        return ModelOutcome.DispatchDex(
            targetMethodIds = intArrayOf(targetMid),
            callArgs = callArgs,
            heap = ctx.heap,
            statics = ctx.statics,
            cryptoState = ctx.crypto,
            publishedChannels = ctx.published,
            preInitMethodId = initMid
        )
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
                val listener = args[1]
                val lcid = if (listener.objId >= 0) ctx.heap[listener.objId]?.concreteClassId ?: -1 else -1
                if (lcid >= 0) {
                    channels.registerPrefChangeListener(fileName, lcid)
                    if (source.isDefinedInDex(lcid)) {
                        ctx.registeredCallbacks.add(ModelOutcome.RegisteredCallback(lcid, listener.objId, "onSharedPreferenceChanged"))
                    }
                }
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
                val defVal = args.getOrNull(2)
                val defTaint = if (defVal != null) DomainOps.combinedTaint(defVal, ctx.heap) else 0L
                val hasLiveTaint = (defTaint and (TaintBits.ATTACKER_MASK or TaintBits.SENSITIVE_DATA_MASK)) != 0L
                when {
                    defVal == null -> SymVal.UNKNOWN
                    hasLiveTaint -> defVal
                    mn == "getString" -> {
                        val defStr = DomainOps.stringOf(defVal, ctx.heap)
                        if (defVal.isDefNull || defStr.isNullOrEmpty()) SymVal.UNKNOWN else defVal
                    }
                    mn == "getBoolean" -> SymVal.INT_UNKNOWN
                    else -> defVal
                }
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
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    source.classIdOf("Ljava/io/File;"),
                    fields = mapOf("\$root" to SymVal.strConst("external-path")),
                    stringContent = "/storage/emulated/0",
                    taint = TaintBits.EXTERNAL_STORAGE_PATH,
                    flags = ObjFlags.FILE_EXTERNAL
                )
            )
            SymVal.obj(id, TaintBits.EXTERNAL_STORAGE_PATH)
        }
        dc == "Ljava/io/File;" && mn == "<init>" -> {
            val recv = args.firstOrNull() ?: return SymVal.UNKNOWN
            val a1 = args.getOrNull(1)
            val a2 = args.getOrNull(2)
            val a1Obj = a1?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            val rootHint = a1Obj?.fields?.get("\$root")
            val parentExt = ((a1Obj?.flags ?: 0) and ObjFlags.FILE_EXTERNAL) != 0
            val a1Str = DomainOps.stringOf(a1, ctx.heap)
            val nameStr = DomainOps.stringOf(a2 ?: a1, ctx.heap)
            val t = DomainOps.combinedTaint(a1, ctx.heap) or DomainOps.combinedTaint(a2, ctx.heap)
            val tags = DomainOps.combinedSourceTags(a1, ctx.heap) + DomainOps.combinedSourceTags(a2, ctx.heap)
            val isExt = parentExt ||
                (t and TaintBits.EXTERNAL_STORAGE_PATH) != 0L ||
                (a1Str != null && isExternalStoragePath(a1Str)) ||
                (nameStr != null && isExternalStoragePath(nameStr))
            ctx.updateOrCreateObj(recv.objId, source.classIdOf("Ljava/io/File;")) { obj ->
                val f = if (rootHint != null) obj.fields + ("\$root" to rootHint) else obj.fields
                obj.copy(
                    fields = f,
                    stringContent = nameStr ?: obj.stringContent,
                    taint = obj.taint or t or (if (isExt) TaintBits.EXTERNAL_STORAGE_PATH else 0L),
                    sourceTags = obj.sourceTags + tags,
                    flags = obj.flags or (if (isExt) ObjFlags.FILE_EXTERNAL else 0)
                )
            }
            SymVal.UNKNOWN
        }
        dc == "Ljava/io/File;" && (mn == "getCanonicalPath" || mn == "getCanonicalFile") -> {
            val recv = args.firstOrNull()
            val t = DomainOps.combinedTaint(recv, ctx.heap) or TaintBits.CANONICAL_PATH_CHECKED
            val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
            val str = DomainOps.stringOf(recv, ctx.heap)
            if (recv != null && recv.objId >= 0) {
                val oid = allocSiteId()
                val clsId = source.classIdOf(if (mn == "getCanonicalFile") "Ljava/io/File;" else "Ljava/lang/String;")
                val fields = mapOf("\$canonicalOf" to SymVal.intConst(recv.objId.toLong()))
                ctx.heap = ctx.heap.put(
                    oid,
                    HeapObj(
                        concreteClassId = clsId,
                        fields = fields,
                        taint = t,
                        sourceTags = tags,
                        stringContent = str
                    )
                )
                SymVal.obj(oid, t).copy(strVal = str, sourceTags = tags)
            } else {
                SymVal(nullness = Nullness.NON_NULL, strVal = str, taint = t, sourceTags = tags)
            }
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
                if (listener != null && !listener.isDefNull && listener.objId >= 0) {
                    val lcid = ctx.heap[listener.objId]?.concreteClassId ?: -1
                    if (lcid >= 0 && source.isDefinedInDex(lcid)) {
                        ctx.registeredCallbacks.add(ModelOutcome.RegisteredCallback(lcid, listener.objId, "onClick"))
                    }
                }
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
            "setOnLongClickListener", "setOnItemClickListener", "setOnCheckedChangeListener" -> {
                val listener = args.getOrNull(1)
                if (listener != null && !listener.isDefNull && listener.objId >= 0) {
                    val lcid = ctx.heap[listener.objId]?.concreteClassId ?: -1
                    if (lcid >= 0 && source.isDefinedInDex(lcid)) {
                        val cbName = when (mn) {
                            "setOnLongClickListener" -> "onLongClick"
                            "setOnItemClickListener" -> "onItemClick"
                            else -> "onCheckedChanged"
                        }
                        ctx.registeredCallbacks.add(ModelOutcome.RegisteredCallback(lcid, listener.objId, cbName))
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
                ctx.mayThrow = false
                val v = args.lastOrNull() ?: SymVal.UNKNOWN
                val prop = if (mn == "setHint") "hint" else "tag"
                ctx.published.add(ChannelStore.viewPropKey("$callerClassId#$prop") to v)
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$$prop" to v), taint = it.taint or DomainOps.combinedTaint(v, ctx.heap)) }
                SymVal.UNKNOWN
            }
            "getHint", "getTag" -> {
                ctx.mayThrow = false
                val prop = if (mn == "getHint") "hint" else "tag"
                ctx.readKeys.add(ChannelStore.viewPropKey("$callerClassId#$prop"))
                val local = if (recv.objId >= 0) ctx.heap[recv.objId]?.fields?.get("\$$prop") else null
                local ?: SymVal.UNKNOWN
            }
            "getResources" -> {
                ctx.mayThrow = false
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.internClassId("Landroid/content/res/Resources;")))
                SymVal.obj(id)
            }
            "getContext" -> {
                ctx.mayThrow = false
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.internClassId("Landroid/content/Context;")))
                SymVal.obj(id)
            }
            "getSystemUiVisibility" -> {
                ctx.mayThrow = false
                SymVal.intConst(0L)
            }
            "getWindowInsetsController" -> {
                ctx.mayThrow = false
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.internClassId("Landroid/view/WindowInsetsController;")))
                SymVal.obj(id)
            }
            "findViewById", "requireViewById" -> {
                ctx.mayThrow = false
                val viewId = args.getOrNull(1)?.intVal?.toInt()
                val isPwd = viewId != null && viewId in resources.passwordViewIds
                val id = allocSiteId()
                val flags = ObjFlags.EDIT_TEXT_VIEW or (if (isPwd) ObjFlags.PASSWORD_VIEW else 0)
                val fields = if (viewId != null) mapOf("\$viewId" to SymVal.intConst(viewId.toLong())) else emptyMap()
                ctx.heap = ctx.heap.put(id, HeapObj(-1, fields = fields, flags = flags))
                SymVal.obj(id)
            }
            "getChildCount" -> {
                ctx.mayThrow = false
                SymVal.intConst(0L)
            }
            "getParent" -> {
                ctx.mayThrow = false
                SymVal.NULL
            }
            "setSystemUiVisibility", "setOnApplyWindowInsetsListener", "requestApplyInsets",
            "addView", "removeAllViews", "removeView", "setId", "setVisibility" -> {
                ctx.mayThrow = false
                SymVal.UNKNOWN
            }
            else -> null
        }
    }

    private fun modelWebView(
        callerMethodId: Int,
        callerClassId: Int,
        dc: String,
        mn: String,
        args: List<SymVal>,
        ctx: CallCtx,
        emitSinks: Boolean,
        allocSiteId: () -> Int
    ): SymVal? = when {
        dc == "Landroid/webkit/WebView;" && mn == "getSettings" -> {
            val ownerWv = args.firstOrNull()
            val existing = if (ownerWv != null && ownerWv.objId >= 0) ctx.heap[ownerWv.objId]?.fields?.get("\$settings") else null
            if (existing != null && existing.objId >= 0 && ctx.heap[existing.objId] != null) {
                existing
            } else {
                val id = allocSiteId()
                val ownerFlags = if (ownerWv != null && ownerWv.objId >= 0) ctx.heap[ownerWv.objId]?.flags ?: 0 else 0
                val inheritedFlags = ownerFlags and (ObjFlags.WEBVIEW_JS_ENABLED or ObjFlags.WEBVIEW_FILE_ACCESS or ObjFlags.WEBVIEW_UNIVERSAL_FILE or ObjFlags.WEBVIEW_FILE_ACCESS_DISABLED)
                val fields = if (ownerWv != null) mapOf("\$webView" to ownerWv) else emptyMap()
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/webkit/WebSettings;"), fields = fields, flags = inheritedFlags))
                val settingsVal = SymVal.obj(id)
                if (ownerWv != null && ownerWv.objId >= 0) {
                    ctx.updateObj(ownerWv.objId) { it.copy(fields = it.fields + ("\$settings" to settingsVal)) }
                }
                settingsVal
            }
        }
        dc == "Landroid/webkit/WebSettings;" && (mn == "setJavaScriptEnabled" || mn == "setAllowFileAccess" || mn == "setAllowUniversalAccessFromFileURLs" || mn == "setAllowFileAccessFromFileURLs") -> {
            val argInt = args.getOrNull(1)?.intVal
            val recv = args.firstOrNull()
            val recvId = recv?.objId ?: -1
            if (mn == "setAllowFileAccess") {
                if (argInt == 0L) {
                    if (recvId >= 0) {
                        ctx.updateObj(recvId) {
                            it.copy(flags = (it.flags and ObjFlags.WEBVIEW_FILE_ACCESS.inv()) or ObjFlags.WEBVIEW_FILE_ACCESS_DISABLED)
                        }
                        ctx.heap[recvId]?.fields?.get("\$webView")?.let { wv ->
                            ctx.updateObj(wv.objId) {
                                it.copy(flags = (it.flags and ObjFlags.WEBVIEW_FILE_ACCESS.inv()) or ObjFlags.WEBVIEW_FILE_ACCESS_DISABLED)
                            }
                        }
                        ctx.crypto = ctx.crypto.markWebSettingsFileAccess(recvId, disabled = true)
                    }
                } else if (argInt == 1L) {
                    if (recvId >= 0) {
                        ctx.updateObj(recvId) {
                            it.copy(flags = (it.flags and ObjFlags.WEBVIEW_FILE_ACCESS_DISABLED.inv()) or ObjFlags.WEBVIEW_FILE_ACCESS)
                        }
                        ctx.heap[recvId]?.fields?.get("\$webView")?.let { wv ->
                            ctx.updateObj(wv.objId) {
                                it.copy(flags = (it.flags and ObjFlags.WEBVIEW_FILE_ACCESS_DISABLED.inv()) or ObjFlags.WEBVIEW_FILE_ACCESS)
                            }
                        }
                        ctx.crypto = ctx.crypto.markWebSettingsFileAccess(recvId, disabled = false)
                    }
                }
            } else if (argInt == 1L) {
                val bit = if (mn == "setJavaScriptEnabled") ObjFlags.WEBVIEW_JS_ENABLED else ObjFlags.WEBVIEW_UNIVERSAL_FILE
                if (recvId >= 0) {
                    ctx.updateObj(recvId) { it.copy(flags = it.flags or bit) }
                    ctx.heap[recvId]?.fields?.get("\$webView")?.let { wv ->
                        ctx.updateObj(wv.objId) { it.copy(flags = it.flags or bit) }
                    }
                }
                if (emitSinks && (mn == "setAllowUniversalAccessFromFileURLs" || mn == "setAllowFileAccessFromFileURLs")) {
                    val fileAccessDisabled = recvId >= 0 && ((ctx.heap[recvId]?.flags ?: 0) and ObjFlags.WEBVIEW_FILE_ACCESS_DISABLED) != 0
                    val siteKey = if (recvId >= 0) recvId else allocSiteId()
                    ctx.crypto = ctx.crypto.withWebSettings(
                        siteKey,
                        PathWebSettingsSite(callerClassId, source.methodMeta(callerMethodId).name, mn, fileAccessDisabled)
                    )
                }
            }
            SymVal.UNKNOWN
        }
        dc == "Landroid/webkit/WebView;" && mn == "addJavascriptInterface" -> {
            val bridgeArg = args.getOrNull(1)
            val bridgeObjId = bridgeArg?.objId ?: -1
            val bridgeCid = if (bridgeObjId >= 0) ctx.heap[bridgeObjId]?.concreteClassId ?: -1 else -1
            if (bridgeCid >= 0) {
                ctx.registeredJsBridgeClassId = bridgeCid
                ctx.registeredJsBridgeObjId = bridgeObjId
            }
            SymVal.UNKNOWN
        }
        dc == "Landroid/webkit/WebView;" && (mn == "loadUrl" || mn == "loadData" || mn == "loadDataWithBaseURL") -> SymVal.UNKNOWN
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
                "getAlgorithm" -> {
                    val cid = args.firstOrNull()?.objId ?: -1
                    if (cid >= 0) ctx.crypto = ctx.crypto.markCipherUsed(cid)
                    val algo = if (cid >= 0) ctx.heap[cid]?.cryptoAlgo else null
                    if (algo != null) SymVal.strConst(algo) else SymVal.UNKNOWN
                }
                else -> null
            }
            "Ljavax/crypto/spec/SecretKeySpec;" -> when (mn) {
                "<init>" -> {
                    val algoArg = if (args.size >= 5) args[4] else args.getOrNull(2)
                    val algo = DomainOps.stringOf(algoArg, ctx.heap)
                    val keyTaint = DomainOps.combinedTaint(args.getOrNull(1), ctx.heap)
                    ctx.updateOrCreateObj(args.getOrNull(0)?.objId ?: -1, source.classIdOf(dc)) {
                        it.copy(cryptoAlgo = algo ?: it.cryptoAlgo, taint = it.taint or keyTaint)
                    }
                    SymVal.UNKNOWN
                }
                "getAlgorithm" -> {
                    val algo = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.cryptoAlgo }
                    if (algo != null) SymVal.strConst(algo) else SymVal.UNKNOWN
                }
                "getEncoded" -> {
                    val id = allocSiteId()
                    val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap)
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), taint = t))
                    SymVal.obj(id, t)
                }
                else -> null
            }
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
                    val algo = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.cryptoAlgo }
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/crypto/SecretKey;"), taint = t, cryptoAlgo = algo))
                    SymVal.obj(id, t)
                }
                "getAlgorithm" -> {
                    val algo = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.cryptoAlgo }
                    if (algo != null) SymVal.strConst(algo) else SymVal.UNKNOWN
                }
                else -> null
            }
            "Ljava/security/Key;", "Ljavax/crypto/SecretKey;" -> when (mn) {
                "getEncoded" -> {
                    val id = allocSiteId()
                    val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap)
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), taint = t))
                    SymVal.obj(id, t)
                }
                "getAlgorithm" -> {
                    val algo = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.cryptoAlgo }
                    if (algo != null) SymVal.strConst(algo) else SymVal.UNKNOWN
                }
                else -> null
            }
            "Ljava/security/KeyPairGenerator;", "Ljavax/crypto/KeyGenerator;" -> when (mn) {
                "getInstance" -> {
                    val algo = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), cryptoAlgo = algo))
                    SymVal.obj(id)
                }
                "generateKey" -> {
                    val algo = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.cryptoAlgo }
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/crypto/SecretKey;"), cryptoAlgo = algo))
                    SymVal.obj(id)
                }
                "getAlgorithm" -> {
                    val algo = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.cryptoAlgo }
                    if (algo != null) SymVal.strConst(algo) else SymVal.UNKNOWN
                }
                "initialize", "init", "generateKeyPair" -> SymVal.UNKNOWN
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
                "getAlgorithm" -> {
                    val did = args.firstOrNull()?.objId ?: -1
                    if (did >= 0) ctx.crypto = ctx.crypto.markDigestUsed(did)
                    val algo = if (did >= 0) ctx.heap[did]?.cryptoAlgo else null
                    if (algo != null) SymVal.strConst(algo) else SymVal.UNKNOWN
                }
                else -> null
            }
            "Ljavax/crypto/Mac;" -> when (mn) {
                "getInstance" -> {
                    val algo = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), cryptoAlgo = algo))
                    SymVal.obj(id)
                }
                "getAlgorithm" -> {
                    val algo = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.cryptoAlgo }
                    if (algo != null) SymVal.strConst(algo) else SymVal.UNKNOWN
                }
                "init" -> SymVal.UNKNOWN
                else -> null
            }
            "Ljava/security/KeyStore;" ->
                if (mn == "getInstance" || mn == "load" || mn == "init") SymVal.UNKNOWN else null
            "Ljavax/net/ssl/SSLContext;" -> when (mn) {
                "getInstance" -> {
                    val proto = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), cryptoAlgo = proto))
                    SymVal.obj(id)
                }
                "getProtocol" -> {
                    val proto = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.cryptoAlgo }
                    if (proto != null) SymVal.strConst(proto) else SymVal.UNKNOWN
                }
                "init" -> SymVal.UNKNOWN
                "getSocketFactory" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(source.classIdOf("Ljavax/net/ssl/SSLSocketFactory;"), flags = ObjFlags.SSL_SOCKET_FACTORY)
                    )
                    SymVal.obj(id)
                }
                else -> null
            }
            "Ljavax/net/ssl/SSLSocketFactory;", "Ljavax/net/SocketFactory;" -> when (mn) {
                "getDefault" -> if (dc == "Ljavax/net/ssl/SSLSocketFactory;") {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(source.classIdOf("Ljavax/net/ssl/SSLSocketFactory;"), flags = ObjFlags.SSL_SOCKET_FACTORY)
                    )
                    SymVal.obj(id)
                } else null
                "createSocket" -> {
                    val recv = args.firstOrNull()
                    val recvObj = if (recv != null && recv.objId >= 0) ctx.heap[recv.objId] else null
                    val isSslFactory = dc == "Ljavax/net/ssl/SSLSocketFactory;" ||
                        ((recvObj?.flags ?: 0) and ObjFlags.SSL_SOCKET_FACTORY) != 0
                    val isAndroidCertFactory = recvObj != null && recvObj.concreteClassId >= 0 &&
                        source.classDescriptor(recvObj.concreteClassId) == "Landroid/net/SSLCertificateSocketFactory;"
                    if (isSslFactory && !isAndroidCertFactory) {
                        val id = allocSiteId()
                        ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/net/ssl/SSLSocket;")))
                        if (emitSinks && args.size >= 3) {
                            ctx.crypto = ctx.crypto.withSslSocket(id, PathSslSocketSite(callerClassId, mName))
                        }
                        SymVal.obj(id)
                    } else null
                }
                else -> null
            }
            "Ljavax/net/ssl/SSLSocket;" -> when (mn) {
                "getSession" -> {
                    val recvId = args.firstOrNull()?.objId ?: -1
                    val id = allocSiteId()
                    val fields = if (recvId >= 0) mapOf("\$sslSocketId" to SymVal.intConst(recvId.toLong())) else emptyMap()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/net/ssl/SSLSession;"), fields = fields))
                    SymVal.obj(id)
                }
                "getSSLParameters" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/net/ssl/SSLParameters;")))
                    SymVal.obj(id)
                }
                "setSSLParameters" -> {
                    val recvId = args.firstOrNull()?.objId ?: -1
                    val paramObj = args.getOrNull(1)?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    if (recvId >= 0 && paramObj != null && (paramObj.flags and ObjFlags.SSL_ENDPOINT_ID_VERIFIED) != 0) {
                        ctx.crypto = ctx.crypto.markSslSocketVerified(recvId)
                    }
                    SymVal.UNKNOWN
                }
                else -> null
            }
            "Ljavax/net/ssl/SSLParameters;" -> when (mn) {
                "setEndpointIdentificationAlgorithm" -> {
                    val recvId = args.firstOrNull()?.objId ?: -1
                    val algoArg = args.getOrNull(1)
                    val algoStr = DomainOps.stringOf(algoArg, ctx.heap)
                    val enablesVerification = !algoStr.isNullOrBlank() || (algoArg != null && !algoArg.isDefNull && algoStr == null)
                    if (recvId >= 0) {
                        ctx.updateOrCreateObj(recvId, source.classIdOf(dc)) {
                            val nextFlags = if (enablesVerification) {
                                it.flags or ObjFlags.SSL_ENDPOINT_ID_VERIFIED
                            } else {
                                it.flags and ObjFlags.SSL_ENDPOINT_ID_VERIFIED.inv()
                            }
                            it.copy(flags = nextFlags)
                        }
                    }
                    SymVal.UNKNOWN
                }
                else -> null
            }
            "Ljavax/net/ssl/HttpsURLConnection;" -> when (mn) {
                "getDefaultHostnameVerifier" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/net/ssl/HostnameVerifier;")))
                    SymVal.obj(id)
                }
                else -> null
            }
            "Ljavax/net/ssl/HostnameVerifier;" -> when (mn) {
                "verify" -> {
                    val sessionObj = args.getOrNull(2)?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val sockId = sessionObj?.fields?.get("\$sslSocketId")?.intVal?.toInt()
                    ctx.crypto = if (sockId != null) {
                        ctx.crypto.markSslSocketVerified(sockId)
                    } else {
                        ctx.crypto.markAllSslSocketsVerified()
                    }
                    SymVal.INT_UNKNOWN
                }
                else -> null
            }
            "Ljava/security/SecureRandom;" -> when (mn) {
                "<init>" -> {
                    val seedArg = args.getOrNull(1)
                    val seedOrigin = if (seedArg != null) TaintBits.byteOriginOf(DomainOps.combinedTaint(seedArg, ctx.heap)) else 0L
                    val isPredictable = (seedOrigin and (TaintBits.BYTE_CONSTANT or TaintBits.BYTE_PREDICTABLE_SEED)) != 0L
                    val flag = if (isPredictable) ObjFlags.PRNG_PREDICTABLE else ObjFlags.PRNG_SECURE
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
                    val seedOrigin = if (seedArg != null) TaintBits.byteOriginOf(DomainOps.combinedTaint(seedArg, ctx.heap)) else 0L
                    val isPredictable = seedArg != null && (seedArg.intVal != null || (seedOrigin and (TaintBits.BYTE_CONSTANT or TaintBits.BYTE_PREDICTABLE_SEED)) != 0L)
                    if (isPredictable) {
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
                    ctx.mayThrow = false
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
            "Ljava/lang/Math;" -> if (mn == "random") SymVal(
                nullness = Nullness.NON_NULL,
                taint = TaintBits.BYTE_INSECURE_RANDOM,
                fpRange = DoubleRange(0.0, 1.0, minExclusive = false, maxExclusive = true)
            ) else null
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
        "Landroid/telephony/SmsMessage;", "Landroid/telephony/gsm/SmsMessage;" -> when (mn) {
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
            "getLatitude", "getLongitude", "getAltitude", "toString" -> TaintBits.SENSITIVE_LOCATION to "Location.$mn()"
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
        "Ljava/io/BufferedWriter;", "Ljava/io/Writer;", "Ljava/io/OutputStream;", "Ljava/io/PrintWriter;", "Ljava/io/PrintStream;",
        "Ljava/io/DataOutputStream;", "Ljava/io/BufferedOutputStream;",
        "Ljava/io/FileInputStream;", "Ljava/io/InputStream;", "Ljava/io/BufferedInputStream;",
        "Ljava/io/ByteArrayInputStream;", "Ljava/io/DataInputStream;", "Ljava/io/FilterInputStream;",
        "Ljava/io/PushbackInputStream;", "Ljava/io/InputStreamReader;", "Ljava/io/BufferedReader;",
        "Ljava/io/LineNumberReader;", "Ljava/io/StringReader;", "Ljava/io/CharArrayReader;", "Ljava/io/ObjectInputStream;",
        "Landroid/os/ParcelFileDescriptor;",
        "Ljava/lang/Runtime;", "Ljava/lang/ProcessBuilder;" -> true
        "Ljava/net/Socket;", "Ljavax/net/ssl/SSLSocket;" -> mn == "getOutputStream"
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

    private fun exactAtomicEquals(a: SymVal, b: SymVal, isRef: Boolean): Boolean? = if (!isRef) {
        if (a.intVal != null && b.intVal != null) a.intVal == b.intVal else null
    } else {
        when {
            a.isDefNull && b.isDefNull -> true
            (a.isDefNull && b.isDefNonNull) || (a.isDefNonNull && b.isDefNull) -> false
            a.objId >= 0 && b.objId >= 0 -> a.objId == b.objId
            else -> null
        }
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
        private val CONTEXT_OR_ACTIVITY_CLASSES = setOf(
            "Landroid/content/Context;", "Landroid/content/ContextWrapper;",
            "Landroid/app/Activity;", "Landroid/app/Service;", "Landroid/app/Application;",
            "Landroid/app/Fragment;", "Landroid/view/Window;", "Landroid/app/Dialog;"
        )
        private val VIEW_CLASSES = setOf(
            "Landroid/view/View;", "Landroid/view/ViewGroup;", "Landroid/widget/FrameLayout;",
            "Landroid/widget/LinearLayout;", "Landroid/widget/TextView;", "Landroid/widget/EditText;",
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
