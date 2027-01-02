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
        val attachedFragments: List<AttachedFragment> = emptyList(),
        val registeredProxies: List<RegisteredProxy> = emptyList(),
        val initClassId: Int = -1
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

    data class RegisteredProxy(
        val ifaceClassId: Int,
        val proxyObjId: Int,
        val handlerObjId: Int,
        val factoryMethodId: Int = -1
    )

    sealed interface PostReturnAction {
        data class PopulateCollectionFromArray(
            val targetObjId: Int,
            val append: Boolean,
            val isSet: Boolean,
            val insertIdx: Int = -1
        ) : PostReturnAction

        data class SortListStep(
            val listObjId: Int,
            val i: Int,
            val j: Int,
            val comparatorVal: SymVal?
        ) : PostReturnAction

        data class BinarySearchStep(
            val listObjId: Int,
            val keyVal: SymVal,
            val lo: Int,
            val hi: Int,
            val mid: Int,
            val comparatorVal: SymVal?
        ) : PostReturnAction

        data class ForEachStep(
            val listObjId: Int,
            val idx: Int,
            val consumerVal: SymVal,
            val consumerMid: Int
        ) : PostReturnAction

        data class ReplaceAllStep(
            val listObjId: Int,
            val idx: Int,
            val opVal: SymVal,
            val opMid: Int
        ) : PostReturnAction

        data class MapForEachStep(
            val mapObjId: Int,
            val keys: List<String>,
            val idx: Int,
            val biFuncVal: SymVal,
            val biFuncMid: Int,
            val isReplaceAll: Boolean
        ) : PostReturnAction

        data object ThrowNpeWithReturnedMsg : PostReturnAction

        data object RequireNonNullReturn : PostReturnAction
    }

    class DispatchDex(
        val targetMethodIds: IntArray,
        val callArgs: List<SymVal>,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val cryptoState: PathCryptoState,
        val overrideReturnVal: SymVal? = null,
        val publishedChannels: List<Pair<ChannelStore.ChannelKey, SymVal>> = emptyList(),
        val preInitMethodId: Int = -1,
        val isThreadStart: Boolean = false,
        val postReturn: PostReturnAction? = null,
        val wrapInInvocationTargetException: Boolean = false,
        val boxReturnPrimitive: Boolean = false
    ) : ModelOutcome

    class Throws(
        val exceptionClassId: Int,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val cryptoState: PathCryptoState,
        val message: String? = null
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
    private val unsafeFieldNameByOffset = HashMap<Long, String>()
    private val unsafeOffsetByKey = HashMap<String, Long>()
    private var nextUnsafeOffset = 1024L
    private val jsonModels = BootJsonModels(
        source = source,
        emitOne = ::emitOne,
        appendWireChunk = ::appendWireChunk,
        boxPrimitiveObj = ::boxPrimitiveObj,
        formatObjectToString = ::formatObjectToString
    )
    private val androidModels = BootAndroidModels(
        source = source,
        resources = resources,
        channels = channels,
        emitOne = ::emitOne,
        emitMany = ::emitMany,
        boxPrimitiveObj = ::boxPrimitiveObj,
        resolveComponentClassId = ::resolveComponentClassId,
        evalExactEquals = ::evalExactEquals,
        evalObjectHashCode = ::evalObjectHashCode,
        formatObjectToString = ::formatObjectToString,
        mapKeyOf = ::mapKeyOf,
        mapKeyToSymVal = ::mapKeyToSymVal
    )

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
        allocSiteId: () -> Int,
        stackMethodIds: () -> IntArray = { intArrayOf(callerMethodId) }
    ): ModelOutcome {
        val isStaticInvoke = invokeKind == InvokeKind.STATIC
        val mMeta = source.methodMeta(calleeMethodId)
        val ownerId = mMeta.definingClassId
        val dc = source.classDescriptor(ownerId)
        val mn = mMeta.name
        val params = mMeta.paramDescriptors
        val retDesc = mMeta.returnDescriptor

        if (!isStaticInvoke && params.isEmpty()) {
            val recvObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { heap[it] }
            if (recvObj != null && recvObj.fields.containsKey("\$isAnnotation")) {
                val annoOut = if (mn == "annotationType") {
                    SymVal.classConst(recvObj.concreteClassId)
                } else {
                    recvObj.fields["\$anno:$mn"]
                }
                if (annoOut != null) {
                    return ModelOutcome.Handled(
                        returnVals = listOf(annoOut),
                        heap = heap,
                        statics = statics,
                        cryptoState = cryptoState,
                        mayThrow = false
                    )
                }
            }
        }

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
                isStaticInvoke, args, heap, statics, cryptoState, emitSinks, allocSiteId, stackMethodIds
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
        // that are NOT overridden with an implementation (or DEX linkage error) in DEX.
        if (source.isDefinedInDex(ownerId)) {
            if (!isStaticInvoke && mn == "getClass" && params.isEmpty()) {
                val res = modelBootclasspathSpecific(
                    callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                    "Ljava/lang/Object;", mn, params, retDesc, false,
                    args, heap, statics, cryptoState, emitSinks, allocSiteId, stackMethodIds
                )
                if (res != null) return res
            }
            val sigId = source.methodSigId(calleeMethodId)
            val handledByDex: Boolean
            val bootLookupCid: Int
            when (invokeKind) {
                InvokeKind.SUPER -> {
                    val targetIsIface = (source.classMeta(ownerId).accessFlags and 0x0200) != 0
                    val startCid = if (targetIsIface) ownerId else source.classMeta(callerClassId).superClassId
                    handledByDex = startCid >= 0 && source.isDefinedInDex(startCid) &&
                        source.resolveMethodDetailed(startCid, sigId, isInterfaceStart = targetIsIface, wantStatic = false) !is DexBytecodeSource.MethodResolution.NotFound
                    bootLookupCid = if (startCid >= 0 && source.isDefinedInDex(startCid)) startCid else ownerId
                }
                InvokeKind.VIRTUAL, InvokeKind.INTERFACE -> {
                    val recvCid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { heap[it]?.concreteClassId } ?: -1
                    if (recvCid >= 0 && source.isDefinedInDex(recvCid)) {
                        val isConcrete = (source.classMeta(recvCid).accessFlags and 0x0600) == 0
                        handledByDex = if (isConcrete) {
                            (invokeKind == InvokeKind.INTERFACE && !source.isSubclassOfId(recvCid, ownerId)) ||
                                source.resolveMethodDetailed(recvCid, sigId, isInterfaceStart = false, wantStatic = false) !is DexBytecodeSource.MethodResolution.NotFound
                        } else {
                            source.resolveAllConcreteImplementations(recvCid, sigId).isNotEmpty()
                        }
                        bootLookupCid = recvCid
                    } else {
                        handledByDex = (invokeKind == InvokeKind.INTERFACE && (source.classMeta(ownerId).accessFlags and 0x0200) == 0) ||
                            source.resolveAllConcreteImplementations(ownerId, sigId).isNotEmpty()
                        bootLookupCid = ownerId
                    }
                }
                InvokeKind.DIRECT, InvokeKind.STATIC -> {
                    val isIface = (source.classMeta(ownerId).accessFlags and 0x0200) != 0
                    handledByDex = source.resolveMethodDetailed(ownerId, sigId, isInterfaceStart = isIface, wantStatic = isStaticInvoke) !is DexBytecodeSource.MethodResolution.NotFound
                    bootLookupCid = ownerId
                }
                InvokeKind.POLYMORPHIC -> {
                    handledByDex = false
                    bootLookupCid = ownerId
                }
            }
            if (handledByDex) return ModelOutcome.NotModeled
            val ancestors = orderedBootclasspathAncestors(bootLookupCid)
            for (bootOwner in ancestors) {
                val res = modelBootclasspathSpecific(
                    callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, bootOwner, mn, params, retDesc,
                    isStaticInvoke, args, heap, statics, cryptoState, emitSinks, allocSiteId, stackMethodIds
                )
                if (res != null) return res
            }
            if (!isStaticInvoke && (mn == "toString" && params.isEmpty() || mn == "equals" && params.size == 1 && params[0] == "Ljava/lang/Object;" || mn == "hashCode" && params.isEmpty())) {
                val objRes = modelBootclasspathSpecific(
                    callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, "Ljava/lang/Object;", mn, params, retDesc,
                    false, args, heap, statics, cryptoState, emitSinks, allocSiteId, stackMethodIds
                )
                if (objRes != null) return objRes
            }
            if (ancestors.isEmpty()) return ModelOutcome.NotModeled
            return modelBootclasspathFallback(
                callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, ancestors.first(), mn, params, retDesc,
                args, heap, statics, cryptoState, emitSinks
            )
        }

        return modelBootclasspathSpecific(
            callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc,
            isStaticInvoke, args, heap, statics, cryptoState, emitSinks, allocSiteId, stackMethodIds
        ) ?: modelBootclasspathFallback(
            callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc,
            args, heap, statics, cryptoState, emitSinks
        )
    }

    private val bootClassCache = HashMap<Int, Boolean>(256)

    fun isBootClassLoaderClass(classId: Int): Boolean =
        bootClassCache.getOrPut(classId) { isBootClassLoaderOwner(source.classDescriptor(classId)) }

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
            dc.startsWith("Lcom/android/org/conscrypt/") ||
            dc.startsWith("Lcom/android/org/bouncycastle/") ||
            dc.startsWith("Lcom/android/internal/") ||
            dc.startsWith("Lorg/apache/http/") ||
            dc.startsWith("Lorg/json/") ||
            dc.startsWith("Lorg/w3c/") ||
            dc.startsWith("Lorg/xml/") ||
            dc.startsWith("Lorg/xmlpull/")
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

    internal class CallCtx(
        val callerMethodId: Int,
        val callerClassId: Int,
        val rootMethodId: Int,
        val rootClassId: Int,
        val instrIdx: Int,
        val dc: String,
        val mn: String,
        val params: Array<String>,
        val retDesc: String,
        val isStaticInvoke: Boolean,
        val args: List<SymVal>,
        val emitSinks: Boolean,
        val allocSiteId: () -> Int,
        var heap: PersistentIntMap<HeapObj>,
        var statics: PersistentIntMap<SymVal>,
        var crypto: PathCryptoState,
        val stackMethodIds: () -> IntArray = { intArrayOf(callerMethodId) },
        var readBaseTaint: Long = 0L,
        var readBaseTag: String? = null,
        var readExtraKey: String? = null,
        var readOwnerClassId: Int = -1,
        var readAsIncomingParcelable: Boolean = false,
        var registeredDynamicReceiverClassId: Int = -1,
        var registeredJsBridgeClassId: Int = -1,
        var registeredJsBridgeObjId: Int = -1,
        var registeredLifecycleCallbackClassId: Int = -1,
        var registeredLifecycleCallbackObjId: Int = -1,
        var mayThrow: Boolean = true,
        var mayThrowArrayOob: Boolean = false,
        var throwsClassId: Int = -1
    ) {
        private var _published: ArrayList<Pair<ChannelStore.ChannelKey, SymVal>>? = null
        val published: MutableList<Pair<ChannelStore.ChannelKey, SymVal>>
            get() = _published ?: ArrayList<Pair<ChannelStore.ChannelKey, SymVal>>(2).also { _published = it }
        val publishedOrEmpty: List<Pair<ChannelStore.ChannelKey, SymVal>> get() = _published ?: emptyList()

        private var _readKeys: ArrayList<ChannelStore.ChannelKey>? = null
        val readKeys: MutableList<ChannelStore.ChannelKey>
            get() = _readKeys ?: ArrayList<ChannelStore.ChannelKey>(2).also { _readKeys = it }
        val readKeysOrEmpty: List<ChannelStore.ChannelKey> get() = _readKeys ?: emptyList()

        private var _wakeupPrefListeners: LinkedHashSet<Int>? = null
        val wakeupPrefListeners: MutableSet<Int>
            get() = _wakeupPrefListeners ?: LinkedHashSet<Int>(2).also { _wakeupPrefListeners = it }
        val wakeupPrefListenersOrEmpty: Set<Int> get() = _wakeupPrefListeners ?: emptySet()

        private var _registeredCallbacks: ArrayList<ModelOutcome.RegisteredCallback>? = null
        val registeredCallbacks: MutableList<ModelOutcome.RegisteredCallback>
            get() = _registeredCallbacks ?: ArrayList<ModelOutcome.RegisteredCallback>(2).also { _registeredCallbacks = it }
        val registeredCallbacksOrEmpty: List<ModelOutcome.RegisteredCallback> get() = _registeredCallbacks ?: emptyList()

        private var _channelBridges: ArrayList<Pair<ChannelStore.ChannelKey, ChannelStore.ChannelKey>>? = null
        val channelBridges: MutableList<Pair<ChannelStore.ChannelKey, ChannelStore.ChannelKey>>
            get() = _channelBridges ?: ArrayList<Pair<ChannelStore.ChannelKey, ChannelStore.ChannelKey>>(2).also { _channelBridges = it }
        val channelBridgesOrEmpty: List<Pair<ChannelStore.ChannelKey, ChannelStore.ChannelKey>> get() = _channelBridges ?: emptyList()

        private var _attachedFragments: ArrayList<ModelOutcome.AttachedFragment>? = null
        val attachedFragments: MutableList<ModelOutcome.AttachedFragment>
            get() = _attachedFragments ?: ArrayList<ModelOutcome.AttachedFragment>(2).also { _attachedFragments = it }
        val attachedFragmentsOrEmpty: List<ModelOutcome.AttachedFragment> get() = _attachedFragments ?: emptyList()

        private var _registeredProxies: ArrayList<ModelOutcome.RegisteredProxy>? = null
        val registeredProxies: MutableList<ModelOutcome.RegisteredProxy>
            get() = _registeredProxies ?: ArrayList<ModelOutcome.RegisteredProxy>(2).also { _registeredProxies = it }
        val registeredProxiesOrEmpty: List<ModelOutcome.RegisteredProxy> get() = _registeredProxies ?: emptyList()

        fun updateObj(objId: Int, fn: (HeapObj) -> HeapObj) {
            if (objId < 0) return
            val prev = heap[objId] ?: return
            val next = fn(prev)
            if (next !== prev) {
                heap = heap.put(objId, next)
            }
        }

        fun updateOrCreateObj(objId: Int, defaultClassId: Int, fn: (HeapObj) -> HeapObj) {
            if (objId < 0) return
            val prev = heap[objId]
            val base = prev ?: HeapObj(concreteClassId = defaultClassId)
            val next = fn(base)
            if (prev == null || next !== prev) {
                heap = heap.put(objId, next)
            }
        }
    }

    private fun emitOne(ctx: CallCtx, ret: SymVal): ModelOutcome {
        if (ctx.throwsClassId >= 0) {
            emitEvent(
                ObserverEvent.InvokeEvent(
                    ctx.callerMethodId, ctx.callerClassId, ctx.rootMethodId, ctx.rootClassId, ctx.instrIdx,
                    ctx.dc, ctx.mn, ctx.params, ctx.retDesc, ctx.args, ctx.heap, SymVal.UNKNOWN, ctx.emitSinks, ctx.crypto
                )
            )
            return ModelOutcome.Throws(ctx.throwsClassId, ctx.heap, ctx.statics, ctx.crypto)
        }
        emitEvent(
            ObserverEvent.InvokeEvent(
                ctx.callerMethodId, ctx.callerClassId, ctx.rootMethodId, ctx.rootClassId, ctx.instrIdx,
                ctx.dc, ctx.mn, ctx.params, ctx.retDesc, ctx.args, ctx.heap, ret, ctx.emitSinks, ctx.crypto
            )
        )
        return ModelOutcome.Handled(
            returnVals = listOf(ret),
            heap = ctx.heap,
            statics = ctx.statics,
            cryptoState = ctx.crypto,
            publishedChannels = ctx.publishedOrEmpty,
            readChannelKeys = ctx.readKeysOrEmpty,
            readBaseTaint = ctx.readBaseTaint,
            readBaseTag = ctx.readBaseTag,
            readExtraKey = ctx.readExtraKey,
            readOwnerClassId = ctx.readOwnerClassId,
            readAsIncomingParcelable = ctx.readAsIncomingParcelable,
            wakeupPrefListeners = ctx.wakeupPrefListenersOrEmpty,
            registeredDynamicReceiverClassId = ctx.registeredDynamicReceiverClassId,
            registeredJsBridgeClassId = ctx.registeredJsBridgeClassId,
            registeredJsBridgeObjId = ctx.registeredJsBridgeObjId,
            registeredLifecycleCallbackClassId = ctx.registeredLifecycleCallbackClassId,
            registeredLifecycleCallbackObjId = ctx.registeredLifecycleCallbackObjId,
            registeredCallbacks = ctx.registeredCallbacksOrEmpty,
            mayThrow = ctx.mayThrow,
            mayThrowArrayOob = ctx.mayThrowArrayOob,
            channelBridges = ctx.channelBridgesOrEmpty,
            attachedFragments = ctx.attachedFragmentsOrEmpty,
            registeredProxies = ctx.registeredProxiesOrEmpty
        )
    }

    private fun emitMany(ctx: CallCtx, rets: List<SymVal>): ModelOutcome.Handled {
        val list = if (rets.isEmpty()) listOf(SymVal.UNKNOWN) else rets
        emitEvent(
            ObserverEvent.InvokeEvent(
                ctx.callerMethodId, ctx.callerClassId, ctx.rootMethodId, ctx.rootClassId, ctx.instrIdx,
                ctx.dc, ctx.mn, ctx.params, ctx.retDesc, ctx.args, ctx.heap, list.first(), ctx.emitSinks, ctx.crypto
            )
        )
        return ModelOutcome.Handled(
            returnVals = list,
            heap = ctx.heap,
            statics = ctx.statics,
            cryptoState = ctx.crypto,
            publishedChannels = ctx.publishedOrEmpty,
            readChannelKeys = ctx.readKeysOrEmpty,
            readBaseTaint = ctx.readBaseTaint,
            readBaseTag = ctx.readBaseTag,
            readExtraKey = ctx.readExtraKey,
            readOwnerClassId = ctx.readOwnerClassId,
            readAsIncomingParcelable = ctx.readAsIncomingParcelable,
            wakeupPrefListeners = ctx.wakeupPrefListenersOrEmpty,
            registeredDynamicReceiverClassId = ctx.registeredDynamicReceiverClassId,
            registeredJsBridgeClassId = ctx.registeredJsBridgeClassId,
            registeredJsBridgeObjId = ctx.registeredJsBridgeObjId,
            registeredLifecycleCallbackClassId = ctx.registeredLifecycleCallbackClassId,
            registeredLifecycleCallbackObjId = ctx.registeredLifecycleCallbackObjId,
            registeredCallbacks = ctx.registeredCallbacksOrEmpty,
            mayThrow = ctx.mayThrow,
            mayThrowArrayOob = ctx.mayThrowArrayOob,
            channelBridges = ctx.channelBridgesOrEmpty,
            attachedFragments = ctx.attachedFragmentsOrEmpty,
            registeredProxies = ctx.registeredProxiesOrEmpty
        )
    }

    private fun emitReflectHandled(
        ctx: CallCtx,
        ret: SymVal,
        mayThrow: Boolean = true,
        initClassId: Int = -1
    ): ModelOutcome.Handled {
        emitEvent(
            ObserverEvent.InvokeEvent(
                ctx.callerMethodId, ctx.callerClassId, ctx.rootMethodId, ctx.rootClassId, ctx.instrIdx,
                ctx.dc, ctx.mn, ctx.params, ctx.retDesc, ctx.args, ctx.heap, ret, ctx.emitSinks
            )
        )
        return ModelOutcome.Handled(
            returnVals = listOf(ret),
            heap = ctx.heap,
            statics = ctx.statics,
            cryptoState = ctx.crypto,
            mayThrow = mayThrow,
            registeredProxies = ctx.registeredProxiesOrEmpty,
            initClassId = initClassId
        )
    }

    internal fun modelBootclasspathSpecific(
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
        allocSiteId: () -> Int,
        stackMethodIds: () -> IntArray = { intArrayOf(callerMethodId) }
    ): ModelOutcome? {
        val ctx = CallCtx(
            callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
            dc, mn, params, retDesc, isStaticInvoke, args, emitSinks, allocSiteId,
            heap, statics, cryptoState, stackMethodIds
        )

        // ==================== 0. O(1) Hot Bootclasspath Dispatch ====================
        if (!isStaticInvoke && mn == "clone" && params.isEmpty()) {
            val recv = args.firstOrNull()
            val srcObj = if (recv != null && recv.objId >= 0) ctx.heap[recv.objId] else null
            if (srcObj != null) {
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, srcObj.copy())
                return emitOne(ctx, SymVal.obj(id, srcObj.taint).copy(sourceTags = srcObj.sourceTags))
            }
            return emitOne(ctx, recv ?: SymVal.UNKNOWN)
        }
        when (dc) {
            "Ljava/lang/String;", "Ljava/lang/CharSequence;" -> {
                modelString(callerMethodId, callerClassId, mn, isStaticInvoke, params, args, ctx, allocSiteId)?.let { return emitOne(ctx, it) }
            }
            "Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;" -> {
                modelStringBuilder(dc, mn, params, args, ctx, allocSiteId)?.let { return emitOne(ctx, it) }
            }
            "Ljava/lang/Object;" -> {
                modelObjectCore(ctx)?.let { return it }
            }
            "Ljava/lang/Integer;", "Ljava/lang/Long;", "Ljava/lang/Boolean;", "Ljava/lang/Character;",
            "Ljava/lang/Byte;", "Ljava/lang/Short;", "Ljava/lang/Float;", "Ljava/lang/Double;",
            "Ljava/lang/Number;" -> {
                modelBoxedPrimitives(ctx)?.let { return it }
            }
            "Ljava/lang/Math;", "Ljava/lang/StrictMath;", "Ljava/lang/System;",
            "Ljava/lang/reflect/Array;", "Ljava/lang/Runtime;" -> {
                modelMathArraySystem(ctx)?.let { return it }
            }
            "Ljava/util/HashMap;", "Ljava/util/LinkedHashMap;", "Ljava/util/TreeMap;", "Ljava/util/Map;",
            "Ljava/util/concurrent/ConcurrentHashMap;", "Ljava/util/Hashtable;", "Ljava/util/IdentityHashMap;",
            "Ljava/util/WeakHashMap;", "Ljava/util/AbstractMap;", "Ljava/util/SortedMap;",
            "Ljava/util/NavigableMap;", "Ljava/util/concurrent/ConcurrentMap;", "Landroid/util/ArrayMap;" -> {
                if (isStaticInvoke) {
                    modelCollectionFactories(ctx)?.let { return it }
                }
                if (dc == "Landroid/util/ArrayMap;") {
                    androidModels.model(ctx)?.let { return it }
                }
                modelMap(mn, params, args, ctx, allocSiteId)?.let { return it }
            }
            "Ljava/util/Map\$Entry;", "Ljava/util/AbstractMap\$SimpleEntry;",
            "Ljava/util/AbstractMap\$SimpleImmutableEntry;" -> {
                modelMapEntry(ctx)?.let { return it }
            }
            "Ljava/util/ArrayList;", "Ljava/util/LinkedList;", "Ljava/util/List;",
            "Ljava/util/HashSet;", "Ljava/util/LinkedHashSet;", "Ljava/util/TreeSet;",
            "Ljava/util/Set;", "Ljava/util/Collection;", "Ljava/util/ArrayDeque;",
            "Ljava/util/Vector;", "Ljava/util/Stack;", "Ljava/util/AbstractList;",
            "Ljava/util/AbstractSet;", "Ljava/util/AbstractCollection;" -> {
                if (isStaticInvoke) {
                    modelCollectionFactories(ctx)?.let { return it }
                }
                modelList(ctx)?.let { return it }
            }
            "Ljava/util/Locale;" -> {
                modelLocale(ctx)?.let { return it }
            }
            "Ljava/util/Arrays;" -> {
                modelArrays(ctx)?.let { return it }
            }
            "Ljava/util/Collections;" -> {
                modelCollections(ctx)?.let { return it }
            }
            "Ljava/nio/ByteBuffer;", "Ljava/nio/CharBuffer;" -> {
                modelByteBuffer(dc, mn, args, ctx, allocSiteId)?.let { return emitOne(ctx, it) }
            }
            "Landroid/content/Intent;" -> {
                modelIntent(rootClassId, callerClassId, mn, params, retDesc, args, ctx, allocSiteId)?.let { return emitOne(ctx, it) }
            }
            "Landroid/os/Bundle;", "Landroid/os/BaseBundle;", "Landroid/os/PersistableBundle;",
            "Landroid/os/Parcel;", "Landroid/os/ParcelFileDescriptor;",
            "Landroid/util/SparseArray;", "Landroid/util/LongSparseArray;",
            "Landroid/util/SparseIntArray;", "Landroid/util/SparseLongArray;", "Landroid/util/SparseBooleanArray;",
            "Landroid/database/MatrixCursor;", "Landroid/database/MatrixCursor\$RowBuilder;", "Landroid/database/AbstractCursor;",
            "Landroid/util/Size;", "Landroid/util/SizeF;",
            "Landroid/text/SpannableString;", "Landroid/text/SpannableStringBuilder;",
            "Landroid/text/Spannable;", "Landroid/text/Spanned;" -> {
                androidModels.model(ctx)?.let { return it }
            }
            "Landroid/net/Uri;", "Landroid/net/Uri\$Builder;" -> {
                modelUri(callerClassId, dc, mn, args, ctx, allocSiteId)?.let { return emitOne(ctx, it) }
            }
            "Ljava/lang/Class;", "Ljava/lang/ClassLoader;", "Ljava/lang/Package;",
            "Ldalvik/system/DexClassLoader;", "Ldalvik/system/PathClassLoader;",
            "Ljava/lang/reflect/Method;", "Ljava/lang/reflect/Field;",
            "Ljava/lang/reflect/Constructor;", "Ljava/lang/reflect/Proxy;",
            "Ljava/lang/reflect/AccessibleObject;", "Ljava/lang/reflect/Modifier;",
            "Ljava/lang/reflect/Executable;",
            "Ljava/lang/reflect/Type;", "Ljava/lang/reflect/ParameterizedType;",
            "Ljava/lang/reflect/GenericArrayType;", "Ljava/lang/reflect/TypeVariable;",
            "Ljava/lang/reflect/WildcardType;" -> {
                modelReflection(ctx)?.let { return it }
            }
            "Ljava/util/regex/Pattern;", "Ljava/util/regex/Matcher;" -> {
                modelRegex(ctx)?.let { return it }
            }
            "Ljava/util/Objects;" -> {
                modelObjects(ctx)?.let { return it }
            }
            "Ljava/util/Base64;", "Ljava/util/Base64\$Encoder;", "Ljava/util/Base64\$Decoder;",
            "Landroid/util/Base64;", "Landroid/util/Base64InputStream;", "Landroid/util/Base64OutputStream;" -> {
                modelBase64(ctx)?.let { return it }
            }
            "Ljava/io/CharArrayWriter;" -> {
                modelCharArrayWriter(ctx)?.let { return it }
            }
            "Ljava/util/Comparator;" -> {
                modelBuiltinComparator(ctx)?.let { return it }
            }
            "Ljava/net/URI;" -> {
                modelJavaNetUri(ctx)?.let { return it }
            }
            "Landroid/content/ContentUris;" -> {
                modelContentUris(ctx)?.let { return it }
            }
            "Landroid/content/UriMatcher;" -> {
                modelUriMatcher(ctx)?.let { return it }
            }
            "Landroid/os/PatternMatcher;" -> {
                modelPatternMatcher(ctx)?.let { return it }
            }
            "Landroid/net/MailTo;" -> {
                modelMailTo(ctx)?.let { return it }
            }
            "Lorg/json/JSONObject;", "Lorg/json/JSONObject\$1;", "Lorg/json/JSONArray;",
            "Lorg/json/JSONStringer;", "Lorg/json/JSONTokener;",
            "Landroid/util/JsonWriter;", "Landroid/util/JsonReader;",
            "Ljava/math/BigInteger;", "Ljava/math/BigDecimal;" -> {
                jsonModels.model(ctx)?.let { return it }
            }
        }

        return modelBootclasspathEnumsAndTime(ctx)
            ?: modelBootclasspathUtil(ctx)
            ?: modelBootclasspathAndroidCore(ctx)
            ?: modelBootclasspathAndroidComponents(ctx)
            ?: modelBootclasspathMisc(ctx)
    }

    private fun modelObjectCore(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val isStaticInvoke = ctx.isStaticInvoke
        val args = ctx.args
        val callerMethodId = ctx.callerMethodId
        val callerClassId = ctx.callerClassId
        if (dc == "Ljava/lang/Object;" && mn == "<init>") {
            ctx.mayThrow = false
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        if (dc == "Ljava/lang/Object;" && mn == "getClass" && args.isNotEmpty()) {
            ctx.mayThrow = false
            val recv = args[0]
            val cid = when {
                recv.objId >= 0 -> ctx.heap[recv.objId]?.concreteClassId ?: -1
                recv.strVal != null -> source.classIdOf("Ljava/lang/String;")
                recv.classId >= 0 -> source.classIdOf("Ljava/lang/Class;")
                recv.exactClassId >= 0 -> recv.exactClassId
                else -> -1
            }
            return emitOne(ctx, if (cid >= 0) SymVal.classConst(cid) else SymVal.NON_NULL_UNKNOWN)
        }
        if (dc == "Ljava/lang/Object;" && mn == "toString" && !isStaticInvoke && args.isNotEmpty()) {
            val recv = args[0]
            val recvObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
            if (recvObj != null && recvObj.fields["\$proxyHandler"] != null) return ModelOutcome.NotModeled
            val recvCid = recvObj?.concreteClassId ?: -1
            if (recvCid >= 0 && source.isDefinedInDex(recvCid) && !isBootClassLoaderOwner(source.classDescriptor(recvCid))) {
                val dexImpl = source.resolveConcreteMethod(recvCid, source.internSignature("toString", emptyList(), "Ljava/lang/String;"))
                if (dexImpl >= 0) return ModelOutcome.NotModeled
            }
            if (recv.isDefNonNull) ctx.mayThrow = false
            var t = DomainOps.combinedTaint(recv, ctx.heap)
            var tags = DomainOps.combinedSourceTags(recv, ctx.heap)
            if (isLocationObject(recv, ctx.heap)) {
                t = t or TaintBits.SENSITIVE_LOCATION
                tags = tags + "Location.toString()"
            }
            val s = DomainOps.stringOf(recv, ctx.heap) ?: formatObjectToString(recv, ctx.heap)
            val out = if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags)
            else SymVal(nullness = Nullness.NON_NULL, exactClassId = source.classIdOf("Ljava/lang/String;"), taint = t, sourceTags = tags)
            return emitOne(ctx, out.withExtraProvenance(recv.extraKeyTag, recv.extraOwnerClassId))
        }
        if (dc == "Ljava/lang/Object;" && mn == "hashCode" && !isStaticInvoke && args.isNotEmpty()) {
            val recv = args[0]
            val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
            if (obj != null && obj.fields["\$proxyHandler"] != null) return ModelOutcome.NotModeled
            if (recv.isDefNonNull) ctx.mayThrow = false
            val h = evalObjectHashCode(recv, ctx.heap)
            return emitOne(ctx, if (h != null) SymVal.intConst(h.toLong()) else SymVal.INT_UNKNOWN)
        }
        if (dc == "Ljava/lang/Object;" && mn == "equals" && args.size >= 2) {
            val a0 = args[0]
            val a1 = args[1]
            val o0 = if (a0.objId >= 0) ctx.heap[a0.objId] else null
            if (o0 != null && o0.fields["\$proxyHandler"] != null) return ModelOutcome.NotModeled
            if (a0.isDefNonNull) ctx.mayThrow = false
            if (a0.extraKeyTag != null || a1.extraKeyTag != null || a0.strVal != null || a1.strVal != null ||
                "Intent.getAction()" in a0.sourceTags || "Intent.getAction()" in a1.sourceTags
            ) {
                emitEvent(ObserverEvent.StringCompareEvent(callerMethodId, callerClassId, a0, a1))
            }
            val o1 = if (a1.objId >= 0) ctx.heap[a1.objId] else null
            val tk0 = o0?.fields?.get("\$typeKey")?.strVal
            val tk1 = o1?.fields?.get("\$typeKey")?.strVal
            if (tk0 != null) {
                val eq = if (a1.isDefNull) false else if (tk1 != null) tk0 == tk1 else if (o1 != null || a1.classId >= 0 || a1.strVal != null) false else null
                if (eq != null) return emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
            }
            val eq = evalExactEquals(a0, a1, ctx.heap, nullSafe = false)
            return emitOne(ctx, if (eq != null) SymVal.intConst(if (eq) 1L else 0L) else SymVal.BOOL_UNKNOWN)
        }
        return null
    }

    private fun modelArrays(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc == "Ljava/util/Arrays;") {
            when (mn) {
                "copyOf", "copyOfRange" -> {
                    val src = args.getOrNull(0)
                    if (src?.isDefNull == true) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val srcObj = if (src != null && src.objId >= 0) ctx.heap[src.objId] else null
                    val id = allocSiteId()
                    val fromIdx = if (mn == "copyOfRange") args.getOrNull(1)?.intVal?.toInt() else 0
                    val toOrLen = if (mn == "copyOfRange") args.getOrNull(2)?.intVal?.toInt() else args.getOrNull(1)?.intVal?.toInt()
                    val newTypeCls = if (params.lastOrNull() == "Ljava/lang/Class;") args.lastOrNull()?.classId?.takeIf { it >= 0 } else null
                    if (srcObj != null) {
                        val outCid = newTypeCls ?: srcObj.concreteClassId
                        val arrDesc = if (outCid >= 0) source.classDescriptor(outCid) else ""
                        val defElem = when (arrDesc) {
                            "[Z", "[B", "[S", "[C", "[I", "[J", "[F", "[D" -> SymVal.intConst(0L)
                            else -> SymVal.NULL
                        }
                        if (fromIdx != null && toOrLen != null) {
                            val newLen = toOrLen - fromIdx
                            if (newLen < 0) {
                                val ex = if (mn == "copyOfRange") "Ljava/lang/IllegalArgumentException;" else "Ljava/lang/NegativeArraySizeException;"
                                return ModelOutcome.Throws(source.internClassId(ex), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            if (mn == "copyOfRange" && srcObj.arrayLength != null && (fromIdx < 0 || fromIdx > srcObj.arrayLength)) {
                                return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            var elems = PersistentIntMap.empty<SymVal>()
                            val srcLen = srcObj.arrayLength
                            val copyCount = minOf(newLen, 512)
                            for (k in 0 until copyCount) {
                                val si = fromIdx + k
                                val ev = when {
                                    srcLen != null && si >= srcLen -> defElem
                                    else -> srcObj.arrayElems[si] ?: srcObj.arrayUnknown ?: if ((srcObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) defElem else null
                                }
                                if (ev != null) elems = elems.put(k, ev)
                            }
                            ctx.mayThrow = false
                            ctx.heap = ctx.heap.put(
                                id,
                                HeapObj(
                                    concreteClassId = outCid,
                                    arrayElems = elems,
                                    arrayUnknown = if (newLen > 512) srcObj.arrayUnknown else null,
                                    arrayLength = newLen,
                                    taint = srcObj.taint,
                                    sourceTags = srcObj.sourceTags,
                                    stringContent = if (fromIdx == 0 && srcLen != null && newLen == srcLen) srcObj.stringContent else null,
                                    flags = ObjFlags.FRESH_LOCAL_NEW
                                )
                            )
                            return emitOne(ctx, SymVal.obj(id, srcObj.taint).copy(sourceTags = srcObj.sourceTags))
                        }
                        ctx.heap = ctx.heap.put(
                            id,
                            srcObj.copy(
                                concreteClassId = outCid,
                                arrayLength = null,
                                arrayUnknown = srcObj.arrayUnknown ?: SymVal(taint = srcObj.taint, sourceTags = srcObj.sourceTags),
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                        return emitOne(ctx, SymVal.obj(id, srcObj.taint).copy(sourceTags = srcObj.sourceTags))
                    }
                    val t = DomainOps.combinedTaint(src, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(src, ctx.heap)
                    val outCid = newTypeCls ?: source.classIdOf(params.firstOrNull() ?: "[B")
                    val newLen = if (fromIdx != null && toOrLen != null && toOrLen >= fromIdx) toOrLen - fromIdx else null
                    val unk = if (newLen == null) SymVal(taint = t, sourceTags = tags) else null
                    ctx.heap = ctx.heap.put(id, HeapObj(outCid, arrayLength = newLen, arrayUnknown = unk, taint = t, sourceTags = tags, flags = ObjFlags.FRESH_LOCAL_NEW))
                    return emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
                }
                "fill" -> {
                    val arr = args.getOrNull(0)
                    val fillVal = args.lastOrNull()
                    val t = DomainOps.combinedTaint(fillVal, ctx.heap)
                    val origin = if (fillVal?.intVal != null) TaintBits.BYTE_CONSTANT else TaintBits.byteOriginOf(t)
                    if (arr != null && arr.objId >= 0) {
                        val isRange = args.size >= 4
                        val fromIdx = if (isRange) args[1].intVal?.toInt() else 0
                        val toIdx = if (isRange) args[2].intVal?.toInt() else null
                        ctx.updateObj(arr.objId) { obj ->
                            val len = obj.arrayLength
                            val effTo = toIdx ?: len
                            if (fillVal != null && fromIdx != null && effTo != null && fromIdx >= 0 && effTo >= fromIdx && (effTo - fromIdx) <= 512) {
                                var nextElems = obj.arrayElems
                                for (k in fromIdx until effTo) {
                                    nextElems = nextElems.put(k, fillVal)
                                }
                                ctx.mayThrow = false
                                obj.copy(
                                    arrayElems = nextElems,
                                    arrayUnknown = if (!isRange) fillVal else obj.arrayUnknown,
                                    stringContent = null,
                                    taint = (obj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or t or origin
                                )
                            } else {
                                obj.copy(
                                    arrayElems = if (!isRange) PersistentIntMap.empty() else obj.arrayElems,
                                    arrayUnknown = fillVal ?: obj.arrayUnknown,
                                    stringContent = null,
                                    taint = (obj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or t or origin
                                )
                            }
                        }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "sort" -> {
                    val arr = args.getOrNull(0)
                    val arrObj = if (arr != null && arr.objId >= 0) ctx.heap[arr.objId] else null
                    val arrLen = arrObj?.arrayLength
                    if (arrObj != null && arrLen != null && arrLen in 2..256 && arrObj.arrayUnknown == null && args.size == 1) {
                        val elems = ArrayList<SymVal>(arrLen)
                        var allInline = true
                        for (k in 0 until arrLen) {
                            val ev = arrObj.arrayElems[k] ?: if ((arrObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) SymVal.intConst(0L) else { allInline = false; break }
                            elems.add(ev)
                        }
                        if (allInline) {
                            val sorted = tryInlineSort(elems, ctx.heap)
                            if (sorted != null) {
                                var nextElems = PersistentIntMap.empty<SymVal>()
                                for (k in sorted.indices) nextElems = nextElems.put(k, sorted[k])
                                ctx.heap = ctx.heap.put(arr!!.objId, arrObj.copy(arrayElems = nextElems))
                                ctx.mayThrow = false
                            }
                        }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "asList" -> {
                    val arr = args.getOrNull(0)
                    val arrObj = if (arr != null && arr.objId >= 0) ctx.heap[arr.objId] else null
                    val entries = ArrayList<SymVal>()
                    if (arrObj != null) {
                        val n = arrObj.arrayLength
                        if (n != null && n >= 0) {
                            for (k in 0 until minOf(n, 512)) {
                                entries.add(arrObj.arrayElems[k] ?: arrObj.arrayUnknown ?: SymVal.NULL)
                            }
                        } else {
                            arrObj.arrayElems.forEach { _, v -> entries.add(v) }
                        }
                    }
                    val id = allocSiteId()
                    val t = DomainOps.combinedTaint(arr, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(arr, ctx.heap)
                    ctx.mayThrow = arr?.isDefNonNull != true
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/List;"),
                            listEntries = entries,
                            listUnknown = if (arrObj == null || arrObj.arrayLength == null) arrObj?.arrayUnknown else null,
                            taint = t,
                            sourceTags = tags
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
                }
                "toString", "deepToString" -> {
                    ctx.mayThrow = false
                    val src = args.getOrNull(0)
                    val t = DomainOps.combinedTaint(src, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(src, ctx.heap)
                    if (src?.isDefNull == true) {
                        return emitOne(ctx, SymVal.strConst("null", t).copy(sourceTags = tags))
                    }
                    val isDeep = mn == "deepToString"
                    fun formatArray(arrVal: SymVal, fallbackDesc: String, depth: Int): String? {
                        if (depth > 8) return null
                        if (arrVal.isDefNull) return "null"
                        val arrObj = if (arrVal.objId >= 0) ctx.heap[arrVal.objId] else null
                        val arrLen = arrObj?.arrayLength ?: return null
                        if (arrLen !in 0..256) return null
                        val arrDesc = if (arrObj.concreteClassId >= 0) source.classDescriptor(arrObj.concreteClassId) else fallbackDesc
                        val sb = StringBuilder(arrLen * 4 + 2)
                        sb.append('[')
                        for (k in 0 until arrLen) {
                            if (k > 0) sb.append(", ")
                            val ev = arrObj.arrayElems[k] ?: arrObj.arrayUnknown ?: if ((arrObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) {
                                when (arrDesc) {
                                    "[Z", "[B", "[S", "[C", "[I", "[J", "[F", "[D" -> SymVal.intConst(0L)
                                    else -> SymVal.NULL
                                }
                            } else return null
                            val elemStr: String? = when (arrDesc) {
                                "[Z" -> ev.intVal?.let { if (it != 0L) "true" else "false" }
                                "[B" -> ev.intVal?.toInt()?.toByte()?.toString()
                                "[S" -> ev.intVal?.toInt()?.toShort()?.toString()
                                "[C" -> ev.intVal?.toInt()?.toChar()?.toString()
                                "[I" -> ev.intVal?.toInt()?.toString()
                                "[J" -> ev.intVal?.toString()
                                "[F" -> ev.intVal?.let { java.lang.Float.intBitsToFloat(it.toInt()).toString() }
                                "[D" -> ev.intVal?.let { java.lang.Double.longBitsToDouble(it).toString() }
                                else -> if (ev.isDefNull) {
                                    "null"
                                } else if (isDeep && ev.objId >= 0 && ctx.heap[ev.objId]?.let { it.arrayLength != null || (it.concreteClassId >= 0 && source.classDescriptor(it.concreteClassId).startsWith("[")) } == true) {
                                    formatArray(ev, "", depth + 1)
                                } else {
                                    DomainOps.stringOf(ev, ctx.heap) ?: formatObjectToString(ev, ctx.heap)
                                }
                            }
                            if (elemStr == null) return null
                            sb.append(elemStr)
                        }
                        sb.append(']')
                        return sb.toString()
                    }
                    val formatted = if (src != null) formatArray(src, params.firstOrNull() ?: "", 0) else null
                    if (formatted != null) {
                        return emitOne(ctx, SymVal.strConst(formatted, t).copy(sourceTags = tags))
                    }
                    return emitOne(ctx,
                        SymVal(
                            nullness = Nullness.NON_NULL,
                            exactClassId = source.classIdOf("Ljava/lang/String;"),
                            taint = t,
                            sourceTags = tags
                        )
                    )
                }
                "equals", "deepEquals" -> {
                    ctx.mayThrow = false
                    val a0 = args.getOrNull(0)
                    val a1 = args.getOrNull(1)
                    if (a0 != null && a1 != null && args.size == 2) {
                        val eq = evalArraysEquals(a0, a1, ctx.heap, deep = mn == "deepEquals")
                        if (eq != null) return emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
                    }
                    return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                }
                "hashCode", "deepHashCode" -> {
                    ctx.mayThrow = false
                    val a0 = args.getOrNull(0)
                    if (a0 != null) {
                        val h = evalArraysHashCode(a0, ctx.heap, deep = mn == "deepHashCode")
                        if (h != null) return emitOne(ctx, SymVal.intConst(h.toLong()))
                    }
                    return emitOne(ctx, SymVal.INT_UNKNOWN)
                }
            }
        }
        return null
    }

    private fun isPureListDescriptor(d: String): Boolean =
        d == "Ljava/util/List;" || d == "Ljava/util/AbstractList;" || d == "Ljava/util/ArrayList;" ||
            d == "Ljava/util/LinkedList;" || d == "Ljava/util/Vector;" || d == "Ljava/util/Stack;" ||
            d == "Ljava/util/Arrays\$ArrayList;" || d == "Ljava/util/Collections\$SingletonList;" ||
            d == "Ljava/util/Collections\$EmptyList;" || d == "Ljava/util/Collections\$UnmodifiableList;" ||
            d == "Ljava/util/ImmutableCollections\$ListN;" || d == "Ljava/util/ImmutableCollections\$List12;" ||
            d == "Ljava/util/concurrent/CopyOnWriteArrayList;"

    private fun evalObjectHashCode(v: SymVal?, heap: PersistentIntMap<HeapObj>): Int? {
        if (v == null) return null
        if (v.isDefNull) return 0
        if (v.objId >= 0 && heap[v.objId]?.fields?.get("\$jsonNull") != null) return 0
        val s = DomainOps.exactStringOf(v, heap)
        if (s != null) return s.hashCode()
        if (v.classId >= 0) return source.classDescriptor(v.classId).hashCode()
        if (v.objId >= 0) {
            val obj = heap[v.objId] ?: return null
            obj.fields["\$typeKey"]?.strVal?.let { return it.hashCode() }
            if (obj.concreteClassId >= 0) {
                val od = source.classDescriptor(obj.concreteClassId)
                when {
                    od == "Lorg/json/JSONArray;" || isPureListDescriptor(od) -> {
                        if (obj.listUnknown != null) return null
                        var h = 1
                        for (e in obj.listEntries) {
                            val eh = if (e.isDefNull) 0 else evalObjectHashCode(e, heap) ?: return null
                            h = 31 * h + eh
                        }
                        return h
                    }
                    od in SET_CLASSES -> {
                        if (obj.listUnknown != null) return null
                        var sum = 0
                        for (e in obj.listEntries) {
                            sum += if (e.isDefNull) 0 else evalObjectHashCode(e, heap) ?: return null
                        }
                        return sum
                    }
                    od in MAP_CLASSES -> {
                        if (obj.mapUnknown != null) return null
                        var sum = 0
                        for ((k, mv) in obj.mapEntries) {
                            val kSym = obj.fields["\$mk:$k"] ?: mapKeyToSymVal(k)
                            val kh = if (kSym.isDefNull) 0 else evalObjectHashCode(kSym, heap) ?: return null
                            val vh = if (mv.isDefNull) 0 else evalObjectHashCode(mv, heap) ?: return null
                            sum += kh xor vh
                        }
                        return sum
                    }
                    od == "Landroid/util/SparseArray;" || od == "Landroid/util/LongSparseArray;" ||
                        od == "Landroid/util/SparseIntArray;" -> {
                        return (v.objId * 0x45d9f3b) xor 0x10203040
                    }
                    od == "Ljava/math/BigInteger;" -> {
                        obj.stringContent?.let { s0 ->
                            runCatching { java.math.BigInteger(s0).hashCode() }.getOrNull()?.let { return it }
                        }
                    }
                    od == "Ljava/math/BigDecimal;" -> {
                        obj.stringContent?.let { s0 ->
                            runCatching { java.math.BigDecimal(s0).hashCode() }.getOrNull()?.let { return it }
                        }
                    }
                    od == "Ljava/net/URI;" -> {
                        obj.stringContent?.let { s0 ->
                            runCatching { URI(s0).hashCode() }.getOrNull()?.let { return it }
                        }
                    }
                }
            }
            val bv = obj.fields["\$val"]?.intVal
            if (bv != null && obj.concreteClassId >= 0) {
                return when (source.classDescriptor(obj.concreteClassId)) {
                    "Ljava/lang/Boolean;" -> java.lang.Boolean.hashCode(bv != 0L)
                    "Ljava/lang/Byte;" -> java.lang.Byte.hashCode(bv.toInt().toByte())
                    "Ljava/lang/Short;" -> java.lang.Short.hashCode(bv.toInt().toShort())
                    "Ljava/lang/Character;" -> Character.hashCode(bv.toInt().toChar())
                    "Ljava/lang/Integer;" -> Integer.hashCode(bv.toInt())
                    "Ljava/lang/Long;" -> java.lang.Long.hashCode(bv)
                    "Ljava/lang/Float;" -> java.lang.Float.hashCode(java.lang.Float.intBitsToFloat(bv.toInt()))
                    "Ljava/lang/Double;" -> java.lang.Double.hashCode(java.lang.Double.longBitsToDouble(bv))
                    else -> bv.toInt()
                }
            }
            if (obj.concreteClassId >= 0 && usesIdentityEquals(obj.concreteClassId)) {
                return (v.objId * 0x45d9f3b) xor 0x10203040
            }
            if (obj.concreteClassId < 0) return (v.objId * 0x45d9f3b) xor 0x10203040
        }
        return null
    }

    private fun arrayDefaultElem(arrDesc: String): SymVal = when (arrDesc) {
        "[Z", "[B", "[S", "[C", "[I", "[J", "[F", "[D" -> SymVal.intConst(0L)
        else -> SymVal.NULL
    }

    private fun isArrayHeapObj(obj: HeapObj?): Boolean {
        if (obj == null) return false
        if (obj.arrayLength != null) return true
        return obj.concreteClassId >= 0 && source.classDescriptor(obj.concreteClassId).startsWith("[")
    }

    private fun evalArraysEquals(a0: SymVal, a1: SymVal, heap: PersistentIntMap<HeapObj>, deep: Boolean, depth: Int = 0): Boolean? {
        if (depth > 8) return null
        if (a0.isDefNull && a1.isDefNull) return true
        if ((a0.isDefNull && a1.isDefNonNull) || (a0.isDefNonNull && a1.isDefNull)) return false
        if (a0.objId >= 0 && a0.objId == a1.objId) return true
        val o0 = if (a0.objId >= 0) heap[a0.objId] else null
        val o1 = if (a1.objId >= 0) heap[a1.objId] else null
        if (o0 == null || o1 == null) return null
        val len0 = o0.arrayLength ?: return null
        val len1 = o1.arrayLength ?: return null
        if (len0 != len1) return false
        if (len0 > 4096) return null
        val d0 = if (o0.concreteClassId >= 0) source.classDescriptor(o0.concreteClassId) else ""
        val d1 = if (o1.concreteClassId >= 0) source.classDescriptor(o1.concreteClassId) else ""
        val def0 = arrayDefaultElem(d0)
        val def1 = arrayDefaultElem(d1)
        val isPrim0 = d0.length == 2 && d0[0] == '['
        val isPrim1 = d1.length == 2 && d1[0] == '['
        if (isPrim0 != isPrim1 || (isPrim0 && d0 != d1)) return false
        for (k in 0 until len0) {
            val e0 = o0.arrayElems[k] ?: o0.arrayUnknown ?: if ((o0.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) def0 else return null
            val e1 = o1.arrayElems[k] ?: o1.arrayUnknown ?: if ((o1.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) def1 else return null
            val eq: Boolean? = if (isPrim0) {
                val i0 = e0.intVal
                val i1 = e1.intVal
                if (i0 != null && i1 != null) {
                    when (d0) {
                        "[F" -> java.lang.Float.compare(java.lang.Float.intBitsToFloat(i0.toInt()), java.lang.Float.intBitsToFloat(i1.toInt())) == 0
                        "[D" -> java.lang.Double.compare(java.lang.Double.longBitsToDouble(i0), java.lang.Double.longBitsToDouble(i1)) == 0
                        "[B" -> i0.toInt().toByte() == i1.toInt().toByte()
                        "[S" -> i0.toInt().toShort() == i1.toInt().toShort()
                        "[C" -> (i0 and 0xFFFFL) == (i1 and 0xFFFFL)
                        "[Z" -> (i0 != 0L) == (i1 != 0L)
                        "[I" -> i0.toInt() == i1.toInt()
                        else -> i0 == i1
                    }
                } else null
            } else if (deep) {
                evalDeepEquals(e0, e1, heap, depth + 1)
            } else {
                evalExactEquals(e0, e1, heap, nullSafe = true)
            }
            if (eq == null) return null
            if (!eq) return false
        }
        return true
    }

    private fun evalDeepEquals(a0: SymVal, a1: SymVal, heap: PersistentIntMap<HeapObj>, depth: Int = 0): Boolean? {
        if (depth > 8) return null
        if (a0.isDefNull && a1.isDefNull) return true
        if ((a0.isDefNull && a1.isDefNonNull) || (a0.isDefNonNull && a1.isDefNull)) return false
        if (a0.objId >= 0 && a0.objId == a1.objId) return true
        val o0 = if (a0.objId >= 0) heap[a0.objId] else null
        val o1 = if (a1.objId >= 0) heap[a1.objId] else null
        if (isArrayHeapObj(o0) && isArrayHeapObj(o1)) {
            return evalArraysEquals(a0, a1, heap, deep = true, depth = depth + 1)
        }
        if (isArrayHeapObj(o0) != isArrayHeapObj(o1)) return false
        return evalExactEquals(a0, a1, heap, nullSafe = true)
    }

    private fun evalArraysHashCode(arr: SymVal, heap: PersistentIntMap<HeapObj>, deep: Boolean, depth: Int = 0): Int? {
        if (depth > 8) return null
        if (arr.isDefNull) return 0
        val obj = (if (arr.objId >= 0) heap[arr.objId] else null) ?: return null
        val len = obj.arrayLength ?: return null
        if (len > 4096) return null
        val desc = if (obj.concreteClassId >= 0) source.classDescriptor(obj.concreteClassId) else ""
        val defElem = arrayDefaultElem(desc)
        val isPrim = desc.length == 2 && desc[0] == '['
        var result = 1
        for (k in 0 until len) {
            val ev = obj.arrayElems[k] ?: obj.arrayUnknown ?: if ((obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) defElem else return null
            val eh: Int = if (isPrim) {
                val iv = ev.intVal ?: return null
                when (desc) {
                    "[Z" -> java.lang.Boolean.hashCode(iv != 0L)
                    "[B" -> java.lang.Byte.hashCode(iv.toInt().toByte())
                    "[S" -> java.lang.Short.hashCode(iv.toInt().toShort())
                    "[C" -> Character.hashCode(iv.toInt().toChar())
                    "[I" -> Integer.hashCode(iv.toInt())
                    "[J" -> java.lang.Long.hashCode(iv)
                    "[F" -> java.lang.Float.hashCode(java.lang.Float.intBitsToFloat(iv.toInt()))
                    "[D" -> java.lang.Double.hashCode(java.lang.Double.longBitsToDouble(iv))
                    else -> iv.toInt()
                }
            } else if (ev.isDefNull) {
                0
            } else if (deep && ev.objId >= 0 && isArrayHeapObj(heap[ev.objId])) {
                evalArraysHashCode(ev, heap, deep = true, depth = depth + 1) ?: return null
            } else {
                evalObjectHashCode(ev, heap) ?: return null
            }
            result = 31 * result + eh
        }
        return result
    }

    private fun modelCollections(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc == "Ljava/util/Collections;") {
            when (mn) {
                "emptyList", "emptySet" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId(if (mn == "emptySet") "Ljava/util/Set;" else "Ljava/util/List;"),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                "emptyMap" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId("Ljava/util/Map;"),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                "emptyIterator", "emptyListIterator" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId("Ljava/util/Iterator;"),
                            fields = mapOf("\$iterIdx" to SymVal.intConst(0L)),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                "singletonList", "singleton" -> {
                    ctx.mayThrow = false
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
                    return emitOne(ctx, SymVal.obj(id))
                }
                "swap" -> {
                    val container = args.getOrNull(0)
                    val idxI = args.getOrNull(1)?.intVal?.toInt()
                    val idxJ = args.getOrNull(2)?.intVal?.toInt()
                    if (container == null || container.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val obj = if (container.objId >= 0) ctx.heap[container.objId] else null
                    if (obj != null && idxI != null && idxJ != null) {
                        if (obj.arrayLength != null || (obj.concreteClassId >= 0 && source.classDescriptor(obj.concreteClassId).startsWith("["))) {
                            val len = obj.arrayLength
                            if (idxI < 0 || idxJ < 0 || (len != null && (idxI >= len || idxJ >= len))) {
                                return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            ctx.mayThrow = false
                            val vi = obj.arrayElems[idxI] ?: obj.arrayUnknown ?: SymVal.NULL
                            val vj = obj.arrayElems[idxJ] ?: obj.arrayUnknown ?: SymVal.NULL
                            val updatedElems = obj.arrayElems.put(idxI, vj).put(idxJ, vi)
                            ctx.heap = ctx.heap.put(container.objId, obj.copy(arrayElems = updatedElems))
                            return emitOne(ctx, SymVal.UNKNOWN)
                        } else if (idxI in obj.listEntries.indices && idxJ in obj.listEntries.indices) {
                            ctx.mayThrow = false
                            val mut = obj.listEntries.toMutableList()
                            val tmp = mut[idxI]
                            mut[idxI] = mut[idxJ]
                            mut[idxJ] = tmp
                            ctx.heap = ctx.heap.put(container.objId, obj.copy(listEntries = mut))
                            return emitOne(ctx, SymVal.UNKNOWN)
                        }
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "singletonMap" -> {
                    ctx.mayThrow = false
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
                    return emitOne(ctx, SymVal.obj(id))
                }
                "unmodifiableList", "unmodifiableSet", "unmodifiableCollection", "unmodifiableMap",
                "synchronizedList", "synchronizedSet", "synchronizedCollection", "synchronizedMap" -> {
                    val arg0 = args.getOrNull(0)
                    if (arg0?.isDefNonNull == true) ctx.mayThrow = false
                    return emitOne(ctx, arg0 ?: SymVal.UNKNOWN)
                }
                "list" -> {
                    val enumArg = args.getOrNull(0)
                    if (enumArg?.isDefNull == true) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    if (enumArg?.isDefNonNull == true) ctx.mayThrow = false
                    val enumObj = enumArg?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                    val iterIdx = enumObj?.fields?.get("\$iterIdx")?.intVal?.toInt() ?: 0
                    val drained = if (enumObj != null) {
                        val safeStart = iterIdx.coerceIn(0, enumObj.listEntries.size)
                        val rem = enumObj.listEntries.subList(safeStart, enumObj.listEntries.size).toList()
                        ctx.updateObj(enumArg.objId) { o ->
                            o.copy(fields = o.fields + ("\$iterIdx" to SymVal.intConst(o.listEntries.size.toLong())))
                        }
                        rem
                    } else emptyList()
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/ArrayList;"),
                            listEntries = drained,
                            listUnknown = if (enumObj == null) SymVal.UNKNOWN else enumObj.listUnknown,
                            taint = enumObj?.taint ?: 0L,
                            sourceTags = enumObj?.sourceTags.orEmpty(),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                "addAll" -> {
                    val coll = args.getOrNull(0)
                    val arr = args.getOrNull(1)
                    val collObj = if (coll != null && coll.objId >= 0) ctx.heap[coll.objId] else null
                    val arrObj = if (arr != null && arr.objId >= 0) ctx.heap[arr.objId] else null
                    if (coll != null && coll.objId >= 0 && collObj != null && arrObj != null) {
                        val isSet = collObj.concreteClassId >= 0 && source.classDescriptor(collObj.concreteClassId) in SET_CLASSES
                        val addedList = ArrayList(collObj.listEntries)
                        var changed = false
                        val n = arrObj.arrayLength
                        if (n != null && n >= 0) {
                            for (k in 0 until minOf(n, 512)) {
                                val ev = arrObj.arrayElems[k] ?: arrObj.arrayUnknown ?: SymVal.NULL
                                if (!isSet || addedList.none { symValEqualsExact(it, ev, ctx.heap) == true }) {
                                    addedList.add(ev)
                                    changed = true
                                }
                            }
                        } else {
                            arrObj.arrayElems.forEach { _, ev ->
                                if (!isSet || addedList.none { symValEqualsExact(it, ev, ctx.heap) == true }) {
                                    addedList.add(ev)
                                    changed = true
                                }
                            }
                        }
                        ctx.heap = ctx.heap.put(
                            coll.objId,
                            collObj.copy(
                                listEntries = addedList,
                                listUnknown = if (n == null) (arrObj.arrayUnknown ?: collObj.listUnknown) else collObj.listUnknown,
                                taint = collObj.taint or arrObj.taint,
                                sourceTags = collObj.sourceTags + arrObj.sourceTags
                            )
                        )
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.intConst(if (changed) 1L else 0L))
                    }
                    return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                }
                "reverse" -> {
                    val listArg = args.getOrNull(0)
                    val listObj = if (listArg != null && listArg.objId >= 0) ctx.heap[listArg.objId] else null
                    if (listArg != null && listArg.objId >= 0 && listObj != null && listObj.listUnknown == null) {
                        ctx.heap = ctx.heap.put(listArg.objId, listObj.copy(listEntries = listObj.listEntries.reversed()))
                        ctx.mayThrow = false
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "sort" -> {
                    val listArg = args.getOrNull(0)
                    val cmpArg = args.getOrNull(1)
                    if (listArg != null && listArg.objId >= 0) {
                        startListSort(listArg.objId, cmpArg, ctx)?.let { return it }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "binarySearch" -> {
                    val listArg = args.getOrNull(0)
                    val keyArg = args.getOrNull(1)
                    val cmpArg = args.getOrNull(2)
                    if (listArg != null && listArg.objId >= 0 && keyArg != null) {
                        startListBinarySearch(listArg.objId, keyArg, cmpArg, ctx)?.let { return it }
                    }
                    return emitOne(ctx, SymVal.INT_UNKNOWN)
                }
            }
        }
        return null
    }

    private fun modelBootclasspathEnumsAndTime(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val retDesc = ctx.retDesc
        val isStaticInvoke = ctx.isStaticInvoke
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc == "Ljava/lang/Comparable;" && mn == "compareTo" && args.size >= 2) {
            val a0 = args[0]
            val a1 = args[1]
            val o0 = a0.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal")?.intVal }
            val o1 = a1.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal")?.intVal }
            if (o0 != null && o1 != null) return emitOne(ctx, SymVal.intConst(o0 - o1))
            val s0 = DomainOps.exactStringOf(a0, ctx.heap)
            val s1 = DomainOps.exactStringOf(a1, ctx.heap)
            if (s0 != null && s1 != null) return emitOne(ctx, SymVal.intConst(s0.compareTo(s1).toLong()))
            val i0 = a0.intVal ?: a0.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$val")?.intVal }
            val i1 = a1.intVal ?: a1.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$val")?.intVal }
            if (i0 != null && i1 != null) return emitOne(ctx, SymVal.intConst(i0.compareTo(i1).toLong()))
            return emitOne(ctx, SymVal.INT_UNKNOWN)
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "ordinal" -> {
                    ctx.mayThrow = false
                    val ord = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal") }
                    return emitOne(ctx, ord ?: SymVal.INT_UNKNOWN)
                }
                "name", "toString" -> {
                    ctx.mayThrow = false
                    val nm = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumName") }
                    return emitOne(ctx, nm ?: SymVal.NON_NULL_UNKNOWN)
                }
                "compareTo" -> {
                    if (args.size >= 2) {
                        val o0 = args[0].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal")?.intVal }
                        val o1 = args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal")?.intVal }
                        if (o0 != null && o1 != null) return emitOne(ctx, SymVal.intConst(o0 - o1))
                    }
                    return emitOne(ctx, SymVal.INT_UNKNOWN)
                }
                "equals" -> {
                    ctx.mayThrow = false
                    if (args.size >= 2) {
                        val eq = evalExactEquals(args[0], args[1], ctx.heap, nullSafe = false)
                        if (eq != null) return emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
                    }
                    return emitOne(ctx, SymVal.INT_UNKNOWN)
                }
            }
        }
        if (dc.startsWith("L") && (mn == "values" || mn == "valueOf" || mn == "name" || mn == "ordinal" || mn == "toString" || mn == "compareTo" || mn == "equals")) {
            val bootEnumConsts = if (!source.isDefinedInDex(source.classIdOf(dc))) resolveBootEnumConstants(dc) else null
            if (bootEnumConsts != null) {
                val enumCid = source.internClassId(dc)
                when {
                    isStaticInvoke && mn == "values" && params.isEmpty() -> {
                        ctx.mayThrow = false
                        val arrId = allocSiteId()
                        var elems = PersistentIntMap.empty<SymVal>()
                        for ((idx, pair) in bootEnumConsts.withIndex()) {
                            val eOid = allocSiteId()
                            ctx.heap = ctx.heap.put(
                                eOid,
                                HeapObj(
                                    concreteClassId = enumCid,
                                    fields = mapOf(
                                        "\$enumName" to SymVal.strConst(pair.first),
                                        "\$enumOrdinal" to SymVal.intConst(pair.second.toLong())
                                    ),
                                    stringContent = pair.first
                                )
                            )
                            elems = elems.put(idx, SymVal.obj(eOid))
                        }
                        ctx.heap = ctx.heap.put(
                            arrId,
                            HeapObj(
                                concreteClassId = source.internClassId("[$dc"),
                                arrayElems = elems,
                                arrayLength = bootEnumConsts.size,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                        return emitOne(ctx, SymVal.obj(arrId))
                    }
                    isStaticInvoke && mn == "valueOf" && params.size == 1 && params[0] == "Ljava/lang/String;" -> {
                        val nameArg = args.firstOrNull()
                        if (nameArg?.isDefNull == true) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val wanted = DomainOps.exactStringOf(nameArg, ctx.heap)
                        if (wanted != null) {
                            val hit = bootEnumConsts.firstOrNull { it.first == wanted }
                            if (hit != null) {
                                ctx.mayThrow = false
                                val eOid = allocSiteId()
                                ctx.heap = ctx.heap.put(
                                    eOid,
                                    HeapObj(
                                        concreteClassId = enumCid,
                                        fields = mapOf(
                                            "\$enumName" to SymVal.strConst(hit.first),
                                            "\$enumOrdinal" to SymVal.intConst(hit.second.toLong())
                                        ),
                                        stringContent = hit.first
                                    )
                                )
                                return emitOne(ctx, SymVal.obj(eOid))
                            }
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, exactClassId = enumCid))
                    }
                    !isStaticInvoke && mn == "ordinal" && params.isEmpty() -> {
                        ctx.mayThrow = false
                        val ord = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal") }
                        return emitOne(ctx, ord ?: SymVal.NON_NEG_INT)
                    }
                    !isStaticInvoke && (mn == "name" || mn == "toString") && params.isEmpty() -> {
                        ctx.mayThrow = false
                        val nm = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumName") }
                        return emitOne(ctx, nm ?: SymVal.NON_NULL_UNKNOWN)
                    }
                    !isStaticInvoke && mn == "compareTo" && args.size >= 2 -> {
                        val o0 = args[0].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal")?.intVal }
                        val o1 = args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal")?.intVal }
                        if (o0 != null && o1 != null) {
                            ctx.mayThrow = false
                            return emitOne(ctx, SymVal.intConst(o0 - o1))
                        }
                        return emitOne(ctx, SymVal.INT_UNKNOWN)
                    }
                    !isStaticInvoke && mn == "equals" && args.size >= 2 -> {
                        ctx.mayThrow = false
                        val eq = evalExactEquals(args[0], args[1], ctx.heap, nullSafe = false)
                        if (eq != null) return emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
                        return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                    }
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getTime" -> {
                    val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap) or TaintBits.BYTE_PREDICTABLE_SEED
                    return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t))
                }
                "toString" -> {
                    val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap) or TaintBits.BYTE_PREDICTABLE_SEED
                    val tags = DomainOps.combinedSourceTags(args.firstOrNull(), ctx.heap)
                    return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
                }
            }
        }
        if (dc == "Ljava/util/Calendar;" || dc == "Ljava/util/GregorianCalendar;") {
            when (mn) {
                "getInstance" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), taint = TaintBits.BYTE_PREDICTABLE_SEED))
                    return emitOne(ctx, SymVal.obj(id, TaintBits.BYTE_PREDICTABLE_SEED))
                }
                "getTime" -> {
                    val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap) or TaintBits.BYTE_PREDICTABLE_SEED
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/util/Date;"), taint = t))
                    return emitOne(ctx, SymVal.obj(id, t))
                }
                "getTimeInMillis" -> {
                    val t = DomainOps.combinedTaint(args.firstOrNull(), ctx.heap) or TaintBits.BYTE_PREDICTABLE_SEED
                    return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t))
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
                return emitOne(ctx, args[2])
            }
            return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
        }
        return null
    }

    private fun allocConcreteByteArray(bytes: ByteArray, ctx: CallCtx, taint: Long = 0L, tags: Set<String> = emptySet()): SymVal {
        val id = ctx.allocSiteId()
        var elems = PersistentIntMap.empty<SymVal>()
        val cap = minOf(bytes.size, 8192)
        for (k in 0 until cap) {
            elems = elems.put(k, SymVal.intConst(bytes[k].toLong(), taint, tags))
        }
        val origin = if (TaintBits.byteOriginOf(taint) != 0L) TaintBits.byteOriginOf(taint) else TaintBits.BYTE_CONSTANT
        ctx.heap = ctx.heap.put(
            id,
            HeapObj(
                concreteClassId = source.classIdOf("[B"),
                arrayElems = elems,
                arrayLength = bytes.size,
                taint = taint or origin,
                sourceTags = tags,
                flags = ObjFlags.FRESH_LOCAL_NEW
            )
        )
        return SymVal.obj(id, taint or origin).copy(sourceTags = tags)
    }

    private fun modelBuiltinComparator(ctx: CallCtx): ModelOutcome? {
        if (ctx.mn != "compare" || ctx.args.size < 3) return null
        val recvObj = ctx.args[0].objId.takeIf { it >= 0 }?.let { ctx.heap[it] } ?: return null
        if (recvObj.fields["\$caseInsensitiveOrder"] == null) return null
        val a1 = ctx.args[1]
        val a2 = ctx.args[2]
        if (a1.isDefNull || a2.isDefNull) {
            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        val s1 = DomainOps.exactStringOf(a1, ctx.heap)
        val s2 = DomainOps.exactStringOf(a2, ctx.heap)
        if (s1 != null && s2 != null) {
            ctx.mayThrow = false
            return emitOne(ctx, SymVal.intConst(String.CASE_INSENSITIVE_ORDER.compare(s1, s2).toLong()))
        }
        return emitOne(ctx, SymVal.INT_UNKNOWN)
    }

    private fun modelObjects(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val a0 = args.getOrNull(0)
        val a1 = args.getOrNull(1)
        val a2 = args.getOrNull(2)
        return when (mn) {
            "requireNonNull" -> {
                if (a0?.isDefNonNull == true) {
                    ctx.mayThrow = false
                    return emitOne(ctx, a0)
                }
                if (a0?.isDefNull == true) {
                    val p1 = params.getOrNull(1)
                    if (p1 == "Ljava/util/function/Supplier;" && a1 != null && !a1.isDefNull) {
                        val targets = resolveDexTargetsOnReceiver(a1, "get", ctx.heap)
                        if (targets.isNotEmpty()) {
                            return ModelOutcome.DispatchDex(
                                targetMethodIds = targets,
                                callArgs = listOf(a1),
                                heap = ctx.heap,
                                statics = ctx.statics,
                                cryptoState = ctx.crypto,
                                postReturn = ModelOutcome.PostReturnAction.ThrowNpeWithReturnedMsg
                            )
                        }
                    }
                    val msg = if (p1 == "Ljava/lang/String;" && a1 != null && !a1.isDefNull) {
                        DomainOps.exactStringOf(a1, ctx.heap)
                    } else null
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto, msg)
                }
                emitOne(ctx, (a0 ?: SymVal.UNKNOWN).copy(nullness = Nullness.NON_NULL))
            }
            "requireNonNullElse" -> {
                if (a0?.isDefNonNull == true) {
                    ctx.mayThrow = false
                    return emitOne(ctx, a0)
                }
                if (a0?.isDefNull == true) {
                    if (a1 == null || a1.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto, "defaultObj")
                    }
                    if (a1.isDefNonNull) ctx.mayThrow = false
                    return emitOne(ctx, a1.copy(nullness = Nullness.NON_NULL))
                }
                emitOne(ctx, (a0 ?: a1 ?: SymVal.UNKNOWN).copy(nullness = Nullness.NON_NULL))
            }
            "requireNonNullElseGet" -> {
                if (a0?.isDefNonNull == true) {
                    ctx.mayThrow = false
                    return emitOne(ctx, a0)
                }
                if (a0?.isDefNull == true) {
                    if (a1 == null || a1.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto, "supplier")
                    }
                    val targets = resolveDexTargetsOnReceiver(a1, "get", ctx.heap)
                    if (targets.isNotEmpty()) {
                        return ModelOutcome.DispatchDex(
                            targetMethodIds = targets,
                            callArgs = listOf(a1),
                            heap = ctx.heap,
                            statics = ctx.statics,
                            cryptoState = ctx.crypto,
                            postReturn = ModelOutcome.PostReturnAction.RequireNonNullReturn
                        )
                    }
                    return emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
                }
                emitOne(ctx, (a0 ?: SymVal.UNKNOWN).copy(nullness = Nullness.NON_NULL))
            }
            "isNull" -> {
                ctx.mayThrow = false
                val r = when {
                    a0?.isDefNull == true -> SymVal.intConst(1L)
                    a0?.isDefNonNull == true -> SymVal.intConst(0L)
                    else -> SymVal.BOOL_UNKNOWN
                }
                emitOne(ctx, r)
            }
            "nonNull" -> {
                ctx.mayThrow = false
                val r = when {
                    a0?.isDefNonNull == true -> SymVal.intConst(1L)
                    a0?.isDefNull == true -> SymVal.intConst(0L)
                    else -> SymVal.BOOL_UNKNOWN
                }
                emitOne(ctx, r)
            }
            "equals" -> {
                ctx.mayThrow = false
                if (a0 != null && a1 != null) {
                    emitEvent(ObserverEvent.StringCompareEvent(ctx.callerMethodId, ctx.callerClassId, a0, a1))
                    val eq = evalExactEquals(a0, a1, ctx.heap, nullSafe = true)
                    if (eq != null) return emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "deepEquals" -> {
                ctx.mayThrow = false
                if (a0 != null && a1 != null) {
                    val eq = evalDeepEquals(a0, a1, ctx.heap)
                    if (eq != null) return emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "hashCode" -> {
                ctx.mayThrow = false
                if (a0?.isDefNull == true) return emitOne(ctx, SymVal.intConst(0L))
                val cid = a0?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.concreteClassId } ?: -1
                if (cid >= 0 && source.isDefinedInDex(cid) && !usesIdentityEquals(cid)) {
                    val targets = resolveDexTargetsOnReceiver(a0!!, "hashCode", ctx.heap)
                    if (targets.isNotEmpty()) {
                        return ModelOutcome.DispatchDex(targets, listOf(a0), ctx.heap, ctx.statics, ctx.crypto)
                    }
                }
                val h = evalObjectHashCode(a0, ctx.heap)
                emitOne(ctx, if (h != null) SymVal.intConst(h.toLong()) else SymVal.INT_UNKNOWN)
            }
            "hash" -> {
                ctx.mayThrow = false
                val h = if (a0 != null) evalArraysHashCode(a0, ctx.heap, deep = false) else null
                emitOne(ctx, if (h != null) SymVal.intConst(h.toLong()) else SymVal.INT_UNKNOWN)
            }
            "toString" -> {
                ctx.mayThrow = false
                if (a0?.isDefNull == true) {
                    return emitOne(ctx, if (params.size >= 2) (a1 ?: SymVal.NULL) else SymVal.strConst("null"))
                }
                if (a0 != null && a0.objId >= 0) {
                    val cid = ctx.heap[a0.objId]?.concreteClassId ?: -1
                    if (cid >= 0 && source.isDefinedInDex(cid) && !isBootClassLoaderOwner(source.classDescriptor(cid))) {
                        val toStrMid = source.resolveConcreteMethod(cid, source.internSignature("toString", emptyList(), "Ljava/lang/String;"))
                        if (toStrMid >= 0) {
                            return ModelOutcome.DispatchDex(intArrayOf(toStrMid), listOf(a0), ctx.heap, ctx.statics, ctx.crypto)
                        }
                    }
                }
                val s = if (a0 != null) (DomainOps.stringOf(a0, ctx.heap) ?: formatObjectToString(a0, ctx.heap)) else null
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                emitOne(ctx, if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags) else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
            }
            "compare" -> {
                if (a0 != null && a1 != null && ((a0.isDefNull && a1.isDefNull) || (a0.objId >= 0 && a0.objId == a1.objId))) {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(0L))
                }
                if (a2 == null || a2.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val compObj = if (a2.objId >= 0) ctx.heap[a2.objId] else null
                if (compObj?.fields?.get("\$caseInsensitiveOrder") != null) {
                    if (a0?.isDefNull == true || a1?.isDefNull == true) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                    val s1 = DomainOps.exactStringOf(a1, ctx.heap)
                    if (s0 != null && s1 != null) {
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.intConst(String.CASE_INSENSITIVE_ORDER.compare(s0, s1).toLong()))
                    }
                }
                val targets = resolveDexTargetsOnReceiver(a2, "compare", ctx.heap)
                if (targets.isNotEmpty() && a0 != null && a1 != null) {
                    return ModelOutcome.DispatchDex(targets, listOf(a2, a0, a1), ctx.heap, ctx.statics, ctx.crypto)
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "checkIndex" -> {
                val idx = a0?.intVal?.toInt()
                val len = a1?.intVal?.toInt()
                if (idx != null && len != null) {
                    if (idx < 0 || idx >= len) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(idx.toLong()))
                }
                emitOne(ctx, a0 ?: SymVal.NON_NEG_INT)
            }
            "checkFromToIndex" -> {
                val from = a0?.intVal?.toInt()
                val to = a1?.intVal?.toInt()
                val len = a2?.intVal?.toInt()
                if (from != null && to != null && len != null) {
                    if (from < 0 || from > to || to > len) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(from.toLong()))
                }
                emitOne(ctx, a0 ?: SymVal.NON_NEG_INT)
            }
            "checkFromIndexSize" -> {
                val from = a0?.intVal?.toInt()
                val size = a1?.intVal?.toInt()
                val len = a2?.intVal?.toInt()
                if (from != null && size != null && len != null) {
                    if (len < 0 || from < 0 || size < 0 || from.toLong() + size.toLong() > len.toLong()) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(from.toLong()))
                }
                emitOne(ctx, a0 ?: SymVal.NON_NEG_INT)
            }
            else -> null
        }
    }

    private fun modelCharArrayWriter(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val params = ctx.params
        val recv = args.firstOrNull() ?: return null
        val cid = source.classIdOf("Ljava/io/CharArrayWriter;")
        return when (mn) {
            "<init>" -> {
                val cap = if (params.firstOrNull() == "I") args.getOrNull(1)?.intVal?.toInt() else 32
                if (cap != null && cap < 0) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) { it.copy(stringContent = "") }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "write", "append" -> {
                val p0 = params.firstOrNull()
                val a1 = args.getOrNull(1)
                val add: String? = when {
                    p0 == "I" || p0 == "C" -> a1?.intVal?.toInt()?.toChar()?.toString()
                    p0 == "Ljava/lang/CharSequence;" || p0 == "Ljava/lang/String;" -> {
                        val base = if (a1?.isDefNull == true) "null" else DomainOps.exactStringOf(a1, ctx.heap)
                        if (base != null && params.size == 3) {
                            val off = args.getOrNull(2)?.intVal?.toInt()
                            val arg3 = args.getOrNull(3)?.intVal?.toInt()
                            if (off != null && arg3 != null) {
                                val end = if (mn == "write") off + arg3 else arg3
                                if (off < 0 || end < off || end > base.length) {
                                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                                }
                                base.substring(off, end)
                            } else null
                        } else base
                    }
                    p0 == "[C" -> {
                        val arrObj = a1?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                        val len = arrObj?.arrayLength
                        val off = if (params.size >= 3) args.getOrNull(2)?.intVal?.toInt() else 0
                        val cnt = if (params.size >= 3) args.getOrNull(3)?.intVal?.toInt() else len
                        if (arrObj != null && len != null && off != null && cnt != null) {
                            if (off < 0 || cnt < 0 || off.toLong() + cnt.toLong() > len.toLong()) {
                                return ModelOutcome.Throws(source.internClassId("Ljava/lang/IndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            val chars = CharArray(cnt)
                            var ok = true
                            for (k in 0 until cnt) {
                                val c = arrObj.arrayElems[off + k]?.intVal?.toInt()
                                    ?: if ((arrObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) 0 else { ok = false; break }
                                chars[k] = c.toChar()
                            }
                            if (ok) String(chars) else null
                        } else null
                    }
                    else -> null
                }
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) { obj ->
                    obj.copy(stringContent = if (obj.stringContent != null && add != null) obj.stringContent + add else null)
                }
                emitOne(ctx, if (mn == "append") recv else SymVal.UNKNOWN)
            }
            "toString" -> {
                ctx.mayThrow = false
                val s = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                emitOne(ctx, if (s != null) SymVal.strConst(s) else SymVal.NON_NULL_UNKNOWN)
            }
            "toCharArray" -> {
                ctx.mayThrow = false
                val s = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                val id = ctx.allocSiteId()
                if (s != null) {
                    var elems = PersistentIntMap.empty<SymVal>()
                    for (k in s.indices) elems = elems.put(k, SymVal.intConst(s[k].code.toLong()))
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[C"), arrayElems = elems, arrayLength = s.length, stringContent = s, flags = ObjFlags.FRESH_LOCAL_NEW))
                } else {
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[C")))
                }
                emitOne(ctx, SymVal.obj(id))
            }
            "size" -> {
                ctx.mayThrow = false
                val s = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                emitOne(ctx, if (s != null) SymVal.intConst(s.length.toLong()) else SymVal.NON_NEG_INT)
            }
            "reset" -> {
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) { it.copy(stringContent = "") }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "flush", "close" -> {
                ctx.mayThrow = false
                emitOne(ctx, SymVal.UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelBase64(ctx: CallCtx): ModelOutcome? {
        return when (ctx.dc) {
            "Ljava/util/Base64;" -> modelJavaBase64Factory(ctx)
            "Ljava/util/Base64\$Encoder;" -> modelJavaBase64Encoder(ctx)
            "Ljava/util/Base64\$Decoder;" -> modelJavaBase64Decoder(ctx)
            "Landroid/util/Base64;" -> modelAndroidBase64(ctx)
            else -> null
        }
    }

    private fun modelJavaBase64Factory(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val id = ctx.allocSiteId()
        return when (mn) {
            "getEncoder", "getUrlEncoder", "getMimeEncoder" -> {
                val mode = when (mn) {
                    "getUrlEncoder" -> "url"
                    "getMimeEncoder" -> "mime"
                    else -> "basic"
                }
                val fields = HashMap<String, SymVal>(4)
                fields["\$b64Mode"] = SymVal.strConst(mode)
                fields["\$b64Pad"] = SymVal.intConst(1L)
                if (mn == "getMimeEncoder") {
                    if (args.size >= 2) {
                        val ll = args[0].intVal?.toInt()
                        val sepArg = args[1]
                        if (sepArg.isDefNull) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val sepBytes = extractConcreteByteSlice(sepArg, null, null, ctx.heap)
                        if (sepBytes != null) {
                            try {
                                java.util.Base64.getMimeEncoder(ll ?: 76, sepBytes)
                            } catch (_: IllegalArgumentException) {
                                return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            fields["\$b64Sep"] = sepArg
                        }
                        if (ll != null) fields["\$b64LineLen"] = SymVal.intConst(ll.toLong())
                    } else {
                        fields["\$b64LineLen"] = SymVal.intConst(76L)
                    }
                }
                ctx.mayThrow = false
                ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/util/Base64\$Encoder;"), fields = fields, flags = ObjFlags.FRESH_LOCAL_NEW))
                emitOne(ctx, SymVal.obj(id))
            }
            "getDecoder", "getUrlDecoder", "getMimeDecoder" -> {
                val mode = when (mn) {
                    "getUrlDecoder" -> "url"
                    "getMimeDecoder" -> "mime"
                    else -> "basic"
                }
                ctx.mayThrow = false
                ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/util/Base64\$Decoder;"), fields = mapOf("\$b64Mode" to SymVal.strConst(mode)), flags = ObjFlags.FRESH_LOCAL_NEW))
                emitOne(ctx, SymVal.obj(id))
            }
            else -> null
        }
    }

    private fun buildJavaBase64Encoder(encObj: HeapObj?, heap: PersistentIntMap<HeapObj>): java.util.Base64.Encoder {
        val mode = encObj?.fields?.get("\$b64Mode")?.strVal ?: "basic"
        val pad = encObj?.fields?.get("\$b64Pad")?.intVal != 0L
        var enc = when (mode) {
            "url" -> java.util.Base64.getUrlEncoder()
            "mime" -> {
                val ll = encObj?.fields?.get("\$b64LineLen")?.intVal?.toInt()
                val sepArg = encObj?.fields?.get("\$b64Sep")
                val sep = sepArg?.let { extractConcreteByteSlice(it, null, null, heap) }
                if (ll != null && sep != null) java.util.Base64.getMimeEncoder(ll, sep) else java.util.Base64.getMimeEncoder()
            }
            else -> java.util.Base64.getEncoder()
        }
        if (!pad) enc = enc.withoutPadding()
        return enc
    }

    private fun modelJavaBase64Encoder(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val encObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
        when (mn) {
            "withoutPadding" -> {
                ctx.mayThrow = false
                val id = ctx.allocSiteId()
                val nextFields = (encObj?.fields ?: emptyMap()) + ("\$b64Pad" to SymVal.intConst(0L))
                ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/util/Base64\$Encoder;"), fields = nextFields, flags = ObjFlags.FRESH_LOCAL_NEW))
                return emitOne(ctx, SymVal.obj(id))
            }
            "encode", "encodeToString" -> {
                val srcArg = args.getOrNull(1)
                if (srcArg == null || srcArg.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val t = DomainOps.combinedTaint(srcArg, ctx.heap)
                val tags = DomainOps.combinedSourceTags(srcArg, ctx.heap)
                val srcBytes = extractConcreteByteSlice(srcArg, null, null, ctx.heap)
                if (ctx.params.size == 2 && ctx.params[1] == "[B") {
                    val dstArg = args.getOrNull(2)
                    if (dstArg == null || dstArg.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val dstObj = if (dstArg.objId >= 0) ctx.heap[dstArg.objId] else null
                    val dstLen = dstObj?.arrayLength
                    if (srcBytes != null && dstObj != null && dstLen != null) {
                        val enc = buildJavaBase64Encoder(encObj, ctx.heap)
                        val encoded = enc.encode(srcBytes)
                        if (dstLen < encoded.size) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        var elems = dstObj.arrayElems
                        for (k in encoded.indices) elems = elems.put(k, SymVal.intConst(encoded[k].toLong(), t, tags))
                        ctx.heap = ctx.heap.put(dstArg.objId, dstObj.copy(arrayElems = elems, taint = dstObj.taint or t, sourceTags = dstObj.sourceTags + tags))
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.intConst(encoded.size.toLong()))
                    }
                    return emitOne(ctx, SymVal.NON_NEG_INT)
                }
                if (srcBytes != null && ctx.params.firstOrNull() == "[B") {
                    ctx.mayThrow = false
                    val enc = buildJavaBase64Encoder(encObj, ctx.heap)
                    return if (mn == "encodeToString") {
                        emitOne(ctx, SymVal.strConst(enc.encodeToString(srcBytes), t).copy(sourceTags = tags))
                    } else {
                        emitOne(ctx, allocConcreteByteArray(enc.encode(srcBytes), ctx, t, tags))
                    }
                }
                if (ctx.retDesc == "[B") {
                    val id = ctx.allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), taint = t, sourceTags = tags))
                    return emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
                }
                return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
            }
            else -> return null
        }
    }

    private fun modelJavaBase64Decoder(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val decObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
        val mode = decObj?.fields?.get("\$b64Mode")?.strVal ?: "basic"
        val decoder = when (mode) {
            "url" -> java.util.Base64.getUrlDecoder()
            "mime" -> java.util.Base64.getMimeDecoder()
            else -> java.util.Base64.getDecoder()
        }
        if (mn != "decode") return null
        val srcArg = args.getOrNull(1)
        if (srcArg == null || srcArg.isDefNull) {
            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        val t = DomainOps.combinedTaint(srcArg, ctx.heap)
        val tags = DomainOps.combinedSourceTags(srcArg, ctx.heap)
        val p0 = ctx.params.firstOrNull()
        val srcBytes: ByteArray? = when (p0) {
            "Ljava/lang/String;" -> DomainOps.exactStringOf(srcArg, ctx.heap)?.toByteArray(Charsets.ISO_8859_1)
            "[B" -> extractConcreteByteSlice(srcArg, null, null, ctx.heap)
            else -> null
        }
        if (ctx.params.size == 2 && ctx.params[1] == "[B") {
            val dstArg = args.getOrNull(2)
            if (dstArg == null || dstArg.isDefNull) {
                return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
            }
            val dstObj = if (dstArg.objId >= 0) ctx.heap[dstArg.objId] else null
            val dstLen = dstObj?.arrayLength
            if (srcBytes != null && dstObj != null && dstLen != null) {
                val decoded = try {
                    decoder.decode(srcBytes)
                } catch (_: IllegalArgumentException) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (dstLen < decoded.size) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                var elems = dstObj.arrayElems
                for (k in decoded.indices) elems = elems.put(k, SymVal.intConst(decoded[k].toLong(), t, tags))
                ctx.heap = ctx.heap.put(dstArg.objId, dstObj.copy(arrayElems = elems, taint = dstObj.taint or t, sourceTags = dstObj.sourceTags + tags))
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.intConst(decoded.size.toLong()))
            }
            return emitOne(ctx, SymVal.NON_NEG_INT)
        }
        if (srcBytes != null) {
            val decoded = try {
                if (p0 == "Ljava/lang/String;") decoder.decode(DomainOps.exactStringOf(srcArg, ctx.heap)!!)
                else decoder.decode(srcBytes)
            } catch (_: IllegalArgumentException) {
                return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
            }
            ctx.mayThrow = false
            return emitOne(ctx, allocConcreteByteArray(decoded, ctx, t, tags))
        }
        if (ctx.retDesc == "[B") {
            val id = ctx.allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), taint = t, sourceTags = tags))
            return emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
        }
        return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
    }

    private fun androidBase64EncodeBytes(input: ByteArray, flags: Int): ByteArray {
        val noPadding = (flags and 1) != 0
        val noWrap = (flags and 2) != 0
        val crlf = (flags and 4) != 0
        val urlSafe = (flags and 8) != 0
        var enc = if (urlSafe) java.util.Base64.getUrlEncoder() else java.util.Base64.getEncoder()
        if (noPadding) enc = enc.withoutPadding()
        val raw = enc.encode(input)
        if (noWrap) return raw
        val sep = if (crlf) byteArrayOf('\r'.code.toByte(), '\n'.code.toByte()) else byteArrayOf('\n'.code.toByte())
        val out = java.io.ByteArrayOutputStream(raw.size + (raw.size / 76 + 1) * sep.size)
        var i = 0
        while (i < raw.size) {
            val end = minOf(i + 76, raw.size)
            out.write(raw, i, end - i)
            out.write(sep)
            i = end
        }
        return out.toByteArray()
    }

    private fun androidBase64DecodeBytes(input: ByteArray, flags: Int): ByteArray? {
        val urlSafe = (flags and 8) != 0
        val cleaned = ByteArray(input.size)
        var n = 0
        var padSeen = false
        for (b in input) {
            val c = b.toInt() and 0xFF
            if (c == ' '.code || c == '\t'.code || c == '\r'.code || c == '\n'.code) continue
            if (c == '='.code) {
                padSeen = true
                cleaned[n++] = b
                continue
            }
            if (padSeen) return null
            val valid = (c in 'A'.code..'Z'.code) || (c in 'a'.code..'z'.code) || (c in '0'.code..'9'.code) ||
                if (urlSafe) (c == '-'.code || c == '_'.code) else (c == '+'.code || c == '/'.code)
            if (!valid) return null
            cleaned[n++] = b
        }
        val slice = cleaned.copyOf(n)
        return try {
            val dec = if (urlSafe) java.util.Base64.getUrlDecoder() else java.util.Base64.getDecoder()
            dec.decode(slice)
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private fun modelAndroidBase64(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val a0 = args.getOrNull(0) ?: return null
        if (a0.isDefNull) {
            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        val t = DomainOps.combinedTaint(a0, ctx.heap)
        val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
        val hasOffLen = params.size == 4
        val flags = (if (hasOffLen) args.getOrNull(3) else args.getOrNull(1))?.intVal?.toInt()
        when (mn) {
            "encode", "encodeToString" -> {
                val off = if (hasOffLen) args.getOrNull(1)?.intVal?.toInt() else 0
                val len = if (hasOffLen) args.getOrNull(2)?.intVal?.toInt() else null
                val srcBytes = extractConcreteByteSlice(a0, off, len, ctx.heap)
                if (srcBytes != null && flags != null) {
                    val outBytes = androidBase64EncodeBytes(srcBytes, flags)
                    ctx.mayThrow = false
                    return if (mn == "encodeToString") {
                        emitOne(ctx, SymVal.strConst(String(outBytes, Charsets.US_ASCII), t).copy(sourceTags = tags))
                    } else {
                        emitOne(ctx, allocConcreteByteArray(outBytes, ctx, t, tags))
                    }
                }
            }
            "decode" -> {
                val srcBytes: ByteArray? = when (params.firstOrNull()) {
                    "Ljava/lang/String;" -> DomainOps.exactStringOf(a0, ctx.heap)?.toByteArray(Charsets.US_ASCII)
                    "[B" -> {
                        val off = if (hasOffLen) args.getOrNull(1)?.intVal?.toInt() else 0
                        val len = if (hasOffLen) args.getOrNull(2)?.intVal?.toInt() else null
                        extractConcreteByteSlice(a0, off, len, ctx.heap)
                    }
                    else -> null
                }
                if (srcBytes != null && flags != null) {
                    val decoded = androidBase64DecodeBytes(srcBytes, flags)
                        ?: return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    ctx.mayThrow = false
                    return emitOne(ctx, allocConcreteByteArray(decoded, ctx, t, tags))
                }
            }
        }
        if (ctx.retDesc == "[B") {
            val id = ctx.allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), taint = t, sourceTags = tags))
            return emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
        }
        return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
    }

    private fun modelJavaNetUriInit(ctx: CallCtx): ModelOutcome {
        val args = ctx.args
        val recv = args.firstOrNull() ?: return emitOne(ctx, SymVal.UNKNOWN)
        val uriCid = source.classIdOf("Ljava/net/URI;")
        var t = 0L
        val tags = LinkedHashSet<String>()
        for (k in 1 until args.size) {
            t = t or DomainOps.combinedTaint(args[k], ctx.heap)
            tags.addAll(DomainOps.combinedSourceTags(args[k], ctx.heap))
        }
        if (args.size == 2 && args[1].isDefNull) {
            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        fun argStrOrNull(i: Int): Pair<Boolean, String?> {
            val a = args.getOrNull(i) ?: return true to null
            if (a.isDefNull) return true to null
            val s = DomainOps.exactStringOf(a, ctx.heap)
            return if (s != null) true to s else false to null
        }
        val constructed: URI? = try {
            when (args.size) {
                2 -> {
                    val (ok, s) = argStrOrNull(1)
                    if (ok && s != null) URI(s) else null
                }
                4 -> {
                    val (ok1, sc) = argStrOrNull(1)
                    val (ok2, ssp) = argStrOrNull(2)
                    val (ok3, fr) = argStrOrNull(3)
                    if (ok1 && ok2 && ok3) URI(sc, ssp, fr) else null
                }
                5 -> {
                    val (ok1, sc) = argStrOrNull(1)
                    val (ok2, h) = argStrOrNull(2)
                    val (ok3, p) = argStrOrNull(3)
                    val (ok4, fr) = argStrOrNull(4)
                    if (ok1 && ok2 && ok3 && ok4) URI(sc, h, p, fr) else null
                }
                6 -> {
                    val (ok1, sc) = argStrOrNull(1)
                    val (ok2, au) = argStrOrNull(2)
                    val (ok3, p) = argStrOrNull(3)
                    val (ok4, q) = argStrOrNull(4)
                    val (ok5, fr) = argStrOrNull(5)
                    if (ok1 && ok2 && ok3 && ok4 && ok5) URI(sc, au, p, q, fr) else null
                }
                8 -> {
                    val (ok1, sc) = argStrOrNull(1)
                    val (ok2, ui) = argStrOrNull(2)
                    val (ok3, h) = argStrOrNull(3)
                    val port = args[4].intVal?.toInt()
                    val (ok5, p) = argStrOrNull(5)
                    val (ok6, q) = argStrOrNull(6)
                    val (ok7, fr) = argStrOrNull(7)
                    if (ok1 && ok2 && ok3 && port != null && ok5 && ok6 && ok7) URI(sc, ui, h, port, p, q, fr) else null
                }
                else -> null
            }
        } catch (_: java.net.URISyntaxException) {
            return ModelOutcome.Throws(source.internClassId("Ljava/net/URISyntaxException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        if (constructed != null) {
            ctx.mayThrow = false
            val s = constructed.toString()
            ctx.updateOrCreateObj(recv.objId, uriCid) {
                it.copy(fields = it.fields - "\$template", stringContent = s, taint = it.taint or t, sourceTags = it.sourceTags + tags)
            }
        } else {
            val tmpl = when (args.size) {
                2 -> DomainOps.stringOrTemplateOf(args[1], ctx.heap)
                4 -> {
                    val sc = DomainOps.stringOrTemplateOf(args[1], ctx.heap)
                    val ssp = DomainOps.stringOrTemplateOf(args[2], ctx.heap)
                    val fr = DomainOps.stringOrTemplateOf(args[3], ctx.heap)
                    if (sc != null && ssp != null) "$sc:$ssp${if (fr != null) "#$fr" else ""}" else null
                }
                5 -> {
                    val sc = DomainOps.stringOrTemplateOf(args[1], ctx.heap)
                    val h = DomainOps.stringOrTemplateOf(args[2], ctx.heap)
                    val p = DomainOps.stringOrTemplateOf(args[3], ctx.heap)
                    val fr = DomainOps.stringOrTemplateOf(args[4], ctx.heap)
                    if (sc != null && p != null) "$sc://${h.orEmpty()}$p${if (fr != null) "#$fr" else ""}" else null
                }
                6 -> {
                    val sc = DomainOps.stringOrTemplateOf(args[1], ctx.heap)
                    val au = DomainOps.stringOrTemplateOf(args[2], ctx.heap)
                    val p = DomainOps.stringOrTemplateOf(args[3], ctx.heap)
                    val q = DomainOps.stringOrTemplateOf(args[4], ctx.heap)
                    val fr = DomainOps.stringOrTemplateOf(args[5], ctx.heap)
                    if (sc != null && p != null) "$sc://${au.orEmpty()}$p${if (q != null) "?$q" else ""}${if (fr != null) "#$fr" else ""}" else null
                }
                else -> null
            }
            ctx.updateOrCreateObj(recv.objId, uriCid) {
                val nextFields = if (tmpl != null) it.fields + ("\$template" to SymVal.strConst(tmpl)) else it.fields
                it.copy(fields = nextFields, taint = it.taint or t, sourceTags = it.sourceTags + tags)
            }
        }
        return emitOne(ctx, SymVal.UNKNOWN)
    }

    private fun modelJavaNetUri(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        val uriCid = source.classIdOf("Ljava/net/URI;")
        fun allocUriObj(u: URI, t: Long, tags: Set<String>): SymVal {
            val s = u.toString()
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(concreteClassId = uriCid, stringContent = s, taint = t, sourceTags = tags, flags = ObjFlags.FRESH_LOCAL_NEW)
            )
            return SymVal.obj(id, t).copy(strVal = s, sourceTags = tags)
        }
        return when (mn) {
            "<init>" -> modelJavaNetUriInit(ctx)
            "create" -> {
                val a0 = args.getOrNull(0)
                if (a0 == null || a0.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                if (s != null) {
                    val u = try {
                        URI.create(s)
                    } catch (_: IllegalArgumentException) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, allocUriObj(u, t, tags))
                }
                val tmpl = DomainOps.stringOrTemplateOf(a0, ctx.heap)
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(uriCid, fields = if (tmpl != null) mapOf("\$template" to SymVal.strConst(tmpl)) else emptyMap(), taint = t, sourceTags = tags)
                )
                emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
            }
            "resolve", "relativize" -> {
                val a0 = args.getOrNull(0)
                val a1 = args.getOrNull(1)
                if (a1 == null || a1.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val base = DomainOps.exactStringOf(a0, ctx.heap)
                val rel = DomainOps.exactStringOf(a1, ctx.heap)
                val t = DomainOps.combinedTaint(a0, ctx.heap) or DomainOps.combinedTaint(a1, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap) + DomainOps.combinedSourceTags(a1, ctx.heap)
                if (base != null && rel != null) {
                    val outUri = try {
                        val bu = URI(base)
                        if (mn == "resolve") {
                            if (ctx.params.firstOrNull() == "Ljava/lang/String;") bu.resolve(rel) else bu.resolve(URI(rel))
                        } else {
                            bu.relativize(URI(rel))
                        }
                    } catch (_: IllegalArgumentException) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    } catch (_: java.net.URISyntaxException) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, allocUriObj(outUri, t, tags))
                }
                val bT = DomainOps.stringOrTemplateOf(a0, ctx.heap)
                val rT = DomainOps.stringOrTemplateOf(a1, ctx.heap)
                val tmpl = if (mn == "resolve" && bT != null && rT != null) {
                    if (rT.startsWith("http://") || rT.startsWith("https://")) rT else "${bT.trimEnd('/')}/${rT.trimStart('/')}"
                } else null
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(uriCid, fields = if (tmpl != null) mapOf("\$template" to SymVal.strConst(tmpl)) else emptyMap(), taint = t, sourceTags = tags)
                )
                emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
            }
            "normalize", "parseServerAuthority" -> {
                val a0 = args.firstOrNull()
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                if (s != null) {
                    val outUri = try {
                        val u = URI(s)
                        if (mn == "normalize") u.normalize() else u.parseServerAuthority()
                    } catch (_: java.net.URISyntaxException) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/net/URISyntaxException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, allocUriObj(outUri, t, tags))
                }
                if (mn == "normalize") ctx.mayThrow = false
                emitOne(ctx, a0 ?: SymVal.NON_NULL_UNKNOWN)
            }
            "toURL" -> {
                val a0 = args.firstOrNull()
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                if (s != null) {
                    val urlStr = try {
                        URI(s).toURL().toExternalForm()
                    } catch (_: IllegalArgumentException) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    } catch (_: java.net.MalformedURLException) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/net/MalformedURLException;"), ctx.heap, ctx.statics, ctx.crypto)
                    } catch (_: java.net.URISyntaxException) {
                        null
                    }
                    if (urlStr != null) {
                        ctx.mayThrow = false
                        val id = allocSiteId()
                        ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/net/URL;"), stringContent = urlStr, taint = t, sourceTags = tags))
                        return emitOne(ctx, SymVal.obj(id, t).copy(strVal = urlStr, sourceTags = tags))
                    }
                }
                val tmpl = DomainOps.stringOrTemplateOf(a0, ctx.heap)
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(source.classIdOf("Ljava/net/URL;"), fields = if (tmpl != null) mapOf("\$template" to SymVal.strConst(tmpl)) else emptyMap(), stringContent = s, taint = t, sourceTags = tags)
                )
                emitOne(ctx, SymVal.obj(id, t).copy(strVal = s, sourceTags = tags))
            }
            "equals" -> {
                ctx.mayThrow = false
                val a0 = args.getOrNull(0)
                val a1 = args.getOrNull(1)
                if (a1 == null || a1.isDefNull) return emitOne(ctx, SymVal.intConst(0L))
                if (a0 != null && a0.objId >= 0 && a0.objId == a1.objId) return emitOne(ctx, SymVal.intConst(1L))
                val o1Cid = if (a1.objId >= 0) ctx.heap[a1.objId]?.concreteClassId ?: -1 else -1
                if (o1Cid >= 0 && source.classDescriptor(o1Cid) != "Ljava/net/URI;") return emitOne(ctx, SymVal.intConst(0L))
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val s1 = DomainOps.exactStringOf(a1, ctx.heap)
                if (s0 != null && s1 != null) {
                    val eq = runCatching { URI(s0) == URI(s1) }.getOrNull()
                    if (eq != null) return emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "hashCode" -> {
                ctx.mayThrow = false
                val s = DomainOps.exactStringOf(args.firstOrNull(), ctx.heap)
                val h = s?.let { runCatching { URI(it).hashCode() }.getOrNull() }
                emitOne(ctx, if (h != null) SymVal.intConst(h.toLong()) else SymVal.INT_UNKNOWN)
            }
            "compareTo" -> {
                val a0 = args.getOrNull(0)
                val a1 = args.getOrNull(1)
                if (a1 == null || a1.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val s1 = DomainOps.exactStringOf(a1, ctx.heap)
                if (s0 != null && s1 != null) {
                    val cmp = runCatching { URI(s0).compareTo(URI(s1)) }.getOrNull()
                    if (cmp != null) {
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.intConst(cmp.toLong()))
                    }
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "getPort" -> {
                ctx.mayThrow = false
                val s = DomainOps.exactStringOf(args.firstOrNull(), ctx.heap)
                val port = s?.let { runCatching { URI(it).port }.getOrNull() }
                emitOne(ctx, if (port != null) SymVal.intConst(port.toLong()) else SymVal.INT_UNKNOWN)
            }
            "isAbsolute", "isOpaque" -> {
                ctx.mayThrow = false
                val s = DomainOps.exactStringOf(args.firstOrNull(), ctx.heap)
                val b = s?.let { runCatching { val u = URI(it); if (mn == "isAbsolute") u.isAbsolute else u.isOpaque }.getOrNull() }
                emitOne(ctx, if (b != null) SymVal.intConst(if (b) 1L else 0L) else SymVal.BOOL_UNKNOWN)
            }
            "toString", "toASCIIString",
            "getScheme", "getRawSchemeSpecificPart", "getSchemeSpecificPart",
            "getRawAuthority", "getAuthority", "getRawUserInfo", "getUserInfo",
            "getHost", "getRawPath", "getPath", "getRawQuery", "getQuery",
            "getRawFragment", "getFragment" -> {
                ctx.mayThrow = false
                val a0 = args.firstOrNull()
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                if (s != null) {
                    val u = runCatching { URI(s) }.getOrNull()
                    if (u != null) {
                        val part: String? = when (mn) {
                            "toString" -> u.toString()
                            "toASCIIString" -> u.toASCIIString()
                            "getScheme" -> u.scheme
                            "getRawSchemeSpecificPart" -> u.rawSchemeSpecificPart
                            "getSchemeSpecificPart" -> u.schemeSpecificPart
                            "getRawAuthority" -> u.rawAuthority
                            "getAuthority" -> u.authority
                            "getRawUserInfo" -> u.rawUserInfo
                            "getUserInfo" -> u.userInfo
                            "getHost" -> u.host
                            "getRawPath" -> u.rawPath
                            "getPath" -> u.path
                            "getRawQuery" -> u.rawQuery
                            "getQuery" -> u.query
                            "getRawFragment" -> u.rawFragment
                            "getFragment" -> u.fragment
                            else -> null
                        }
                        return emitOne(ctx, if (part != null) SymVal.strConst(part, t).copy(sourceTags = tags) else SymVal.NULL)
                    }
                }
                emitOne(ctx, SymVal(nullness = if (mn == "toString" || mn == "toASCIIString") Nullness.NON_NULL else Nullness.MAYBE_NULL, taint = t, sourceTags = tags))
            }
            else -> null
        }
    }

    private fun modelContentUris(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val a0 = args.getOrNull(0)
        val a1 = args.getOrNull(1)
        if (a0 == null || a0.isDefNull) {
            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        val uriStr = DomainOps.exactStringOf(a0, ctx.heap)
        val t = DomainOps.combinedTaint(a0, ctx.heap) or DomainOps.combinedTaint(a1, ctx.heap)
        val tags = DomainOps.combinedSourceTags(a0, ctx.heap) + DomainOps.combinedSourceTags(a1, ctx.heap)
        fun isOpaqueUri(s: String): Boolean {
            val colon = s.indexOf(':')
            return colon > 0 && (colon + 1 >= s.length || s[colon + 1] != '/')
        }
        fun extractLastSegment(s: String): String? {
            val noFrag = s.substringBefore('#')
            val noQuery = noFrag.substringBefore('?')
            val pathPart = when {
                "://" in noQuery -> {
                    val afterAuth = noQuery.substringAfter("://")
                    val slash = afterAuth.indexOf('/')
                    if (slash >= 0) afterAuth.substring(slash) else ""
                }
                ":" in noQuery -> noQuery.substringAfter(':')
                else -> noQuery
            }
            val segs = pathPart.split('/').filter { it.isNotEmpty() }
            return segs.lastOrNull()?.let { runCatching { java.net.URLDecoder.decode(it, "UTF-8") }.getOrDefault(it) }
        }
        return when (mn) {
            "parseId" -> {
                if (uriStr != null) {
                    if (isOpaqueUri(uriStr)) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/UnsupportedOperationException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val last = extractLastSegment(uriStr)
                    if (last == null) {
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.intConst(-1L, t, tags))
                    }
                    val parsed = try {
                        java.lang.Long.parseLong(last)
                    } catch (_: NumberFormatException) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(parsed, t, tags))
                }
                emitOne(ctx, SymVal.INT_UNKNOWN.withTaint(t, tags))
            }
            "withAppendedId" -> {
                val idVal = a1?.intVal
                val idStr = idVal?.toString()
                val nextStr = if (uriStr != null && idStr != null) {
                    val fragIdx = uriStr.indexOf('#')
                    val qIdx = uriStr.indexOf('?')
                    val cut = listOf(fragIdx, qIdx).filter { it >= 0 }.minOrNull() ?: uriStr.length
                    val head = uriStr.substring(0, cut)
                    val tail = uriStr.substring(cut)
                    val sep = if (head.endsWith("/")) "" else "/"
                    "$head$sep$idStr$tail"
                } else null
                ctx.mayThrow = false
                val oid = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(oid, HeapObj(source.classIdOf("Landroid/net/Uri;"), stringContent = nextStr, taint = t, sourceTags = tags, flags = ObjFlags.FRESH_LOCAL_NEW))
                emitOne(ctx, SymVal.obj(oid, t).copy(strVal = nextStr, sourceTags = tags))
            }
            "appendId" -> {
                val idVal = a1?.intVal
                if (idVal != null && a0.objId >= 0) {
                    ctx.updateObj(a0.objId) { obj ->
                        val curPath = obj.fields["\$uriPath"]?.strVal ?: obj.stringContent ?: ""
                        val sep = if (curPath.endsWith("/")) "" else "/"
                        val nextPath = "$curPath$sep$idVal"
                        obj.copy(
                            fields = obj.fields + ("\$uriPath" to SymVal.strConst(nextPath)),
                            stringContent = obj.stringContent?.let {
                                val f = it.indexOf('#'); val q = it.indexOf('?')
                                val cut = listOf(f, q).filter { x -> x >= 0 }.minOrNull() ?: it.length
                                val h = it.substring(0, cut); val tl = it.substring(cut)
                                "$h${if (h.endsWith("/")) "" else "/"}$idVal$tl"
                            }
                        )
                    }
                }
                ctx.mayThrow = false
                emitOne(ctx, a0)
            }
            "removeId" -> {
                if (uriStr != null) {
                    if (isOpaqueUri(uriStr)) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/UnsupportedOperationException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val last = extractLastSegment(uriStr)
                    if (last == null || last.toLongOrNull() == null) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val fIdx = uriStr.indexOf('#')
                    val qIdx = uriStr.indexOf('?')
                    val cut = listOf(fIdx, qIdx).filter { it >= 0 }.minOrNull() ?: uriStr.length
                    val head = uriStr.substring(0, cut).trimEnd('/')
                    val tail = uriStr.substring(cut)
                    val lastSlash = head.lastIndexOf('/')
                    val stripped = if (lastSlash >= 0) head.substring(0, lastSlash) + tail else head + tail
                    ctx.mayThrow = false
                    val oid = ctx.allocSiteId()
                    ctx.heap = ctx.heap.put(oid, HeapObj(source.classIdOf("Landroid/net/Uri;"), stringContent = stripped, taint = t, sourceTags = tags, flags = ObjFlags.FRESH_LOCAL_NEW))
                    return emitOne(ctx, SymVal.obj(oid, t).copy(strVal = stripped, sourceTags = tags))
                }
                val oid = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(oid, HeapObj(source.classIdOf("Landroid/net/Uri;"), taint = t, sourceTags = tags))
                emitOne(ctx, SymVal.obj(oid, t).copy(sourceTags = tags))
            }
            else -> null
        }
    }

    private fun modelUriMatcher(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val cid = source.classIdOf("Landroid/content/UriMatcher;")
        return when (mn) {
            "<init>" -> {
                val code = args.getOrNull(1)?.intVal ?: -1L
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) {
                    it.copy(fields = it.fields + ("\$noMatch" to SymVal.intConst(code)), listEntries = emptyList())
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "addURI" -> {
                val authArg = args.getOrNull(1)
                val pathArg = args.getOrNull(2)
                val codeVal = args.getOrNull(3)?.intVal?.toInt()
                if (codeVal != null && codeVal < 0) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val auth = if (authArg == null || authArg.isDefNull) "" else DomainOps.exactStringOf(authArg, ctx.heap)
                val path = if (pathArg == null || pathArg.isDefNull) "" else DomainOps.exactStringOf(pathArg, ctx.heap)
                if (auth != null && path != null && codeVal != null) {
                    ctx.mayThrow = false
                    val cleanPath = path.trimStart('/')
                    val rule = "$auth\u0000$cleanPath\u0000$codeVal"
                    ctx.updateOrCreateObj(recv.objId, cid) {
                        it.copy(listEntries = it.listEntries + SymVal.strConst(rule))
                    }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "match" -> {
                val uriArg = args.getOrNull(1)
                if (uriArg == null || uriArg.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val t = DomainOps.combinedTaint(uriArg, ctx.heap)
                val tags = DomainOps.combinedSourceTags(uriArg, ctx.heap)
                val uriStr = DomainOps.exactStringOf(uriArg, ctx.heap)
                val matcherObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (uriStr != null && matcherObj != null) {
                    val noMatch = matcherObj.fields["\$noMatch"]?.intVal ?: -1L
                    val noFrag = uriStr.substringBefore('#').substringBefore('?')
                    val auth: String
                    val pathSegs: List<String>
                    if ("://" in noFrag) {
                        val after = noFrag.substringAfter("://")
                        val slash = after.indexOf('/')
                        auth = if (slash >= 0) after.substring(0, slash) else after
                        val p = if (slash >= 0) after.substring(slash + 1) else ""
                        pathSegs = if (p.isEmpty()) emptyList() else p.split('/').filter { it.isNotEmpty() }
                    } else {
                        auth = ""
                        pathSegs = emptyList()
                    }
                    var bestCode = noMatch
                    var bestScore = -1L
                    for (entry in matcherObj.listEntries) {
                        val raw = entry.strVal ?: continue
                        val parts = raw.split('\u0000')
                        if (parts.size != 3) continue
                        val rAuth = parts[0]
                        val rPath = parts[1]
                        val rCode = parts[2].toLongOrNull() ?: continue
                        if (rAuth != auth && rAuth != "*") continue
                        val rSegs = if (rPath.isEmpty()) emptyList() else rPath.split('/').filter { it.isNotEmpty() }
                        if (rSegs.size != pathSegs.size) continue
                        var matched = true
                        var score = if (rAuth == auth) 3L else 1L
                        for (k in rSegs.indices) {
                            val rs = rSegs[k]
                            val ps = pathSegs[k]
                            score = score * 4L + when {
                                rs == ps -> 3L
                                rs == "#" && ps.isNotEmpty() && ps.all { it in '0'..'9' } -> 2L
                                rs == "*" -> 1L
                                else -> { matched = false; 0L }
                            }
                            if (!matched) break
                        }
                        if (matched && score >= bestScore) {
                            bestScore = score
                            bestCode = rCode
                        }
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(bestCode, t, tags))
                }
                ctx.mayThrow = false
                emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
            }
            else -> null
        }
    }

    private fun matchAndroidPattern(pattern: String, str: String, type: Int): Boolean = when (type) {
        0 -> str == pattern
        1 -> str.startsWith(pattern)
        4 -> str.endsWith(pattern)
        2 -> {
            val np = pattern.length
            val ns = str.length
            if (np == 0) ns == 0 else {
                var ip = 0
                var is_ = 0
                var nextChar = pattern[0]
                var matched = true
                while (ip < np && is_ < ns) {
                    var c = nextChar
                    ip++
                    nextChar = if (ip < np) pattern[ip] else '\u0000'
                    val escaped = c == '\\'
                    if (escaped) {
                        c = nextChar
                        ip++
                        nextChar = if (ip < np) pattern[ip] else '\u0000'
                    }
                    if (nextChar == '*') {
                        if (!escaped && c == '.') {
                            if (ip >= np - 1) { is_ = ns; break }
                            ip++
                            nextChar = pattern[ip]
                            if (nextChar == '\\') {
                                ip++
                                nextChar = if (ip < np) pattern[ip] else '\u0000'
                            }
                            do {
                                if (str[is_] == nextChar) break
                                is_++
                            } while (is_ < ns)
                            if (is_ == ns) { matched = false; break }
                            ip++
                            nextChar = if (ip < np) pattern[ip] else '\u0000'
                            is_++
                        } else {
                            do {
                                if (str[is_] != c) break
                                is_++
                            } while (is_ < ns)
                            ip++
                            nextChar = if (ip < np) pattern[ip] else '\u0000'
                        }
                    } else {
                        if (c != '.' && str[is_] != c) { matched = false; break }
                        is_++
                    }
                }
                if (!matched) false
                else if (ip >= np && is_ >= ns) true
                else ip == np - 2 && pattern[ip] == '.' && pattern[ip + 1] == '*'
            }
        }
        else -> runCatching { java.util.regex.Pattern.matches(pattern, str) }.getOrDefault(false)
    }

    private fun modelPatternMatcher(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
        val cid = source.classIdOf("Landroid/os/PatternMatcher;")
        return when (mn) {
            "<init>" -> {
                ctx.mayThrow = false
                if (ctx.params.size == 2 && ctx.params[0] == "Ljava/lang/String;") {
                    val p = args.getOrNull(1) ?: SymVal.NULL
                    val ty = args.getOrNull(2) ?: SymVal.intConst(0L)
                    ctx.updateOrCreateObj(recv.objId, cid) {
                        it.copy(fields = it.fields + ("\$pattern" to p) + ("\$type" to ty))
                    }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "getPath" -> {
                ctx.mayThrow = false
                emitOne(ctx, obj?.fields?.get("\$pattern") ?: SymVal.UNKNOWN)
            }
            "getType" -> {
                ctx.mayThrow = false
                emitOne(ctx, obj?.fields?.get("\$type") ?: SymVal.INT_UNKNOWN)
            }
            "describeContents" -> {
                ctx.mayThrow = false
                emitOne(ctx, SymVal.intConst(0L))
            }
            "toString" -> {
                ctx.mayThrow = false
                val p = obj?.fields?.get("\$pattern")?.let { DomainOps.exactStringOf(it, ctx.heap) }
                val ty = obj?.fields?.get("\$type")?.intVal?.toInt()
                if (p != null && ty != null) {
                    val label = when (ty) {
                        0 -> "LITERAL"
                        1 -> "PREFIX"
                        2 -> "GLOB"
                        3 -> "ADVANCED"
                        4 -> "SUFFIX"
                        else -> "? "
                    }
                    emitOne(ctx, SymVal.strConst("PatternMatcher{$label: $p}"))
                } else emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
            }
            "match" -> {
                ctx.mayThrow = false
                val target = args.getOrNull(1)
                if (target == null || target.isDefNull) return emitOne(ctx, SymVal.intConst(0L))
                val p = obj?.fields?.get("\$pattern")?.let { DomainOps.exactStringOf(it, ctx.heap) }
                val ty = obj?.fields?.get("\$type")?.intVal?.toInt()
                val s = DomainOps.exactStringOf(target, ctx.heap)
                if (p != null && ty != null && s != null) {
                    emitOne(ctx, SymVal.intConst(if (matchAndroidPattern(p, s, ty)) 1L else 0L))
                } else emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelMailTo(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val cid = source.classIdOf("Landroid/net/MailTo;")
        return when (mn) {
            "isMailTo" -> {
                ctx.mayThrow = false
                val a0 = args.firstOrNull()
                if (a0 == null || a0.isDefNull) return emitOne(ctx, SymVal.intConst(0L))
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                emitOne(ctx, if (s != null) SymVal.intConst(if (s.startsWith("mailto:")) 1L else 0L) else SymVal.BOOL_UNKNOWN)
            }
            "parse" -> {
                val a0 = args.firstOrNull()
                if (a0 == null || a0.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                if (s != null) {
                    if (!s.startsWith("mailto:")) {
                        return ModelOutcome.Throws(source.internClassId("Landroid/net/ParseException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val noFrag = s.removePrefix("mailto:").substringBefore('#')
                    val qIdx = noFrag.indexOf('?')
                    val addrPart = if (qIdx >= 0) noFrag.substring(0, qIdx) else noFrag
                    val queryPart = if (qIdx >= 0) noFrag.substring(qIdx + 1) else ""
                    val map = LinkedHashMap<String, SymVal>()
                    if (queryPart.isNotEmpty()) {
                        for (pair in queryPart.split('&')) {
                            if (pair.isEmpty()) continue
                            val eq = pair.indexOf('=')
                            val k = (if (eq >= 0) pair.substring(0, eq) else pair).lowercase(java.util.Locale.ROOT)
                            val v = if (eq >= 0) runCatching { java.net.URLDecoder.decode(pair.substring(eq + 1), "UTF-8") }.getOrDefault(pair.substring(eq + 1)) else ""
                            map[k] = SymVal.strConst(v)
                        }
                    }
                    if (addrPart.isNotEmpty()) {
                        val existing = map["to"]?.strVal
                        val combined = if (existing != null) "$existing, $addrPart" else addrPart
                        map["to"] = SymVal.strConst(combined)
                    }
                    ctx.mayThrow = false
                    val id = ctx.allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(cid, mapEntries = map, flags = ObjFlags.FRESH_LOCAL_NEW))
                    return emitOne(ctx, SymVal.obj(id))
                }
                val id = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(cid, flags = ObjFlags.FRESH_LOCAL_NEW))
                emitOne(ctx, SymVal.obj(id))
            }
            "getTo", "getCc", "getSubject", "getBody" -> {
                ctx.mayThrow = false
                val obj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val key = mn.removePrefix("get").lowercase(java.util.Locale.ROOT)
                emitOne(ctx, obj?.mapEntries?.get(key) ?: SymVal.NULL)
            }
            "getHeaders" -> {
                ctx.mayThrow = false
                val obj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val id = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/util/HashMap;"), mapEntries = obj?.mapEntries ?: emptyMap(), flags = ObjFlags.FRESH_LOCAL_NEW))
                emitOne(ctx, SymVal.obj(id))
            }
            "toString" -> {
                ctx.mayThrow = false
                val obj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null) {
                    val sb = StringBuilder("mailto:?")
                    for ((k, v) in obj.mapEntries) {
                        val vs = v.strVal ?: continue
                        sb.append(java.net.URLEncoder.encode(k, "UTF-8")).append('=').append(java.net.URLEncoder.encode(vs, "UTF-8")).append('&')
                    }
                    emitOne(ctx, SymVal.strConst(sb.toString()))
                } else emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelBootclasspathUtil(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc in LIST_CLASSES) {
            modelList(ctx)?.let { return it }
        }
        if (dc == "Ljava/util/Iterator;" || dc == "Ljava/util/ListIterator;" || dc == "Ljava/util/Enumeration;") {
            val recv = args.firstOrNull()
            val obj = if (recv != null && recv.objId >= 0) ctx.heap[recv.objId] else null
            return when (mn) {
                "hasNext", "hasMoreElements" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    if (obj == null) return emitOne(ctx, SymVal.INT_UNKNOWN)
                    val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                    when {
                        idx < obj.listEntries.size -> emitOne(ctx, SymVal.intConst(1L))
                        obj.listUnknown != null -> emitOne(ctx, SymVal.INT_UNKNOWN)
                        else -> emitOne(ctx, SymVal.intConst(0L))
                    }
                }
                "next", "nextElement" -> {
                    if (obj != null) {
                        val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                        if (idx < obj.listEntries.size) {
                            ctx.mayThrow = false
                            val elem = obj.listEntries[idx]
                            ctx.updateObj(recv!!.objId) {
                                it.copy(
                                    fields = it.fields +
                                        ("\$iterIdx" to SymVal.intConst((idx + 1).toLong())) +
                                        ("\$iterLastIdx" to SymVal.intConst(idx.toLong()))
                                )
                            }
                            return emitOne(ctx, elem)
                        }
                        obj.listUnknown?.let { return emitOne(ctx, it) }
                        return ModelOutcome.Throws(source.internClassId("Ljava/util/NoSuchElementException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    emitOne(ctx, SymVal.UNKNOWN)
                }
                "remove" -> {
                    if (obj != null) {
                        val lastIdx = obj.fields["\$iterLastIdx"]?.intVal?.toInt() ?: -1
                        if (lastIdx < 0 || lastIdx >= obj.listEntries.size) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalStateException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val removedElem = obj.listEntries[lastIdx]
                        val ownerOid = obj.fields["\$iterOwner"]?.objId ?: -1
                        val keyMode = obj.fields["\$iterKeyMode"]?.intVal == 1L
                        val curIdx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                        val nextIterEntries = obj.listEntries.toMutableList().apply { removeAt(lastIdx) }
                        ctx.updateObj(recv!!.objId) {
                            it.copy(
                                listEntries = nextIterEntries,
                                fields = it.fields +
                                    ("\$iterIdx" to SymVal.intConst((if (curIdx > lastIdx) curIdx - 1 else curIdx).toLong())) +
                                    ("\$iterLastIdx" to SymVal.intConst(-1L))
                            )
                        }
                        if (ownerOid >= 0) {
                            val ownerObj = ctx.heap[ownerOid]
                            if (ownerObj != null) {
                                if (keyMode) {
                                    val rmKey = mapKeyOf(removedElem, ctx.heap)
                                    if (rmKey != null) {
                                        ctx.updateObj(ownerOid) { it.copy(mapEntries = it.mapEntries - rmKey) }
                                    }
                                } else if (lastIdx in ownerObj.listEntries.indices) {
                                    ctx.updateObj(ownerOid) {
                                        it.copy(listEntries = it.listEntries.toMutableList().apply { removeAt(lastIdx) })
                                    }
                                }
                            }
                        }
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.UNKNOWN)
                    }
                    emitOne(ctx, SymVal.UNKNOWN)
                }
                "hasPrevious" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    if (obj == null) return emitOne(ctx, SymVal.INT_UNKNOWN)
                    val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                    emitOne(ctx, SymVal.intConst(if (idx > 0) 1L else 0L))
                }
                "previous" -> {
                    if (obj != null) {
                        val idx = (obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0) - 1
                        if (idx in obj.listEntries.indices) {
                            ctx.mayThrow = false
                            val elem = obj.listEntries[idx]
                            ctx.updateObj(recv!!.objId) {
                                it.copy(
                                    fields = it.fields +
                                        ("\$iterIdx" to SymVal.intConst(idx.toLong())) +
                                        ("\$iterLastIdx" to SymVal.intConst(idx.toLong()))
                                )
                            }
                            return emitOne(ctx, elem)
                        }
                        obj.listUnknown?.let { return emitOne(ctx, it) }
                        return ModelOutcome.Throws(source.internClassId("Ljava/util/NoSuchElementException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    emitOne(ctx, SymVal.UNKNOWN)
                }
                else -> emitOne(ctx, SymVal.UNKNOWN)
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
                    emitOne(ctx, SymVal.UNKNOWN)
                }
                "hasMoreTokens", "hasMoreElements" -> {
                    if (obj == null) return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                    val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                    when {
                        obj.listUnknown == null -> emitOne(ctx, SymVal.intConst(if (idx < obj.listEntries.size) 1L else 0L))
                        idx < obj.listEntries.size -> emitOne(ctx, SymVal.BOOL_UNKNOWN)
                        else -> emitOne(ctx, SymVal.intConst(0L))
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
                            return emitOne(ctx, elem)
                        }
                        obj.listUnknown?.let { return emitOne(ctx, it) }
                        return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = obj.taint, sourceTags = obj.sourceTags))
                    }
                    emitOne(ctx, SymVal.UNKNOWN)
                }
                "countTokens" -> {
                    if (obj != null && obj.listUnknown == null) {
                        val idx = obj.fields["\$iterIdx"]?.intVal?.toInt() ?: 0
                        emitOne(ctx, SymVal.intConst((obj.listEntries.size - idx).coerceAtLeast(0).toLong()))
                    } else {
                        emitOne(ctx, SymVal.NON_NEG_INT)
                    }
                }
                else -> emitOne(ctx, SymVal.UNKNOWN)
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
            return emitOne(ctx, out)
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
            return emitOne(ctx, out)
        }
        if (dc == "Ljava/nio/charset/Charset;" && mn == "forName" && args.isNotEmpty()) {
            val csName = DomainOps.exactStringOf(args[0], ctx.heap)
            if (csName != null && runCatching { java.nio.charset.Charset.isSupported(csName) }.getOrDefault(false)) {
                ctx.mayThrow = false
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), stringContent = csName))
                return emitOne(ctx, SymVal.obj(id))
            }
            return emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
        }
        if (dc == "Ljava/util/Properties;") {
            val recv = args.firstOrNull()
            when (mn) {
                "load" -> {
                    val srcArg = args.getOrNull(1)
                    val srcObj = srcArg?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val rawText = srcObj?.stringContent ?: srcArg?.strVal
                    if (rawText != null && recv != null && recv.objId >= 0) {
                        val parsed = java.util.Properties()
                        val loadedOk = try {
                            parsed.load(java.io.StringReader(rawText))
                            true
                        } catch (e: Exception) {
                            android.util.Log.d("RuntimeModels", "Failed to parse Properties resource", e)
                            false
                        }
                        if (loadedOk) {
                            val srcTaint = DomainOps.combinedTaint(srcArg, ctx.heap)
                            val srcTags = DomainOps.combinedSourceTags(srcArg, ctx.heap)
                            ctx.updateObj(recv.objId) { obj ->
                                val nextEntries = LinkedHashMap(obj.mapEntries)
                                for (k in parsed.stringPropertyNames()) {
                                    val v = parsed.getProperty(k)
                                    nextEntries[k] = SymVal.strConst(v, srcTaint).copy(sourceTags = srcTags)
                                }
                                obj.copy(
                                    mapEntries = nextEntries,
                                    taint = obj.taint or srcTaint,
                                    sourceTags = obj.sourceTags + srcTags
                                )
                            }
                            ctx.mayThrow = false
                        }
                    } else if (recv != null && recv.objId >= 0) {
                        val srcTaint = DomainOps.combinedTaint(srcArg, ctx.heap)
                        val srcTags = DomainOps.combinedSourceTags(srcArg, ctx.heap)
                        ctx.updateObj(recv.objId) { obj ->
                            obj.copy(
                                mapUnknown = SymVal(nullness = Nullness.MAYBE_NULL, taint = srcTaint, sourceTags = srcTags),
                                taint = obj.taint or srcTaint,
                                sourceTags = obj.sourceTags + srcTags
                            )
                        }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getProperty" -> {
                    ctx.mayThrow = false
                    val obj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val key = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                    val defVal = args.getOrNull(2) ?: SymVal.NULL
                    if (obj != null && key != null) {
                        obj.mapEntries[key]?.let { return emitOne(ctx, it) }
                        if (obj.mapUnknown == null) return emitOne(ctx, defVal)
                        return emitMany(ctx, listOf(obj.mapUnknown, defVal).distinct())
                    }
                    val allVals = LinkedHashSet<SymVal>()
                    if (obj != null) {
                        allVals.addAll(obj.mapEntries.values)
                        obj.mapUnknown?.let { allVals.add(it) }
                    }
                    if (allVals.isEmpty()) allVals.add(defVal)
                    return emitMany(ctx, allVals.toList())
                }
                "setProperty" -> {
                    ctx.mayThrow = false
                    val key = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                    val v = args.getOrNull(2) ?: SymVal.UNKNOWN
                    val t = DomainOps.combinedTaint(v, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                    var prev = SymVal.NULL
                    if (recv != null && recv.objId >= 0) {
                        ctx.updateObj(recv.objId) { obj ->
                            if (key != null) {
                                prev = obj.mapEntries[key] ?: obj.mapUnknown ?: SymVal.NULL
                                obj.copy(mapEntries = obj.mapEntries + (key to v), taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                            } else {
                                prev = obj.mapUnknown ?: SymVal.UNKNOWN
                                obj.copy(mapUnknown = v, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                            }
                        }
                    }
                    return emitOne(ctx, prev)
                }
            }
        }
        if (dc in MAP_CLASSES) {
            if (dc == "Landroid/util/ArrayMap;") {
                androidModels.model(ctx)?.let { return it }
            }
            modelMap(mn, params, args, ctx, allocSiteId)?.let { return it }
        }
        if (dc == "Lsun/misc/Unsafe;" || dc == "Ljdk/internal/misc/Unsafe;") {
            modelUnsafe(ctx)?.let { return it }
        }
        if (dc == "Ljava/lang/invoke/MethodHandles;" ||
            dc == "Ljava/lang/invoke/MethodHandles\$Lookup;" ||
            dc == "Ljava/lang/invoke/MethodHandle;" ||
            dc == "Ljava/lang/invoke/MethodType;"
        ) {
            modelMethodHandles(ctx)?.let { return it }
        }
        return modelConcurrencyAndCallbacks(ctx)
    }

    private fun modelBootclasspathAndroidCore(ctx: CallCtx): ModelOutcome? {
        val callerClassId = ctx.callerClassId
        val rootClassId = ctx.rootClassId
        val dc = ctx.dc
        val mn = ctx.mn
        val retDesc = ctx.retDesc
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId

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
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        if (dc in CONTEXT_OR_ACTIVITY_CLASSES) {
            val res = modelContextOrActivity(rootClassId, callerClassId, mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(ctx, res)
        }
        if (dc == "Landroid/content/BroadcastReceiver;") {
            when (mn) {
                "getResultData" -> {
                    val acts = resources.receiverActionsByClassId[rootClassId]
                        ?: resources.receiverActionsByClassId[callerClassId].orEmpty()
                    for (a in acts) ctx.readKeys.add(ChannelStore.orderedBroadcastKey(a))
                    ctx.readBaseTaint = TaintBits.INTENT_EXTRA
                    ctx.readBaseTag = "BroadcastReceiver.getResultData()"
                    return emitOne(ctx, SymVal.tainted(TaintBits.INTENT_EXTRA, "BroadcastReceiver.getResultData()"))
                }
                "setResultData" -> {
                    val v = args.getOrNull(1) ?: SymVal.UNKNOWN
                    val acts = resources.receiverActionsByClassId[rootClassId]
                        ?: resources.receiverActionsByClassId[callerClassId].orEmpty()
                    for (a in acts) ctx.published.add(ChannelStore.orderedBroadcastKey(a) to v)
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "setResultCode", "setResultExtras", "setResult", "abortBroadcast" -> return emitOne(ctx, SymVal.UNKNOWN)
            }
        }

        // ==================== 11. SharedPreferences / ContentValues / ContentResolver / Cursor ====================
        if (dc == "Landroid/content/SharedPreferences;" || dc == "Landroid/content/SharedPreferences\$Editor;") {
            val res = modelSharedPrefs(dc, mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(ctx, res)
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
                    return emitOne(ctx, SymVal.obj(id))
                }
                "get", "getAsString", "getAsInteger", "getAsLong", "getAsBoolean", "getAsByteArray" -> {
                    val obj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val key = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                    val found = if (obj != null && key != null) obj.mapEntries[key] else null
                    val out = found ?: obj?.mapUnknown ?: SymVal(taint = obj?.taint ?: 0L, sourceTags = obj?.sourceTags.orEmpty())
                    return emitOne(ctx, out)
                }
            }
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        if (dc == "Landroid/content/res/Resources;" && (mn == "getString" || mn == "getText") && args.size >= 2) {
            val resId = args[1].intVal?.toInt()
            val resolved = resId?.let { resources.resolveStringResource(it) }
            if (resolved != null) return emitOne(ctx, SymVal.strConst(resolved))
            return emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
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
            return emitOne(ctx, SymVal.obj(oid))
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
            return emitOne(ctx, SymVal.obj(oid))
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getLocales" -> {
                    ctx.mayThrow = false
                    val existing = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$locales") }
                    if (existing != null) return emitOne(ctx, existing)
                    val locId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        locId,
                        HeapObj(
                            concreteClassId = source.internClassId("Landroid/os/LocaleList;"),
                            stringContent = "",
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(locId))
                }
                "setLocales" -> {
                    ctx.mayThrow = false
                    val loc = args.getOrNull(1)
                    if (loc != null && args[0].objId >= 0) {
                        ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + ("\$locales" to loc)) }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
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
                    return emitOne(ctx, SymVal.obj(locId))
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
                    return emitOne(ctx, SymVal.obj(locId))
                }
                "toLanguageTags" -> {
                    ctx.mayThrow = false
                    val tags = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent } ?: ""
                    return emitOne(ctx, SymVal.strConst(tags))
                }
                "isEmpty" -> {
                    ctx.mayThrow = false
                    val tags = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                    return emitOne(ctx, if (tags != null) SymVal.intConst(if (tags.isEmpty()) 1L else 0L) else SymVal.INT_UNKNOWN)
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
                    return emitOne(ctx, SymVal.obj(id))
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
                    return emitOne(ctx, SymVal.obj(id))
                }
                "getFactory", "getFactory2" -> {
                    ctx.mayThrow = false
                    val f = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$$mn") }
                    return emitOne(ctx, f ?: SymVal.NULL)
                }
                "setFactory", "setFactory2" -> {
                    ctx.mayThrow = false
                    val f = args.getOrNull(1)
                    if (f != null && args[0].objId >= 0) {
                        val key = if (mn == "setFactory2") "\$getFactory2" else "\$getFactory"
                        ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + (key to f)) }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/content/ComponentName;" && mn == "<init>") {
            ctx.mayThrow = false
            if (args.size >= 3) {
                ctx.updateOrCreateObj(args[0].objId, source.classIdOf(dc)) { obj ->
                    obj.copy(fields = obj.fields + ("\$pkg" to args[1]) + ("\$cls" to args[2]))
                }
            }
            return emitOne(ctx, SymVal.UNKNOWN)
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getCallback" -> {
                    ctx.mayThrow = false
                    val cb = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$callback") }
                    return emitOne(ctx, cb ?: SymVal.NULL)
                }
                "getDecorView", "peekDecorView" -> {
                    ctx.mayThrow = false
                    val existing = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$decorView") }
                    if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                        return emitOne(ctx, existing)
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
                    return emitOne(ctx, v)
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
                    return emitOne(ctx, SymVal.obj(cid))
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
                    return emitOne(ctx, SymVal.obj(aid))
                }
                "hasFeature" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(0L))
                }
                "setContentView" -> {
                    ctx.mayThrow = false
                    val resId = args.getOrNull(1)?.intVal?.toInt()
                    val hostVal = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$callback") }
                    recordInflatedLayoutFragments(resId, hostVal, ctx)
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "setStatusBarColor", "setNavigationBarColor", "setDecorFitsSystemWindows",
                "setNavigationBarContrastEnforced", "setStatusBarContrastEnforced",
                "setAttributes", "addFlags", "clearFlags", "setFlags", "requestFeature" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, if (isIntReturn(retDesc)) SymVal.intConst(1L) else SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/view/WindowInsetsController;") {
            if (mn == "setSystemBarsAppearance" || mn == "show" || mn == "hide" || mn == "setSystemBarsBehavior") {
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.UNKNOWN)
            }
        }
        return null
    }

    private fun modelBootclasspathAndroidComponents(ctx: CallCtx): ModelOutcome? {
        val callerMethodId = ctx.callerMethodId
        val callerClassId = ctx.callerClassId
        val rootMethodId = ctx.rootMethodId
        val rootClassId = ctx.rootClassId
        val instrIdx = ctx.instrIdx
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val retDesc = ctx.retDesc
        val args = ctx.args
        val emitSinks = ctx.emitSinks
        val allocSiteId = ctx.allocSiteId
        if (dc == "Landroid/app/FragmentManager;") {
            val recv = args.firstOrNull()
            val fmObj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            when (mn) {
                "findFragmentByTag" -> {
                    ctx.mayThrow = false
                    val tag = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                    if (fmObj != null && tag != null) {
                        fmObj.mapEntries[tag]?.let { return emitOne(ctx, it) }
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
                            return emitMany(ctx, cands)
                        }
                        if ((fmObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) return emitOne(ctx, SymVal.NULL)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "findFragmentById" -> {
                    ctx.mayThrow = false
                    val viewIdInt = args.getOrNull(1)?.intVal?.toInt()
                    val viewId = viewIdInt?.toString()
                    if (fmObj != null && viewId != null) {
                        fmObj.mapEntries["#id:$viewId"]?.let { return emitOne(ctx, it) }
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
                            return emitMany(ctx, cands)
                        }
                        if ((fmObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) return emitOne(ctx, SymVal.NULL)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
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
                    return emitOne(ctx, SymVal.obj(txId))
                }
                "executePendingTransactions" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(1L))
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
                    return emitOne(ctx, recv ?: SymVal.UNKNOWN)
                }
                "remove", "attach", "detach", "show", "hide", "addToBackStack", "setTransition", "setReorderingAllowed" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, recv ?: SymVal.UNKNOWN)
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
                    return emitOne(ctx, SymVal.intConst(0L))
                }
            }
        }
        if (dc == "Landroid/window/OnBackInvokedDispatcher;") {
            if (mn == "registerOnBackInvokedCallback" || mn == "unregisterOnBackInvokedCallback") {
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.UNKNOWN)
            }
        }
        if (dc == "Landroid/util/Xml;" && mn == "asAttributeSet" && args.isNotEmpty()) {
            return emitOne(ctx, args[0])
        }
        if (dc == "Lorg/xmlpull/v1/XmlPullParser;" || dc == "Landroid/content/res/XmlResourceParser;" || dc == "Landroid/util/AttributeSet;") {
            val recvObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            if (recvObj?.fields?.containsKey("\$xmlRes") == true) {
                when (mn) {
                    "next", "getEventType" -> return emitOne(ctx, SymVal.intConst(1L)) // XmlPullParser.END_DOCUMENT
                    "getDepth", "getAttributeCount" -> return emitOne(ctx, SymVal.intConst(0L))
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
            return emitOne(ctx, SymVal.obj(id))
        }
        if (dc == "Landroid/content/res/TypedArray;") {
            when (mn) {
                "hasValue", "getBoolean" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.INT_UNKNOWN)
                }
                "getIndexCount", "getValue" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(0L))
                }
                "getResourceId", "getInt", "getInteger", "getColor",
                "getDimensionPixelSize", "getDimensionPixelOffset", "getLayoutDimension" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, args.getOrNull(2) ?: SymVal.intConst(0L))
                }
                "getString", "getText", "getDrawable" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.NULL)
                }
                "recycle" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.UNKNOWN)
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
            return emitOne(ctx, SymVal.obj(infoId))
        }
        if (dc == "Landroid/os/Binder;" && (mn == "getCallingPid" || mn == "getCallingUid")) {
            return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, sourceTags = setOf("Binder.$mn()")))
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
            return emitOne(ctx, SymVal.obj(oid))
        }
        if (dc == "Landroid/content/ContentProvider;" && mn == "getContext") {
            ctx.mayThrow = false
            val existing = ctx.statics[SYNTH_APPLICATION_FID]
            if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                return emitOne(ctx, existing)
            }
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/content/Context;")))
            return emitOne(ctx, SymVal.obj(id))
        }
        if (dc == "Landroid/content/ContentResolver;") {
            val dispatch = tryDispatchInAppProvider(
                callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                dc, mn, params, retDesc, args, ctx, emitSinks, allocSiteId
            )
            if (dispatch != null) return dispatch
            val res = modelContentResolver(mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(ctx, res)
        }
        if (dc == "Landroid/database/Cursor;") {
            androidModels.model(ctx)?.let { return it }
            if (mn == "getString" || mn == "getInt" || mn == "getLong" || mn == "getBlob" ||
                mn == "getDouble" || mn == "getFloat" || mn == "getShort"
            ) {
                ctx.mayThrow = false
                val recv = args.firstOrNull()
                val t = DomainOps.combinedTaint(recv, ctx.heap)
                val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                val isPrim = mn != "getString" && mn != "getBlob"
                return emitOne(ctx, SymVal(nullness = if (isPrim) Nullness.NON_NULL else Nullness.MAYBE_NULL, taint = t, sourceTags = tags))
            }
            if (mn == "moveToFirst" || mn == "moveToNext" || mn == "moveToPosition" || mn == "moveToLast" ||
                mn == "moveToPrevious" || mn == "getCount" || mn == "getColumnIndex" || mn == "getColumnIndexOrThrow" ||
                mn == "isAfterLast" || mn == "isBeforeFirst" || mn == "close"
            ) {
                ctx.mayThrow = false
            }
            return emitOne(ctx, if (isIntReturn(retDesc)) SymVal.INT_UNKNOWN else SymVal.UNKNOWN)
        }

        // ==================== 12. File / Streams / Environment ====================
        if (dc == "Ljava/io/File;" || dc == "Landroid/os/Environment;") {
            val res = modelFileApis(dc, mn, args, ctx, allocSiteId)
            if (res != null) return res
        }

        // ==================== 13. UI Views ====================
        if (dc in VIEW_CLASSES) {
            val res = modelViewApis(callerClassId, mn, args, ctx, allocSiteId)
            if (res != null) return emitOne(ctx, res)
        }

        // ==================== 14. WebView & WebSettings ====================
        if (dc == "Landroid/webkit/WebView;" || dc == "Landroid/webkit/WebSettings;") {
            val res = modelWebView(callerMethodId, callerClassId, dc, mn, args, ctx, emitSinks, allocSiteId)
            if (res != null) return emitOne(ctx, res)
        }

        // ==================== 15. Sensitive Device / User Sources ====================
        classifySensitiveSource(dc, mn)?.let { (bits, tag) ->
            return emitOne(ctx, SymVal.tainted(bits, tag))
        }

        // ==================== 16. Cryptographic & PRNG APIs ====================
        val cryptoRes = modelCryptoAndPrng(callerMethodId, callerClassId, dc, mn, args, ctx, emitSinks, allocSiteId)
        if (cryptoRes != null) return emitOne(ctx, cryptoRes)

        // ==================== 17. Streams / Formatter / JSON / Apache HTTP / Throwable / Network / File IO ====================
        return modelStreamsAndNetwork(ctx)
    }

    private fun modelBootclasspathMisc(ctx: CallCtx): ModelOutcome? {
        val callerMethodId = ctx.callerMethodId
        val callerClassId = ctx.callerClassId
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val retDesc = ctx.retDesc
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc == "Landroid/content/IntentFilter;") {
            when {
                mn == "<init>" && args.size >= 2 && params.firstOrNull() == "Ljava/lang/String;" -> {
                    ctx.updateOrCreateObj(args[0].objId, source.classIdOf(dc)) {
                        it.copy(listEntries = it.listEntries + args[1])
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                mn == "addAction" && args.size >= 2 -> {
                    ctx.updateOrCreateObj(args[0].objId, source.classIdOf(dc)) {
                        it.copy(listEntries = it.listEntries + args[1])
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                mn == "addCategory" -> return emitOne(ctx, SymVal.UNKNOWN)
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
                    return emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getData" -> {
                    val recvObj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val dataField = recvObj?.fields?.get("\$data")
                    if (dataField != null && (dataField.objId < 0 || dataField.objId in ctx.heap)) {
                        return emitOne(ctx, dataField)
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
                    return emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
                }
            }
        }
        if (dc == "Landroid/preference/PreferenceManager;" && mn == "getDefaultSharedPreferences") {
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Landroid/content/SharedPreferences;"), stringContent = "default_prefs", flags = ObjFlags.SHARED_PREFS))
            return emitOne(ctx, SymVal.obj(id))
        }
        if (dc == "Landroid/text/TextUtils;") {
            when (mn) {
                "isEmpty" -> {
                    val a0 = args.getOrNull(0)
                    if (a0?.isDefNull == true) return emitOne(ctx, SymVal.intConst(1L))
                    val s = DomainOps.exactStringOf(a0, ctx.heap)
                    return emitOne(ctx, if (s != null) SymVal.intConst(if (s.isEmpty()) 1L else 0L) else SymVal.INT_UNKNOWN)
                }
                "equals" -> {
                    val a0 = args.getOrNull(0)
                    val a1 = args.getOrNull(1)
                    if (a0 != null && a1 != null) {
                        emitEvent(ObserverEvent.StringCompareEvent(callerMethodId, callerClassId, a0, a1))
                        val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                        val s1 = DomainOps.exactStringOf(a1, ctx.heap)
                        if (s0 != null && s1 != null) return emitOne(ctx, SymVal.intConst(if (s0 == s1) 1L else 0L))
                    }
                    return emitOne(ctx, SymVal.INT_UNKNOWN)
                }
                "join" -> {
                    var t = 0L
                    val tags = LinkedHashSet<String>()
                    for (a in args) {
                        t = t or DomainOps.combinedTaint(a, ctx.heap)
                        tags.addAll(DomainOps.combinedSourceTags(a, ctx.heap))
                    }
                    return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
                }
            }
        }
        if (dc == "Ljava/net/URL;" && (mn == "toURI" || mn == "getPath" || mn == "getFile" || mn == "toExternalForm" ||
                mn == "toString" || mn == "getProtocol" || mn == "getHost" || mn == "getPort" || mn == "getQuery")
        ) {
            val a0 = args.firstOrNull()
            val s = DomainOps.stringOf(a0, ctx.heap)
            val t = DomainOps.combinedTaint(a0, ctx.heap)
            val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
            if (mn == "toURI") {
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/net/URI;"), stringContent = s, taint = t, sourceTags = tags))
                if (s != null) ctx.mayThrow = false
                return emitOne(ctx, SymVal.obj(id, t).copy(strVal = s, sourceTags = tags))
            }
            if (mn == "getPort") {
                val port = s?.let { runCatching { java.net.URI(it).port }.getOrNull() }
                ctx.mayThrow = false
                return emitOne(ctx, if (port != null) SymVal.intConst(port.toLong()) else SymVal.INT_UNKNOWN)
            }
            val parsed = s?.let {
                runCatching {
                    val u = java.net.URI(it)
                    when (mn) {
                        "getPath" -> u.path
                        "getFile" -> if (u.rawQuery != null) "${u.rawPath}?${u.rawQuery}" else u.rawPath
                        "getProtocol" -> u.scheme
                        "getHost" -> u.host
                        "getQuery" -> u.rawQuery
                        else -> it
                    }
                }.getOrNull()
            }
            if (parsed != null) {
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.strConst(parsed, t).copy(sourceTags = tags))
            }
            return emitOne(ctx, SymVal(nullness = if (mn == "getQuery") Nullness.MAYBE_NULL else Nullness.NON_NULL, taint = t, sourceTags = tags))
        }
        if (dc == "Landroid/content/res/AssetManager;" && mn == "open" && args.size >= 2) {
            val name = DomainOps.stringOf(args[1], ctx.heap)
            val content = name?.let { resources.resolveBundledTextResource("assets/${it.removePrefix("/")}") }
            if (content != null) {
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.classIdOf("Ljava/io/ByteArrayInputStream;"),
                        stringContent = content,
                        taint = TaintBits.BYTE_CONSTANT
                    )
                )
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.obj(id, TaintBits.BYTE_CONSTANT))
            }
        }
        if (dc == "Landroid/content/ClipboardManager;" || dc == "Landroid/text/ClipboardManager;") {
            when (mn) {
                "setPrimaryClip", "setText" -> {
                    val v = args.getOrNull(1) ?: SymVal.UNKNOWN
                    ctx.published.add(ChannelStore.clipboardKey() to v)
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getPrimaryClip", "getText" -> {
                    ctx.readKeys.add(ChannelStore.clipboardKey())
                    ctx.readBaseTaint = TaintBits.CLIPBOARD_INPUT
                    ctx.readBaseTag = "ClipboardManager.$mn()"
                    return emitOne(ctx, SymVal.tainted(TaintBits.CLIPBOARD_INPUT, "ClipboardManager.$mn()"))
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
                    return emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
                }
                "getItemAt" -> {
                    val recv = args.firstOrNull()
                    return emitOne(ctx, recv ?: SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/content/ClipData\$Item;" && (mn == "getText" || mn == "coerceToText")) {
            val recv = args.firstOrNull()
            val fv = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$text") else null }
            return emitOne(ctx, fv ?: SymVal(taint = DomainOps.combinedTaint(recv, ctx.heap), sourceTags = DomainOps.combinedSourceTags(recv, ctx.heap)))
        }

        return null
    }

    private fun modelConcurrencyAndCallbacks(ctx: CallCtx): ModelOutcome? {
        val rootMethodId = ctx.rootMethodId
        val dc = ctx.dc
        val retDesc = ctx.retDesc
        val isStaticInvoke = ctx.isStaticInvoke
        val mn = ctx.mn
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "get" -> {
                    val ref = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$referent") }
                    return emitOne(ctx, ref ?: SymVal.NULL)
                }
                "clear" -> {
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$referent" to SymVal.NULL)) }
                    return emitOne(ctx, SymVal.UNKNOWN)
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "get" -> return emitOne(ctx, curVal)
                "set", "lazySet" -> {
                    val nv = args.getOrNull(1) ?: defVal
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$atomicVal" to nv)) }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getAndSet" -> {
                    val nv = args.getOrNull(1) ?: defVal
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$atomicVal" to nv)) }
                    return emitOne(ctx, curVal)
                }
                "compareAndSet", "weakCompareAndSet" -> {
                    val exp = args.getOrNull(1) ?: SymVal.UNKNOWN
                    val upd = args.getOrNull(2) ?: defVal
                    val eq = exactAtomicEquals(curVal, exp, isRef)
                    return when (eq) {
                        true -> {
                            ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$atomicVal" to upd)) }
                            emitOne(ctx, SymVal.intConst(1L))
                        }
                        false -> emitOne(ctx, SymVal.intConst(0L))
                        null -> {
                            ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$atomicVal" to upd)) }
                            emitOne(ctx, SymVal.intConst(1L))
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
                    return emitOne(ctx, if (mn.startsWith("get")) curVal else nv)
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
                return emitOne(ctx, SymVal.obj(id))
            }
            val updater = args.firstOrNull()
            val fieldName = updater?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
            val target = args.getOrNull(1)
            val targetOid = target?.objId ?: -1
            if (fieldName != null && targetOid >= 0) {
                if (updater.isDefNonNull && target?.isDefNonNull == true) ctx.mayThrow = false
                val curVal = ctx.heap[targetOid]?.fields?.get(fieldName) ?: defVal
                when (mn) {
                    "get" -> return emitOne(ctx, curVal)
                    "set", "lazySet" -> {
                        val nv = args.getOrNull(2) ?: defVal
                        ctx.updateObj(targetOid) { it.copy(fields = it.fields + (fieldName to nv)) }
                        return emitOne(ctx, SymVal.UNKNOWN)
                    }
                    "getAndSet" -> {
                        val nv = args.getOrNull(2) ?: defVal
                        ctx.updateObj(targetOid) { it.copy(fields = it.fields + (fieldName to nv)) }
                        return emitOne(ctx, curVal)
                    }
                    "compareAndSet", "weakCompareAndSet" -> {
                        val exp = args.getOrNull(2) ?: SymVal.UNKNOWN
                        val upd = args.getOrNull(3) ?: defVal
                        val eq = exactAtomicEquals(curVal, exp, isRef)
                        return when (eq) {
                            true -> {
                                ctx.updateObj(targetOid) { it.copy(fields = it.fields + (fieldName to upd)) }
                                emitOne(ctx, SymVal.intConst(1L))
                            }
                            false -> emitOne(ctx, SymVal.intConst(0L))
                            null -> {
                                ctx.updateObj(targetOid) { it.copy(fields = it.fields + (fieldName to upd)) }
                                emitOne(ctx, SymVal.intConst(1L))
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
                        return emitOne(ctx, if (mn.startsWith("get")) curVal else nv)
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "length" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val len = arrObj?.arrayLength
                    return emitOne(ctx, if (len != null) SymVal.intConst(len.toLong()) else SymVal.NON_NEG_INT)
                }
                "get" -> {
                    if (recv?.isDefNonNull == true && idxProvenInBounds) ctx.mayThrow = false
                    val out = when {
                        arrObj == null -> if (isRef) SymVal.UNKNOWN else SymVal.INT_UNKNOWN
                        idxVal != null -> arrObj.arrayElems[idxVal] ?: arrObj.arrayUnknown ?: defVal
                        else -> arrObj.arrayUnknown ?: if (arrObj.arrayElems.isEmpty()) defVal else SymVal.UNKNOWN
                    }
                    return emitOne(ctx, out)
                }
                "set", "lazySet" -> {
                    if (recv?.isDefNonNull == true && idxProvenInBounds) ctx.mayThrow = false
                    val nv = args.getOrNull(2) ?: defVal
                    ctx.updateObj(recvOid) { obj ->
                        if (idxVal != null) obj.copy(arrayElems = obj.arrayElems.put(idxVal, nv))
                        else obj.copy(arrayUnknown = nv)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getAndSet" -> {
                    if (recv?.isDefNonNull == true && idxProvenInBounds) ctx.mayThrow = false
                    val nv = args.getOrNull(2) ?: defVal
                    val cur = if (arrObj != null && idxVal != null) arrObj.arrayElems[idxVal] ?: arrObj.arrayUnknown ?: defVal else defVal
                    ctx.updateObj(recvOid) { o ->
                        if (idxVal != null) o.copy(arrayElems = o.arrayElems.put(idxVal, nv))
                        else o.copy(arrayUnknown = nv)
                    }
                    return emitOne(ctx, cur)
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
                            emitOne(ctx, SymVal.intConst(1L))
                        }
                        false -> emitOne(ctx, SymVal.intConst(0L))
                        null -> {
                            ctx.updateObj(recvOid) { o ->
                                if (idxVal != null) o.copy(arrayElems = o.arrayElems.put(idxVal, upd))
                                else o.copy(arrayUnknown = upd)
                            }
                            emitOne(ctx, SymVal.intConst(1L))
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
                    return emitOne(ctx, if (mn.startsWith("get")) cur else nv)
                }
            }
        }
        return modelLocksAndLooper(ctx)
    }

    private fun modelLocksAndLooper(ctx: CallCtx): ModelOutcome? {
        val rootMethodId = ctx.rootMethodId
        val dc = ctx.dc
        val mn = ctx.mn
        val retDesc = ctx.retDesc
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc == "Ljava/lang/ThreadLocal;") {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "set" -> {
                    ctx.mayThrow = false
                    val v = args.getOrNull(1) ?: SymVal.NULL
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$tl" to v)) }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "remove" -> {
                    ctx.mayThrow = false
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields - "\$tl") }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "get" -> {
                    ctx.mayThrow = false
                    val recvObj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    if (recvObj != null) {
                        val fv = recvObj.fields["\$tl"]
                        if (fv != null) return emitOne(ctx, fv)
                        val initTargets = resolveDexTargetsOnReceiver(recv, "initialValue", ctx.heap)
                        if (initTargets.isNotEmpty()) {
                            return ModelOutcome.DispatchDex(initTargets, listOf(recv), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        return emitOne(ctx, SymVal.NULL)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/util/concurrent/locks/LockSupport;") {
            ctx.mayThrow = false
            return emitOne(ctx, if (mn == "getBlocker") SymVal.NULL else SymVal.UNKNOWN)
        }
        if (dc == "Ljava/util/concurrent/locks/ReentrantLock;" ||
            dc == "Ljava/util/concurrent/locks/Lock;" ||
            dc == "Ljava/util/concurrent/locks/ReentrantReadWriteLock;" ||
            dc == "Ljava/util/concurrent/locks/ReentrantReadWriteLock\$ReadLock;" ||
            dc == "Ljava/util/concurrent/locks/ReentrantReadWriteLock\$WriteLock;" ||
            dc == "Ljava/util/concurrent/locks/ReadWriteLock;" ||
            dc == "Ljava/util/concurrent/locks/Condition;"
        ) {
            val recv = args.firstOrNull()
            if (recv == null || recv.isDefNonNull) ctx.mayThrow = false
            return when (mn) {
                "<init>", "lock", "lockInterruptibly", "unlock",
                "signal", "signalAll", "awaitUninterruptibly" -> emitOne(ctx, SymVal.UNKNOWN)
                "await" -> emitOne(ctx, if (retDesc == "Z") SymVal.intConst(0L) else SymVal.UNKNOWN)
                "tryLock", "isHeldByCurrentThread" -> emitOne(ctx, SymVal.intConst(1L))
                "awaitUntil", "isLocked", "isFair", "hasQueuedThreads" -> emitOne(ctx, SymVal.intConst(0L))
                "awaitNanos" -> emitOne(ctx, SymVal.intConst(0L))
                "getHoldCount" -> emitOne(ctx, SymVal.intConst(1L))
                "newCondition" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/util/concurrent/locks/Condition;")))
                    emitOne(ctx, SymVal.obj(id))
                }
                "readLock" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/util/concurrent/locks/ReentrantReadWriteLock\$ReadLock;")))
                    emitOne(ctx, SymVal.obj(id))
                }
                "writeLock" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/util/concurrent/locks/ReentrantReadWriteLock\$WriteLock;")))
                    emitOne(ctx, SymVal.obj(id))
                }
                else -> emitOne(ctx, SymVal.UNKNOWN)
            }
        }
        if (dc == "Ljava/util/concurrent/TimeUnit;") {
            val recv = args.firstOrNull()
            val recvUnit = recv?.objId?.takeIf { it >= 0 }?.let { oid ->
                ctx.heap[oid]?.fields?.get("\$enumName")?.strVal?.let {
                    runCatching { java.util.concurrent.TimeUnit.valueOf(it) }.getOrNull()
                }
            }
            val dur = args.getOrNull(1)?.intVal
            when (mn) {
                "toNanos", "toMicros", "toMillis", "toSeconds", "toMinutes", "toHours", "toDays" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    if (recvUnit != null && dur != null) {
                        val out = when (mn) {
                            "toNanos" -> recvUnit.toNanos(dur)
                            "toMicros" -> recvUnit.toMicros(dur)
                            "toMillis" -> recvUnit.toMillis(dur)
                            "toSeconds" -> recvUnit.toSeconds(dur)
                            "toMinutes" -> recvUnit.toMinutes(dur)
                            "toHours" -> recvUnit.toHours(dur)
                            else -> recvUnit.toDays(dur)
                        }
                        return emitOne(ctx, SymVal.intConst(out))
                    }
                    return emitOne(ctx, SymVal.INT_UNKNOWN)
                }
                "convert" -> {
                    val srcUnit = args.getOrNull(2)?.objId?.takeIf { it >= 0 }?.let { oid ->
                        ctx.heap[oid]?.fields?.get("\$enumName")?.strVal?.let {
                            runCatching { java.util.concurrent.TimeUnit.valueOf(it) }.getOrNull()
                        }
                    }
                    if (recv?.isDefNonNull == true && args.getOrNull(2)?.isDefNonNull == true) ctx.mayThrow = false
                    if (recvUnit != null && dur != null && srcUnit != null) {
                        return emitOne(ctx, SymVal.intConst(recvUnit.convert(dur, srcUnit)))
                    }
                    return emitOne(ctx, SymVal.INT_UNKNOWN)
                }
                "sleep", "timedWait", "timedJoin" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "name", "toString" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val nm = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumName") }
                    return emitOne(ctx, nm ?: SymVal.NON_NULL_UNKNOWN)
                }
                "ordinal" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val ord = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$enumOrdinal") }
                    return emitOne(ctx, ord ?: SymVal.INT_UNKNOWN)
                }
            }
        }
        if (dc == "Landroid/os/Looper;") {
            val isBgRoot = source.methodMeta(rootMethodId).name in BACKGROUND_ROOT_METHODS
            when (mn) {
                "getMainLooper" -> {
                    ctx.mayThrow = false
                    val existing = ctx.statics[SYNTH_MAIN_LOOPER_FID]
                    if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                        return emitOne(ctx, existing)
                    }
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/os/Looper;")))
                    val v = SymVal.obj(id)
                    ctx.statics = ctx.statics.put(SYNTH_MAIN_LOOPER_FID, v)
                    return emitOne(ctx, v)
                }
                "myLooper" -> {
                    ctx.mayThrow = false
                    if (!isBgRoot) {
                        val existing = ctx.statics[SYNTH_MAIN_LOOPER_FID]
                        if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                            return emitOne(ctx, existing)
                        }
                        val id = allocSiteId()
                        ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/os/Looper;")))
                        val v = SymVal.obj(id)
                        ctx.statics = ctx.statics.put(SYNTH_MAIN_LOOPER_FID, v)
                        return emitOne(ctx, v)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getThread" -> {
                    ctx.mayThrow = false
                    val recv = args.firstOrNull()
                    val mainLooper = ctx.statics[SYNTH_MAIN_LOOPER_FID]
                    if (mainLooper != null && recv != null && recv.objId == mainLooper.objId) {
                        val existing = ctx.statics[SYNTH_MAIN_THREAD_FID]
                        if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                            return emitOne(ctx, existing)
                        }
                        val id = allocSiteId()
                        ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Ljava/lang/Thread;")))
                        val v = SymVal.obj(id)
                        ctx.statics = ctx.statics.put(SYNTH_MAIN_THREAD_FID, v)
                        return emitOne(ctx, v)
                    }
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Ljava/lang/Thread;")))
                    return emitOne(ctx, SymVal.obj(id))
                }
                "isCurrentThread" -> {
                    ctx.mayThrow = false
                    val recv = args.firstOrNull()
                    val mainLooper = ctx.statics[SYNTH_MAIN_LOOPER_FID]
                    if (mainLooper != null && recv != null && recv.objId == mainLooper.objId) {
                        return emitOne(ctx, SymVal.intConst(if (isBgRoot) 0L else 1L))
                    }
                    return emitOne(ctx, SymVal.INT_UNKNOWN)
                }
            }
        }
        return modelThreadAndAndroidAsync(ctx)
    }

    private fun modelThreadAndAndroidAsync(ctx: CallCtx): ModelOutcome? {
        val callerClassId = ctx.callerClassId
        val rootMethodId = ctx.rootMethodId
        val rootClassId = ctx.rootClassId
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val retDesc = ctx.retDesc
        val isStaticInvoke = ctx.isStaticInvoke
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc == "Ljava/lang/Thread;" && mn == "currentThread") {
            ctx.mayThrow = false
            val isBgRoot = source.methodMeta(rootMethodId).name in BACKGROUND_ROOT_METHODS
            if (!isBgRoot) {
                val existing = ctx.statics[SYNTH_MAIN_THREAD_FID]
                if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                    return emitOne(ctx, existing)
                }
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Ljava/lang/Thread;")))
                val v = SymVal.obj(id)
                ctx.statics = ctx.statics.put(SYNTH_MAIN_THREAD_FID, v)
                return emitOne(ctx, v)
            }
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Ljava/lang/Thread;")))
            return emitOne(ctx, SymVal.obj(id))
        }
        if (dc == "Ljava/lang/Thread;" && mn == "getStackTrace") {
            ctx.mayThrow = false
            return emitOne(ctx, buildStackTraceArray(ctx))
        }
        if (dc == "Ljava/lang/Thread;" && (mn == "interrupted" || mn == "isInterrupted")) {
            ctx.mayThrow = false
            return emitOne(ctx, SymVal.intConst(0L))
        }
        if (dc == "Ljava/lang/Thread;" && mn == "<init>") {
            ctx.mayThrow = false
            val recv = args.firstOrNull()
            val target = args.getOrNull(1)
            if (recv != null && target != null && target.objId >= 0) {
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$target" to target)) }
            }
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        if (dc == "Ljava/lang/Thread;" && mn == "join") {
            ctx.mayThrow = false
            val recv = args.firstOrNull()
            val tObj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            if (recv != null && tObj != null &&
                tObj.fields["\$started"]?.intVal == 1L &&
                tObj.fields["\$joined"]?.intVal != 1L
            ) {
                val candidate = tObj.fields["\$target"] ?: recv
                val targets = resolveDexTargetsOnReceiver(candidate, "run", ctx.heap)
                if (targets.isNotEmpty()) {
                    ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$joined" to SymVal.intConst(1L))) }
                    return ModelOutcome.DispatchDex(targets, listOf(candidate), ctx.heap, ctx.statics, ctx.crypto, isThreadStart = false)
                }
            }
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        if (dc == "Ljava/lang/Thread;" &&
            (mn == "setDaemon" || mn == "setName" || mn == "setPriority" || mn == "setContextClassLoader" ||
                mn == "setUncaughtExceptionHandler" || mn == "getName" || mn == "getId" ||
                mn == "getContextClassLoader" || mn == "isDaemon" || mn == "isAlive" ||
                mn == "sleep" || mn == "yield")
        ) {
            ctx.mayThrow = false
            return emitOne(ctx, 
                when (mn) {
                    "getName" -> SymVal.strConst("Thread")
                    "getId" -> SymVal.intConst(1L)
                    "isDaemon", "isAlive" -> SymVal.BOOL_UNKNOWN
                    else -> SymVal.UNKNOWN
                }
            )
        }
        if (dc == "Ljava/util/concurrent/FutureTask;") {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    ctx.mayThrow = false
                    val task = args.getOrNull(1)
                    if (recv != null && recv.objId >= 0 && task != null && task.objId >= 0) {
                        ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$task" to task)) }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "run", "runAndReset" -> {
                    val task = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$task") else null }
                    if (task != null) {
                        val callTargets = resolveDexTargetsOnReceiver(task, "call", ctx.heap)
                        val targets = if (callTargets.isNotEmpty()) callTargets else resolveDexTargetsOnReceiver(task, "run", ctx.heap)
                        if (targets.isNotEmpty()) {
                            return ModelOutcome.DispatchDex(targets, listOf(task), ctx.heap, ctx.statics, ctx.crypto)
                        }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
            }
        }
        if ((dc == "Ljava/lang/Thread;" && mn == "start") ||
            (dc == "Ljava/lang/Runtime;" && mn == "addShutdownHook") ||
            (dc in EXECUTOR_CLASSES && (mn == "execute" || mn == "submit" || mn == "schedule" || mn == "scheduleAtFixedRate" || mn == "scheduleWithFixedDelay")) ||
            (dc == "Ljava/util/concurrent/CompletableFuture;" && (mn == "runAsync" || mn == "supplyAsync")) ||
            (dc == "Ljava/util/Timer;" && (mn == "schedule" || mn == "scheduleAtFixedRate")) ||
            (dc == "Landroid/os/AsyncTask;" && isStaticInvoke && mn == "execute") ||
            ((dc == "Landroid/os/Handler;" || dc == "Landroid/view/View;" || dc == "Landroid/app/Activity;") &&
                (mn == "post" || mn == "postDelayed" || mn == "postAtFrontOfQueue" || mn == "postOnAnimation" ||
                    mn == "postOnAnimationDelayed" || mn == "runOnUiThread"))
        ) {
            if (dc == "Ljava/lang/Thread;" && mn == "start") {
                val r = args.firstOrNull()
                if (r != null && r.objId >= 0) {
                    ctx.updateObj(r.objId) { it.copy(fields = it.fields + ("\$started" to SymVal.intConst(1L))) }
                }
            }
            val candidate = when {
                dc == "Ljava/lang/Thread;" -> {
                    val r = args.firstOrNull()
                    val tgt = r?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$target") else null }
                    tgt ?: r
                }
                dc == "Ljava/lang/Runtime;" && mn == "addShutdownHook" -> {
                    val r = args.getOrNull(1)
                    val tgt = r?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$target") else null }
                    tgt ?: r
                }
                dc == "Ljava/util/concurrent/CompletableFuture;" || (dc == "Landroid/os/AsyncTask;" && isStaticInvoke) ->
                    args.firstOrNull()
                else -> args.getOrNull(1)
            }
            val methodToDispatch = when {
                dc == "Ljava/util/concurrent/CompletableFuture;" && mn == "supplyAsync" -> "get"
                else -> "run"
            }
            val targets = if (candidate != null) {
                val primary = resolveDexTargetsOnReceiver(candidate, methodToDispatch, ctx.heap)
                if (primary.isNotEmpty()) primary
                else if (dc in EXECUTOR_CLASSES && (mn == "submit" || mn == "schedule")) {
                    resolveDexTargetsOnReceiver(candidate, "call", ctx.heap)
                } else EMPTY_INTS
            } else EMPTY_INTS
            if (targets.isNotEmpty() && candidate != null) {
                val isAsyncThread = dc == "Ljava/lang/Thread;" || dc == "Ljava/lang/Runtime;" ||
                    dc in EXECUTOR_CLASSES || dc == "Ljava/util/concurrent/CompletableFuture;" ||
                    (dc == "Landroid/os/AsyncTask;" && isStaticInvoke)
                return ModelOutcome.DispatchDex(targets, listOf(candidate), ctx.heap, ctx.statics, ctx.crypto, isThreadStart = isAsyncThread)
            }
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        if (dc == "Landroid/os/AsyncTask;" && !isStaticInvoke && (mn == "execute" || mn == "executeOnExecutor")) {
            val recv = args.firstOrNull()
            val targets = resolveDexTargetsOnReceiver(recv, "doInBackground", ctx.heap)
            if (targets.isNotEmpty() && recv != null) {
                val callArgs = ArrayList<SymVal>(2)
                callArgs.add(recv)
                args.lastOrNull()?.takeIf { it != recv }?.let { callArgs.add(it) }
                return ModelOutcome.DispatchDex(targets, callArgs, ctx.heap, ctx.statics, ctx.crypto)
            }
            return emitOne(ctx, SymVal.UNKNOWN)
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
            return emitOne(ctx, SymVal.intConst(1L))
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getLooper" -> {
                    ctx.mayThrow = false
                    val recv = args.firstOrNull()
                    val stored = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$looper") }
                    if (stored != null) return emitOne(ctx, stored)
                    val isBgRoot = source.methodMeta(rootMethodId).name in BACKGROUND_ROOT_METHODS
                    if (!isBgRoot) {
                        val existing = ctx.statics[SYNTH_MAIN_LOOPER_FID]
                        if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) {
                            return emitOne(ctx, existing)
                        }
                        val id = allocSiteId()
                        ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf("Landroid/os/Looper;")))
                        val v = SymVal.obj(id)
                        ctx.statics = ctx.statics.put(SYNTH_MAIN_LOOPER_FID, v)
                        return emitOne(ctx, v)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getBinder" -> {
                    val recv = args.firstOrNull()
                    return emitOne(ctx, recv ?: SymVal.UNKNOWN)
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
                    return emitOne(ctx, SymVal.UNKNOWN)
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
                    if (implVals.isNotEmpty()) return emitMany(ctx, implVals)
                }
            }
            return emitOne(ctx, SymVal.NULL)
        }

        if (dc == "Landroid/location/LocationManager;") {
            if (mn == "getLastKnownLocation") {
                val locCid = if (locationClassId >= 0) locationClassId else source.classIdOf("Landroid/location/Location;")
                val oid = allocSiteId()
                ctx.heap = ctx.heap.put(oid, HeapObj(concreteClassId = locCid))
                return emitOne(ctx, SymVal.obj(oid))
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
                return emitOne(ctx, SymVal.UNKNOWN)
            }
        }

        return null
    }

    private fun modelRegex(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc == "Ljava/util/regex/Pattern;") {
            when (mn) {
                "compile" -> {
                    val regexStr = DomainOps.exactStringOf(args.getOrNull(0), ctx.heap)
                    val flags = args.getOrNull(1)?.intVal?.toInt() ?: 0
                    val id = allocSiteId()
                    val fields = HashMap<String, SymVal>(2)
                    if (regexStr != null) {
                        val compiled = runCatching { java.util.regex.Pattern.compile(regexStr, flags) }.getOrNull()
                        if (compiled != null) ctx.mayThrow = false
                        fields["\$regex"] = SymVal.strConst(regexStr)
                    }
                    fields["\$flags"] = SymVal.intConst(flags.toLong())
                    ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId(dc), fields = fields, stringContent = regexStr))
                    return emitOne(ctx, SymVal.obj(id))
                }
                "pattern", "toString" -> {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    val r = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$regex") }
                    return emitOne(ctx, r ?: SymVal.NON_NULL_UNKNOWN)
                }
                "flags" -> {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    val f = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$flags") }
                    return emitOne(ctx, f ?: SymVal.INT_UNKNOWN)
                }
                "matcher" -> {
                    val recv = args.firstOrNull()
                    val inputVal = args.getOrNull(1)
                    if (recv?.isDefNonNull == true && inputVal?.isDefNonNull == true) ctx.mayThrow = false
                    val patObj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                    val fields = HashMap<String, SymVal>(4)
                    patObj?.fields?.get("\$regex")?.let { fields["\$regex"] = it }
                    patObj?.fields?.get("\$flags")?.let { fields["\$flags"] = it }
                    if (inputVal != null) fields["\$input"] = inputVal
                    fields["\$findPos"] = SymVal.intConst(0L)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId("Ljava/util/regex/Matcher;"),
                            fields = fields,
                            taint = DomainOps.combinedTaint(inputVal, ctx.heap),
                            sourceTags = DomainOps.combinedSourceTags(inputVal, ctx.heap)
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                "matches" -> {
                    val regexStr = DomainOps.exactStringOf(args.getOrNull(0), ctx.heap)
                    val inputStr = DomainOps.exactStringOf(args.getOrNull(1), ctx.heap)
                    if (regexStr != null && inputStr != null && regexStr.length <= 1024 && inputStr.length <= 8192) {
                        val m = runCatching { java.util.regex.Pattern.matches(regexStr, inputStr) }.getOrNull()
                        if (m != null) {
                            ctx.mayThrow = false
                            return emitOne(ctx, SymVal.intConst(if (m) 1L else 0L))
                        }
                    }
                    return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                }
                "split" -> {
                    val recv = args.firstOrNull()
                    val inputVal = args.getOrNull(1)
                    val patObj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                    val regexStr = patObj?.fields?.get("\$regex")?.strVal
                    val flags = patObj?.fields?.get("\$flags")?.intVal?.toInt() ?: 0
                    val inputStr = DomainOps.exactStringOf(inputVal, ctx.heap)
                    val limit = args.getOrNull(2)?.intVal?.toInt() ?: 0
                    val t = DomainOps.combinedTaint(inputVal, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(inputVal, ctx.heap)
                    val id = allocSiteId()
                    var elems = PersistentIntMap.empty<SymVal>()
                    var len: Int? = null
                    if (regexStr != null && inputStr != null && regexStr.length <= 1024 && inputStr.length <= 8192) {
                        val parts = runCatching { java.util.regex.Pattern.compile(regexStr, flags).split(inputStr, limit) }.getOrNull()
                        if (parts != null) {
                            ctx.mayThrow = false
                            len = parts.size
                            for (k in parts.indices) elems = elems.put(k, SymVal.strConst(parts[k], t).copy(sourceTags = tags))
                        }
                    }
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("[Ljava/lang/String;"),
                            arrayElems = elems,
                            arrayUnknown = if (len == null) SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags) else null,
                            arrayLength = len,
                            taint = t,
                            sourceTags = tags,
                            flags = if (len != null) ObjFlags.FRESH_LOCAL_NEW else 0
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
                }
                "quote" -> {
                    val s = DomainOps.exactStringOf(args.getOrNull(0), ctx.heap)
                    if (s != null) {
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.strConst(java.util.regex.Pattern.quote(s)))
                    }
                    return emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/util/regex/Matcher;") {
            val recv = args.firstOrNull()
            val mObj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            val regexStr = mObj?.fields?.get("\$regex")?.strVal
            val flags = mObj?.fields?.get("\$flags")?.intVal?.toInt() ?: 0
            val inputVal = mObj?.fields?.get("\$input")
            val inputStr = DomainOps.exactStringOf(inputVal, ctx.heap)
            val t = DomainOps.combinedTaint(inputVal, ctx.heap) or (mObj?.taint ?: 0L)
            val tags = DomainOps.combinedSourceTags(inputVal, ctx.heap) + (mObj?.sourceTags.orEmpty())
            val regionStart = mObj?.fields?.get("\$regionStart")?.intVal?.toInt() ?: 0
            val regionEnd = mObj?.fields?.get("\$regionEnd")?.intVal?.toInt() ?: (inputStr?.length ?: -1)
            val transparentBounds = mObj?.fields?.get("\$transparentBounds")?.intVal == 1L
            val anchoringBounds = mObj?.fields?.get("\$anchoringBounds")?.intVal != 0L
            when (mn) {
                "matches", "find", "lookingAt" -> {
                    if (recv?.isDefNonNull == true && (mn != "find" || args.size == 1)) ctx.mayThrow = false
                    if (regexStr != null && inputStr != null && regexStr.length <= 1024 && inputStr.length <= 8192) {
                        val explicitStart = if (mn == "find" && args.size >= 2) args[1].intVal?.toInt() else null
                        val rStart = regionStart.coerceIn(0, inputStr.length)
                        val rEnd = if (regionEnd >= 0) regionEnd.coerceIn(rStart, inputStr.length) else inputStr.length
                        val startPos = explicitStart ?: (mObj.fields["\$findPos"]?.intVal?.toInt() ?: rStart).coerceAtLeast(rStart)
                        val outcome = runCatching {
                            val m = java.util.regex.Pattern.compile(regexStr, flags).matcher(inputStr)
                            m.useTransparentBounds(transparentBounds)
                            m.useAnchoringBounds(anchoringBounds)
                            if (explicitStart == null) {
                                m.region(rStart, rEnd)
                            }
                            val ok = when (mn) {
                                "matches" -> m.matches()
                                "lookingAt" -> m.lookingAt()
                                else -> when {
                                    explicitStart != null -> if (explicitStart in 0..inputStr.length) m.find(explicitStart) else false
                                    startPos in rStart..rEnd -> {
                                        if (startPos > rStart) {
                                            // Advance search start within the active region
                                            m.region(startPos, rEnd)
                                            m.useTransparentBounds(true)
                                        }
                                        m.find()
                                    }
                                    else -> false
                                }
                            }
                            if (ok) {
                                val gc = m.groupCount()
                                val groups = ArrayList<SymVal>(gc + 1)
                                val starts = IntArray(gc + 1)
                                val ends = IntArray(gc + 1)
                                for (g in 0..gc) {
                                    val gs = m.group(g)
                                    groups.add(if (gs != null) SymVal.strConst(gs, t).copy(sourceTags = tags) else SymVal.NULL)
                                    starts[g] = m.start(g)
                                    ends[g] = m.end(g)
                                }
                                val nextPos = if (m.end() == m.start()) m.end() + 1 else m.end()
                                listOf(true, groups, starts, ends, nextPos, m.hitEnd())
                            } else {
                                listOf(false, emptyList<SymVal>(), IntArray(0), IntArray(0), rEnd + 1, m.hitEnd())
                            }
                        }.getOrNull()
                        if (outcome != null && recv.objId >= 0) {
                            ctx.mayThrow = false
                            val ok = outcome[0] as Boolean
                            @Suppress("UNCHECKED_CAST")
                            val groups = outcome[1] as List<SymVal>
                            val starts = outcome[2] as IntArray
                            val ends = outcome[3] as IntArray
                            val nextPos = outcome[4] as Int
                            val hitEnd = outcome[5] as Boolean
                            ctx.updateObj(recv.objId) { o ->
                                val nf = HashMap(o.fields)
                                nf["\$findPos"] = SymVal.intConst(nextPos.toLong())
                                nf["\$matched"] = SymVal.intConst(if (ok) 1L else 0L)
                                nf["\$hitEnd"] = SymVal.intConst(if (hitEnd) 1L else 0L)
                                if (ok) {
                                    for (g in starts.indices) {
                                        nf["\$start_$g"] = SymVal.intConst(starts[g].toLong())
                                        nf["\$end_$g"] = SymVal.intConst(ends[g].toLong())
                                    }
                                }
                                o.copy(
                                    listEntries = groups,
                                    listUnknown = null,
                                    fields = nf
                                )
                            }
                            return emitOne(ctx, SymVal.intConst(if (ok) 1L else 0L))
                        }
                    }
                    return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                }
                "region" -> {
                    val rs = args.getOrNull(1)?.intVal?.toInt()
                    val re = args.getOrNull(2)?.intVal?.toInt()
                    if (recv?.isDefNonNull == true && rs != null && re != null &&
                        (inputStr == null || (rs in 0..re && re <= inputStr.length))
                    ) {
                        ctx.mayThrow = false
                    }
                    if (recv != null && recv.objId >= 0) {
                        ctx.updateObj(recv.objId) { o ->
                            val nf = HashMap(o.fields)
                            if (rs != null) {
                                nf["\$regionStart"] = SymVal.intConst(rs.toLong())
                                nf["\$findPos"] = SymVal.intConst(rs.toLong())
                            } else {
                                nf.remove("\$regionStart")
                                nf.remove("\$findPos")
                            }
                            if (re != null) nf["\$regionEnd"] = SymVal.intConst(re.toLong()) else nf.remove("\$regionEnd")
                            nf["\$matched"] = SymVal.intConst(0L)
                            o.copy(fields = nf, listEntries = emptyList())
                        }
                    }
                    return emitOne(ctx, recv ?: SymVal.NON_NULL_UNKNOWN)
                }
                "regionStart" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(regionStart.toLong()))
                }
                "regionEnd" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    return emitOne(ctx, if (regionEnd >= 0) SymVal.intConst(regionEnd.toLong()) else SymVal.NON_NEG_INT)
                }
                "useTransparentBounds" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val b = args.getOrNull(1)?.intVal?.let { if (it != 0L) 1L else 0L }
                    if (recv != null && recv.objId >= 0 && b != null) {
                        ctx.updateObj(recv.objId) { o -> o.copy(fields = o.fields + ("\$transparentBounds" to SymVal.intConst(b))) }
                    }
                    return emitOne(ctx, recv ?: SymVal.NON_NULL_UNKNOWN)
                }
                "useAnchoringBounds" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val b = args.getOrNull(1)?.intVal?.let { if (it != 0L) 1L else 0L }
                    if (recv != null && recv.objId >= 0 && b != null) {
                        ctx.updateObj(recv.objId) { o -> o.copy(fields = o.fields + ("\$anchoringBounds" to SymVal.intConst(b))) }
                    }
                    return emitOne(ctx, recv ?: SymVal.NON_NULL_UNKNOWN)
                }
                "hitEnd" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val h = mObj?.fields?.get("\$hitEnd")
                    return emitOne(ctx, h ?: SymVal.BOOL_UNKNOWN)
                }
                "start", "end" -> {
                    val idx = if (params.size == 1 && params[0] == "I") args.getOrNull(1)?.intVal?.toInt() else 0
                    if (mObj != null && mObj.fields["\$matched"]?.intVal == 1L && idx != null) {
                        val key = if (mn == "start") "\$start_$idx" else "\$end_$idx"
                        val pos = mObj.fields[key]
                        if (pos != null) {
                            ctx.mayThrow = false
                            return emitOne(ctx, pos)
                        }
                    }
                    return emitOne(ctx, SymVal.INT_UNKNOWN)
                }
                "group" -> {
                    val idx = if (params.size == 1 && params[0] == "I") args.getOrNull(1)?.intVal?.toInt() else 0
                    if (mObj != null && mObj.fields["\$matched"]?.intVal == 1L && idx != null && idx in mObj.listEntries.indices) {
                        ctx.mayThrow = false
                        return emitOne(ctx, mObj.listEntries[idx])
                    }
                    return emitOne(ctx, SymVal(nullness = Nullness.MAYBE_NULL, taint = t, sourceTags = tags))
                }
                "groupCount" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    if (mObj != null && mObj.listEntries.isNotEmpty()) {
                        return emitOne(ctx, SymVal.intConst((mObj.listEntries.size - 1).toLong()))
                    }
                    if (regexStr != null && regexStr.length <= 1024) {
                        val gc = runCatching { java.util.regex.Pattern.compile(regexStr, flags).matcher("").groupCount() }.getOrNull()
                        if (gc != null) return emitOne(ctx, SymVal.intConst(gc.toLong()))
                    }
                    return emitOne(ctx, SymVal.NON_NEG_INT)
                }
                "replaceAll", "replaceFirst" -> {
                    val repArg = args.getOrNull(1)
                    val repStr = DomainOps.exactStringOf(repArg, ctx.heap)
                    val outTaint = t or DomainOps.combinedTaint(repArg, ctx.heap)
                    val outTags = tags + DomainOps.combinedSourceTags(repArg, ctx.heap)
                    if (regexStr != null && inputStr != null && repStr != null && regexStr.length <= 1024 && inputStr.length <= 8192) {
                        val replaced = runCatching {
                            val m = java.util.regex.Pattern.compile(regexStr, flags).matcher(inputStr)
                            if (mn == "replaceAll") m.replaceAll(repStr) else m.replaceFirst(repStr)
                        }.getOrNull()
                        if (replaced != null) {
                            ctx.mayThrow = false
                            return emitOne(ctx, SymVal.strConst(replaced, outTaint).copy(sourceTags = outTags))
                        }
                    }
                    return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = outTaint, sourceTags = outTags))
                }
                "quoteReplacement" -> {
                    val s = DomainOps.exactStringOf(args.getOrNull(0), ctx.heap)
                    if (s != null) {
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.strConst(java.util.regex.Matcher.quoteReplacement(s)))
                    }
                    return emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
                }
                "reset" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    if (recv != null && recv.objId >= 0) {
                        val newInput = if (args.size >= 2) args[1] else null
                        ctx.updateObj(recv.objId) { o ->
                            val nf = HashMap(o.fields)
                            nf["\$findPos"] = SymVal.intConst(0L)
                            nf["\$matched"] = SymVal.intConst(0L)
                            nf.remove("\$regionStart")
                            nf.remove("\$regionEnd")
                            if (newInput != null) nf["\$input"] = newInput
                            o.copy(fields = nf, listEntries = emptyList())
                        }
                    }
                    return emitOne(ctx, recv ?: SymVal.NON_NULL_UNKNOWN)
                }
            }
        }
        return null
    }

    private fun modelStreamsAndNetwork(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc == "Landroid/util/Log;") {
            ctx.mayThrow = false
            return when (mn) {
                "isLoggable" -> {
                    val level = args.getOrNull(1)?.intVal
                    emitOne(ctx, SymVal.intConst(if (level != null && level >= 4L) 1L else 0L))
                }
                "v", "d", "i", "w", "e", "wtf", "println" -> emitOne(ctx, SymVal.intConst(0L))
                "getStackTraceString" -> emitOne(ctx, SymVal.strConst(""))
                else -> emitOne(ctx, SymVal.UNKNOWN)
            }
        }
        if (dc == "Ljava/util/logging/Logger;") {
            ctx.mayThrow = false
            return when (mn) {
                "getLogger", "getAnonymousLogger", "getGlobal" -> {
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId(dc)))
                    emitOne(ctx, SymVal.obj(id))
                }
                "isLoggable" -> emitOne(ctx, SymVal.intConst(0L))
                "getLevel", "getParent" -> emitOne(ctx, SymVal.NULL)
                "getName" -> emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
                else -> emitOne(ctx, SymVal.UNKNOWN)
            }
        }
        if (dc == "Landroid/content/pm/PackageManager\$PackageInfoFlags;") {
            if (mn == "of") {
                ctx.mayThrow = false
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(source.internClassId(dc), fields = mapOf("\$val" to (args.getOrNull(0) ?: SymVal.intConst(0L))))
                )
                return emitOne(ctx, SymVal.obj(id))
            }
        }
        if (dc == "Landroid/content/pm/PackageManager;") {
            when (mn) {
                "getPackageInfo" -> {
                    val pkgArg = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                    val selfPkg = resources.manifest.packageName
                    val isSelf = pkgArg == null || pkgArg == selfPkg
                    if (isSelf) {
                        ctx.mayThrow = false
                        val id = allocSiteId()
                        val fields = HashMap<String, SymVal>(4)
                        if (selfPkg.isNotEmpty()) fields["packageName"] = SymVal.strConst(selfPkg)
                        resources.appVersionName?.let { fields["versionName"] = SymVal.strConst(it) }
                        resources.appVersionCode?.let { fields["versionCode"] = SymVal.intConst(it) }
                        ctx.heap = ctx.heap.put(
                            id,
                            HeapObj(
                                concreteClassId = source.internClassId("Landroid/content/pm/PackageInfo;"),
                                fields = fields,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                        return emitOne(ctx, SymVal.obj(id))
                    }
                }
            }
        }
        if (dc == "Ljava/io/ByteArrayOutputStream;") {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    if (params.isEmpty() || (params.size == 1 && args.getOrNull(1)?.intVal?.let { it >= 0L } == true)) {
                        ctx.mayThrow = false
                    }
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(stringContent = it.stringContent ?: "") }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "write" -> {
                    val data = args.getOrNull(1)
                    val t = DomainOps.combinedTaint(data, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(data, ctx.heap)
                    val chunk = when {
                        params.firstOrNull() == "[B" -> {
                            val off = if (args.size >= 4) args[2].intVal?.toInt() else 0
                            val len = if (args.size >= 4) args[3].intVal?.toInt() else null
                            decodeByteArraySlice(data, off, len, ctx.heap) ?: DomainOps.stringOrTemplateOf(data, ctx.heap)
                        }
                        params.size == 1 && params[0] == "I" ->
                            data?.intVal?.let { (it.toInt() and 0xFF).toChar().toString() }
                        else -> DomainOps.stringOrTemplateOf(data, ctx.heap)
                    }
                    if (recv?.isDefNonNull == true && (params.size == 1 && params[0] == "I" || data?.isDefNonNull == true)) {
                        ctx.mayThrow = false
                    }
                    ctx.updateObj(recv?.objId ?: -1) { o ->
                        val nextStr = if (chunk != null) {
                            val prev = o.stringContent ?: ""
                            if (prev.length < 4096) (prev + chunk).take(4096) else prev
                        } else o.stringContent
                        o.copy(stringContent = nextStr, taint = o.taint or t, sourceTags = o.sourceTags + tags)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "size" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val s = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.stringContent else null }
                    return emitOne(ctx, if (s != null) SymVal.intConst(s.toByteArray(Charsets.UTF_8).size.toLong()) else SymVal.UNKNOWN)
                }
                "reset" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(stringContent = "") }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "toByteArray" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val id = allocSiteId()
                    val recvObj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val serVal = recvObj?.fields?.get("\$serialized")
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    val s = DomainOps.stringOf(recv, ctx.heap)
                    var elems = PersistentIntMap.empty<SymVal>()
                    var arrLen: Int? = null
                    if (s != null && s.length <= 2048) {
                        val bytes = s.toByteArray(Charsets.UTF_8)
                        arrLen = bytes.size
                        for (k in bytes.indices) elems = elems.put(k, SymVal.intConst(bytes[k].toLong(), t, tags))
                    }
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            source.classIdOf("[B"),
                            fields = if (serVal != null) mapOf("\$serialized" to serVal) else emptyMap(),
                            arrayElems = elems,
                            arrayLength = arrLen,
                            taint = t,
                            sourceTags = tags,
                            stringContent = s
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
                }
                "toString" -> {
                    if (recv?.isDefNonNull == true && params.isEmpty()) ctx.mayThrow = false
                    val s = DomainOps.stringOf(recv, ctx.heap)
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    return emitOne(ctx, if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags) else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
                }
                "flush", "close" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/io/StringWriter;") {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    if (params.isEmpty() || (params.size == 1 && args.getOrNull(1)?.intVal?.let { it >= 0L } == true)) {
                        ctx.mayThrow = false
                    }
                    ctx.updateObj(recv?.objId ?: -1) { it.copy(stringContent = it.stringContent ?: "") }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "write", "append" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val data = args.getOrNull(1)
                    val t = DomainOps.combinedTaint(data, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(data, ctx.heap)
                    val chunk = when {
                        mn == "write" && params.size == 1 && params[0] == "I" ->
                            data?.intVal?.toInt()?.toChar()?.toString()
                        mn == "append" && params.size == 1 && params[0] == "C" ->
                            data?.intVal?.toInt()?.toChar()?.toString()
                        mn == "write" && params.firstOrNull() == "[C" -> {
                            val off = if (args.size >= 4) args[2].intVal?.toInt() else 0
                            val len = if (args.size >= 4) args[3].intVal?.toInt() else null
                            decodeCharArraySlice(data, off, len, ctx.heap)
                        }
                        mn == "write" && params.size == 3 && params[0] == "Ljava/lang/String;" -> {
                            val s = DomainOps.stringOrTemplateOf(data, ctx.heap)
                            val off = args[2].intVal?.toInt()
                            val len = args[3].intVal?.toInt()
                            if (s != null && off != null && len != null && off >= 0 && len >= 0 && off + len <= s.length) {
                                s.substring(off, off + len)
                            } else s
                        }
                        else -> DomainOps.stringOrTemplateOf(data, ctx.heap)
                    }
                    ctx.updateObj(recv?.objId ?: -1) { o ->
                        val nextStr = if (chunk != null) {
                            val prev = o.stringContent ?: ""
                            if (prev.length < 4096) (prev + chunk).take(4096) else prev
                        } else o.stringContent
                        o.copy(stringContent = nextStr, taint = o.taint or t, sourceTags = o.sourceTags + tags)
                    }
                    return emitOne(ctx, if (mn == "append") (recv ?: SymVal.UNKNOWN) else SymVal.UNKNOWN)
                }
                "toString" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val s = DomainOps.stringOf(recv, ctx.heap)
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    return emitOne(ctx, if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags) else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
                }
                "flush", "close" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/util/Formatter;") {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    val app = args.getOrNull(1)
                    if (app != null) ctx.updateObj(recv?.objId ?: -1) { it.copy(fields = it.fields + ("\$appendable" to app)) }
                    return emitOne(ctx, SymVal.UNKNOWN)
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
                    return emitOne(ctx, recv ?: SymVal.UNKNOWN)
                }
                "toString" -> return emitOne(ctx, 
                    SymVal(nullness = Nullness.NON_NULL, taint = DomainOps.combinedTaint(recv, ctx.heap), sourceTags = DomainOps.combinedSourceTags(recv, ctx.heap))
                )
            }
        }
        return modelNetAddressesAndJson(ctx)
    }

    private fun modelNetAddressesAndJson(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc == "Ljava/net/IDN;") {
            when (mn) {
                "toASCII", "toUnicode" -> {
                    val s = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                    val flag = args.getOrNull(1)?.intVal?.toInt() ?: 0
                    val t = DomainOps.combinedTaint(args.getOrNull(0), ctx.heap)
                    val tags = DomainOps.combinedSourceTags(args.getOrNull(0), ctx.heap)
                    if (s != null) {
                        val converted = try {
                            if (mn == "toASCII") java.net.IDN.toASCII(s, flag) else java.net.IDN.toUnicode(s, flag)
                        } catch (_: IllegalArgumentException) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.strConst(converted, t).copy(sourceTags = tags))
                    }
                    return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
                }
            }
        }
        if (dc == "Ljava/net/InetAddress;") {
            when (mn) {
                "getByName", "getAllByName" -> {
                    val hostArg = args.getOrNull(0)
                    val hostStr = DomainOps.stringOf(hostArg, ctx.heap)
                    val addrId = allocSiteId()
                    val addrFields = if (hostStr != null) mapOf("\$host" to SymVal.strConst(hostStr)) else emptyMap()
                    ctx.heap = ctx.heap.put(addrId, HeapObj(source.classIdOf("Ljava/net/InetAddress;"), fields = addrFields, stringContent = hostStr))
                    if (mn == "getByName") {
                        return emitOne(ctx, SymVal.obj(addrId))
                    }
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        arrId,
                        HeapObj(
                            concreteClassId = source.classIdOf("[Ljava/net/InetAddress;"),
                            arrayElems = PersistentIntMap.empty<SymVal>().put(0, SymVal.obj(addrId)),
                            arrayLength = 1,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(arrId))
                }
                "getHostName", "getCanonicalHostName", "getHostAddress" -> {
                    ctx.mayThrow = false
                    val h = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$host") }
                    return emitOne(ctx, h ?: SymVal.NON_NULL_UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/net/Proxy;") {
            when (mn) {
                "<init>" -> {
                    val recv = args.firstOrNull()
                    if (recv != null && recv.objId >= 0) {
                        val typeArg = args.getOrNull(1)
                        val addrArg = args.getOrNull(2)
                        ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                            var f = obj.fields
                            if (typeArg != null) f = f + ("\$proxyType" to typeArg)
                            if (addrArg != null) f = f + ("\$proxyAddr" to addrArg)
                            obj.copy(fields = f)
                        }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "type" -> {
                    ctx.mayThrow = false
                    val tVal = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$proxyType") }
                    if (tVal != null) return emitOne(ctx, tVal)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId("Ljava/net/Proxy\$Type;"),
                            fields = mapOf("\$enumName" to SymVal.strConst("DIRECT"), "\$enumOrdinal" to SymVal.intConst(0L)),
                            stringContent = "DIRECT"
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                "address" -> {
                    ctx.mayThrow = false
                    val aVal = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$proxyAddr") }
                    return emitOne(ctx, aVal ?: SymVal.NULL)
                }
            }
        }
        if (dc == "Ljava/net/ProxySelector;") {
            when (mn) {
                "getDefault" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId(dc)))
                    return emitOne(ctx, SymVal.obj(id))
                }
                "select" -> {
                    ctx.mayThrow = false
                    val existingNoProxy = ctx.statics[SYNTH_PROXY_NO_PROXY_FID]
                    val proxyVal = if (existingNoProxy != null && existingNoProxy.objId >= 0 && existingNoProxy.objId in ctx.heap) {
                        existingNoProxy
                    } else {
                        val existingDirect = ctx.statics[SYNTH_PROXY_TYPE_DIRECT_FID]
                        val directVal = if (existingDirect != null && existingDirect.objId >= 0 && existingDirect.objId in ctx.heap) {
                            existingDirect
                        } else {
                            val typeId = allocSiteId()
                            ctx.heap = ctx.heap.put(
                                typeId,
                                HeapObj(
                                    concreteClassId = source.internClassId("Ljava/net/Proxy\$Type;"),
                                    fields = mapOf("\$enumName" to SymVal.strConst("DIRECT"), "\$enumOrdinal" to SymVal.intConst(0L)),
                                    stringContent = "DIRECT"
                                )
                            )
                            SymVal.obj(typeId).also { ctx.statics = ctx.statics.put(SYNTH_PROXY_TYPE_DIRECT_FID, it) }
                        }
                        val proxyId = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            proxyId,
                            HeapObj(
                                concreteClassId = source.internClassId("Ljava/net/Proxy;"),
                                fields = mapOf("\$proxyType" to directVal)
                            )
                        )
                        SymVal.obj(proxyId).also { ctx.statics = ctx.statics.put(SYNTH_PROXY_NO_PROXY_FID, it) }
                    }
                    val listId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        listId,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/List;"),
                            listEntries = listOf(proxyVal)
                        )
                    )
                    return emitOne(ctx, SymVal.obj(listId))
                }
            }
        }
        if (dc == "Ljava/net/InetSocketAddress;") {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    if (recv != null && recv.objId >= 0) {
                        val host = when (params.firstOrNull()) {
                            "Ljava/lang/String;" -> DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                            "Ljava/net/InetAddress;" -> args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let {
                                ctx.heap[it]?.fields?.get("\$host")?.strVal ?: ctx.heap[it]?.stringContent
                            }
                            else -> null
                        }
                        val addrArg = if (params.firstOrNull() == "Ljava/net/InetAddress;") args.getOrNull(1) else null
                        val port = args.lastOrNull()?.intVal
                        ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                            var f = obj.fields
                            if (host != null) f = f + ("\$host" to SymVal.strConst(host))
                            if (addrArg != null) f = f + ("\$addr" to addrArg)
                            if (port != null) f = f + ("\$port" to SymVal.intConst(port))
                            obj.copy(fields = f)
                        }
                        if (port != null && port in 0L..65535L) ctx.mayThrow = false
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "createUnresolved" -> {
                    val host = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                    val port = args.getOrNull(1)?.intVal
                    val id = allocSiteId()
                    val f = HashMap<String, SymVal>(2)
                    if (host != null) f["\$host"] = SymVal.strConst(host)
                    if (port != null) f["\$port"] = SymVal.intConst(port)
                    if (host != null && port != null && port in 0L..65535L) ctx.mayThrow = false
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), fields = f))
                    return emitOne(ctx, SymVal.obj(id))
                }
                "getHostString", "getHostName" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val h = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$host") }
                    return emitOne(ctx, h ?: SymVal.UNKNOWN)
                }
                "getAddress" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                    val existing = obj?.fields?.get("\$addr")
                    if (existing != null) return emitOne(ctx, existing)
                    val h = obj?.fields?.get("\$host")?.strVal
                    if (h != null) {
                        val id = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            id,
                            HeapObj(
                                concreteClassId = source.internClassId("Ljava/net/InetAddress;"),
                                fields = mapOf("\$host" to SymVal.strConst(h)),
                                stringContent = h
                            )
                        )
                        return emitOne(ctx, SymVal.obj(id))
                    }
                    return emitOne(ctx, SymVal.NULL)
                }
                "getPort" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val p = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$port") }
                    return emitOne(ctx, p ?: SymVal.NON_NEG_INT)
                }
                "isUnresolved" -> {
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                    return emitOne(ctx, SymVal.intConst(if (obj?.fields?.containsKey("\$addr") == true) 0L else 1L))
                }
            }
        }
        if ((dc == "Ljava/net/Socket;" || dc == "Ljavax/net/ssl/SSLSocket;") && (mn == "<init>" || mn == "connect")) {
            val recv = args.firstOrNull()
            if (recv != null && recv.objId >= 0) {
                if (recv.isDefNonNull && (mn == "<init>" || args.getOrNull(1)?.isDefNonNull == true)) {
                    ctx.mayThrow = false
                }
                var host: String? = null
                var port: Long? = null
                if (mn == "<init>" && args.size >= 3) {
                    host = DomainOps.stringOf(args[1], ctx.heap)
                        ?: args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$host")?.strVal }
                    port = args[2].intVal
                } else if (mn == "connect" && args.size >= 2) {
                    val epObj = args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                    host = epObj?.fields?.get("\$host")?.strVal
                    port = epObj?.fields?.get("\$port")?.intVal
                }
                val isTls = dc == "Ljavax/net/ssl/SSLSocket;"
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                    var f = obj.fields
                    if (host != null) f = f + ("\$host" to SymVal.strConst(host))
                    if (port != null) f = f + ("\$port" to SymVal.intConst(port))
                    if (isTls) f = f + ("\$isTls" to SymVal.intConst(1L))
                    obj.copy(fields = f)
                }
            }
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        return modelHttpAndThrowable(ctx)
    }

    private fun modelHttpAndThrowable(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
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
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                (dc == "Lorg/apache/http/NameValuePair;" || dc == "Lorg/apache/http/message/BasicNameValuePair;") &&
                    (mn == "getName" || mn == "getValue") -> {
                    val key = if (mn == "getName") "\$name" else "\$value"
                    val obj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val stored = obj?.fields?.get(key)
                    if (stored != null) return emitOne(ctx, stored)
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    return emitOne(ctx, if (t != 0L) SymVal(taint = t, sourceTags = tags) else SymVal.UNKNOWN)
                }
                (dc == "Lorg/apache/http/client/entity/UrlEncodedFormEntity;" ||
                    dc == "Lorg/apache/http/entity/StringEntity;" ||
                    dc == "Lorg/apache/http/entity/ByteArrayEntity;") && mn == "<init>" && args.size >= 2 -> {
                    val src = args[1]
                    val t = DomainOps.combinedTaint(src, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(src, ctx.heap)
                    var contentType: String? = null
                    val bodyStr = when (dc) {
                        "Lorg/apache/http/entity/StringEntity;" -> DomainOps.stringOrTemplateOf(src, ctx.heap)
                        "Lorg/apache/http/entity/ByteArrayEntity;" ->
                            decodeByteArraySlice(src, 0, null, ctx.heap) ?: DomainOps.stringOrTemplateOf(src, ctx.heap)
                        "Lorg/apache/http/client/entity/UrlEncodedFormEntity;" -> {
                            contentType = "application/x-www-form-urlencoded"
                            val listObj = if (src.objId >= 0) ctx.heap[src.objId] else null
                            if (listObj != null && listObj.listEntries.isNotEmpty()) {
                                val parts = ArrayList<String>(listObj.listEntries.size)
                                for (item in listObj.listEntries) {
                                    val pairObj = if (item.objId >= 0) ctx.heap[item.objId] else null
                                    val k = pairObj?.fields?.get("\$name")?.let { DomainOps.stringOf(it, ctx.heap) } ?: continue
                                    val v = pairObj.fields["\$value"]?.let { DomainOps.stringOrTemplateOf(it, ctx.heap) } ?: "{*}"
                                    val encK = runCatching { java.net.URLEncoder.encode(k, "UTF-8") }.getOrDefault(k)
                                    val encV = if (v == "{*}") v else runCatching { java.net.URLEncoder.encode(v, "UTF-8") }.getOrDefault(v)
                                    parts.add("$encK=$encV")
                                }
                                parts.takeIf { it.isNotEmpty() }?.joinToString("&")
                            } else null
                        }
                        else -> null
                    }
                    ctx.updateObj(recv?.objId ?: -1) { o ->
                        val nextFields = if (contentType != null) o.fields + ("\$contentType" to SymVal.strConst(contentType)) else o.fields
                        o.copy(fields = nextFields, stringContent = bodyStr ?: o.stringContent, taint = o.taint or t, sourceTags = o.sourceTags + tags)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                (dc == "Lorg/apache/http/entity/AbstractHttpEntity;" ||
                    dc == "Lorg/apache/http/entity/StringEntity;" ||
                    dc == "Lorg/apache/http/entity/ByteArrayEntity;") && mn == "setContentType" && args.size >= 2 -> {
                    val ct = DomainOps.stringOf(args[1], ctx.heap)
                    if (ct != null) {
                        ctx.updateObj(recv?.objId ?: -1) { o ->
                            o.copy(fields = o.fields + ("\$contentType" to SymVal.strConst(ct)))
                        }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                (dc.endsWith("HttpPost;") || dc.endsWith("HttpGet;") || dc.endsWith("HttpPut;") ||
                    dc.endsWith("HttpDelete;") || dc.endsWith("HttpEntityEnclosingRequestBase;") ||
                    dc.endsWith("HttpRequestBase;") || dc.endsWith("HttpUriRequest;")) &&
                    (mn == "<init>" || mn == "setEntity" || mn == "setHeader" || mn == "addHeader" || mn == "setURI") && args.size >= 2 -> {
                    val arg = args.last()
                    val t = DomainOps.combinedTaint(arg, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(arg, ctx.heap)
                    val urlStr = if (mn == "<init>" || mn == "setURI") DomainOps.stringOrTemplateOf(args[1], ctx.heap) else null
                    val entityObj = if (mn == "setEntity" && args[1].objId >= 0) ctx.heap[args[1].objId] else null
                    val bodyStr = entityObj?.stringContent
                    val entityCt = entityObj?.fields?.get("\$contentType")?.strVal
                    val headerCt = if ((mn == "setHeader" || mn == "addHeader") && args.size >= 3) {
                        val hn = DomainOps.stringOf(args[1], ctx.heap)
                        if (hn != null && hn.equals("Content-Type", ignoreCase = true)) DomainOps.stringOf(args[2], ctx.heap) else null
                    } else null
                    ctx.updateObj(recv?.objId ?: -1) { o ->
                        var f = o.fields
                        if (bodyStr != null) f = f + ("\$body" to SymVal.strConst(bodyStr))
                        val ct = entityCt ?: headerCt
                        if (ct != null) f = f + ("\$bodyContentType" to SymVal.strConst(ct))
                        o.copy(fields = f, stringContent = urlStr ?: o.stringContent, taint = o.taint or t, sourceTags = o.sourceTags + tags)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
            }
        }
        if (dc == "Ljava/lang/Throwable;" || dc.endsWith("Exception;") || dc.endsWith("Error;")) {
            val recv = args.firstOrNull()
            when (mn) {
                "<init>" -> {
                    ctx.mayThrow = false
                    val arg1 = args.getOrNull(1)
                    val arg2 = args.getOrNull(2)
                    if (dc == "Ljava/nio/charset/IllegalCharsetNameException;" && arg1 != null) {
                        val msgSym = if (arg1.isDefNull) {
                            SymVal.strConst("null")
                        } else {
                            DomainOps.stringOf(arg1, ctx.heap)?.let { SymVal.strConst(it) } ?: arg1
                        }
                        ctx.updateObj(recv?.objId ?: -1) {
                            it.copy(
                                fields = it.fields + ("\$msg" to msgSym),
                                stringContent = msgSym.strVal ?: it.stringContent
                            )
                        }
                        return emitOne(ctx, SymVal.UNKNOWN)
                    }
                    val p0 = params.getOrNull(0)
                    val p1 = params.getOrNull(1)
                    if (arg1 != null) {
                        val isCauseOnly = p0 == "Ljava/lang/Throwable;" ||
                            (p0 != "Ljava/lang/String;" && arg1.objId >= 0 && p0?.endsWith("Exception;") == true || p0?.endsWith("Error;") == true)
                        val msgArg = if (isCauseOnly) null else arg1
                        val causeArg = when {
                            isCauseOnly -> arg1
                            p1 == "Ljava/lang/Throwable;" || p1?.endsWith("Exception;") == true || p1?.endsWith("Error;") == true -> arg2
                            else -> null
                        }
                        val t = DomainOps.combinedTaint(msgArg, ctx.heap) or DomainOps.combinedTaint(causeArg, ctx.heap)
                        val tags = DomainOps.combinedSourceTags(msgArg, ctx.heap) + DomainOps.combinedSourceTags(causeArg, ctx.heap)
                        val s = msgArg?.let { DomainOps.stringOf(it, ctx.heap) }
                        ctx.updateObj(recv?.objId ?: -1) {
                            var nf = it.fields
                            if (msgArg != null) nf = nf + ("\$msg" to msgArg)
                            if (causeArg != null) nf = nf + ("\$cause" to causeArg)
                            it.copy(
                                fields = nf,
                                stringContent = s ?: it.stringContent,
                                taint = it.taint or t,
                                sourceTags = it.sourceTags + tags
                            )
                        }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "getCause", "getTargetException" -> {
                    ctx.mayThrow = false
                    val causeVal = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$cause") else null }
                    return emitOne(ctx, causeVal ?: SymVal.NULL)
                }
                "getStackTrace" -> {
                    ctx.mayThrow = false
                    val saved = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$stackTrace") else null }
                    return emitOne(ctx, saved ?: buildStackTraceArray(ctx))
                }
                "setStackTrace" -> {
                    ctx.mayThrow = false
                    val stArr = args.getOrNull(1)
                    if (recv != null && recv.objId >= 0 && stArr != null) {
                        ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$stackTrace" to stArr)) }
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "fillInStackTrace" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, recv ?: SymVal.UNKNOWN)
                }
                "getMessage", "getLocalizedMessage" -> {
                    ctx.mayThrow = false
                    val msgVal = recv?.let { if (it.objId >= 0) ctx.heap[it.objId]?.fields?.get("\$msg") else null }
                    if (msgVal != null) return emitOne(ctx, msgVal)
                    val s = DomainOps.stringOf(recv, ctx.heap)
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    return emitOne(ctx, if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags) else SymVal.NULL)
                }
                "toString" -> {
                    ctx.mayThrow = false
                    val obj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val clsName = if (obj != null && obj.concreteClassId >= 0) {
                        DexBytecodeSource.smaliToJava(source.classDescriptor(obj.concreteClassId))
                    } else DexBytecodeSource.smaliToJava(dc)
                    val msgVal = obj?.fields?.get("\$msg")
                    val msgStr = if (msgVal != null && !msgVal.isDefNull) {
                        DomainOps.stringOf(msgVal, ctx.heap)
                    } else if (msgVal == null) {
                        obj?.stringContent
                    } else null
                    val t = DomainOps.combinedTaint(recv, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                    val formatted = if (msgStr != null) "$clsName: $msgStr" else clsName
                    return emitOne(ctx, SymVal.strConst(formatted, t).copy(sourceTags = tags))
                }
            }
        }
        if (dc == "Ljava/lang/StackTraceElement;") {
            modelStackTraceElement(ctx)?.let { return it }
        }
        if ((dc == "Landroid/graphics/PointF;" || dc == "Landroid/graphics/Point;") && mn == "<init>" && args.size >= 3) {
            val t = DomainOps.combinedTaint(args[1], ctx.heap) or DomainOps.combinedTaint(args[2], ctx.heap)
            val tags = DomainOps.combinedSourceTags(args[1], ctx.heap) + DomainOps.combinedSourceTags(args[2], ctx.heap)
            ctx.updateObj(args[0].objId) {
                it.copy(fields = it.fields + ("x" to args[1]) + ("y" to args[2]), taint = it.taint or t, sourceTags = it.sourceTags + tags)
            }
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        if (dc == "Landroid/util/Pair;" && mn == "<init>" && args.size >= 3) {
            ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + ("first" to args[1]) + ("second" to args[2])) }
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        if (isObservableSinkOrApi(dc, mn)) {
            return modelObservableSinkOrApi(ctx)
        }
        return null
    }

    private fun buildStackTraceArray(ctx: CallCtx): SymVal {
        val alloc = ctx.allocSiteId
        val steCid = source.internClassId("Ljava/lang/StackTraceElement;")
        val stackMids = ctx.stackMethodIds()
        var elems = PersistentIntMap.empty<SymVal>()
        var idx = 0
        if (ctx.dc == "Ljava/lang/Thread;" && ctx.mn == "getStackTrace") {
            val thId = alloc()
            ctx.heap = ctx.heap.put(
                thId,
                HeapObj(
                    concreteClassId = steCid,
                    fields = mapOf(
                        "\$className" to SymVal.strConst("java.lang.Thread"),
                        "\$methodName" to SymVal.strConst("getStackTrace"),
                        "\$fileName" to SymVal.strConst("Thread.java"),
                        "\$lineNumber" to SymVal.intConst(1L)
                    )
                )
            )
            elems = elems.put(idx++, SymVal.obj(thId))
        }
        val midsToEmit = if (stackMids.isNotEmpty()) stackMids else intArrayOf(ctx.callerMethodId)
        for (mid in midsToEmit) {
            if (mid < 0) continue
            val mm = source.methodMeta(mid)
            val clsName = DexBytecodeSource.smaliToJava(source.classDescriptor(mm.definingClassId))
            val fid = alloc()
            ctx.heap = ctx.heap.put(
                fid,
                HeapObj(
                    concreteClassId = steCid,
                    fields = mapOf(
                        "\$className" to SymVal.strConst(clsName),
                        "\$methodName" to SymVal.strConst(mm.name),
                        "\$fileName" to SymVal.strConst("${clsName.substringAfterLast('.').substringBefore('$')}.java"),
                        "\$lineNumber" to SymVal.intConst(1L)
                    )
                )
            )
            elems = elems.put(idx++, SymVal.obj(fid))
        }
        val arrId = alloc()
        ctx.heap = ctx.heap.put(
            arrId,
            HeapObj(
                concreteClassId = source.internClassId("[Ljava/lang/StackTraceElement;"),
                arrayElems = elems,
                arrayLength = idx,
                flags = ObjFlags.FRESH_LOCAL_NEW
            )
        )
        return SymVal.obj(arrId)
    }

    private fun modelStackTraceElement(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull()
        val obj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
        return when (mn) {
            "<init>" -> {
                ctx.mayThrow = false
                if (recv != null && recv.objId >= 0 && args.size >= 5) {
                    val off = if (args.size >= 8) 3 else 0
                    val cn = args.getOrNull(1 + off) ?: SymVal.strConst("")
                    val mName = args.getOrNull(2 + off) ?: SymVal.strConst("")
                    val fn = args.getOrNull(3 + off) ?: SymVal.NULL
                    val ln = args.getOrNull(4 + off) ?: SymVal.intConst(-1L)
                    ctx.updateObj(recv.objId) {
                        it.copy(
                            fields = it.fields +
                                ("\$className" to cn) +
                                ("\$methodName" to mName) +
                                ("\$fileName" to fn) +
                                ("\$lineNumber" to ln)
                        )
                    }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "getClassName" -> {
                ctx.mayThrow = false
                emitOne(ctx, obj?.fields?.get("\$className") ?: SymVal.NON_NULL_UNKNOWN)
            }
            "getMethodName" -> {
                ctx.mayThrow = false
                emitOne(ctx, obj?.fields?.get("\$methodName") ?: SymVal.NON_NULL_UNKNOWN)
            }
            "getFileName" -> {
                ctx.mayThrow = false
                emitOne(ctx, obj?.fields?.get("\$fileName") ?: SymVal.UNKNOWN)
            }
            "getLineNumber" -> {
                ctx.mayThrow = false
                emitOne(ctx, obj?.fields?.get("\$lineNumber") ?: SymVal.INT_UNKNOWN)
            }
            "isNativeMethod" -> {
                ctx.mayThrow = false
                val ln = obj?.fields?.get("\$lineNumber")?.intVal
                emitOne(ctx, if (ln != null) SymVal.intConst(if (ln == -2L) 1L else 0L) else SymVal.BOOL_UNKNOWN)
            }
            "toString" -> {
                ctx.mayThrow = false
                val cn = obj?.fields?.get("\$className")?.strVal
                val mName = obj?.fields?.get("\$methodName")?.strVal
                val fn = obj?.fields?.get("\$fileName")?.strVal
                val ln = obj?.fields?.get("\$lineNumber")?.intVal?.toInt()
                val str = if (cn != null && mName != null) {
                    val loc = when {
                        ln == -2 -> "Native Method"
                        fn != null && ln != null && ln >= 0 -> "$fn:$ln"
                        fn != null -> fn
                        else -> "Unknown Source"
                    }
                    "$cn.$mName($loc)"
                } else null
                emitOne(ctx, if (str != null) SymVal.strConst(str) else SymVal.NON_NULL_UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelObservableSinkOrApi(ctx: CallCtx): ModelOutcome {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
            val ret = when {
                dc == "Ljava/net/URL;" && mn == "<init>" && args.size >= 2 -> {
                    var t = 0L
                    val tags = LinkedHashSet<String>()
                    for (k in 1 until args.size) {
                        t = t or DomainOps.combinedTaint(args[k], ctx.heap)
                        tags.addAll(DomainOps.combinedSourceTags(args[k], ctx.heap))
                    }
                    fun buildUrl(getter: (SymVal?) -> String?): String? = when {
                        args.size == 2 -> getter(args[1])
                        args.size == 3 && params.firstOrNull() == "Ljava/net/URL;" -> {
                            val base = getter(args[1])
                            val rel = getter(args[2])
                            if (base != null && rel != null) {
                                runCatching { URI(base).resolve(rel).toString() }.getOrNull() ?: "$base$rel"
                            } else rel ?: base
                        }
                        args.size == 4 -> {
                            val proto = getter(args[1])
                            val host = getter(args[2])
                            val file = getter(args[3])
                            if (proto != null && host != null) "$proto://$host${if (file != null && !file.startsWith("/")) "/$file" else file.orEmpty()}" else null
                        }
                        args.size >= 5 -> {
                            val proto = getter(args[1])
                            val host = getter(args[2])
                            val port = args[3].intVal?.toInt()
                            val file = getter(args[4])
                            val portPart = if (port != null && port > 0) ":$port" else ""
                            if (proto != null && host != null) "$proto://$host$portPart${if (file != null && !file.startsWith("/")) "/$file" else file.orEmpty()}" else null
                        }
                        else -> getter(args[1])
                    }
                    val url = buildUrl { DomainOps.stringOf(it, ctx.heap) }
                    val urlTmpl = if (url == null) buildUrl { DomainOps.stringOrTemplateOf(it, ctx.heap) } else null
                    ctx.updateObj(args[0].objId) {
                        val nextFields = if (urlTmpl != null) it.fields + ("\$template" to SymVal.strConst(urlTmpl)) else it.fields
                        it.copy(fields = nextFields, stringContent = url ?: it.stringContent, taint = it.taint or t, sourceTags = it.sourceTags + tags)
                    }
                    SymVal.UNKNOWN
                }
                dc == "Ljava/net/URL;" && mn == "openConnection" -> {
                    val id = allocSiteId()
                    val srcObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val effectiveUrl = srcObj?.stringContent ?: srcObj?.fields?.get("\$template")?.strVal
                    val isHttps = effectiveUrl?.startsWith("https://") == true
                    val connCls = if (isHttps) "Ljavax/net/ssl/HttpsURLConnection;" else "Ljava/net/HttpURLConnection;"
                    val tmplField = srcObj?.fields?.get("\$template")
                    val connObj = HeapObj(
                        concreteClassId = source.classIdOf(connCls),
                        fields = if (tmplField != null) mapOf("\$template" to tmplField) else emptyMap(),
                        stringContent = srcObj?.stringContent,
                        taint = srcObj?.taint ?: 0L,
                        sourceTags = srcObj?.sourceTags.orEmpty(),
                        flags = ObjFlags.HTTP_CONNECTION
                    )
                    ctx.heap = ctx.heap.put(id, connObj)
                    SymVal.obj(id, connObj.taint).copy(sourceTags = connObj.sourceTags)
                }
                dc == "Ljava/net/URL;" && mn == "openStream" -> {
                    val srcObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    val urlStr = srcObj?.stringContent ?: args.firstOrNull()?.strVal
                    val id = allocSiteId()
                    val bundledText = if (urlStr != null && urlStr.startsWith("file:/")) {
                        resources.resolveBundledTextResource(urlStr.removePrefix("file:/"))
                    } else null
                    if (bundledText != null) {
                        ctx.mayThrow = false
                        ctx.heap = ctx.heap.put(
                            id,
                            HeapObj(
                                concreteClassId = source.classIdOf("Ljava/io/ByteArrayInputStream;"),
                                stringContent = bundledText,
                                taint = TaintBits.BYTE_CONSTANT
                            )
                        )
                        SymVal.obj(id, TaintBits.BYTE_CONSTANT)
                    } else {
                        ctx.heap = ctx.heap.put(
                            id,
                            HeapObj(
                                concreteClassId = source.classIdOf("Ljava/io/InputStream;"),
                                taint = TaintBits.NETWORK_INPUT
                            )
                        )
                        SymVal.obj(id, TaintBits.NETWORK_INPUT)
                    }
                }
                dc == "Ljava/net/URLConnection;" || dc == "Ljava/net/HttpURLConnection;" ||
                    dc == "Ljavax/net/ssl/HttpsURLConnection;" ||
                    dc == "Ljava/net/Socket;" || dc == "Ljavax/net/ssl/SSLSocket;" -> {
                    val recv = args.firstOrNull()
                    if (mn == "getOutputStream") {
                        if (recv?.isDefNonNull == true) ctx.mayThrow = false
                        val id = allocSiteId()
                        val srcObj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                        val isSock = dc == "Ljava/net/Socket;" || dc == "Ljavax/net/ssl/SSLSocket;"
                        val f = HashMap<String, SymVal>(6)
                        if (isSock) {
                            f["\$isSocketOut"] = SymVal.intConst(1L)
                            srcObj?.fields?.get("\$host")?.let { f["\$host"] = it }
                            srcObj?.fields?.get("\$port")?.let { f["\$port"] = it }
                            if (dc == "Ljavax/net/ssl/SSLSocket;" || srcObj?.fields?.get("\$isTls")?.intVal == 1L) {
                                f["\$isTls"] = SymVal.intConst(1L)
                            }
                        } else if (recv != null && recv.objId >= 0) {
                            f["\$httpConn"] = recv
                            srcObj?.fields?.get("\$template")?.let { f["\$template"] = it }
                            srcObj?.fields?.get("\$contentType")?.let { f["\$contentType"] = it }
                            srcObj?.fields?.get("\$httpMethod")?.let { f["\$httpMethod"] = it }
                            val httpUrl = srcObj?.stringContent ?: srcObj?.fields?.get("\$template")?.strVal
                            if (httpUrl != null) f["\$httpUrl"] = SymVal.strConst(httpUrl)
                        }
                        val osObj = HeapObj(
                            concreteClassId = source.classIdOf("Ljava/io/OutputStream;"),
                            fields = f,
                            stringContent = srcObj?.stringContent,
                            taint = srcObj?.taint ?: 0L,
                            flags = ObjFlags.FILE_EXTERNAL
                        )
                        ctx.heap = ctx.heap.put(id, osObj)
                        SymVal.obj(id, osObj.taint)
                    } else if (mn == "getInputStream") {
                        if (recv?.isDefNonNull == true) ctx.mayThrow = false
                        val id = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            id,
                            HeapObj(
                                concreteClassId = source.classIdOf("Ljava/io/InputStream;"),
                                taint = TaintBits.NETWORK_INPUT
                            )
                        )
                        SymVal.obj(id, TaintBits.NETWORK_INPUT)
                    } else if ((mn == "setRequestProperty" || mn == "addRequestProperty") && args.size >= 3) {
                        if (recv?.isDefNonNull == true && args[1].isDefNonNull) ctx.mayThrow = false
                        val hn = DomainOps.stringOf(args[1], ctx.heap)
                        val hv = DomainOps.stringOrTemplateOf(args[2], ctx.heap)
                        if (hn != null && hn.equals("Content-Type", ignoreCase = true) && hv != null && recv != null && recv.objId >= 0) {
                            ctx.updateObj(recv.objId) { o -> o.copy(fields = o.fields + ("\$contentType" to SymVal.strConst(hv))) }
                        }
                        SymVal.UNKNOWN
                    } else if (mn == "setRequestMethod" && args.size >= 2) {
                        if (recv?.isDefNonNull == true && args[1].isDefNonNull) ctx.mayThrow = false
                        val verb = DomainOps.stringOf(args[1], ctx.heap)?.uppercase()
                        if (verb != null && recv != null && recv.objId >= 0) {
                            ctx.updateObj(recv.objId) { o -> o.copy(fields = o.fields + ("\$httpMethod" to SymVal.strConst(verb))) }
                        }
                        SymVal.UNKNOWN
                    } else if (mn == "setDoOutput" || mn == "setDoInput" || mn == "setConnectTimeout" ||
                        mn == "setReadTimeout" || mn == "setUseCaches" || mn == "setInstanceFollowRedirects" ||
                        mn == "setFixedLengthStreamingMode" || mn == "setChunkedStreamingMode" ||
                        mn == "connect" || mn == "disconnect"
                    ) {
                        if (recv?.isDefNonNull == true) ctx.mayThrow = false
                        SymVal.UNKNOWN
                    } else SymVal.UNKNOWN
                }
                dc == "Ljava/io/FileOutputStream;" || dc == "Ljava/io/FileWriter;" || dc == "Ljava/io/OutputStreamWriter;" ||
                    dc == "Ljava/io/BufferedWriter;" || dc == "Ljava/io/Writer;" || dc == "Ljava/io/OutputStream;" ||
                    dc == "Ljava/io/PrintWriter;" || dc == "Ljava/io/PrintStream;" || dc == "Ljava/io/DataOutputStream;" ||
                    dc == "Ljava/io/BufferedOutputStream;" || dc == "Ljava/io/FilterOutputStream;" ||
                    dc == "Ljava/util/zip/GZIPOutputStream;" || dc == "Ljava/util/zip/DeflaterOutputStream;" ||
                    dc == "Ljava/io/ObjectOutputStream;" || dc == "Ljava/io/ObjectOutput;" || dc == "Ljava/io/DataOutput;" -> {
                    if (mn == "flush" || mn == "close" || mn == "finish") {
                        if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                        SymVal.UNKNOWN
                    } else if (mn == "<init>" && args.size >= 2) {
                        val target = args[1]
                        val t = DomainOps.combinedTaint(target, ctx.heap)
                        val pathStr = DomainOps.stringOf(target, ctx.heap)
                        val targetObj = if (target.objId >= 0) ctx.heap[target.objId] else null
                        if (args[0].isDefNonNull && target.isDefNonNull && targetObj != null &&
                            (targetObj.fields.containsKey("\$isSocketOut") || targetObj.fields.containsKey("\$httpConn") ||
                                targetObj.concreteClassId == source.classIdOf("Ljava/io/ByteArrayOutputStream;") ||
                                targetObj.concreteClassId == source.classIdOf("Ljava/io/StringWriter;"))
                        ) {
                            ctx.mayThrow = false
                        }
                        val isExt = ((targetObj?.flags ?: 0) and ObjFlags.FILE_EXTERNAL) != 0 ||
                            (t and TaintBits.EXTERNAL_STORAGE_PATH) != 0L ||
                            (pathStr != null && isExternalStoragePath(pathStr))
                        val appFile = targetObj?.fields?.get("\$appFile")
                        ctx.updateObj(args[0].objId) { obj ->
                            var f = if (appFile != null) obj.fields + ("\$appFile" to appFile) else obj.fields
                            if (target.objId >= 0) f = f + ("\$wrappedOut" to target)
                            targetObj?.fields?.get("\$isSocketOut")?.let { f = f + ("\$isSocketOut" to it) }
                            targetObj?.fields?.get("\$host")?.let { f = f + ("\$host" to it) }
                            targetObj?.fields?.get("\$port")?.let { f = f + ("\$port" to it) }
                            targetObj?.fields?.get("\$isTls")?.let { f = f + ("\$isTls" to it) }
                            targetObj?.fields?.get("\$httpConn")?.let { f = f + ("\$httpConn" to it) }
                            targetObj?.fields?.get("\$httpUrl")?.let { f = f + ("\$httpUrl" to it) }
                            targetObj?.fields?.get("\$contentType")?.let { f = f + ("\$contentType" to it) }
                            targetObj?.fields?.get("\$httpMethod")?.let { f = f + ("\$httpMethod" to it) }
                            targetObj?.fields?.get("\$template")?.let { f = f + ("\$template" to it) }
                            obj.copy(
                                fields = f,
                                stringContent = pathStr ?: obj.stringContent,
                                taint = obj.taint or t,
                                flags = obj.flags or (if (isExt) ObjFlags.FILE_EXTERNAL else 0)
                            )
                        }
                        SymVal.UNKNOWN
                    } else if ((mn == "write" || mn == "writeBytes" || mn == "writeUTF" || mn == "writeChars" ||
                            mn == "writeObject" || mn == "print" || mn == "println" || mn == "printf" || mn == "format" || mn == "append") &&
                        (args.size >= 2 || (mn == "println" && args.size == 1))
                    ) {
                        val recvObj = if (args[0].objId >= 0) ctx.heap[args[0].objId] else null
                        if (recvObj != null && (recvObj.fields.containsKey("\$isStdout") || recvObj.fields.containsKey("\$isStderr"))) {
                            ctx.mayThrow = false
                            if (mn == "print" || mn == "println" || mn == "printf" || mn == "format") {
                                val text = if (mn == "printf" || mn == "format") {
                                    val fmtIdx = if (args.size >= 3 && params.firstOrNull() == "Ljava/util/Locale;") 2 else 1
                                    val fmtStr = DomainOps.stringOf(args.getOrNull(fmtIdx), ctx.heap)
                                    val arrArg = args.getOrNull(fmtIdx + 1)
                                    if (fmtStr != null) formatStringConcrete(fmtStr, arrArg, ctx.heap) ?: fmtStr else "<unknown>"
                                } else if (args.size == 1) {
                                    ""
                                } else {
                                    val a = args[1]
                                    val pDesc = params.firstOrNull()
                                    when (pDesc) {
                                        "Z" -> a.intVal?.let { if (it != 0L) "true" else "false" } ?: "<unknown>"
                                        "C" -> a.intVal?.let { it.toInt().toChar().toString() } ?: "<unknown>"
                                        "B", "S", "I" -> a.intVal?.toInt()?.toString() ?: "<unknown>"
                                        "J" -> a.intVal?.toString() ?: "<unknown>"
                                        "F" -> a.intVal?.let { java.lang.Float.intBitsToFloat(it.toInt()).toString() }
                                            ?: a.fpRange?.takeIf { it.min == it.max && !it.minExclusive && !it.maxExclusive }?.min?.toFloat()?.toString()
                                            ?: "<unknown>"
                                        "D" -> a.intVal?.let { java.lang.Double.longBitsToDouble(it).toString() }
                                            ?: a.fpRange?.takeIf { it.min == it.max && !it.minExclusive && !it.maxExclusive }?.min?.toString()
                                            ?: "<unknown>"
                                        else -> formatObjectToString(a, ctx.heap) ?: "<unknown>"
                                    }
                                }
                                val chunk = if (mn == "println") "$text\n" else text
                                val prev = recvObj.fields["\$stdout"]?.strVal ?: ""
                                if (prev.length < 131_072) {
                                    ctx.updateObj(args[0].objId) { o ->
                                        o.copy(fields = o.fields + ("\$stdout" to SymVal.strConst(prev + chunk)))
                                    }
                                }
                            }
                            return emitOne(ctx, if (mn == "append" || mn == "printf" || mn == "format") args[0] else SymVal.UNKNOWN)
                        }
                        if (args.size < 2) return emitOne(ctx, SymVal.UNKNOWN)
                        val appFile = recvObj?.fields?.get("\$appFile")?.strVal
                        if (appFile != null) {
                            ctx.published.add(ChannelStore.appFileKey(appFile) to args[1])
                        }
                        val ws = when {
                            mn == "write" && params.firstOrNull() == "[B" -> {
                                val off = if (args.size >= 4) args[2].intVal?.toInt() else 0
                                val len = if (args.size >= 4) args[3].intVal?.toInt() else null
                                decodeByteArraySlice(args[1], off, len, ctx.heap) ?: DomainOps.stringOrTemplateOf(args[1], ctx.heap)
                            }
                            mn == "write" && params.size == 1 && params[0] == "I" ->
                                args[1].intVal?.let { (it.toInt() and 0xFF).toChar().toString() }
                            mn == "write" && params.firstOrNull() == "[C" -> {
                                val off = if (args.size >= 4) args[2].intVal?.toInt() else 0
                                val len = if (args.size >= 4) args[3].intVal?.toInt() else null
                                decodeCharArraySlice(args[1], off, len, ctx.heap)
                            }
                            else -> DomainOps.stringOrTemplateOf(args[1], ctx.heap)
                        }
                        if (recvObj != null && (recvObj.fields.containsKey("\$isSocketOut") || recvObj.fields.containsKey("\$httpConn"))) {
                            ctx.mayThrow = false
                            if (ws != null) {
                                val nl = if (mn == "println") "\r\n" else ""
                                appendWireChunk(args[0].objId, ws + nl, ctx)
                            }
                        } else if (ws != null && recvObj?.fields?.containsKey("\$wrappedOut") == true) {
                            val nl = if (mn == "println") "\r\n" else ""
                            appendWireChunk(args[0].objId, ws + nl, ctx)
                        }
                        val wrappedOut = recvObj?.fields?.get("\$wrappedOut")
                        if (wrappedOut != null && wrappedOut.objId >= 0) {
                            val wt = DomainOps.combinedTaint(args[1], ctx.heap)
                            val wTags = DomainOps.combinedSourceTags(args[1], ctx.heap)
                            if (mn == "writeObject" || wt != 0L || wTags.isNotEmpty() || ws != null) {
                                val baosCid = source.classIdOf("Ljava/io/ByteArrayOutputStream;")
                                val swCid = source.classIdOf("Ljava/io/StringWriter;")
                                ctx.updateObj(wrappedOut.objId) { outObj ->
                                    val nextFields = if (mn == "writeObject") outObj.fields + ("\$serialized" to args[1]) else outObj.fields
                                    val nextContent = if (outObj.concreteClassId == baosCid || outObj.concreteClassId == swCid) {
                                        outObj.stringContent
                                    } else {
                                        ws ?: outObj.stringContent
                                    }
                                    outObj.copy(
                                        fields = nextFields,
                                        stringContent = nextContent,
                                        taint = outObj.taint or wt,
                                        sourceTags = outObj.sourceTags + wTags
                                    )
                                }
                            }
                        }
                        if (mn == "append") args[0] else SymVal.UNKNOWN
                    } else SymVal.UNKNOWN
                }
                dc == "Ljava/io/FileInputStream;" || dc == "Ljava/io/InputStream;" || dc == "Ljava/io/BufferedInputStream;" ||
                    dc == "Ljava/io/ByteArrayInputStream;" || dc == "Ljava/io/DataInputStream;" || dc == "Ljava/io/FilterInputStream;" ||
                    dc == "Ljava/io/PushbackInputStream;" || dc == "Ljava/io/InputStreamReader;" || dc == "Ljava/io/BufferedReader;" ||
                    dc == "Ljava/io/LineNumberReader;" || dc == "Ljava/io/StringReader;" || dc == "Ljava/io/CharArrayReader;" ||
                    dc == "Ljava/io/ObjectInputStream;" || dc == "Ljava/io/ObjectInput;" || dc == "Ljava/io/DataInput;" ->
                    return modelInputStreamAndReader(ctx)
                else -> SymVal.UNKNOWN
            }
            return emitOne(ctx, ret)
    }

    private fun modelInputStreamAndReader(ctx: CallCtx): ModelOutcome {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        if (mn == "<init>" && args.size >= 2) {
            val src = args[1]
            if (dc == "Ljava/io/ByteArrayInputStream;" && src.isDefNonNull && params.size == 1) {
                ctx.mayThrow = false
            }
            val t = DomainOps.combinedTaint(src, ctx.heap)
            val tags = DomainOps.combinedSourceTags(src, ctx.heap)
            val srcObj = if (src.objId >= 0) ctx.heap[src.objId] else null
            val serVal = srcObj?.fields?.get("\$serialized")
            val isExt = ((srcObj?.flags ?: 0) and ObjFlags.FILE_EXTERNAL) != 0
            val extraBits = if (isExt) TaintBits.EXTERNAL_STORAGE_DATA else 0L
            val srcStr = DomainOps.exactStringOf(src, ctx.heap) ?: srcObj?.stringContent ?: run {
                if (dc == "Ljava/io/CharArrayReader;" && srcObj != null && srcObj.arrayLength != null) {
                    val aLen = srcObj.arrayLength
                    val off = if (params.size >= 3) args.getOrNull(2)?.intVal?.toInt() ?: 0 else 0
                    val len = if (params.size >= 3) args.getOrNull(3)?.intVal?.toInt() ?: aLen else aLen
                    if (off >= 0 && len >= 0 && off + len <= aLen && len <= 16384) {
                        val sb = StringBuilder(len)
                        var ok = true
                        for (k in 0 until len) {
                            val cv = srcObj.arrayElems[off + k]?.intVal
                            if (cv != null) sb.append(cv.toInt().toChar())
                            else if ((srcObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) sb.append('\u0000')
                            else { ok = false; break }
                        }
                        if (ok) sb.toString() else null
                    } else null
                } else null
            }
            ctx.updateObj(args[0].objId) { obj ->
                var nextFields = if (serVal != null) obj.fields + ("\$serialized" to serVal) else obj.fields
                if (dc == "Ljava/io/ByteArrayInputStream;" && srcObj != null && srcObj.arrayLength != null) {
                    val aLen = srcObj.arrayLength
                    val off = if (params.size >= 3) args.getOrNull(2)?.intVal?.toInt() else 0
                    val len = if (params.size >= 3) args.getOrNull(3)?.intVal?.toInt() else aLen
                    if (off != null && len != null && off >= 0 && len >= 0) {
                        val end = minOf(aLen, off + len)
                        nextFields = nextFields +
                            ("\$buf" to src) +
                            ("\$pos" to SymVal.intConst(off.toLong())) +
                            ("\$count" to SymVal.intConst(end.toLong())) +
                            ("\$mark" to SymVal.intConst(off.toLong()))
                    }
                }
                obj.copy(
                    fields = nextFields,
                    stringContent = srcStr ?: obj.stringContent,
                    taint = obj.taint or t or extraBits,
                    sourceTags = obj.sourceTags + tags,
                    flags = obj.flags or (if (isExt) ObjFlags.FILE_EXTERNAL else 0)
                )
            }
            if (dc == "Ljava/io/StringReader;" && src.isDefNonNull) ctx.mayThrow = false
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        val recv = args.firstOrNull()
        val recvObj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
        if (dc == "Ljava/io/ByteArrayInputStream;" && recvObj != null) {
            val bufVal = recvObj.fields["\$buf"]
            val pos = recvObj.fields["\$pos"]?.intVal?.toInt()
            val count = recvObj.fields["\$count"]?.intVal?.toInt()
            val bufObj = bufVal?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            if (bufObj != null && pos != null && count != null) {
                when (mn) {
                    "available" -> {
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.intConst(maxOf(0, count - pos).toLong()))
                    }
                    "mark" -> {
                        ctx.mayThrow = false
                        ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$mark" to SymVal.intConst(pos.toLong()))) }
                        return emitOne(ctx, SymVal.UNKNOWN)
                    }
                    "reset" -> {
                        ctx.mayThrow = false
                        val markPos = recvObj.fields["\$mark"]?.intVal?.toInt() ?: 0
                        ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$pos" to SymVal.intConst(markPos.toLong()))) }
                        return emitOne(ctx, SymVal.UNKNOWN)
                    }
                    "skip" -> {
                        val n = args.getOrNull(1)?.intVal
                        if (n != null) {
                            ctx.mayThrow = false
                            val k = if (n <= 0L) 0L else minOf(n, maxOf(0, count - pos).toLong())
                            ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$pos" to SymVal.intConst(pos + k))) }
                            return emitOne(ctx, SymVal.intConst(k))
                        }
                    }
                    "read" -> {
                        val st = DomainOps.combinedTaint(recv, ctx.heap)
                        val sTags = DomainOps.combinedSourceTags(recv, ctx.heap)
                        val isFreshBuf = (bufObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0
                        if (params.isEmpty()) {
                            ctx.mayThrow = false
                            if (pos >= count) return emitOne(ctx, SymVal.intConst(-1L))
                            val bv = bufObj.arrayElems[pos]?.intVal ?: if (isFreshBuf) 0L else null
                            ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$pos" to SymVal.intConst((pos + 1).toLong()))) }
                            return emitOne(
                                ctx,
                                if (bv != null) SymVal.intConst(bv and 0xFFL, st, sTags)
                                else SymVal(nullness = Nullness.NON_NULL, intMin = 0L, intMax = 255L, taint = st, sourceTags = sTags)
                            )
                        }
                        if (params[0] == "[B") {
                            val dstArg = args.getOrNull(1)
                            val dstObj = dstArg?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                            val dstOff = if (params.size == 3) args.getOrNull(2)?.intVal?.toInt() else 0
                            val dstLen = if (params.size == 3) args.getOrNull(3)?.intVal?.toInt() else dstObj?.arrayLength
                            if (dstObj != null && dstOff != null && dstLen != null && dstOff >= 0 && dstLen >= 0 &&
                                (dstObj.arrayLength == null || dstOff + dstLen <= dstObj.arrayLength)
                            ) {
                                ctx.mayThrow = false
                                if (pos >= count) return emitOne(ctx, SymVal.intConst(-1L))
                                val nCopy = minOf(dstLen, count - pos)
                                if (nCopy == 0) return emitOne(ctx, SymVal.intConst(0L))
                                var dstElems = dstObj.arrayElems
                                for (k in 0 until nCopy) {
                                    val sv = bufObj.arrayElems[pos + k] ?: if (isFreshBuf) SymVal.intConst(0L) else SymVal.UNKNOWN
                                    dstElems = dstElems.put(dstOff + k, sv)
                                }
                                ctx.heap = ctx.heap.put(
                                    dstArg.objId,
                                    dstObj.copy(
                                        arrayElems = dstElems,
                                        taint = (dstObj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or st,
                                        sourceTags = dstObj.sourceTags + sTags
                                    )
                                )
                                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$pos" to SymVal.intConst((pos + nCopy).toLong()))) }
                                return emitOne(ctx, SymVal.intConst(nCopy.toLong()))
                            }
                        }
                    }
                }
            }
        }
        if (mn == "readLine" || mn == "read" || mn == "readUTF" || mn == "readObject") {
            val st = DomainOps.combinedTaint(recv, ctx.heap)
            val sTags = DomainOps.combinedSourceTags(recv, ctx.heap)
            if (mn == "readObject") {
                val serVal = recvObj?.fields?.get("\$serialized")
                if (serVal != null) {
                    val combinedT = serVal.taint or st
                    val combinedTags = if (sTags.isEmpty()) serVal.sourceTags else serVal.sourceTags + sTags
                    return emitOne(
                        ctx,
                        if (combinedT == serVal.taint && combinedTags.size == serVal.sourceTags.size) serVal
                        else serVal.copy(taint = combinedT, sourceTags = combinedTags)
                    )
                }
            }
            val bufArg = args.getOrNull(1)
            val bufObj = bufArg?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            if (mn == "read") {
                val isReader = dc.endsWith("Reader;")
                val maxLen: Long = when {
                    params.isEmpty() -> if (isReader) 65535L else 255L
                    params.size == 1 && (params[0] == "[B" || params[0] == "[C") ->
                        bufObj?.arrayLength?.toLong() ?: Int.MAX_VALUE.toLong()
                    params.size == 3 && (params[0] == "[B" || params[0] == "[C") ->
                        args.getOrNull(3)?.intVal ?: bufObj?.arrayLength?.toLong() ?: Int.MAX_VALUE.toLong()
                    else -> Int.MAX_VALUE.toLong()
                }
                if (params.isNotEmpty() && maxLen == 0L) {
                    return emitOne(ctx, SymVal.intConst(0L, st, sTags))
                }
                if (bufArg != null && bufArg.objId >= 0 && bufObj != null) {
                    ctx.heap = ctx.heap.put(
                        bufArg.objId,
                        bufObj.copy(
                            arrayElems = PersistentIntMap.empty(),
                            taint = if (st != 0L) (bufObj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or st else (bufObj.taint and TaintBits.BYTE_ZERO_INIT.inv()),
                            sourceTags = if (sTags.isEmpty()) bufObj.sourceTags else bufObj.sourceTags + sTags,
                            flags = bufObj.flags and ObjFlags.FRESH_LOCAL_NEW.inv()
                        )
                    )
                }
                val eofVal = SymVal.intConst(-1L, st, sTags)
                val dataMin = if (params.isEmpty()) 0L else 1L
                val dataVal = SymVal(
                    nullness = Nullness.NON_NULL,
                    intMin = dataMin,
                    intMax = maxOf(dataMin, maxLen),
                    taint = st,
                    sourceTags = sTags
                )
                return if (TaintBits.hasSecurityTaint(st)) {
                    emitMany(ctx, listOf(dataVal, eofVal))
                } else {
                    emitMany(ctx, listOf(eofVal, dataVal))
                }
            }
            if (bufArg != null && bufArg.objId >= 0 && st != 0L) {
                ctx.updateObj(bufArg.objId) { bObj ->
                    bObj.copy(
                        taint = (bObj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or st,
                        sourceTags = bObj.sourceTags + sTags
                    )
                }
            }
            return emitOne(ctx, SymVal(nullness = Nullness.MAYBE_NULL, taint = st, sourceTags = sTags))
        }
        return emitOne(ctx, SymVal.UNKNOWN)
    }

    private fun appendWireChunk(startObjId: Int, chunk: String, ctx: CallCtx) {
        if (startObjId < 0 || chunk.isEmpty()) return
        val baosCid = source.classIdOf("Ljava/io/ByteArrayOutputStream;")
        val swCid = source.classIdOf("Ljava/io/StringWriter;")
        var curId = startObjId
        val seenIds = HashSet<Int>(6)
        while (curId >= 0 && seenIds.add(curId)) {
            val curObj = ctx.heap[curId] ?: break
            val prevBuf = curObj.fields["\$wireBuf"]?.strVal ?: ""
            val nextBuf = if (prevBuf.length < 4096) (prevBuf + chunk).take(4096) else prevBuf
            val isMemSink = curObj.concreteClassId == baosCid || curObj.concreteClassId == swCid
            val nextContent = if (isMemSink) {
                val prevStr = curObj.stringContent ?: ""
                if (prevStr.length < 4096) (prevStr + chunk).take(4096) else prevStr
            } else {
                curObj.stringContent
            }
            ctx.updateObj(curId) { o ->
                o.copy(
                    fields = o.fields + ("\$wireBuf" to SymVal.strConst(nextBuf)),
                    stringContent = nextContent
                )
            }
            curId = curObj.fields["\$wrappedOut"]?.objId ?: -1
        }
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
        params: Array<String>,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? {
        val a0 = args.getOrNull(0)
        val a1 = args.getOrNull(1)
        return when (mn) {
            "<init>" -> {
                if (a0 != null && a0.objId >= 0) {
                    if (params.isEmpty()) {
                        ctx.mayThrow = false
                        ctx.updateObj(a0.objId) { it.copy(stringContent = "") }
                    } else if (a1 != null) {
                        val p0 = params[0]
                        val t = DomainOps.combinedTaint(a1, ctx.heap)
                        val tags = DomainOps.combinedSourceTags(a1, ctx.heap)
                        var s: String? = null
                        if (p0 == "[C" && a1.objId >= 0) {
                            val arrObj = ctx.heap[a1.objId]
                            val arrLen = arrObj?.arrayLength
                            val off = if (params.size >= 3 && params[1] == "I") args.getOrNull(2)?.intVal?.toInt() else 0
                            val cnt = if (params.size >= 3 && params[2] == "I") args.getOrNull(3)?.intVal?.toInt() else arrLen
                            if (arrObj != null && arrLen != null && off != null && cnt != null &&
                                off >= 0 && cnt >= 0 && off + cnt <= arrLen && cnt <= 4096
                            ) {
                                val chars = CharArray(cnt)
                                var ok = true
                                for (k in 0 until cnt) {
                                    val c = arrObj.arrayElems[off + k]?.intVal?.toInt()
                                        ?: if ((arrObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) 0 else { ok = false; break }
                                    chars[k] = c.toChar()
                                }
                                if (ok) {
                                    s = String(chars)
                                    ctx.mayThrow = false
                                }
                            }
                        } else if (p0 == "[I" && params.size == 3 && a1.objId >= 0) {
                            val arrObj = ctx.heap[a1.objId]
                            val arrLen = arrObj?.arrayLength
                            val off = args.getOrNull(2)?.intVal?.toInt()
                            val cnt = args.getOrNull(3)?.intVal?.toInt()
                            if (arrObj != null && arrLen != null && off != null && cnt != null &&
                                off >= 0 && cnt >= 0 && off + cnt <= arrLen && cnt <= 4096
                            ) {
                                val cps = IntArray(cnt)
                                var ok = true
                                for (k in 0 until cnt) {
                                    val cp = arrObj.arrayElems[off + k]?.intVal?.toInt() ?: run { ok = false; break }
                                    cps[k] = cp
                                }
                                if (ok) {
                                    s = runCatching { String(cps, 0, cnt) }.getOrNull()
                                    if (s != null) ctx.mayThrow = false
                                }
                            }
                        } else if (p0 == "[B") {
                            if (a1.isDefNull) {
                                ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                                return SymVal.UNKNOWN
                            }
                            val hasRange = params.size >= 3 && params[1] == "I" && params[2] == "I"
                            val off = if (hasRange) args.getOrNull(2)?.intVal?.toInt() else 0
                            val cnt = if (hasRange) args.getOrNull(3)?.intVal?.toInt() else null
                            val lastParam = params.lastOrNull()
                            val csArg = if (lastParam == "Ljava/lang/String;" || lastParam == "Ljava/nio/charset/Charset;") args.lastOrNull() else null
                            if (csArg != null && csArg.isDefNull) {
                                ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                                return SymVal.UNKNOWN
                            }
                            val csName = csArg?.let { DomainOps.exactStringOf(it, ctx.heap) }
                            val csObj: java.nio.charset.Charset? = when {
                                csArg == null -> Charsets.UTF_8
                                csName != null -> try {
                                    java.nio.charset.Charset.forName(csName)
                                } catch (_: Exception) {
                                    if (lastParam == "Ljava/lang/String;") {
                                        ctx.throwsClassId = source.internClassId("Ljava/io/UnsupportedEncodingException;")
                                        return SymVal.UNKNOWN
                                    }
                                    null
                                }
                                else -> null
                            }
                            val arrObj = if (a1.objId >= 0) ctx.heap[a1.objId] else null
                            val aLen = arrObj?.arrayLength
                            if (hasRange && aLen != null && off != null && cnt != null &&
                                (off < 0 || cnt < 0 || off.toLong() + cnt.toLong() > aLen.toLong())
                            ) {
                                ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                                return SymVal.UNKNOWN
                            }
                            val slice = if (!hasRange || (off != null && cnt != null)) {
                                extractConcreteByteSlice(a1, off, cnt, ctx.heap)
                            } else null
                            if (slice != null && csObj != null) {
                                s = String(slice, csObj)
                                ctx.mayThrow = false
                            } else {
                                val raw = DomainOps.stringOf(a1, ctx.heap)
                                if (raw != null && csObj != null) {
                                    if (!hasRange) {
                                        s = raw
                                        ctx.mayThrow = false
                                    } else if (off != null && cnt != null && off >= 0 && cnt >= 0 && off + cnt <= raw.length) {
                                        val bytes = raw.toByteArray(csObj)
                                        if (off + cnt <= bytes.size) {
                                            s = String(bytes, off, cnt, csObj)
                                            ctx.mayThrow = false
                                        }
                                    }
                                }
                            }
                        } else {
                            s = DomainOps.stringOf(a1, ctx.heap)
                            if (s != null) ctx.mayThrow = false
                        }
                        ctx.updateObj(a0.objId) {
                            it.copy(stringContent = s ?: it.stringContent, taint = it.taint or t, sourceTags = it.sourceTags + tags)
                        }
                    }
                }
                SymVal.UNKNOWN
            }
            "toString" -> {
                ctx.mayThrow = false
                a0 ?: SymVal.UNKNOWN
            }
            "intern" -> {
                ctx.mayThrow = false
                val s = DomainOps.stringOf(a0, ctx.heap)
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags)
                else a0 ?: SymVal.NON_NULL_UNKNOWN
            }
            "valueOf" -> {
                ctx.mayThrow = false
                val v = a0 ?: return SymVal.UNKNOWN
                var t = DomainOps.combinedTaint(v, ctx.heap)
                var tags = DomainOps.combinedSourceTags(v, ctx.heap)
                if (isLocationObject(v, ctx.heap)) {
                    t = t or TaintBits.SENSITIVE_LOCATION
                    tags = tags + "Location.toString()"
                }
                val p0 = params.firstOrNull()
                val s = when (p0) {
                    "Z" -> v.intVal?.let { if (it != 0L) "true" else "false" }
                    "C" -> v.intVal?.let { it.toInt().toChar().toString() }
                    "I", "B", "S" -> v.intVal?.toInt()?.toString()
                    "J" -> v.intVal?.toString()
                    "F" -> v.intVal?.let { java.lang.Float.intBitsToFloat(it.toInt()).toString() }
                    "D" -> v.intVal?.let { java.lang.Double.longBitsToDouble(it).toString() }
                    else -> formatObjectToString(v, ctx.heap)
                }
                if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags)
                else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
            }
            "concat" -> {
                if (a0?.isDefNonNull == true && a1?.isDefNonNull == true) ctx.mayThrow = false
                val t = DomainOps.combinedTaint(a0, ctx.heap) or DomainOps.combinedTaint(a1, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap) + DomainOps.combinedSourceTags(a1, ctx.heap)
                val s0 = DomainOps.stringOf(a0, ctx.heap)
                val s1 = DomainOps.stringOf(a1, ctx.heap)
                if (s0 != null && s1 != null) {
                    ctx.mayThrow = false
                    SymVal.strConst(s0 + s1, t).copy(sourceTags = tags)
                } else {
                    SymVal(nullness = Nullness.NON_NULL, strVal = s0 ?: s1, taint = t, sourceTags = tags)
                }
            }
            "substring", "subSequence", "trim", "toLowerCase", "toUpperCase", "replace", "replaceAll", "replaceFirst" -> {
                if (a0?.isDefNonNull == true) {
                    when (mn) {
                        "trim" -> ctx.mayThrow = false
                        "toLowerCase", "toUpperCase" -> if (params.isEmpty() || a1?.isDefNonNull == true) ctx.mayThrow = false
                        "replace" -> if (params.firstOrNull() == "C" || (a1?.isDefNonNull == true && args.getOrNull(2)?.isDefNonNull == true)) ctx.mayThrow = false
                    }
                }
                val t = DomainOps.combinedTaint(a0, ctx.heap) or
                    DomainOps.combinedTaint(a1, ctx.heap) or
                    DomainOps.combinedTaint(args.getOrNull(2), ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap) + DomainOps.combinedSourceTags(args.getOrNull(2), ctx.heap)
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val transformed = if (s0 != null) {
                    when (mn) {
                        "trim" -> s0.trim()
                        "toLowerCase" -> {
                            val loc = if (params.firstOrNull() == "Ljava/util/Locale;") {
                                if (a1?.isDefNull == true) {
                                    ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                                    return SymVal.UNKNOWN
                                }
                                extractJavaLocale(a1, ctx.heap)
                            } else java.util.Locale.US
                            s0.lowercase(loc)
                        }
                        "toUpperCase" -> {
                            val loc = if (params.firstOrNull() == "Ljava/util/Locale;") {
                                if (a1?.isDefNull == true) {
                                    ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                                    return SymVal.UNKNOWN
                                }
                                extractJavaLocale(a1, ctx.heap)
                            } else java.util.Locale.US
                            s0.uppercase(loc)
                        }
                        "substring", "subSequence" -> {
                            val start = a1?.intVal?.toInt()
                            val hasEnd = params.size >= 2
                            val end = if (hasEnd) args.getOrNull(2)?.intVal?.toInt() else null
                            when {
                                !hasEnd && start != null -> {
                                    if (start < 0 || start > s0.length) {
                                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                                        null
                                    } else s0.substring(start)
                                }
                                hasEnd && start != null && end != null -> {
                                    if (start < 0 || end > s0.length || start > end) {
                                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                                        null
                                    } else s0.substring(start, end)
                                }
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
                        "replaceAll", "replaceFirst" -> {
                            val rx = DomainOps.exactStringOf(a1, ctx.heap)
                            val rep = DomainOps.exactStringOf(args.getOrNull(2), ctx.heap)
                            if (rx != null && rep != null && rx.length <= 1024 && s0.length <= 8192) {
                                runCatching {
                                    val m = java.util.regex.Pattern.compile(rx).matcher(s0)
                                    if (mn == "replaceAll") m.replaceAll(rep) else m.replaceFirst(rep)
                                }.getOrNull()
                            } else null
                        }
                        else -> null
                    }
                } else {
                    val tmpl = DomainOps.stringOrTemplateOf(a0, ctx.heap)
                    if (tmpl != null && "{*}" in tmpl && tmpl.replace("{*}", "").isNotEmpty()) {
                        when (mn) {
                            "substring", "subSequence" -> {
                                val start = a1?.intVal?.toInt()
                                val hasEnd = params.size >= 2
                                val end = if (hasEnd) args.getOrNull(2)?.intVal?.toInt() else tmpl.length
                                if (start != null && end != null) {
                                    if (start < 0 || end > tmpl.length || start > end) {
                                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                                        return SymVal.UNKNOWN
                                    }
                                    ctx.mayThrow = false
                                    val sub = tmpl.substring(start, end)
                                    if ("{*}" !in sub) {
                                        return SymVal.strConst(sub, t).copy(sourceTags = tags)
                                    }
                                    val id = allocSiteId()
                                    ctx.heap = ctx.heap.put(
                                        id,
                                        HeapObj(
                                            concreteClassId = source.classIdOf("Ljava/lang/String;"),
                                            fields = mapOf("\$template" to SymVal.strConst(sub)),
                                            taint = t,
                                            sourceTags = tags
                                        )
                                    )
                                    return SymVal.obj(id, t).copy(sourceTags = tags)
                                }
                            }
                            "trim", "toLowerCase", "toUpperCase" -> {
                                ctx.mayThrow = false
                                val nextTmpl = when (mn) {
                                    "trim" -> tmpl.trim()
                                    "toLowerCase" -> tmpl.lowercase()
                                    else -> tmpl.uppercase()
                                }
                                val id = allocSiteId()
                                ctx.heap = ctx.heap.put(
                                    id,
                                    HeapObj(
                                        concreteClassId = source.classIdOf("Ljava/lang/String;"),
                                        fields = mapOf("\$template" to SymVal.strConst(nextTmpl)),
                                        taint = t,
                                        sourceTags = tags
                                    )
                                )
                                return SymVal.obj(id, t).copy(sourceTags = tags)
                            }
                        }
                    }
                    null
                }
                if (transformed != null) {
                    ctx.mayThrow = false
                    SymVal.strConst(transformed, t).copy(sourceTags = tags)
                } else {
                    SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                }
            }
            "matches" -> {
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val rx = DomainOps.exactStringOf(a1, ctx.heap)
                if (s0 != null && rx != null && rx.length <= 1024 && s0.length <= 8192) {
                    val ok = runCatching { java.util.regex.Pattern.matches(rx, s0) }.getOrNull()
                    if (ok != null) {
                        ctx.mayThrow = false
                        return SymVal.intConst(if (ok) 1L else 0L)
                    }
                }
                SymVal.BOOL_UNKNOWN
            }
            "indexOf", "lastIndexOf" -> {
                if (a0?.isDefNonNull == true && params.isNotEmpty() && (params[0] == "I" || a1?.isDefNonNull == true)) {
                    ctx.mayThrow = false
                }
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val tmpl0 = if (s0 == null) DomainOps.stringOrTemplateOf(a0, ctx.heap)?.takeIf { "{*}" in it && it.replace("{*}", "").isNotEmpty() } else null
                val effStr = s0 ?: tmpl0
                if (effStr != null && params.isNotEmpty()) {
                    val p0 = params[0]
                    val fromIdx = if (params.size >= 2) args.getOrNull(2)?.intVal?.toInt() else null
                    val hasFrom = params.size >= 2
                    if (!hasFrom || fromIdx != null) {
                        if (p0 == "I") {
                            val ch = a1?.intVal?.toInt()
                            if (ch != null) {
                                ctx.mayThrow = false
                                val res = if (ch < 0 || ch > Character.MAX_CODE_POINT) {
                                    -1
                                } else if (ch <= 0xFFFF) {
                                    val c = ch.toChar()
                                    when {
                                        mn == "indexOf" && hasFrom -> effStr.indexOf(c, fromIdx!!)
                                        mn == "indexOf" -> effStr.indexOf(c)
                                        hasFrom -> effStr.lastIndexOf(c, fromIdx!!)
                                        else -> effStr.lastIndexOf(c)
                                    }
                                } else {
                                    val pair = String(Character.toChars(ch))
                                    when {
                                        mn == "indexOf" && hasFrom -> effStr.indexOf(pair, fromIdx!!)
                                        mn == "indexOf" -> effStr.indexOf(pair)
                                        hasFrom -> effStr.lastIndexOf(pair, fromIdx!!)
                                        else -> effStr.lastIndexOf(pair)
                                    }
                                }
                                return SymVal.intConst(res.toLong())
                            }
                        } else if (p0 == "Ljava/lang/String;") {
                            val needle = DomainOps.exactStringOf(a1, ctx.heap)
                            if (needle != null) {
                                ctx.mayThrow = false
                                val res = when {
                                    mn == "indexOf" && hasFrom -> effStr.indexOf(needle, fromIdx!!)
                                    mn == "indexOf" -> effStr.indexOf(needle)
                                    hasFrom -> effStr.lastIndexOf(needle, fromIdx!!)
                                    else -> effStr.lastIndexOf(needle)
                                }
                                return SymVal.intConst(res.toLong())
                            }
                        }
                    }
                }
                SymVal.INT_UNKNOWN
            }
            "split" -> {
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                val id = allocSiteId()
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val delim = DomainOps.exactStringOf(a1, ctx.heap)
                val limit = if (params.size >= 2) args.getOrNull(2)?.intVal?.toInt() else 0
                var elems = PersistentIntMap.empty<SymVal>()
                var len: Int? = null
                if (s0 != null && delim != null && (params.size < 2 || limit != null) && delim.length <= 1024 && s0.length <= 8192) {
                    val parts = try {
                        java.util.regex.Pattern.compile(delim).split(s0, limit ?: 0)
                    } catch (_: java.util.regex.PatternSyntaxException) {
                        ctx.throwsClassId = source.internClassId("Ljava/util/regex/PatternSyntaxException;")
                        return SymVal.UNKNOWN
                    }
                    len = parts.size
                    ctx.mayThrow = false
                    for (k in 0 until minOf(parts.size, 512)) elems = elems.put(k, SymVal.strConst(parts[k], t).copy(sourceTags = tags))
                }
                val obj = HeapObj(
                    concreteClassId = source.classIdOf("[Ljava/lang/String;"),
                    arrayElems = elems,
                    arrayUnknown = if (len == null) SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags) else null,
                    arrayLength = len,
                    taint = t,
                    sourceTags = tags,
                    flags = if (len != null) ObjFlags.FRESH_LOCAL_NEW else 0
                )
                ctx.heap = ctx.heap.put(id, obj)
                SymVal.obj(id, t).copy(sourceTags = tags)
            }
            else -> modelStringExtended(callerMethodId, callerClassId, mn, isStatic, params, args, ctx, allocSiteId)
        }
    }

    private fun extractJavaLocale(locVal: SymVal?, heap: PersistentIntMap<HeapObj>): java.util.Locale {
        val obj = locVal?.objId?.takeIf { it >= 0 }?.let { heap[it] } ?: return java.util.Locale.US
        val l = obj.fields["\$language"]?.strVal
        if (l != null) {
            val c = obj.fields["\$country"]?.strVal ?: ""
            val v = obj.fields["\$variant"]?.strVal ?: ""
            return runCatching {
                java.util.Locale.Builder().setLanguage(l).setRegion(c).setVariant(v).build()
            }.getOrDefault(java.util.Locale.US)
        }
        return when (obj.stringContent) {
            "ROOT" -> java.util.Locale.ROOT
            "ENGLISH" -> java.util.Locale.ENGLISH
            "US" -> java.util.Locale.US
            "UK" -> java.util.Locale.UK
            "CANADA" -> java.util.Locale.CANADA
            "FRENCH" -> java.util.Locale.FRENCH
            "FRANCE" -> java.util.Locale.FRANCE
            "GERMAN" -> java.util.Locale.GERMAN
            "GERMANY" -> java.util.Locale.GERMANY
            "JAPAN", "JAPANESE" -> java.util.Locale.JAPAN
            "CHINA", "PRC", "SIMPLIFIED_CHINESE" -> java.util.Locale.CHINA
            else -> java.util.Locale.US
        }
    }

    private fun modelStringExtended(
        callerMethodId: Int,
        callerClassId: Int,
        mn: String,
        isStatic: Boolean,
        params: Array<String>,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? {
        val a0 = args.getOrNull(0)
        val a1 = args.getOrNull(1)
        return when (mn) {
            "charAt" -> {
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                    ?: DomainOps.stringOrTemplateOf(a0, ctx.heap)?.takeIf { "{*}" in it && it.replace("{*}", "").isNotEmpty() }
                val idx = a1?.intVal?.toInt()
                if (s0 != null && idx != null) {
                    if (idx in s0.indices) {
                        ctx.mayThrow = false
                        SymVal.intConst(s0[idx].code.toLong(), t, tags)
                    } else {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                        SymVal.UNKNOWN
                    }
                } else {
                    SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                }
            }
            "codePointAt", "codePointBefore" -> {
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                    ?: DomainOps.stringOrTemplateOf(a0, ctx.heap)?.takeIf { "{*}" in it && it.replace("{*}", "").isNotEmpty() }
                val idx = a1?.intVal?.toInt()
                if (s0 != null && idx != null) {
                    val valid = if (mn == "codePointAt") idx in s0.indices else idx in 1..s0.length
                    if (valid) {
                        ctx.mayThrow = false
                        val cp = if (mn == "codePointAt") s0.codePointAt(idx) else s0.codePointBefore(idx)
                        SymVal.intConst(cp.toLong(), t, tags)
                    } else {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                        SymVal.UNKNOWN
                    }
                } else {
                    SymVal(nullness = Nullness.NON_NULL, intMin = 0L, intMax = Character.MAX_CODE_POINT.toLong(), taint = t, sourceTags = tags)
                }
            }
            "codePointCount" -> {
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val beg = a1?.intVal?.toInt()
                val end = args.getOrNull(2)?.intVal?.toInt()
                if (s0 != null && beg != null && end != null && beg >= 0 && end <= s0.length && beg <= end) {
                    ctx.mayThrow = false
                    SymVal.intConst(s0.codePointCount(beg, end).toLong())
                } else {
                    SymVal.NON_NEG_INT
                }
            }
            "getChars" -> {
                val srcBegin = a1?.intVal?.toInt()
                val srcEnd = args.getOrNull(2)?.intVal?.toInt()
                val dst = args.getOrNull(3)
                val dstBegin = args.getOrNull(4)?.intVal?.toInt()
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                val s0 = DomainOps.exactStringOf(a0, ctx.heap) ?: DomainOps.stringOf(a0, ctx.heap)
                if (dst != null && dst.isDefNull) {
                    ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                    return SymVal.UNKNOWN
                }
                val dstObj = if (dst != null && dst.objId >= 0) ctx.heap[dst.objId] else null
                if (s0 != null && srcBegin != null && srcEnd != null) {
                    if (srcBegin < 0 || srcEnd > s0.length || srcBegin > srcEnd) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                        return SymVal.UNKNOWN
                    }
                    val count = srcEnd - srcBegin
                    val dstLen = dstObj?.arrayLength
                    if (dstBegin != null && (dstBegin < 0 || (dstLen != null && dstBegin.toLong() + count.toLong() > dstLen.toLong()))) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;")
                        return SymVal.UNKNOWN
                    }
                    if (dst != null && dst.objId >= 0 && dstObj != null && dstBegin != null) {
                        var elems = dstObj.arrayElems
                        for (k in 0 until count) {
                            elems = elems.put(dstBegin + k, SymVal.intConst(s0[srcBegin + k].code.toLong(), t, tags))
                        }
                        val origin = if (TaintBits.byteOriginOf(t) == 0L) TaintBits.BYTE_CONSTANT else TaintBits.byteOriginOf(t)
                        ctx.heap = ctx.heap.put(
                            dst.objId,
                            dstObj.copy(
                                arrayElems = elems,
                                stringContent = s0.substring(srcBegin, srcEnd),
                                taint = (dstObj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or t or origin,
                                sourceTags = dstObj.sourceTags + tags
                            )
                        )
                        if (dstLen != null) ctx.mayThrow = false
                        return SymVal.UNKNOWN
                    }
                }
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
                val arrLen: Int?
                if (s != null) {
                    if (mn == "getBytes") {
                        val csArg = args.getOrNull(1)
                        val csName = DomainOps.stringOf(csArg, ctx.heap)
                        val cs = if (csName != null) {
                            runCatching { java.nio.charset.Charset.forName(csName) }.getOrDefault(Charsets.UTF_8)
                        } else Charsets.UTF_8
                        val bytes = s.toByteArray(cs)
                        arrLen = bytes.size
                        for (k in bytes.indices) elems = elems.put(k, SymVal.intConst(bytes[k].toLong(), t, tags))
                    } else {
                        arrLen = s.length
                        for (k in s.indices) elems = elems.put(k, SymVal.intConst(s[k].code.toLong(), t, tags))
                    }
                    if (a0?.isDefNonNull == true && (params.isEmpty() || params[0] == "Ljava/nio/charset/Charset;")) {
                        ctx.mayThrow = false
                    }
                } else {
                    arrLen = null
                }
                val obj = HeapObj(
                    concreteClassId = source.classIdOf(arrType),
                    arrayElems = elems,
                    arrayLength = arrLen,
                    taint = t or origin,
                    sourceTags = tags,
                    stringContent = s,
                    flags = if (arrLen != null) ObjFlags.FRESH_LOCAL_NEW else 0
                )
                ctx.heap = ctx.heap.put(id, obj)
                SymVal.obj(id, obj.taint).copy(sourceTags = tags)
            }
            "equals", "equalsIgnoreCase" -> {
                if (a0 != null && a1 != null) {
                    ctx.mayThrow = false
                    emitEvent(ObserverEvent.StringCompareEvent(callerMethodId, callerClassId, a0, a1))
                    if (a1.isDefNull) return SymVal.intConst(0L)
                    val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                    val s1 = DomainOps.exactStringOf(a1, ctx.heap)
                    if (s0 != null && s1 != null) {
                        val eq = if (mn == "equals") s0 == s1 else s0.equals(s1, ignoreCase = true)
                        return SymVal.intConst(if (eq) 1L else 0L)
                    }
                    if (mn == "equals" && a1.objId >= 0) {
                        val rhsCid = ctx.heap[a1.objId]?.concreteClassId ?: -1
                        if (rhsCid >= 0 && source.classDescriptor(rhsCid) != "Ljava/lang/String;") {
                            return SymVal.intConst(0L)
                        }
                    }
                }
                SymVal.BOOL_UNKNOWN
            }
            "compareTo", "compareToIgnoreCase" -> {
                if (a0 != null && a1 != null) {
                    if (a1.isDefNull) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                        return SymVal.UNKNOWN
                    }
                    if (a1.isDefNonNull) ctx.mayThrow = false
                    val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                    val s1 = DomainOps.exactStringOf(a1, ctx.heap)
                    if (s0 != null && s1 != null) {
                        val c = if (mn == "compareTo") s0.compareTo(s1) else s0.compareTo(s1, ignoreCase = true)
                        return SymVal.intConst(c.toLong())
                    }
                }
                SymVal.INT_UNKNOWN
            }
            "startsWith", "endsWith", "contains" -> {
                if (a0 != null && a1 != null) {
                    if (a1.isDefNull) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                        return SymVal.UNKNOWN
                    }
                    if (a0.isDefNonNull && a1.isDefNonNull) ctx.mayThrow = false
                    emitEvent(ObserverEvent.StringCompareEvent(callerMethodId, callerClassId, a0, a1))
                    val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                    val s1 = DomainOps.exactStringOf(a1, ctx.heap)
                    if (s0 != null && s1 != null) {
                        ctx.mayThrow = false
                        val b: Boolean? = when (mn) {
                            "startsWith" -> {
                                if (params.size >= 2) {
                                    val off = args.getOrNull(2)?.intVal?.toInt()
                                    if (off != null) s0.startsWith(s1, off) else null
                                } else {
                                    s0.startsWith(s1)
                                }
                            }
                            "endsWith" -> s0.endsWith(s1)
                            else -> s0.contains(s1)
                        }
                        if (b != null) return SymVal.intConst(if (b) 1L else 0L)
                    } else if (s0 == null && s1 != null) {
                        val tmpl = DomainOps.stringOrTemplateOf(a0, ctx.heap)
                        if (tmpl != null && "{*}" in tmpl) {
                            val prefix = tmpl.substringBefore("{*}")
                            val suffix = tmpl.substringAfterLast("{*}")
                            val b: Boolean? = when (mn) {
                                "startsWith" -> {
                                    val off = if (params.size >= 2) args.getOrNull(2)?.intVal?.toInt() else 0
                                    if (off != null && off >= 0 && off + s1.length <= prefix.length) {
                                        prefix.startsWith(s1, off)
                                    } else null
                                }
                                "endsWith" -> if (s1.length <= suffix.length) suffix.endsWith(s1) else null
                                else -> if (s1.isEmpty() || s1 in prefix || s1 in suffix) true else null
                            }
                            if (b != null) {
                                ctx.mayThrow = false
                                return SymVal.intConst(if (b) 1L else 0L)
                            }
                        }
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
                val isFiveArg = params.size >= 5 || args.size >= 6
                val ignoreCaseVal = if (isFiveArg) args.getOrNull(1)?.intVal else 0L
                val tOff = args.getOrNull(if (isFiveArg) 2 else 1)?.intVal
                val other = args.getOrNull(if (isFiveArg) 3 else 2)
                val oOff = args.getOrNull(if (isFiveArg) 4 else 3)?.intVal
                val len = args.getOrNull(if (isFiveArg) 5 else 4)?.intVal
                if (other?.isDefNull == true) {
                    ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                    return SymVal.UNKNOWN
                }
                if (a0?.isDefNonNull == true && other?.isDefNonNull == true) ctx.mayThrow = false
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                    ?: DomainOps.stringOrTemplateOf(a0, ctx.heap)?.takeIf { "{*}" in it && it.replace("{*}", "").isNotEmpty() }
                val sOther = DomainOps.exactStringOf(other, ctx.heap)
                if (s0 != null && sOther != null && ignoreCaseVal != null && tOff != null && oOff != null && len != null) {
                    val matched = s0.regionMatches(
                        thisOffset = tOff.toInt(),
                        other = sOther,
                        otherOffset = oOff.toInt(),
                        length = len.toInt(),
                        ignoreCase = ignoreCaseVal != 0L
                    )
                    return SymVal.intConst(if (matched) 1L else 0L)
                }
                if (a0 != null && a0.objId >= 0) {
                    val canonFileId = ctx.heap[a0.objId]?.fields?.get("\$canonicalOf")?.intVal?.toInt()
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
                val formatted = if (fmtStr != null) formatStringConcrete(fmtStr, arrArg, ctx.heap) else null
                if (formatted != null) ctx.mayThrow = false
                SymVal(nullness = Nullness.NON_NULL, strVal = formatted ?: fmtStr, taint = t, sourceTags = tags)
            }
            "hashCode" -> {
                if (a0?.isDefNonNull == true) ctx.mayThrow = false
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                if (s0 != null) SymVal.intConst(s0.hashCode().toLong()) else SymVal.INT_UNKNOWN
            }
            "isEmpty", "length" -> {
                ctx.mayThrow = false
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                    ?: DomainOps.stringOrTemplateOf(a0, ctx.heap)?.takeIf { "{*}" in it && it.replace("{*}", "").isNotEmpty() }
                if (s != null) {
                    SymVal.intConst(if (mn == "isEmpty") (if (s.isEmpty()) 1L else 0L) else s.length.toLong())
                } else {
                    if (mn == "isEmpty") SymVal.BOOL_UNKNOWN else SymVal.NON_NEG_INT
                }
            }
            else -> modelStringJoinAndStrip(mn, params, args, ctx)
        }
    }

    private fun modelStringJoinAndStrip(
        mn: String,
        params: Array<String>,
        args: List<SymVal>,
        ctx: CallCtx
    ): SymVal? {
        val a0 = args.getOrNull(0)
        val a1 = args.getOrNull(1)
        return when (mn) {
            "strip", "stripLeading", "stripTrailing" -> {
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                ctx.mayThrow = a0?.isDefNonNull != true
                if (s0 != null) {
                    var start = 0
                    var end = s0.length
                    if (mn != "stripTrailing") {
                        while (start < end) {
                            val cp = s0.codePointAt(start)
                            if (!Character.isWhitespace(cp)) break
                            start += Character.charCount(cp)
                        }
                    }
                    if (mn != "stripLeading") {
                        while (end > start) {
                            val cp = s0.codePointBefore(end)
                            if (!Character.isWhitespace(cp)) break
                            end -= Character.charCount(cp)
                        }
                    }
                    SymVal.strConst(s0.substring(start, end), t).copy(sourceTags = tags)
                } else {
                    SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                }
            }
            "isBlank" -> {
                ctx.mayThrow = a0?.isDefNonNull != true
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                if (s0 != null) {
                    var i = 0
                    var blank = true
                    while (i < s0.length) {
                        val cp = s0.codePointAt(i)
                        if (!Character.isWhitespace(cp)) { blank = false; break }
                        i += Character.charCount(cp)
                    }
                    SymVal.intConst(if (blank) 1L else 0L)
                } else SymVal.BOOL_UNKNOWN
            }
            "repeat" -> {
                val s0 = DomainOps.exactStringOf(a0, ctx.heap)
                val cnt = a1?.intVal?.toInt()
                if (cnt != null && cnt < 0) {
                    ctx.throwsClassId = source.internClassId("Ljava/lang/IllegalArgumentException;")
                    return SymVal.UNKNOWN
                }
                val t = DomainOps.combinedTaint(a0, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
                if (s0 != null && cnt != null && cnt.toLong() * s0.length.toLong() <= 65536L) {
                    ctx.mayThrow = false
                    SymVal.strConst(s0.repeat(cnt), t).copy(sourceTags = tags)
                } else {
                    SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                }
            }
            "join" -> {
                if (a0 == null || a0.isDefNull || a1 == null || a1.isDefNull) {
                    ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                    return SymVal.UNKNOWN
                }
                val delim = DomainOps.exactStringOf(a0, ctx.heap)
                val t0 = DomainOps.combinedTaint(a0, ctx.heap) or DomainOps.combinedTaint(a1, ctx.heap)
                val tags0 = LinkedHashSet(DomainOps.combinedSourceTags(a0, ctx.heap) + DomainOps.combinedSourceTags(a1, ctx.heap))
                val cObj = if (a1.objId >= 0) ctx.heap[a1.objId] else null
                if (delim != null && cObj != null) {
                    val items: List<SymVal>? = if (params.getOrNull(1) == "[Ljava/lang/CharSequence;") {
                        val len = cObj.arrayLength
                        if (len != null && len in 0..512 && cObj.arrayUnknown == null) {
                            (0 until len).map { k -> cObj.arrayElems[k] ?: SymVal.NULL }
                        } else null
                    } else {
                        if (cObj.listUnknown == null) cObj.listEntries else null
                    }
                    if (items != null) {
                        val sb = StringBuilder()
                        var ok = true
                        var t = t0
                        for (i in items.indices) {
                            if (i > 0) sb.append(delim)
                            val ev = items[i]
                            t = t or DomainOps.combinedTaint(ev, ctx.heap)
                            tags0.addAll(DomainOps.combinedSourceTags(ev, ctx.heap))
                            if (ev.isDefNull) {
                                sb.append("null")
                            } else {
                                val es = DomainOps.exactStringOf(ev, ctx.heap) ?: formatObjectToString(ev, ctx.heap)
                                if (es == null) { ok = false; break }
                                sb.append(es)
                            }
                        }
                        if (ok) {
                            ctx.mayThrow = false
                            return SymVal.strConst(sb.toString(), t).copy(sourceTags = tags0)
                        }
                    }
                }
                SymVal(nullness = Nullness.NON_NULL, taint = t0, sourceTags = tags0)
            }
            else -> null
        }
    }

    private fun formatStringConcrete(fmtStr: String, arrArg: SymVal?, heap: PersistentIntMap<HeapObj>): String? {
        val arrObj = if (arrArg != null && arrArg.objId >= 0) heap[arrArg.objId] else null
        val len = arrObj?.arrayLength ?: return null
        if (len < 0 || len > 32) return null
        val javaArgs = arrayOfNulls<Any?>(len)
        for (k in 0 until len) {
            val ev = arrObj.arrayElems[k] ?: return null
            javaArgs[k] = when {
                ev.isDefNull -> null
                ev.strVal != null -> ev.strVal
                ev.objId >= 0 -> {
                    val obj = heap[ev.objId] ?: return null
                    val desc = if (obj.concreteClassId >= 0) source.classDescriptor(obj.concreteClassId) else ""
                    val bv = obj.fields["\$val"]
                    when {
                        bv?.intVal != null && desc == "Ljava/lang/Integer;" -> bv.intVal.toInt()
                        bv?.intVal != null && desc == "Ljava/lang/Long;" -> bv.intVal
                        bv?.intVal != null && desc == "Ljava/lang/Short;" -> bv.intVal.toInt().toShort()
                        bv?.intVal != null && desc == "Ljava/lang/Byte;" -> bv.intVal.toInt().toByte()
                        bv?.intVal != null && desc == "Ljava/lang/Character;" -> bv.intVal.toInt().toChar()
                        bv?.intVal != null && desc == "Ljava/lang/Boolean;" -> bv.intVal != 0L
                        bv?.intVal != null && desc == "Ljava/lang/Float;" -> java.lang.Float.intBitsToFloat(bv.intVal.toInt())
                        bv?.intVal != null && desc == "Ljava/lang/Double;" -> java.lang.Double.longBitsToDouble(bv.intVal)
                        obj.stringContent != null -> obj.stringContent
                        else -> return null
                    }
                }
                ev.intVal != null -> ev.intVal
                else -> return null
            }
        }
        return try {
            String.format(java.util.Locale.US, fmtStr, *javaArgs)
        } catch (_: java.util.IllegalFormatException) {
            null
        }
    }


    private val sysPropStaticIds = HashMap<String, Int>()
    private var nextSysPropStaticId = -2_000_000

    private fun sysPropStaticId(key: String): Int =
        sysPropStaticIds.getOrPut(key) { nextSysPropStaticId-- }

    private fun lookupSystemProperty(key: String, statics: PersistentIntMap<SymVal>): SymVal? {
        val fid = sysPropStaticId(key)
        statics[fid]?.let { return it }
        val known = when (key) {
            "line.separator" -> "\n"
            "file.separator" -> "/"
            "path.separator" -> ":"
            "os.name" -> "Linux"
            "os.arch" -> "aarch64"
            "java.version" -> "0"
            "java.runtime.version" -> "0.9"
            "java.vm.name" -> "Dalvik"
            "java.vm.version" -> "2.1.0"
            "java.vendor" -> "The Android Project"
            "java.specification.version" -> "0.9"
            "http.agent" -> "Dalvik/2.1.0 (Linux; U; Android 14)"
            else -> null
        }
        return known?.let { SymVal.strConst(it) }
    }

    private fun boxPrimitiveObj(dc: String, innerVal: SymVal, ctx: CallCtx): SymVal {
        val id = ctx.allocSiteId()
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
        return SymVal.obj(id, t).copy(sourceTags = tags)
    }

    private fun parseBoxedNumberString(dc: String, s: String, radix: Int? = null): Long? {
        return try {
            when (dc) {
                "Ljava/lang/Boolean;" -> if (s.equals("true", ignoreCase = true)) 1L else 0L
                "Ljava/lang/Byte;" -> (if (radix != null) java.lang.Byte.parseByte(s, radix) else java.lang.Byte.parseByte(s)).toLong()
                "Ljava/lang/Short;" -> (if (radix != null) java.lang.Short.parseShort(s, radix) else java.lang.Short.parseShort(s)).toLong()
                "Ljava/lang/Integer;" -> (if (radix != null) Integer.parseInt(s, radix) else Integer.parseInt(s)).toLong()
                "Ljava/lang/Long;" -> if (radix != null) java.lang.Long.parseLong(s, radix) else java.lang.Long.parseLong(s)
                "Ljava/lang/Float;" -> java.lang.Float.floatToRawIntBits(java.lang.Float.parseFloat(s)).toLong()
                "Ljava/lang/Double;" -> java.lang.Double.doubleToRawLongBits(java.lang.Double.parseDouble(s))
                else -> null
            }
        } catch (_: NumberFormatException) {
            null
        }
    }

    private fun modelBoxedPrimitives(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val isStaticInvoke = ctx.isStaticInvoke
        val params = ctx.params
        val args = ctx.args
        if (dc !in BOXED_CLASSES && !(dc == "Ljava/lang/Number;" && mn in UNBOX_METHODS)) return null

        if (mn == "<init>" && args.size >= 2) {
            val p0 = params.firstOrNull()
            val rawArg = args[1]
            val t = DomainOps.combinedTaint(rawArg, ctx.heap)
            val tags = DomainOps.combinedSourceTags(rawArg, ctx.heap)
            val innerVal = when {
                p0 == "Ljava/lang/String;" -> {
                    if (rawArg.isDefNull && dc != "Ljava/lang/Boolean;") {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val s = DomainOps.exactStringOf(rawArg, ctx.heap)
                    if (s != null) {
                        val parsed = parseBoxedNumberString(dc, s)
                            ?: return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                        ctx.mayThrow = false
                        SymVal.intConst(parsed, t, tags)
                    } else {
                        ctx.mayThrow = dc != "Ljava/lang/Boolean;"
                        SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                    }
                }
                dc == "Ljava/lang/Float;" && p0 == "D" -> {
                    ctx.mayThrow = false
                    val dBits = rawArg.intVal
                    if (dBits != null) {
                        SymVal.intConst(java.lang.Float.floatToRawIntBits(java.lang.Double.longBitsToDouble(dBits).toFloat()).toLong(), t, tags)
                    } else {
                        rawArg.copy(nullness = Nullness.NON_NULL)
                    }
                }
                else -> {
                    ctx.mayThrow = false
                    rawArg.copy(nullness = Nullness.NON_NULL)
                }
            }
            ctx.updateObj(args[0].objId) { it.copy(fields = it.fields + ("\$val" to innerVal), taint = it.taint or t, sourceTags = it.sourceTags + tags) }
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        if (mn == "valueOf" && args.isNotEmpty()) {
            val arg = args[0]
            if (dc == "Ljava/lang/String;") return emitOne(ctx, arg)
            val p0 = params.firstOrNull()
            val innerVal = if (p0 == "Ljava/lang/String;") {
                if (arg.isDefNull && dc != "Ljava/lang/Boolean;") {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val s = DomainOps.exactStringOf(arg, ctx.heap)
                val radix = if (params.size >= 2 && params[1] == "I") args.getOrNull(1)?.intVal?.toInt() else null
                val t = DomainOps.combinedTaint(arg, ctx.heap)
                val tags = DomainOps.combinedSourceTags(arg, ctx.heap)
                if (s != null && (params.size < 2 || radix != null)) {
                    val parsed = parseBoxedNumberString(dc, s, radix)
                        ?: return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                    ctx.mayThrow = false
                    SymVal.intConst(parsed, t, tags)
                } else {
                    ctx.mayThrow = dc != "Ljava/lang/Boolean;"
                    SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                }
            } else {
                ctx.mayThrow = false
                arg.copy(nullness = Nullness.NON_NULL)
            }
            return emitOne(ctx, boxPrimitiveObj(dc, innerVal, ctx).withExtraProvenance(arg.extraKeyTag, arg.extraOwnerClassId))
        }
        if (mn == "equals" && args.size >= 2) {
            ctx.mayThrow = false
            val eq = evalExactEquals(args[0], args[1], ctx.heap, nullSafe = false)
            return emitOne(ctx, if (eq != null) SymVal.intConst(if (eq) 1L else 0L) else SymVal.BOOL_UNKNOWN)
        }
        if (mn == "hashCode" && args.isNotEmpty()) {
            val a0 = args[0]
            if (isStaticInvoke || a0.isDefNonNull) ctx.mayThrow = false
            val v = if (isStaticInvoke) a0.intVal
            else a0.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$val")?.intVal } ?: a0.intVal
            if (v != null) {
                val h = when (dc) {
                    "Ljava/lang/Boolean;" -> java.lang.Boolean.hashCode(v != 0L)
                    "Ljava/lang/Byte;" -> java.lang.Byte.hashCode(v.toInt().toByte())
                    "Ljava/lang/Short;" -> java.lang.Short.hashCode(v.toInt().toShort())
                    "Ljava/lang/Character;" -> Character.hashCode(v.toInt().toChar())
                    "Ljava/lang/Integer;" -> Integer.hashCode(v.toInt())
                    "Ljava/lang/Long;" -> java.lang.Long.hashCode(v)
                    "Ljava/lang/Float;" -> java.lang.Float.hashCode(java.lang.Float.intBitsToFloat(v.toInt()))
                    "Ljava/lang/Double;" -> java.lang.Double.hashCode(java.lang.Double.longBitsToDouble(v))
                    else -> v.toInt()
                }
                return emitOne(ctx, SymVal.intConst(h.toLong()))
            }
            return emitOne(ctx, SymVal.INT_UNKNOWN)
        }
        if (mn == "compare" && args.size >= 2) {
            ctx.mayThrow = false
            val i0 = args[0].intVal
            val i1 = args[1].intVal
            if (i0 != null && i1 != null) {
                val c = when (dc) {
                    "Ljava/lang/Float;" -> java.lang.Float.compare(java.lang.Float.intBitsToFloat(i0.toInt()), java.lang.Float.intBitsToFloat(i1.toInt()))
                    "Ljava/lang/Double;" -> java.lang.Double.compare(java.lang.Double.longBitsToDouble(i0), java.lang.Double.longBitsToDouble(i1))
                    "Ljava/lang/Integer;" -> Integer.compare(i0.toInt(), i1.toInt())
                    "Ljava/lang/Long;" -> java.lang.Long.compare(i0, i1)
                    "Ljava/lang/Short;" -> java.lang.Short.compare(i0.toInt().toShort(), i1.toInt().toShort())
                    "Ljava/lang/Byte;" -> java.lang.Byte.compare(i0.toInt().toByte(), i1.toInt().toByte())
                    "Ljava/lang/Character;" -> Character.compare(i0.toInt().toChar(), i1.toInt().toChar())
                    "Ljava/lang/Boolean;" -> java.lang.Boolean.compare(i0 != 0L, i1 != 0L)
                    else -> i0.compareTo(i1)
                }
                return emitOne(ctx, SymVal.intConst(c.toLong()))
            }
            return emitOne(ctx, SymVal.INT_UNKNOWN)
        }
        if (mn == "compareTo" && args.size >= 2) {
            val i0 = args[0].intVal ?: args[0].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$val")?.intVal }
            val i1 = args[1].intVal ?: args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$val")?.intVal }
            if (i0 != null && i1 != null) {
                ctx.mayThrow = false
                val c = when (dc) {
                    "Ljava/lang/Float;" -> java.lang.Float.compare(java.lang.Float.intBitsToFloat(i0.toInt()), java.lang.Float.intBitsToFloat(i1.toInt()))
                    "Ljava/lang/Double;" -> java.lang.Double.compare(java.lang.Double.longBitsToDouble(i0), java.lang.Double.longBitsToDouble(i1))
                    else -> i0.compareTo(i1)
                }
                return emitOne(ctx, SymVal.intConst(c.toLong()))
            }
            return emitOne(ctx, SymVal.INT_UNKNOWN)
        }
        if (mn in UNBOX_METHODS && args.isNotEmpty()) {
            return modelBoxedUnbox(ctx)
        }
        if ((dc == "Ljava/lang/Float;" || dc == "Ljava/lang/Double;") && args.isNotEmpty()) {
            modelFloatDoubleStatic(ctx)?.let { return it }
        }
        if ((dc == "Ljava/lang/Integer;" || dc == "Ljava/lang/Long;" || dc == "Ljava/lang/Short;" || dc == "Ljava/lang/Byte;") && isStaticInvoke && args.isNotEmpty()) {
            modelIntegerLongStatic(ctx)?.let { return it }
        }
        if (mn == "toString" && args.isNotEmpty()) {
            ctx.mayThrow = false
            val v = args[0]
            val fv = if (v.objId >= 0) ctx.heap[v.objId]?.fields?.get("\$val") else null
            val eff = fv ?: v
            val radix = if (isStaticInvoke && params.size == 2 && params[1] == "I") args.getOrNull(1)?.intVal?.toInt() else null
            val s = eff.intVal?.let { iv ->
                when {
                    dc == "Ljava/lang/Integer;" && radix != null -> Integer.toString(iv.toInt(), radix)
                    dc == "Ljava/lang/Long;" && radix != null -> java.lang.Long.toString(iv, radix)
                    dc == "Ljava/lang/Float;" -> java.lang.Float.intBitsToFloat(iv.toInt()).toString()
                    dc == "Ljava/lang/Double;" -> java.lang.Double.longBitsToDouble(iv).toString()
                    dc == "Ljava/lang/Boolean;" -> if (iv != 0L) "true" else "false"
                    dc == "Ljava/lang/Character;" -> iv.toInt().toChar().toString()
                    dc == "Ljava/lang/Integer;" || dc == "Ljava/lang/Short;" || dc == "Ljava/lang/Byte;" -> iv.toInt().toString()
                    else -> iv.toString()
                }
            } ?: DomainOps.stringOf(eff, ctx.heap)
            val out = if (s != null) SymVal.strConst(s, eff.taint).copy(sourceTags = eff.sourceTags)
            else SymVal(nullness = Nullness.NON_NULL, taint = eff.taint, sourceTags = eff.sourceTags)
            return emitOne(ctx, out.withExtraProvenance(eff.extraKeyTag, eff.extraOwnerClassId))
        }
        if (mn == "parseBoolean" || mn == "parseFloat" || mn == "parseDouble") {
            val a0 = args.getOrNull(0)
            val t = DomainOps.combinedTaint(a0, ctx.heap)
            val tags = DomainOps.combinedSourceTags(a0, ctx.heap)
            if (mn == "parseBoolean") {
                ctx.mayThrow = false
                val s = if (a0?.isDefNull == true) "" else DomainOps.exactStringOf(a0, ctx.heap)
                val out = if (s != null) SymVal.intConst(if (s.equals("true", ignoreCase = true)) 1L else 0L, t, tags) else SymVal.BOOL_UNKNOWN.withTaint(t, tags)
                return emitOne(ctx, out.withExtraProvenance(a0?.extraKeyTag, a0?.extraOwnerClassId ?: -1))
            }
            if (a0?.isDefNull == true) {
                return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
            }
            val s = DomainOps.exactStringOf(a0, ctx.heap)
            if (s != null) {
                val parsed = parseBoxedNumberString(dc, s)
                    ?: return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.intConst(parsed, t, tags).withExtraProvenance(a0?.extraKeyTag, a0?.extraOwnerClassId ?: -1))
            }
            return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags).withExtraProvenance(a0?.extraKeyTag, a0?.extraOwnerClassId ?: -1))
        }
        if (dc == "Ljava/lang/Character;" && isStaticInvoke && args.isNotEmpty()) {
            modelCharacterStatic(ctx)?.let { return it }
        }
        return null
    }

    private fun modelBoxedUnbox(ctx: CallCtx): ModelOutcome {
        val a0 = ctx.args[0]
        if (a0.isDefNull) {
            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        ctx.mayThrow = !a0.isDefNonNull
        val recvObj = if (a0.objId >= 0) ctx.heap[a0.objId] else null
        val fv = recvObj?.fields?.get("\$val")
        val raw = fv ?: if (a0.objId >= 0) {
            SymVal.INT_UNKNOWN.withTaint(a0.taint or (recvObj?.taint ?: 0L), a0.sourceTags + (recvObj?.sourceTags.orEmpty()))
        } else {
            a0
        }
        val iv = raw.intVal
        if (iv != null) {
            val effDc = if (ctx.dc == "Ljava/lang/Number;" && recvObj != null && recvObj.concreteClassId >= 0) {
                source.classDescriptor(recvObj.concreteClassId)
            } else {
                ctx.dc
            }
            val srcPrim = boxedDescriptorToPrim(effDc) ?: when (effDc) {
                "Ljava/util/concurrent/atomic/AtomicInteger;" -> "I"
                "Ljava/util/concurrent/atomic/AtomicLong;" -> "J"
                else -> null
            }
            val dstPrim = when (ctx.mn) {
                "booleanValue" -> "Z"; "byteValue" -> "B"; "charValue" -> "C"; "shortValue" -> "S"
                "intValue" -> "I"; "longValue" -> "J"; "floatValue" -> "F"; "doubleValue" -> "D"
                else -> null
            }
            if (srcPrim != null && dstPrim != null && srcPrim != dstPrim) {
                val num: Double = when (srcPrim) {
                    "B" -> iv.toInt().toByte().toDouble()
                    "S" -> iv.toInt().toShort().toDouble()
                    "C" -> (iv and 0xFFFFL).toDouble()
                    "I" -> iv.toInt().toDouble()
                    "J" -> iv.toDouble()
                    "F" -> java.lang.Float.intBitsToFloat(iv.toInt()).toDouble()
                    "D" -> java.lang.Double.longBitsToDouble(iv)
                    else -> iv.toDouble()
                }
                val conv: Long = when (dstPrim) {
                    "B" -> num.toInt().toByte().toLong()
                    "S" -> num.toInt().toShort().toLong()
                    "C" -> (num.toInt() and 0xFFFF).toLong()
                    "I" -> num.toInt().toLong()
                    "J" -> if (srcPrim == "J") iv else num.toLong()
                    "F" -> java.lang.Float.floatToRawIntBits(num.toFloat()).toLong()
                    "D" -> java.lang.Double.doubleToRawLongBits(num)
                    else -> iv
                }
                return emitOne(ctx, SymVal.intConst(conv, raw.taint, raw.sourceTags))
            }
        }
        return emitOne(ctx, raw)
    }

    private fun modelFloatDoubleStatic(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val a0 = ctx.args[0]
        val bits = a0.intVal ?: a0.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$val")?.intVal }
        return when (mn) {
            "floatToIntBits" -> {
                ctx.mayThrow = false
                if (bits != null) emitOne(ctx, SymVal.intConst(java.lang.Float.floatToIntBits(java.lang.Float.intBitsToFloat(bits.toInt())).toLong(), a0.taint, a0.sourceTags))
                else emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "floatToRawIntBits", "intBitsToFloat" -> {
                ctx.mayThrow = false
                if (bits != null) emitOne(ctx, SymVal.intConst(bits.toInt().toLong(), a0.taint, a0.sourceTags))
                else emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "doubleToLongBits" -> {
                ctx.mayThrow = false
                if (bits != null) emitOne(ctx, SymVal.intConst(java.lang.Double.doubleToLongBits(java.lang.Double.longBitsToDouble(bits)), a0.taint, a0.sourceTags))
                else emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "doubleToRawLongBits", "longBitsToDouble" -> {
                ctx.mayThrow = false
                if (bits != null) emitOne(ctx, SymVal.intConst(bits, a0.taint, a0.sourceTags))
                else emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "isNaN" -> {
                ctx.mayThrow = false
                if (bits != null) {
                    val nan = if (dc == "Ljava/lang/Float;") java.lang.Float.intBitsToFloat(bits.toInt()).isNaN() else java.lang.Double.longBitsToDouble(bits).isNaN()
                    emitOne(ctx, SymVal.intConst(if (nan) 1L else 0L))
                } else emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "isInfinite" -> {
                ctx.mayThrow = false
                if (bits != null) {
                    val inf = if (dc == "Ljava/lang/Float;") java.lang.Float.intBitsToFloat(bits.toInt()).isInfinite() else java.lang.Double.longBitsToDouble(bits).isInfinite()
                    emitOne(ctx, SymVal.intConst(if (inf) 1L else 0L))
                } else emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "isFinite" -> {
                ctx.mayThrow = false
                if (bits != null) {
                    val fin = if (dc == "Ljava/lang/Float;") java.lang.Float.isFinite(java.lang.Float.intBitsToFloat(bits.toInt())) else java.lang.Double.isFinite(java.lang.Double.longBitsToDouble(bits))
                    emitOne(ctx, SymVal.intConst(if (fin) 1L else 0L))
                } else emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelIntegerLongStatic(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val isLong = dc == "Ljava/lang/Long;"
        val a0 = args[0]
        val v0 = a0.intVal
        val v1 = args.getOrNull(1)?.intVal
        val t = DomainOps.combinedTaint(a0, ctx.heap) or DomainOps.combinedTaint(args.getOrNull(1), ctx.heap)
        val tags = DomainOps.combinedSourceTags(a0, ctx.heap) + DomainOps.combinedSourceTags(args.getOrNull(1), ctx.heap)
        when (mn) {
            "highestOneBit", "lowestOneBit", "numberOfLeadingZeros", "numberOfTrailingZeros",
            "bitCount", "signum", "reverse", "reverseBytes", "rotateLeft", "rotateRight",
            "compareUnsigned", "toUnsignedLong", "sum", "max", "min" -> {
                ctx.mayThrow = false
                val bitRes: Long? = when (mn) {
                    "highestOneBit" -> v0?.let { if (isLong) java.lang.Long.highestOneBit(it) else Integer.highestOneBit(it.toInt()).toLong() }
                    "lowestOneBit" -> v0?.let { if (isLong) java.lang.Long.lowestOneBit(it) else Integer.lowestOneBit(it.toInt()).toLong() }
                    "numberOfLeadingZeros" -> v0?.let { (if (isLong) java.lang.Long.numberOfLeadingZeros(it) else Integer.numberOfLeadingZeros(it.toInt())).toLong() }
                    "numberOfTrailingZeros" -> v0?.let { (if (isLong) java.lang.Long.numberOfTrailingZeros(it) else Integer.numberOfTrailingZeros(it.toInt())).toLong() }
                    "bitCount" -> v0?.let { (if (isLong) java.lang.Long.bitCount(it) else Integer.bitCount(it.toInt())).toLong() }
                    "signum" -> v0?.let { (if (isLong) java.lang.Long.signum(it) else Integer.signum(it.toInt())).toLong() }
                    "reverse" -> v0?.let { if (isLong) java.lang.Long.reverse(it) else Integer.reverse(it.toInt()).toLong() }
                    "reverseBytes" -> v0?.let { if (isLong) java.lang.Long.reverseBytes(it) else Integer.reverseBytes(it.toInt()).toLong() }
                    "rotateLeft" -> if (v0 != null && v1 != null) (if (isLong) java.lang.Long.rotateLeft(v0, v1.toInt()) else Integer.rotateLeft(v0.toInt(), v1.toInt()).toLong()) else null
                    "rotateRight" -> if (v0 != null && v1 != null) (if (isLong) java.lang.Long.rotateRight(v0, v1.toInt()) else Integer.rotateRight(v0.toInt(), v1.toInt()).toLong()) else null
                    "compareUnsigned" -> if (v0 != null && v1 != null) (if (isLong) java.lang.Long.compareUnsigned(v0, v1) else Integer.compareUnsigned(v0.toInt(), v1.toInt())).toLong() else null
                    "toUnsignedLong" -> if (!isLong && v0 != null) Integer.toUnsignedLong(v0.toInt()) else null
                    "sum" -> if (v0 != null && v1 != null) (if (isLong) v0 + v1 else (v0.toInt() + v1.toInt()).toLong()) else null
                    "max" -> if (v0 != null && v1 != null) (if (isLong) maxOf(v0, v1) else maxOf(v0.toInt(), v1.toInt()).toLong()) else null
                    "min" -> if (v0 != null && v1 != null) (if (isLong) minOf(v0, v1) else minOf(v0.toInt(), v1.toInt()).toLong()) else null
                    else -> null
                }
                return emitOne(ctx, if (bitRes != null) SymVal.intConst(bitRes, t, tags) else SymVal.INT_UNKNOWN.withTaint(t, tags))
            }
            "divideUnsigned", "remainderUnsigned" -> {
                if (v1 != null && (if (isLong) v1 == 0L else v1.toInt() == 0)) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArithmeticException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (v0 != null && v1 != null) {
                    ctx.mayThrow = false
                    val out = when {
                        mn == "divideUnsigned" && isLong -> java.lang.Long.divideUnsigned(v0, v1)
                        mn == "divideUnsigned" -> Integer.divideUnsigned(v0.toInt(), v1.toInt()).toLong()
                        isLong -> java.lang.Long.remainderUnsigned(v0, v1)
                        else -> Integer.remainderUnsigned(v0.toInt(), v1.toInt()).toLong()
                    }
                    return emitOne(ctx, SymVal.intConst(out, t, tags))
                }
                return emitOne(ctx, SymVal.INT_UNKNOWN.withTaint(t, tags))
            }
            "toHexString", "toOctalString", "toBinaryString", "toUnsignedString" -> {
                ctx.mayThrow = false
                val s = if (v0 != null) {
                    when (mn) {
                        "toHexString" -> if (isLong) java.lang.Long.toHexString(v0) else Integer.toHexString(v0.toInt())
                        "toOctalString" -> if (isLong) java.lang.Long.toOctalString(v0) else Integer.toOctalString(v0.toInt())
                        "toBinaryString" -> if (isLong) java.lang.Long.toBinaryString(v0) else Integer.toBinaryString(v0.toInt())
                        "toUnsignedString" -> {
                            val radix = if (params.size >= 2) v1?.toInt() else 10
                            if (radix != null) {
                                if (isLong) java.lang.Long.toUnsignedString(v0, radix) else Integer.toUnsignedString(v0.toInt(), radix)
                            } else null
                        }
                        else -> null
                    }
                } else null
                return emitOne(ctx, if (s != null) SymVal.strConst(s, t).copy(sourceTags = tags) else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
            }
            "decode" -> {
                if (a0.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                if (s != null) {
                    val parsed: Long = try {
                        when (dc) {
                            "Ljava/lang/Byte;" -> java.lang.Byte.decode(s).toLong()
                            "Ljava/lang/Short;" -> java.lang.Short.decode(s).toLong()
                            "Ljava/lang/Integer;" -> Integer.decode(s).toLong()
                            "Ljava/lang/Long;" -> java.lang.Long.decode(s)
                            else -> return null
                        }
                    } catch (_: NumberFormatException) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, boxPrimitiveObj(dc, SymVal.intConst(parsed, t, tags), ctx))
                }
                return emitOne(ctx, boxPrimitiveObj(dc, SymVal.INT_UNKNOWN.withTaint(t, tags), ctx))
            }
            "parseInt", "parseLong", "parseShort", "parseByte", "parseUnsignedInt", "parseUnsignedLong" -> {
                val isUnsigned = mn == "parseUnsignedInt" || mn == "parseUnsignedLong"
                val is4Arg = params.size == 4
                if (a0.isDefNull) {
                    val exc = if (is4Arg) "Ljava/lang/NullPointerException;" else "Ljava/lang/NumberFormatException;"
                    return ModelOutcome.Throws(source.internClassId(exc), ctx.heap, ctx.statics, ctx.crypto)
                }
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                if (is4Arg) {
                    val beg = args.getOrNull(1)?.intVal?.toInt()
                    val end = args.getOrNull(2)?.intVal?.toInt()
                    val rad = args.getOrNull(3)?.intVal?.toInt()
                    if (s != null && beg != null && end != null && rad != null) {
                        if (beg < 0 || beg > end || end > s.length) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/IndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val parsed: Long = try {
                            when (mn) {
                                "parseInt" -> Integer.parseInt(s, beg, end, rad).toLong()
                                "parseLong" -> java.lang.Long.parseLong(s, beg, end, rad)
                                "parseUnsignedInt" -> Integer.parseUnsignedInt(s, beg, end, rad).toLong()
                                "parseUnsignedLong" -> java.lang.Long.parseUnsignedLong(s, beg, end, rad)
                                else -> return null
                            }
                        } catch (_: NumberFormatException) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.intConst(parsed, t, tags).withExtraProvenance(a0.extraKeyTag, a0.extraOwnerClassId))
                    }
                    return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags).withExtraProvenance(a0.extraKeyTag, a0.extraOwnerClassId))
                }
                val hasRadix = params.size >= 2 && params[1] == "I"
                val rad = if (hasRadix) args.getOrNull(1)?.intVal?.toInt() else 10
                if (s != null && rad != null) {
                    val parsed: Long = try {
                        if (isUnsigned) {
                            if (mn == "parseUnsignedInt") Integer.parseUnsignedInt(s, rad).toLong()
                            else java.lang.Long.parseUnsignedLong(s, rad)
                        } else {
                            parseBoxedNumberString(dc, s, rad)
                                ?: return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                    } catch (_: NumberFormatException) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(parsed, t, tags).withExtraProvenance(a0.extraKeyTag, a0.extraOwnerClassId))
                }
                return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags).withExtraProvenance(a0.extraKeyTag, a0.extraOwnerClassId))
            }
            "getInteger", "getLong" -> {
                ctx.mayThrow = false
                val nm = if (a0.isDefNull) null else DomainOps.exactStringOf(a0, ctx.heap)
                val propStr = if (!nm.isNullOrEmpty()) {
                    val pv = lookupSystemProperty(nm, ctx.statics)
                    if (pv != null && !pv.isDefNull) DomainOps.exactStringOf(pv, ctx.heap) else null
                } else null
                val decoded: Long? = if (propStr != null) {
                    try {
                        if (mn == "getLong") java.lang.Long.decode(propStr) else Integer.decode(propStr).toLong()
                    } catch (_: NumberFormatException) {
                        null
                    }
                } else null
                if (decoded != null) {
                    return emitOne(ctx, boxPrimitiveObj(dc, SymVal.intConst(decoded), ctx))
                }
                return when (params.getOrNull(1)) {
                    null -> emitOne(ctx, SymVal.NULL)
                    "I", "J" -> {
                        val defArg = args.getOrNull(1) ?: SymVal.INT_UNKNOWN
                        emitOne(ctx, boxPrimitiveObj(dc, defArg, ctx))
                    }
                    else -> emitOne(ctx, args.getOrNull(1) ?: SymVal.NULL)
                }
            }
        }
        return null
    }

    private fun modelCharacterStatic(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
                val a0 = args[0]
                val cp = a0.intVal?.toInt()
                when (mn) {
                    "isLetter", "isDigit", "isLetterOrDigit", "isAlphabetic",
                    "isWhitespace", "isSpaceChar", "isUpperCase", "isLowerCase", "isTitleCase",
                    "isJavaIdentifierStart", "isJavaIdentifierPart",
                    "isUnicodeIdentifierStart", "isUnicodeIdentifierPart", "isIdentifierIgnorable" -> {
                        ctx.mayThrow = false
                        if (cp != null) {
                            val b = when (mn) {
                                "isLetter" -> Character.isLetter(cp)
                                "isDigit" -> Character.isDigit(cp)
                                "isLetterOrDigit" -> Character.isLetterOrDigit(cp)
                                "isAlphabetic" -> Character.isAlphabetic(cp)
                                "isWhitespace" -> Character.isWhitespace(cp)
                                "isSpaceChar" -> Character.isSpaceChar(cp)
                                "isUpperCase" -> Character.isUpperCase(cp)
                                "isLowerCase" -> Character.isLowerCase(cp)
                                "isTitleCase" -> Character.isTitleCase(cp)
                                "isJavaIdentifierStart" -> Character.isJavaIdentifierStart(cp)
                                "isJavaIdentifierPart" -> Character.isJavaIdentifierPart(cp)
                                "isUnicodeIdentifierStart" -> Character.isUnicodeIdentifierStart(cp)
                                "isUnicodeIdentifierPart" -> Character.isUnicodeIdentifierPart(cp)
                                "isIdentifierIgnorable" -> Character.isIdentifierIgnorable(cp)
                                else -> false
                            }
                            return emitOne(ctx, SymVal.intConst(if (b) 1L else 0L, a0.taint, a0.sourceTags))
                        }
                        return emitOne(ctx, SymVal.BOOL_UNKNOWN.withTaint(a0.taint, a0.sourceTags))
                    }
                    "toLowerCase", "toUpperCase" -> {
                        ctx.mayThrow = false
                        if (cp != null) {
                            val converted = if (mn == "toLowerCase") Character.toLowerCase(cp) else Character.toUpperCase(cp)
                            return emitOne(ctx, SymVal.intConst(converted.toLong(), a0.taint, a0.sourceTags))
                        }
                        return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, intMin = 0L, intMax = 65535L, taint = a0.taint, sourceTags = a0.sourceTags))
                    }
                    "charCount" -> {
                        ctx.mayThrow = false
                        if (cp != null) {
                            return emitOne(ctx, SymVal.intConst(Character.charCount(cp).toLong(), a0.taint, a0.sourceTags))
                        }
                        return emitOne(ctx, SymVal.intRange(1L, 2L, a0.taint, a0.sourceTags))
                    }
                    "digit" -> {
                        ctx.mayThrow = false
                        val radix = args.getOrNull(1)?.intVal?.toInt()
                        if (cp != null && radix != null) {
                            return emitOne(ctx, SymVal.intConst(Character.digit(cp, radix).toLong(), a0.taint, a0.sourceTags))
                        }
                        return emitOne(ctx, SymVal.INT_UNKNOWN)
                    }
                    "forDigit" -> {
                        ctx.mayThrow = false
                        val radix = args.getOrNull(1)?.intVal?.toInt()
                        if (cp != null && radix != null) {
                            return emitOne(ctx, SymVal.intConst(Character.forDigit(cp, radix).code.toLong(), a0.taint, a0.sourceTags))
                        }
                        return emitOne(ctx, SymVal.NON_NEG_INT)
                    }
                    "isISOControl", "isSurrogate", "isHighSurrogate", "isLowSurrogate", "isDefined" -> {
                        ctx.mayThrow = false
                        if (cp != null) {
                            val b = when (mn) {
                                "isISOControl" -> Character.isISOControl(cp)
                                "isSurrogate" -> Character.isSurrogate(cp.toChar())
                                "isHighSurrogate" -> Character.isHighSurrogate(cp.toChar())
                                "isLowSurrogate" -> Character.isLowSurrogate(cp.toChar())
                                else -> Character.isDefined(cp)
                            }
                            return emitOne(ctx, SymVal.intConst(if (b) 1L else 0L, a0.taint, a0.sourceTags))
                        }
                        return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                    }
                    "toCodePoint" -> {
                        ctx.mayThrow = false
                        val low = args.getOrNull(1)?.intVal?.toInt()
                        if (cp != null && low != null) {
                            return emitOne(ctx, SymVal.intConst(Character.toCodePoint(cp.toChar(), low.toChar()).toLong()))
                        }
                        return emitOne(ctx, SymVal.NON_NEG_INT)
                    }
                }
        return null
    }

    private fun modelMathExactAndFloor(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val p0 = params.firstOrNull() ?: return null
        val p1 = params.getOrNull(1)
        val a0 = args.firstOrNull() ?: return null
        val a1 = args.getOrNull(1)
        val v0 = a0.intVal
        val v1 = a1?.intVal
        val t = a0.taint or (a1?.taint ?: 0L)
        val tags = a0.sourceTags + (a1?.sourceTags.orEmpty())
        val isExactOrDiv = mn in setOf(
            "addExact", "subtractExact", "multiplyExact", "incrementExact", "decrementExact",
            "negateExact", "toIntExact", "floorDiv", "floorMod", "multiplyFull", "multiplyHigh"
        )
        if (!isExactOrDiv) return null
        if (v0 == null || (params.size >= 2 && v1 == null)) {
            ctx.mayThrow = mn != "multiplyFull" && mn != "multiplyHigh"
            return emitOne(ctx, SymVal.INT_UNKNOWN.withTaint(t, tags))
        }
        val out: Long = try {
            when (mn) {
                "addExact" -> if (p0 == "J") Math.addExact(v0, v1!!) else Math.addExact(v0.toInt(), v1!!.toInt()).toLong()
                "subtractExact" -> if (p0 == "J") Math.subtractExact(v0, v1!!) else Math.subtractExact(v0.toInt(), v1!!.toInt()).toLong()
                "multiplyExact" -> when {
                    p0 == "J" && p1 == "I" -> Math.multiplyExact(v0, v1!!.toInt())
                    p0 == "J" -> Math.multiplyExact(v0, v1!!)
                    else -> Math.multiplyExact(v0.toInt(), v1!!.toInt()).toLong()
                }
                "incrementExact" -> if (p0 == "J") Math.incrementExact(v0) else Math.incrementExact(v0.toInt()).toLong()
                "decrementExact" -> if (p0 == "J") Math.decrementExact(v0) else Math.decrementExact(v0.toInt()).toLong()
                "negateExact" -> if (p0 == "J") Math.negateExact(v0) else Math.negateExact(v0.toInt()).toLong()
                "toIntExact" -> Math.toIntExact(v0).toLong()
                "floorDiv" -> when {
                    p0 == "J" && p1 == "I" -> Math.floorDiv(v0, v1!!.toInt())
                    p0 == "J" -> Math.floorDiv(v0, v1!!)
                    else -> Math.floorDiv(v0.toInt(), v1!!.toInt()).toLong()
                }
                "floorMod" -> when {
                    p0 == "J" && p1 == "I" -> Math.floorMod(v0, v1!!.toInt()).toLong()
                    p0 == "J" -> Math.floorMod(v0, v1!!)
                    else -> Math.floorMod(v0.toInt(), v1!!.toInt()).toLong()
                }
                "multiplyFull" -> v0.toInt().toLong() * v1!!.toInt().toLong()
                "multiplyHigh" -> Math.multiplyHigh(v0, v1!!)
                else -> return null
            }
        } catch (_: ArithmeticException) {
            return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArithmeticException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        ctx.mayThrow = false
        return emitOne(ctx, SymVal.intConst(out, t, tags))
    }

    private fun modelMathArraySystem(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if ((dc == "Ljava/lang/Math;" || dc == "Ljava/lang/StrictMath;") && args.isNotEmpty()) {
            ctx.mayThrow = false
            val p0 = params.firstOrNull()
            val a0 = args[0]
            val a1 = args.getOrNull(1)
            val v0 = a0.intVal
            val v1 = a1?.intVal
            val res: SymVal? = when (mn) {
                "abs" -> v0?.let {
                    val outBits = when (p0) {
                        "I" -> kotlin.math.abs(it.toInt()).toLong()
                        "J" -> kotlin.math.abs(it)
                        "F" -> java.lang.Float.floatToRawIntBits(kotlin.math.abs(java.lang.Float.intBitsToFloat(it.toInt()))).toLong()
                        "D" -> java.lang.Double.doubleToRawLongBits(kotlin.math.abs(java.lang.Double.longBitsToDouble(it)))
                        else -> null
                    }
                    outBits?.let { b -> SymVal.intConst(b, a0.taint, a0.sourceTags) }
                }
                "min", "max" -> if (v0 != null && v1 != null) {
                    val isMin = mn == "min"
                    val outBits = when (p0) {
                        "I" -> (if (isMin) kotlin.math.min(v0.toInt(), v1.toInt()) else kotlin.math.max(v0.toInt(), v1.toInt())).toLong()
                        "J" -> if (isMin) kotlin.math.min(v0, v1) else kotlin.math.max(v0, v1)
                        "F" -> {
                            val f0 = java.lang.Float.intBitsToFloat(v0.toInt())
                            val f1 = java.lang.Float.intBitsToFloat(v1.toInt())
                            java.lang.Float.floatToRawIntBits(if (isMin) Math.min(f0, f1) else Math.max(f0, f1)).toLong()
                        }
                        "D" -> {
                            val d0 = java.lang.Double.longBitsToDouble(v0)
                            val d1 = java.lang.Double.longBitsToDouble(v1)
                            java.lang.Double.doubleToRawLongBits(if (isMin) Math.min(d0, d1) else Math.max(d0, d1))
                        }
                        else -> null
                    }
                    outBits?.let { b -> SymVal.intConst(b, a0.taint or (a1?.taint ?: 0L)) }
                } else null
                "round" -> v0?.let {
                    when (p0) {
                        "F" -> SymVal.intConst(Math.round(java.lang.Float.intBitsToFloat(it.toInt())).toLong(), a0.taint, a0.sourceTags)
                        "D" -> SymVal.intConst(Math.round(java.lang.Double.longBitsToDouble(it)), a0.taint, a0.sourceTags)
                        else -> null
                    }
                }
                "signum" -> v0?.let {
                    when (p0) {
                        "F" -> SymVal.intConst(java.lang.Float.floatToRawIntBits(Math.signum(java.lang.Float.intBitsToFloat(it.toInt()))).toLong(), a0.taint, a0.sourceTags)
                        "D" -> SymVal.intConst(java.lang.Double.doubleToRawLongBits(Math.signum(java.lang.Double.longBitsToDouble(it))), a0.taint, a0.sourceTags)
                        else -> null
                    }
                }
                "sqrt", "floor", "ceil", "rint", "cbrt", "exp", "log", "log10", "sin", "cos", "tan" -> v0?.takeIf { p0 == "D" }?.let {
                    val d = java.lang.Double.longBitsToDouble(it)
                    val out = when (mn) {
                        "sqrt" -> kotlin.math.sqrt(d)
                        "floor" -> kotlin.math.floor(d)
                        "ceil" -> kotlin.math.ceil(d)
                        "rint" -> Math.rint(d)
                        "cbrt" -> Math.cbrt(d)
                        "exp" -> Math.exp(d)
                        "log" -> Math.log(d)
                        "log10" -> Math.log10(d)
                        "sin" -> kotlin.math.sin(d)
                        "cos" -> kotlin.math.cos(d)
                        else -> kotlin.math.tan(d)
                    }
                    SymVal.intConst(java.lang.Double.doubleToRawLongBits(out), a0.taint, a0.sourceTags)
                }
                "pow", "atan2", "hypot", "copySign" -> if (v0 != null && v1 != null) {
                    when (p0) {
                        "D" -> {
                            val d0 = java.lang.Double.longBitsToDouble(v0)
                            val d1 = java.lang.Double.longBitsToDouble(v1)
                            val out = when (mn) {
                                "pow" -> Math.pow(d0, d1)
                                "atan2" -> Math.atan2(d0, d1)
                                "hypot" -> Math.hypot(d0, d1)
                                else -> Math.copySign(d0, d1)
                            }
                            SymVal.intConst(java.lang.Double.doubleToRawLongBits(out), a0.taint or (a1?.taint ?: 0L))
                        }
                        "F" -> if (mn == "copySign") {
                            val f0 = java.lang.Float.intBitsToFloat(v0.toInt())
                            val f1 = java.lang.Float.intBitsToFloat(v1.toInt())
                            SymVal.intConst(java.lang.Float.floatToRawIntBits(Math.copySign(f0, f1)).toLong(), a0.taint or (a1?.taint ?: 0L))
                        } else null
                        else -> null
                    }
                } else null
                else -> null
            }
            if (res != null) return emitOne(ctx, res)
            modelMathExactAndFloor(ctx)?.let { return it }
        }

        // ==================== 4. Arrays / reflect.Array / System.arraycopy / ByteBuffer / Base64 ====================
        if (dc == "Ljava/lang/reflect/Array;") {
            return modelReflectArray(ctx)
        }
        if (dc == "Ljava/lang/System;") {
            if (mn == "currentTimeMillis" || mn == "nanoTime") {
                ctx.mayThrow = false
                val concreteNow = if (mn == "currentTimeMillis") 1_700_000_000_000L else 1_000_000_000L
                return emitMany(
                    ctx,
                    listOf(
                        SymVal.intConst(concreteNow, TaintBits.BYTE_PREDICTABLE_SEED),
                        SymVal(nullness = Nullness.NON_NULL, taint = TaintBits.BYTE_PREDICTABLE_SEED)
                    )
                )
            }
            if ((mn == "getProperty" || mn == "setProperty" || mn == "clearProperty") && args.isNotEmpty()) {
                val kArg = args[0]
                if (kArg.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val key = DomainOps.exactStringOf(kArg, ctx.heap)
                if (key != null && key.isEmpty()) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (mn == "setProperty" && args.size >= 2) {
                    val vArg = args[1]
                    if (vArg.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    if (key != null) {
                        ctx.mayThrow = false
                        val prev = lookupSystemProperty(key, ctx.statics) ?: SymVal.NULL
                        val fid = sysPropStaticId(key)
                        ctx.statics = ctx.statics.put(fid, vArg)
                        return emitOne(ctx, prev)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                if (mn == "clearProperty") {
                    if (key != null) {
                        ctx.mayThrow = false
                        val prev = lookupSystemProperty(key, ctx.statics) ?: SymVal.NULL
                        val fid = sysPropStaticId(key)
                        ctx.statics = ctx.statics.put(fid, SymVal.NULL)
                        return emitOne(ctx, prev)
                    }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                ctx.mayThrow = false
                val defVal = args.getOrNull(1) ?: SymVal.NULL
                val found = key?.let { lookupSystemProperty(it, ctx.statics) }
                return emitOne(ctx, if (found != null && !found.isDefNull) found else defVal)
            }
            if (mn == "arraycopy" && args.size >= 5) {
                val src = args[0]
                val srcPos = args[1].intVal?.toInt()
                val dst = args[2]
                val dstPos = args[3].intVal?.toInt()
                val len = args[4].intVal?.toInt()
                if (src.isDefNull || dst.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val srcObj = if (src.objId >= 0) ctx.heap[src.objId] else null
                val dstObj = if (dst.objId >= 0) ctx.heap[dst.objId] else null
                val srcDesc = srcObj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
                val dstDesc = dstObj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
                if (srcDesc != null && dstDesc != null) {
                    if (!srcDesc.startsWith("[") || !dstDesc.startsWith("[")) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayStoreException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val sc = srcDesc.substring(1)
                    val dcElem = dstDesc.substring(1)
                    if ((sc.length == 1 || dcElem.length == 1) && sc != dcElem) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayStoreException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                }
                if (srcPos != null && dstPos != null && len != null) {
                    val srcLen = srcObj?.arrayLength
                    val dstLen = dstObj?.arrayLength
                    if (srcPos < 0 || dstPos < 0 || len < 0 ||
                        (srcLen != null && srcPos.toLong() + len.toLong() > srcLen.toLong()) ||
                        (dstLen != null && dstPos.toLong() + len.toLong() > dstLen.toLong())
                    ) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                }
                var copyProvenSafe = src.isDefNonNull && dst.isDefNonNull &&
                    srcPos != null && dstPos != null && len != null &&
                    srcObj?.arrayLength != null && dstObj?.arrayLength != null &&
                    srcDesc != null && dstDesc != null
                val srcTaint = DomainOps.combinedTaint(src, ctx.heap)
                val srcTags = DomainOps.combinedSourceTags(src, ctx.heap)
                if (dst.objId >= 0 && dstObj != null) {
                    val srcFresh = srcObj != null && (srcObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0
                    val isDstObjArr = dstDesc != null && (dstDesc.startsWith("[L") || dstDesc.startsWith("[["))
                    val dstElemCid = if (isDstObjArr) source.internClassId(dstDesc!!.substring(1)) else -1
                    var nextElems = dstObj.arrayElems
                    var nextUnknown = dstObj.arrayUnknown
                    if (srcObj != null && srcPos != null && dstPos != null && len != null && srcPos >= 0 && dstPos >= 0 && len >= 0) {
                        for (k in 0 until len) {
                            val ev = srcObj.arrayElems[srcPos + k] ?: srcObj.arrayUnknown ?: run {
                                if (srcFresh && srcDesc != null) {
                                    when (srcDesc.substring(1)) {
                                        "Z", "B", "S", "C", "I", "J", "F", "D" -> SymVal.intConst(0L)
                                        else -> SymVal.NULL
                                    }
                                } else null
                            } ?: continue
                            if (isDstObjArr && !ev.isDefNull) {
                                val evCid = when {
                                    ev.objId >= 0 -> ctx.heap[ev.objId]?.concreteClassId ?: -1
                                    ev.strVal != null -> source.classIdOf("Ljava/lang/String;")
                                    ev.classId >= 0 -> source.classIdOf("Ljava/lang/Class;")
                                    ev.exactClassId >= 0 -> ev.exactClassId
                                    else -> -1
                                }
                                if (evCid >= 0 && !source.isSubclassOfId(evCid, dstElemCid)) {
                                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayStoreException;"), ctx.heap, ctx.statics, ctx.crypto)
                                }
                                if (evCid < 0) copyProvenSafe = false
                            }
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
                    ctx.heap = ctx.heap.put(
                        dst.objId,
                        dstObj.copy(
                            arrayElems = nextElems,
                            arrayUnknown = nextUnknown,
                            taint = (dstObj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or srcTaint,
                            sourceTags = dstObj.sourceTags + srcTags,
                            stringContent = srcObj?.stringContent ?: dstObj.stringContent,
                            flags = nextFlags
                        )
                    )
                }
                if (copyProvenSafe) ctx.mayThrow = false
                ctx.mayThrowArrayOob = !copyProvenSafe && (srcPos == null || dstPos == null || len == null)
                return emitOne(ctx, SymVal.UNKNOWN)
            }
        }
        if (dc == "Ljava/lang/Runtime;") {
            when (mn) {
                "getRuntime" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf(dc)))
                    return emitOne(ctx, SymVal.obj(id))
                }
                "availableProcessors" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(2L))
                }
                "gc", "runFinalization" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                "freeMemory", "totalMemory", "maxMemory" -> {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal(nullness = Nullness.NON_NULL, intMin = 0L, intMax = Long.MAX_VALUE))
                }
            }
        }
        return null
    }

    private fun modelReflectArray(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val params = ctx.params
        val allocSiteId = ctx.allocSiteId
        if (mn == "newInstance") {
            val compArg = args.getOrNull(0)
            if (compArg != null && compArg.isDefNull) {
                return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
            }
            val compDesc = compArg?.classId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) } ?: "Ljava/lang/Object;"
            if (compDesc == "V") {
                return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
            }
            val dimsArg = args.getOrNull(1)
            if (params.getOrNull(1) == "I") {
                val singleLen = dimsArg?.intVal?.toInt()
                if (singleLen != null) {
                    if (singleLen < 0) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NegativeArraySizeException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    if (singleLen > 0x1FFFFFFF) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/OutOfMemoryError;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    val outerId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        outerId,
                        HeapObj(
                            concreteClassId = source.internClassId("[$compDesc"),
                            arrayLength = singleLen,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(outerId))
                }
                val outerId = allocSiteId()
                ctx.heap = ctx.heap.put(
                    outerId,
                    HeapObj(concreteClassId = source.internClassId("[$compDesc"), flags = ObjFlags.FRESH_LOCAL_NEW)
                )
                return emitOne(ctx, SymVal.obj(outerId))
            }
            if (dimsArg != null && dimsArg.isDefNull) {
                return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
            }
            val dimsObj = if (dimsArg != null && dimsArg.objId >= 0) ctx.heap[dimsArg.objId] else null
            if (dimsObj?.arrayLength == 0) {
                return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
            }
            val numDims = (dimsObj?.arrayLength ?: dimsObj?.arrayElems?.size ?: 2).coerceIn(1, 8)
            var totalProd = 1L
            for (k in 0 until numDims) {
                val dv = dimsObj?.arrayElems?.get(k)?.intVal?.toInt()
                if (dv != null && dv < 0) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NegativeArraySizeException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (dv != null) {
                    if (dv > 0x1FFFFFFF) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/OutOfMemoryError;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    totalProd = if (dv == 0) 0L else totalProd * dv.toLong()
                    if (totalProd > 0x1FFFFFFFL) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/OutOfMemoryError;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                }
            }
            fun buildMultiDim(level: Int): Int {
                val id = allocSiteId()
                val remDims = numDims - level
                val arrCid = source.internClassId("[".repeat(remDims) + compDesc)
                val len = dimsObj?.arrayElems?.get(level)?.intVal?.toInt()
                if (remDims == 1 || len == null || len <= 0 || len > 32) {
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(concreteClassId = arrCid, arrayLength = len?.takeIf { it >= 0 }, flags = ObjFlags.FRESH_LOCAL_NEW)
                    )
                } else {
                    var elems = PersistentIntMap.empty<SymVal>()
                    for (i in 0 until len) {
                        elems = elems.put(i, SymVal.obj(buildMultiDim(level + 1)))
                    }
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(concreteClassId = arrCid, arrayLength = len, arrayElems = elems, flags = ObjFlags.FRESH_LOCAL_NEW)
                    )
                }
                return id
            }
            ctx.mayThrow = false
            val outerId = buildMultiDim(0)
            return emitOne(ctx, SymVal.obj(outerId))
        }

        val arrArg = args.getOrNull(0) ?: return null
        if (arrArg.isDefNull) {
            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        val arrObj = if (arrArg.objId >= 0) ctx.heap[arrArg.objId] else null
        val arrDesc = arrObj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
            ?: if (arrArg.strVal != null) "Ljava/lang/String;"
            else if (arrArg.classId >= 0) "Ljava/lang/Class;"
            else if (arrArg.exactClassId >= 0) source.classDescriptor(arrArg.exactClassId)
            else null
        if (arrDesc != null && !arrDesc.startsWith("[")) {
            return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        if (mn == "getLength") {
            val len = arrObj?.arrayLength
            if (len != null) {
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.intConst(len.toLong()))
            }
            return emitOne(ctx, SymVal.NON_NEG_INT)
        }

        val idx = args.getOrNull(1)?.intVal?.toInt()
        val elemDesc = arrDesc?.substring(1)
        if (mn == "get" || mn == "getBoolean" || mn == "getByte" || mn == "getChar" ||
            mn == "getShort" || mn == "getInt" || mn == "getLong" || mn == "getFloat" || mn == "getDouble"
        ) {
            val getterPrim = when (mn) {
                "getBoolean" -> "Z"; "getByte" -> "B"; "getChar" -> "C"; "getShort" -> "S"
                "getInt" -> "I"; "getLong" -> "J"; "getFloat" -> "F"; "getDouble" -> "D"
                else -> null
            }
            if (getterPrim != null && elemDesc != null && (elemDesc.length != 1 || !canWidenPrimitive(elemDesc, getterPrim))) {
                return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
            }
            if (idx != null) {
                if (idx < 0 || (arrObj?.arrayLength != null && idx >= arrObj.arrayLength)) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (arrObj != null && elemDesc != null) {
                    val raw = arrObj.arrayElems[idx] ?: arrObj.arrayUnknown ?: if (elemDesc.length == 1) SymVal.intConst(0L) else SymVal.NULL
                    ctx.mayThrow = false
                    if (getterPrim != null) {
                        val out = if (elemDesc != getterPrim) widenPrimitiveVal(raw, elemDesc, getterPrim) else raw
                        return emitOne(ctx, out)
                    }
                    if (elemDesc.length == 1) {
                        val boxDesc = when (elemDesc) {
                            "Z" -> "Ljava/lang/Boolean;"; "B" -> "Ljava/lang/Byte;"; "C" -> "Ljava/lang/Character;"
                            "S" -> "Ljava/lang/Short;"; "I" -> "Ljava/lang/Integer;"; "J" -> "Ljava/lang/Long;"
                            "F" -> "Ljava/lang/Float;"; "D" -> "Ljava/lang/Double;"
                            else -> null
                        }
                        if (boxDesc != null) {
                            val boxId = allocSiteId()
                            ctx.heap = ctx.heap.put(boxId, HeapObj(concreteClassId = source.internClassId(boxDesc), fields = mapOf("\$val" to raw)))
                            return emitOne(ctx, SymVal.obj(boxId, raw.taint))
                        }
                    }
                    return emitOne(ctx, raw)
                }
            }
            return emitOne(ctx, SymVal.UNKNOWN)
        }

        if (mn == "set" || mn == "setBoolean" || mn == "setByte" || mn == "setChar" ||
            mn == "setShort" || mn == "setInt" || mn == "setLong" || mn == "setFloat" || mn == "setDouble"
        ) {
            val setterPrim = when (mn) {
                "setBoolean" -> "Z"; "setByte" -> "B"; "setChar" -> "C"; "setShort" -> "S"
                "setInt" -> "I"; "setLong" -> "J"; "setFloat" -> "F"; "setDouble" -> "D"
                else -> null
            }
            val rawNew = args.getOrNull(2) ?: SymVal.UNKNOWN
            val storeVal: SymVal = if (setterPrim != null) {
                if (elemDesc != null && (elemDesc.length != 1 || !canWidenPrimitive(setterPrim, elemDesc))) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (elemDesc != null && elemDesc != setterPrim) widenPrimitiveVal(rawNew, setterPrim, elemDesc) else rawNew
            } else if (elemDesc != null && elemDesc.length == 1) {
                if (rawNew.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val boxedDesc = when {
                    rawNew.objId >= 0 -> ctx.heap[rawNew.objId]?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
                    rawNew.strVal != null -> "Ljava/lang/String;"
                    rawNew.exactClassId >= 0 -> source.classDescriptor(rawNew.exactClassId)
                    else -> null
                }
                if (boxedDesc != null) {
                    val srcPrim = boxedDescriptorToPrim(boxedDesc)
                    if (srcPrim == null || !canWidenPrimitive(srcPrim, elemDesc)) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val unboxed = if (rawNew.objId >= 0) ctx.heap[rawNew.objId]?.fields?.get("\$val") ?: rawNew else rawNew
                    if (srcPrim != elemDesc) widenPrimitiveVal(unboxed, srcPrim, elemDesc) else unboxed
                } else if (rawNew.objId >= 0) {
                    ctx.heap[rawNew.objId]?.fields?.get("\$val") ?: rawNew
                } else rawNew
            } else {
                if (elemDesc != null && !rawNew.isDefNull) {
                    val valCid = when {
                        rawNew.objId >= 0 -> ctx.heap[rawNew.objId]?.concreteClassId ?: -1
                        rawNew.strVal != null -> source.classIdOf("Ljava/lang/String;")
                        rawNew.classId >= 0 -> source.classIdOf("Ljava/lang/Class;")
                        rawNew.exactClassId >= 0 -> rawNew.exactClassId
                        else -> -1
                    }
                    val elemCid = source.internClassId(elemDesc)
                    if (valCid >= 0 && !source.isSubclassOfId(valCid, elemCid)) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                }
                rawNew
            }
            if (idx != null) {
                if (idx < 0 || (arrObj?.arrayLength != null && idx >= arrObj.arrayLength)) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (arrObj != null) {
                    ctx.mayThrow = false
                    ctx.heap = ctx.heap.put(
                        arrArg.objId,
                        arrObj.copy(
                            arrayElems = arrObj.arrayElems.put(idx, storeVal),
                            taint = arrObj.taint or DomainOps.combinedTaint(storeVal, ctx.heap),
                            sourceTags = arrObj.sourceTags + DomainOps.combinedSourceTags(storeVal, ctx.heap)
                        )
                    )
                }
            }
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        return null
    }

    private fun formatClassToString(cid: Int): String {
        val desc = source.classDescriptor(cid)
        val prim = when (desc) {
            "Z" -> "boolean"; "B" -> "byte"; "C" -> "char"; "S" -> "short"
            "I" -> "int"; "J" -> "long"; "F" -> "float"; "D" -> "double"; "V" -> "void"
            else -> null
        }
        return when {
            prim != null -> prim
            desc.startsWith("[") -> "class ${desc.replace('/', '.')}"
            else -> {
                val jn = DexBytecodeSource.smaliToJava(desc)
                val isIface = source.isDefinedInDex(cid) && (source.classMeta(cid).accessFlags and 0x0200) != 0
                if (isIface) "interface $jn" else "class $jn"
            }
        }
    }

    private fun formatObjectToString(v: SymVal, heap: PersistentIntMap<HeapObj>): String? {
        if (v.isDefNull) return "null"
        if (v.strVal != null) return v.strVal
        if (v.classId >= 0) return formatClassToString(v.classId)
        if (v.objId >= 0) {
            val o = heap[v.objId]
            if (o != null) {
                val od = if (o.concreteClassId >= 0) source.classDescriptor(o.concreteClassId) else null
                if (od != null && (od == "Ljava/lang/Throwable;" || od.endsWith("Exception;") || od.endsWith("Error;"))) {
                    val clsName = DexBytecodeSource.smaliToJava(od)
                    val msgVal = o.fields["\$msg"]
                    val msgStr = if (msgVal != null && !msgVal.isDefNull) {
                        DomainOps.stringOf(msgVal, heap)
                    } else if (msgVal == null) {
                        o.stringContent
                    } else null
                    return if (msgStr != null) "$clsName: $msgStr" else clsName
                }
                if (od == "Ljava/lang/reflect/Field;" || od == "Ljava/lang/reflect/Method;" || od == "Ljava/lang/reflect/Constructor;") {
                    formatReflectMemberToString(od, o)?.let { return it }
                }
                if (od == "Lorg/json/JSONObject;") {
                    jsonModels.serializeJsonObject(o, heap, 0)?.let { return it }
                }
                if (od == "Lorg/json/JSONArray;") {
                    jsonModels.serializeJsonArray(o, heap, 0)?.let { return it }
                }
                o.fields["\$typeToString"]?.strVal?.let { return it }
                o.fields["\$enumName"]?.strVal?.let { return it }
                if (od == "Ljava/util/Map\$Entry;" || od == "Ljava/util/AbstractMap\$SimpleEntry;" ||
                    od == "Ljava/util/AbstractMap\$SimpleImmutableEntry;"
                ) {
                    val ek = o.fields["\$key"]?.let { formatObjectToString(it, heap) }
                    val ev = o.fields["\$val"]?.let { formatObjectToString(it, heap) }
                    if (ek != null && ev != null) return "$ek=$ev"
                }
                if (o.stringContent != null) return o.stringContent
                val bv = o.fields["\$val"]
                if (bv?.intVal != null) {
                    val iv = bv.intVal
                    return when (od) {
                        "Ljava/lang/Float;" -> java.lang.Float.intBitsToFloat(iv.toInt()).toString()
                        "Ljava/lang/Double;" -> java.lang.Double.longBitsToDouble(iv).toString()
                        "Ljava/lang/Boolean;" -> if (iv != 0L) "true" else "false"
                        "Ljava/lang/Character;" -> iv.toInt().toChar().toString()
                        "Ljava/lang/Integer;", "Ljava/lang/Short;", "Ljava/lang/Byte;" -> iv.toInt().toString()
                        else -> iv.toString()
                    }
                }
            }
        }
        return v.intVal?.toString()
    }

    private fun modelStringBuilder(
        dc: String,
        mn: String,
        params: Array<String>,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? {
        val recv = args.firstOrNull() ?: return null
        return when (mn) {
            "<init>" -> {
                val initArg = args.getOrNull(1)
                if (params.firstOrNull() == "I") {
                    val cap = initArg?.intVal?.toInt()
                    if (cap != null && cap < 0) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/NegativeArraySizeException;")
                        return SymVal.UNKNOWN
                    }
                    if (recv.isDefNonNull && cap != null) ctx.mayThrow = false
                } else if (recv.isDefNonNull) {
                    if (initArg?.isDefNull == true) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                        return SymVal.UNKNOWN
                    }
                    ctx.mayThrow = false
                }
                val initStr = if (initArg != null && params.firstOrNull() != "I") DomainOps.stringOf(initArg, ctx.heap) else ""
                val initTmpl = if (initStr == null && initArg != null && params.firstOrNull() != "I") {
                    DomainOps.stringOrTemplateOf(initArg, ctx.heap) ?: "{*}"
                } else null
                val extBit = if (initStr != null && isExternalStoragePath(initStr)) TaintBits.EXTERNAL_STORAGE_PATH else 0L
                val t = DomainOps.combinedTaint(initArg, ctx.heap) or extBit
                val tags = DomainOps.combinedSourceTags(initArg, ctx.heap)
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) {
                    val nextFields = if (initTmpl != null) it.fields + ("\$template" to SymVal.strConst(initTmpl)) else it.fields - "\$template"
                    it.copy(fields = nextFields, stringContent = initStr, taint = it.taint or t, sourceTags = it.sourceTags + tags)
                }
                SymVal.UNKNOWN
            }
            "append" -> {
                if (recv.isDefNonNull && params.size == 1) ctx.mayThrow = false
                val a1 = args.getOrNull(1)
                val p0 = params.firstOrNull()
                val appStr = formatStringBuilderArg(p0, params, args, 1, ctx)
                if (ctx.throwsClassId >= 0) return SymVal.UNKNOWN
                val appTmpl = appStr ?: DomainOps.stringOrTemplateOf(a1, ctx.heap) ?: "{*}"
                var t = DomainOps.combinedTaint(a1, ctx.heap)
                var tags = DomainOps.combinedSourceTags(a1, ctx.heap)
                if (isLocationObject(a1, ctx.heap)) {
                    t = t or TaintBits.SENSITIVE_LOCATION
                    tags = tags + "Location.toString()"
                }
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                    val nextStr = if (obj.stringContent != null && appStr != null) obj.stringContent + appStr else null
                    val nextFields = if (nextStr != null) {
                        obj.fields - "\$template"
                    } else {
                        val prevTmpl = obj.stringContent ?: obj.fields["\$template"]?.strVal ?: ""
                        val combined = (prevTmpl + appTmpl).replace("{*}{*}", "{*}").take(1024)
                        obj.fields + ("\$template" to SymVal.strConst(combined))
                    }
                    val extBit = if (
                        (obj.stringContent != null && isExternalStoragePath(obj.stringContent)) ||
                        (nextStr != null && isExternalStoragePath(nextStr))
                    ) TaintBits.EXTERNAL_STORAGE_PATH else 0L
                    obj.copy(fields = nextFields, stringContent = nextStr, taint = obj.taint or t or extBit, sourceTags = obj.sourceTags + tags)
                }
                recv
            }
            "reverse" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                    obj.copy(fields = obj.fields - "\$template", stringContent = obj.stringContent?.reversed())
                }
                recv
            }
            "length" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val s = if (recv.objId >= 0) ctx.heap[recv.objId]?.stringContent else null
                if (s != null) SymVal.intConst(s.length.toLong()) else SymVal.NON_NEG_INT
            }
            "toString" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val t = DomainOps.combinedTaint(recv, ctx.heap)
                val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                val s = obj?.stringContent
                if (s != null) {
                    SymVal.strConst(s, t).copy(sourceTags = tags)
                } else {
                    val tmpl = obj?.fields?.get("\$template")?.strVal
                    if (tmpl != null && tmpl.replace("{*}", "").isNotEmpty()) {
                        val sid = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            sid,
                            HeapObj(
                                concreteClassId = source.classIdOf("Ljava/lang/String;"),
                                fields = mapOf("\$template" to SymVal.strConst(tmpl)),
                                stringContent = null,
                                taint = t,
                                sourceTags = tags
                            )
                        )
                        SymVal.obj(sid, t).copy(sourceTags = tags)
                    } else {
                        SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags)
                    }
                }
            }
            else -> modelStringBuilderExtra(dc, mn, params, args, recv, ctx)
        }
    }

    private fun formatStringBuilderArg(
        p0: String?,
        params: Array<String>,
        args: List<SymVal>,
        valArgIdx: Int,
        ctx: CallCtx
    ): String? {
        val a1 = args.getOrNull(valArgIdx) ?: return null
        if (p0 == "[C") {
            if (a1.isDefNull) {
                ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                return null
            }
            val arrObj = if (a1.objId >= 0) ctx.heap[a1.objId] else null
            val aLen = arrObj?.arrayLength ?: return null
            val hasRange = args.size >= valArgIdx + 3
            val off = if (hasRange) args[valArgIdx + 1].intVal?.toInt() else 0
            val cnt = if (hasRange) args[valArgIdx + 2].intVal?.toInt() else aLen
            if (off == null || cnt == null) return null
            if (off < 0 || cnt < 0 || off.toLong() + cnt.toLong() > aLen.toLong()) {
                ctx.throwsClassId = source.internClassId("Ljava/lang/IndexOutOfBoundsException;")
                return null
            }
            if (cnt > 4096) return null
            val chars = CharArray(cnt)
            for (k in 0 until cnt) {
                val c = arrObj.arrayElems[off + k]?.intVal?.toInt()
                    ?: if ((arrObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) 0 else return null
                chars[k] = c.toChar()
            }
            ctx.mayThrow = false
            return String(chars)
        }
        if (p0 == "Ljava/lang/CharSequence;" && args.size >= valArgIdx + 3) {
            val base = if (a1.isDefNull) "null" else DomainOps.exactStringOf(a1, ctx.heap) ?: return null
            val start = args[valArgIdx + 1].intVal?.toInt() ?: return null
            val end = args[valArgIdx + 2].intVal?.toInt() ?: return null
            if (start < 0 || start > end || end > base.length) {
                ctx.throwsClassId = source.internClassId("Ljava/lang/IndexOutOfBoundsException;")
                return null
            }
            ctx.mayThrow = false
            return base.substring(start, end)
        }
        return when (p0) {
            "C" -> a1.intVal?.toInt()?.toChar()?.toString()
            "Z" -> a1.intVal?.let { if (it != 0L) "true" else "false" }
            "I", "B", "S" -> a1.intVal?.toInt()?.toString()
            "J" -> a1.intVal?.toString()
            "F" -> a1.intVal?.let { java.lang.Float.intBitsToFloat(it.toInt()).toString() }
            "D" -> a1.intVal?.let { java.lang.Double.longBitsToDouble(it).toString() }
            else -> formatObjectToString(a1, ctx.heap)
        }
    }

    private fun modelStringBuilderExtra(
        dc: String,
        mn: String,
        params: Array<String>,
        args: List<SymVal>,
        recv: SymVal,
        ctx: CallCtx
    ): SymVal? {
        val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
        val cur = obj?.stringContent
        return when (mn) {
            "isEmpty" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                if (cur != null) SymVal.intConst(if (cur.isEmpty()) 1L else 0L) else SymVal.BOOL_UNKNOWN
            }
            "compareTo" -> {
                val other = args.getOrNull(1)
                if (other?.isDefNull == true) {
                    ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                    return SymVal.UNKNOWN
                }
                val otherStr = other?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                if (cur != null && otherStr != null) {
                    ctx.mayThrow = false
                    SymVal.intConst(cur.compareTo(otherStr).toLong())
                } else SymVal.INT_UNKNOWN
            }
            "delete" -> {
                val start = args.getOrNull(1)?.intVal?.toInt()
                val end = args.getOrNull(2)?.intVal?.toInt()
                if (cur != null && start != null && end != null) {
                    if (start < 0 || start > cur.length || start > end) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                        return SymVal.UNKNOWN
                    }
                    val clampedEnd = minOf(end, cur.length)
                    val nextStr = cur.removeRange(start, clampedEnd)
                    ctx.mayThrow = false
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = nextStr) }
                    return recv
                }
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = null) }
                recv
            }
            "deleteCharAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                if (cur != null && idx != null) {
                    if (idx < 0 || idx >= cur.length) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                        return SymVal.UNKNOWN
                    }
                    val nextStr = cur.removeRange(idx, idx + 1)
                    ctx.mayThrow = false
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = nextStr) }
                    return recv
                }
                ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = null) }
                recv
            }
            "setLength" -> {
                val newLen = args.getOrNull(1)?.intVal?.toInt()
                if (newLen != null && newLen < 0) {
                    ctx.throwsClassId = source.internClassId("Ljava/lang/IndexOutOfBoundsException;")
                    return SymVal.UNKNOWN
                }
                if (cur != null && newLen != null && newLen <= 8192) {
                    ctx.mayThrow = false
                    val nextStr = if (newLen <= cur.length) cur.substring(0, newLen) else cur + "\u0000".repeat(newLen - cur.length)
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = nextStr) }
                } else {
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = null) }
                }
                SymVal.UNKNOWN
            }
            "charAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                if (cur != null && idx != null) {
                    if (idx < 0 || idx >= cur.length) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/IndexOutOfBoundsException;")
                        return SymVal.UNKNOWN
                    }
                    ctx.mayThrow = false
                    SymVal.intConst(cur[idx].code.toLong(), obj.taint, obj.sourceTags)
                } else SymVal.INT_UNKNOWN
            }
            "setCharAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val ch = args.getOrNull(2)?.intVal?.toInt()
                if (cur != null && idx != null) {
                    if (idx < 0 || idx >= cur.length) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/IndexOutOfBoundsException;")
                        return SymVal.UNKNOWN
                    }
                    ctx.mayThrow = false
                    val nextStr = if (ch != null) cur.substring(0, idx) + ch.toChar() + cur.substring(idx + 1) else null
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = nextStr) }
                } else {
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = null) }
                }
                SymVal.UNKNOWN
            }
            "substring", "subSequence" -> {
                val start = args.getOrNull(1)?.intVal?.toInt()
                val hasEnd = params.size >= 2
                val end = if (hasEnd) args.getOrNull(2)?.intVal?.toInt() else cur?.length
                if (cur != null && start != null && end != null) {
                    if (start < 0 || end > cur.length || start > end) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                        return SymVal.UNKNOWN
                    }
                    ctx.mayThrow = false
                    SymVal.strConst(cur.substring(start, end), obj.taint).copy(sourceTags = obj.sourceTags)
                } else SymVal(nullness = Nullness.NON_NULL, taint = obj?.taint ?: 0L, sourceTags = obj?.sourceTags ?: emptySet())
            }
            "indexOf", "lastIndexOf" -> {
                val needleArg = args.getOrNull(1)
                if (needleArg?.isDefNull == true) {
                    ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                    return SymVal.UNKNOWN
                }
                val needle = DomainOps.exactStringOf(needleArg, ctx.heap)
                val hasFrom = params.size >= 2
                val fromIdx = if (hasFrom) args.getOrNull(2)?.intVal?.toInt() else null
                if (cur != null && needle != null && (!hasFrom || fromIdx != null)) {
                    ctx.mayThrow = false
                    val idx = when {
                        mn == "indexOf" && hasFrom -> cur.indexOf(needle, fromIdx!!)
                        mn == "indexOf" -> cur.indexOf(needle)
                        hasFrom -> cur.lastIndexOf(needle, fromIdx!!)
                        else -> cur.lastIndexOf(needle)
                    }
                    SymVal.intConst(idx.toLong())
                } else SymVal.INT_UNKNOWN
            }
            "insert" -> {
                val off = args.getOrNull(1)?.intVal?.toInt()
                val insStr = formatStringBuilderArg(params.getOrNull(1), params, args, 2, ctx)
                if (ctx.throwsClassId >= 0) return SymVal.UNKNOWN
                val t = DomainOps.combinedTaint(args.getOrNull(2), ctx.heap)
                val tags = DomainOps.combinedSourceTags(args.getOrNull(2), ctx.heap)
                if (cur != null && off != null) {
                    if (off < 0 || off > cur.length) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                        return SymVal.UNKNOWN
                    }
                    ctx.mayThrow = false
                    val nextStr = if (insStr != null) cur.substring(0, off) + insStr + cur.substring(off) else null
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = nextStr, taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                } else {
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = null, taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                }
                recv
            }
            "replace" -> {
                val start = args.getOrNull(1)?.intVal?.toInt()
                val end = args.getOrNull(2)?.intVal?.toInt()
                val repArg = args.getOrNull(3)
                if (repArg?.isDefNull == true) {
                    ctx.throwsClassId = source.internClassId("Ljava/lang/NullPointerException;")
                    return SymVal.UNKNOWN
                }
                val rep = DomainOps.exactStringOf(repArg, ctx.heap)
                val t = DomainOps.combinedTaint(repArg, ctx.heap)
                val tags = DomainOps.combinedSourceTags(repArg, ctx.heap)
                if (cur != null && start != null && end != null) {
                    if (start < 0 || start > cur.length || start > end) {
                        ctx.throwsClassId = source.internClassId("Ljava/lang/StringIndexOutOfBoundsException;")
                        return SymVal.UNKNOWN
                    }
                    ctx.mayThrow = false
                    val clampedEnd = minOf(end, cur.length)
                    val nextStr = if (rep != null) cur.substring(0, start) + rep + cur.substring(clampedEnd) else null
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = nextStr, taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                } else {
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { it.copy(fields = it.fields - "\$template", stringContent = null, taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                }
                recv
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
        val obj0 = if (a0.objId >= 0) heap[a0.objId] else null
        val obj1 = if (a1.objId >= 0) heap[a1.objId] else null
        // JSONObject.NULL.equals(null) returns true even when called via Object.equals
        if (obj0?.fields?.get("\$jsonNull") != null) {
            return when {
                a1.isDefNull || obj1?.fields?.get("\$jsonNull") != null -> true
                a1.isDefNonNull -> false
                else -> null
            }
        }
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
        if (obj0 != null && obj1 != null) {
            val d0 = if (obj0.concreteClassId >= 0) source.classDescriptor(obj0.concreteClassId) else ""
            val d1 = if (obj1.concreteClassId >= 0) source.classDescriptor(obj1.concreteClassId) else ""
            if (d0 == "Lorg/json/JSONArray;") {
                if (d1 != "Lorg/json/JSONArray;") return false
                if (obj0.listEntries.size != obj1.listEntries.size) return false
                for (i in obj0.listEntries.indices) {
                    val eq = evalExactEquals(obj0.listEntries[i], obj1.listEntries[i], heap, nullSafe = true) ?: return null
                    if (!eq) return false
                }
                return true
            }
            if (d0 == "Lorg/json/JSONObject;" || d0 == "Landroid/util/SparseArray;" ||
                d0 == "Landroid/util/LongSparseArray;" || d0 == "Landroid/util/SparseIntArray;"
            ) return false
            if (isPureListDescriptor(d0)) {
                if (!isPureListDescriptor(d1)) return false
                if (obj0.listUnknown != null || obj1.listUnknown != null) return null
                if (obj0.listEntries.size != obj1.listEntries.size) return false
                for (i in obj0.listEntries.indices) {
                    val eq = evalExactEquals(obj0.listEntries[i], obj1.listEntries[i], heap, nullSafe = true) ?: return null
                    if (!eq) return false
                }
                return true
            }
            if (d0 in SET_CLASSES) {
                if (d1 !in SET_CLASSES) return false
                if (obj0.listUnknown != null || obj1.listUnknown != null) return null
                if (obj0.listEntries.size != obj1.listEntries.size) return false
                for (e0 in obj0.listEntries) {
                    var found = false
                    var unk = false
                    for (e1 in obj1.listEntries) {
                        when (evalExactEquals(e0, e1, heap, nullSafe = true)) {
                            true -> { found = true; break }
                            null -> unk = true
                            false -> {}
                        }
                    }
                    if (!found) return if (unk) null else false
                }
                return true
            }
            if (d0 in MAP_CLASSES) {
                if (d1 !in MAP_CLASSES && !d1.contains("Map")) return false
                if (obj0.mapUnknown != null || obj1.mapUnknown != null) return null
                if (obj0.mapEntries.size != obj1.mapEntries.size) return false
                for ((k, v0) in obj0.mapEntries) {
                    if (k !in obj1.mapEntries) return false
                    val eq = evalExactEquals(v0, obj1.mapEntries[k]!!, heap, nullSafe = true) ?: return null
                    if (!eq) return false
                }
                return true
            }
            if (d0 == "Ljava/math/BigInteger;") {
                if (d1 != "Ljava/math/BigInteger;") return false
                val b0 = obj0.stringContent?.let { runCatching { java.math.BigInteger(it) }.getOrNull() }
                val b1 = obj1.stringContent?.let { runCatching { java.math.BigInteger(it) }.getOrNull() }
                if (b0 != null && b1 != null) return b0 == b1
                return null
            }
            if (d0 == "Ljava/math/BigDecimal;") {
                if (d1 != "Ljava/math/BigDecimal;") return false
                val b0 = obj0.stringContent?.let { runCatching { java.math.BigDecimal(it) }.getOrNull() }
                val b1 = obj1.stringContent?.let { runCatching { java.math.BigDecimal(it) }.getOrNull() }
                if (b0 != null && b1 != null) return b0 == b1
                return null
            }
            if (d0 == "Ljava/net/URI;") {
                if (d1 != "Ljava/net/URI;") return false
                val u0 = obj0.stringContent?.let { runCatching { URI(it) }.getOrNull() }
                val u1 = obj1.stringContent?.let { runCatching { URI(it) }.getOrNull() }
                if (u0 != null && u1 != null) return u0 == u1
                return null
            }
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
        if (obj0 != null && (a1.strVal != null || a1.classId >= 0) && obj0.concreteClassId >= 0 &&
            usesIdentityEquals(obj0.concreteClassId)
        ) {
            return false
        }
        if (a0.strVal != null && obj1 != null && obj1.concreteClassId >= 0 &&
            source.classDescriptor(obj1.concreteClassId) != "Ljava/lang/String;"
        ) {
            return false
        }
        if (a0.classId >= 0 && ((obj1 != null && obj1.concreteClassId >= 0 &&
                source.classDescriptor(obj1.concreteClassId) != "Ljava/lang/Class;") ||
                (a1.strVal != null && a1.classId < 0))
        ) {
            return false
        }
        return null
    }

    private fun symValEqualsExact(a: SymVal, b: SymVal, heap: PersistentIntMap<HeapObj>): Boolean? =
        evalExactEquals(a, b, heap, nullSafe = true)

    private fun mapKeyOf(arg: SymVal?, heap: PersistentIntMap<HeapObj>): String? {
        if (arg == null) return null
        if (arg.isDefNull) return "\$null"
        DomainOps.stringOf(arg, heap)?.let { return it }
        arg.intVal?.let { return it.toString() }
        if (arg.classId >= 0) return "\$cls:${arg.classId}"
        if (arg.objId >= 0) {
            val obj = heap[arg.objId]
            val boxed = obj?.fields?.get("\$val")
            if (boxed != null) {
                boxed.intVal?.let { return "\$box:${obj.concreteClassId}:$it" }
                boxed.strVal?.let { return it }
            }
            return "\$obj:${arg.objId}"
        }
        return null
    }

    private fun mapKeyToSymVal(k: String): SymVal = when {
        k == "\$null" -> SymVal.NULL
        k.startsWith("\$obj:") -> k.substring(5).toIntOrNull()?.let { SymVal.obj(it) } ?: SymVal.UNKNOWN
        k.startsWith("\$cls:") -> k.substring(5).toIntOrNull()?.let { SymVal(nullness = Nullness.NON_NULL, classId = it) } ?: SymVal.UNKNOWN
        else -> SymVal.strConst(k)
    }

    internal fun mapKeyToSymValPublic(k: String): SymVal = mapKeyToSymVal(k)

    private fun modelListHigherOrderAndSubList(ctx: CallCtx, recv: SymVal): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
        when (mn) {
            "forEach" -> {
                val consumer = args.getOrNull(1)
                if (consumer == null || consumer.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (obj == null || obj.listUnknown != null) return emitOne(ctx, SymVal.UNKNOWN)
                if (obj.listEntries.isEmpty()) {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                val targetMid = resolveDexTargetsOnReceiver(consumer, "accept", ctx.heap).firstOrNull()
                    ?: return emitOne(ctx, SymVal.UNKNOWN)
                return ModelOutcome.DispatchDex(
                    targetMethodIds = intArrayOf(targetMid),
                    callArgs = listOf(consumer, obj.listEntries[0]),
                    heap = ctx.heap,
                    statics = ctx.statics,
                    cryptoState = ctx.crypto,
                    overrideReturnVal = null,
                    postReturn = ModelOutcome.PostReturnAction.ForEachStep(recv.objId, 0, consumer, targetMid)
                )
            }
            "replaceAll" -> {
                val op = args.getOrNull(1)
                if (op == null || op.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (obj == null || obj.listUnknown != null) return emitOne(ctx, SymVal.UNKNOWN)
                if (obj.listEntries.isEmpty()) {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                val targetMid = resolveDexTargetsOnReceiver(op, "apply", ctx.heap).firstOrNull()
                    ?: return emitOne(ctx, SymVal.UNKNOWN)
                return ModelOutcome.DispatchDex(
                    targetMethodIds = intArrayOf(targetMid),
                    callArgs = listOf(op, obj.listEntries[0]),
                    heap = ctx.heap,
                    statics = ctx.statics,
                    cryptoState = ctx.crypto,
                    overrideReturnVal = null,
                    postReturn = ModelOutcome.PostReturnAction.ReplaceAllStep(recv.objId, 0, op, targetMid)
                )
            }
            "subList" -> {
                if (args.size < 3) return null
                val from = args[1].intVal?.toInt()
                val to = args[2].intVal?.toInt()
                if (obj != null && from != null && to != null && obj.listUnknown == null) {
                    val baseParent = obj.fields["\$subParent"]?.objId?.takeIf { it >= 0 } ?: recv.objId
                    val baseOff = obj.fields["\$subOff"]?.intVal?.toInt() ?: 0
                    val curSize = obj.fields["\$subLen"]?.intVal?.toInt() ?: obj.listEntries.size
                    if (from < 0 || to > curSize) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    if (from > to) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val id = ctx.allocSiteId()
                    val parentObj = ctx.heap[baseParent] ?: obj
                    val absFrom = baseOff + from
                    val absTo = baseOff + to
                    val slice = if (absFrom in 0..parentObj.listEntries.size && absTo in absFrom..parentObj.listEntries.size) {
                        parentObj.listEntries.subList(absFrom, absTo).toList()
                    } else emptyList()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId("Ljava/util/List;"),
                            fields = mapOf(
                                "\$subParent" to SymVal.obj(baseParent),
                                "\$subOff" to SymVal.intConst(absFrom.toLong()),
                                "\$subLen" to SymVal.intConst((to - from).toLong())
                            ),
                            listEntries = slice,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.obj(id))
                }
                return emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
            }
            "equals" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val other = args.getOrNull(1) ?: return emitOne(ctx, SymVal.intConst(0L))
                val eq = evalExactEquals(recv, other, ctx.heap, nullSafe = false)
                return emitOne(ctx, if (eq != null) SymVal.intConst(if (eq) 1L else 0L) else SymVal.BOOL_UNKNOWN)
            }
            "hashCode" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val h = evalObjectHashCode(recv, ctx.heap)
                return emitOne(ctx, if (h != null) SymVal.intConst(h.toLong()) else SymVal.INT_UNKNOWN)
            }
            else -> return null
        }
    }

    private fun modelList(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        val recv = args.firstOrNull() ?: return null
        val isSet = dc in SET_CLASSES
        if (mn == "<init>") {
            if (params.size == 1 && params[0] == "Ljava/util/Collection;") {
                val other = args.getOrNull(1)
                val otherObj = other?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                if (other != null && otherObj != null && otherObj.concreteClassId >= 0 &&
                    source.isDefinedInDex(otherObj.concreteClassId) &&
                    otherObj.listEntries.isEmpty() && otherObj.listUnknown == null
                ) {
                    val toArrSig = source.internSignature("toArray", emptyList(), "[Ljava/lang/Object;")
                    val toArrMid = source.resolveConcreteMethod(otherObj.concreteClassId, toArrSig)
                    if (toArrMid >= 0) {
                        return ModelOutcome.DispatchDex(
                            targetMethodIds = intArrayOf(toArrMid),
                            callArgs = listOf(other),
                            heap = ctx.heap,
                            statics = ctx.statics,
                            cryptoState = ctx.crypto,
                            overrideReturnVal = null,
                            postReturn = ModelOutcome.PostReturnAction.PopulateCollectionFromArray(
                                targetObjId = recv.objId,
                                append = false,
                                isSet = isSet
                            )
                        )
                    }
                }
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
            ctx.mayThrow = false
            return emitMany(ctx, listOf(SymVal.UNKNOWN))
        }
        if (mn == "addAll") {
            val isIndexed = args.size >= 3 && params.firstOrNull() == "I"
            val insertIdx = if (isIndexed) args[1].intVal?.toInt() ?: -1 else -1
            val other = args.lastOrNull()
            val otherObj = other?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            if (other != null && otherObj != null && otherObj.concreteClassId >= 0 &&
                source.isDefinedInDex(otherObj.concreteClassId) &&
                otherObj.listEntries.isEmpty() && otherObj.listUnknown == null
            ) {
                val toArrSig = source.internSignature("toArray", emptyList(), "[Ljava/lang/Object;")
                val toArrMid = source.resolveConcreteMethod(otherObj.concreteClassId, toArrSig)
                if (toArrMid >= 0) {
                    return ModelOutcome.DispatchDex(
                        targetMethodIds = intArrayOf(toArrMid),
                        callArgs = listOf(other),
                        heap = ctx.heap,
                        statics = ctx.statics,
                        cryptoState = ctx.crypto,
                        overrideReturnVal = SymVal.intConst(1L),
                        postReturn = ModelOutcome.PostReturnAction.PopulateCollectionFromArray(
                            targetObjId = recv.objId,
                            append = true,
                            isSet = isSet,
                            insertIdx = insertIdx
                        )
                    )
                }
            }
            if (otherObj != null) {
                if (recv.isDefNonNull && (!isIndexed || insertIdx in 0..(ctx.heap[recv.objId]?.listEntries?.size ?: -1))) {
                    ctx.mayThrow = false
                }
                ctx.updateObj(recv.objId) { obj ->
                    val nextList = if (insertIdx in 0..obj.listEntries.size) {
                        ArrayList(obj.listEntries).apply { addAll(insertIdx, otherObj.listEntries) }
                    } else {
                        obj.listEntries + otherObj.listEntries
                    }
                    obj.copy(
                        listEntries = nextList,
                        listUnknown = otherObj.listUnknown ?: obj.listUnknown,
                        taint = obj.taint or otherObj.taint,
                        sourceTags = obj.sourceTags + otherObj.sourceTags
                    )
                }
            }
            return emitMany(ctx, listOf(SymVal.intConst(1L)))
        }
        if (mn == "sort") {
            if (recv.objId >= 0) {
                startListSort(recv.objId, args.getOrNull(1), ctx)?.let { return it }
            }
            return emitMany(ctx, listOf(SymVal.UNKNOWN))
        }
        if (mn == "forEach" || mn == "replaceAll" || mn == "subList" || mn == "equals" || mn == "hashCode") {
            modelListHigherOrderAndSubList(ctx, recv)?.let { return it }
        }
        val listRes: List<SymVal>? = when (mn) {
            "add", "addElement", "addFirst", "addLast", "push", "offer", "offerFirst", "offerLast" -> {
                val isIndexedAdd = mn == "add" && args.size >= 3
                val v = if (isIndexedAdd) args[2] else args.getOrNull(1) ?: SymVal.UNKNOWN
                val insertIdx = when {
                    isIndexedAdd -> args[1].intVal?.toInt()
                    mn == "addFirst" || mn == "push" || mn == "offerFirst" -> 0
                    else -> null
                }
                if (recv.isDefNonNull) {
                    val curObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                    if (!isIndexedAdd || (insertIdx != null && curObj != null && insertIdx in 0..curObj.listEntries.size)) {
                        ctx.mayThrow = false
                    }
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
                val curObj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val subParentId = curObj?.fields?.get("\$subParent")?.objId ?: -1
                if (curObj != null && subParentId >= 0) {
                    val subOff = curObj.fields["\$subOff"]?.intVal?.toInt() ?: 0
                    val subLen = curObj.fields["\$subLen"]?.intVal?.toInt() ?: curObj.listEntries.size
                    if (idx == null || idx !in 0 until subLen) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val absIdx = subOff + idx
                    var prev = SymVal.UNKNOWN
                    ctx.updateObj(subParentId) { pObj ->
                        val nl = ArrayList(pObj.listEntries)
                        if (absIdx in nl.indices) {
                            prev = nl[absIdx]
                            nl[absIdx] = v
                        }
                        pObj.copy(listEntries = nl, taint = pObj.taint or t, sourceTags = pObj.sourceTags + tags)
                    }
                    ctx.updateObj(recv.objId) { sObj ->
                        val nl = ArrayList(sObj.listEntries)
                        if (idx in nl.indices) nl[idx] = v
                        sObj.copy(listEntries = nl, taint = sObj.taint or t, sourceTags = sObj.sourceTags + tags)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, prev)
                }
                if (curObj != null && idx != null && curObj.listUnknown == null && idx !in curObj.listEntries.indices) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                var prev = SymVal.UNKNOWN
                ctx.updateObj(recv.objId) { obj ->
                    val nextList = ArrayList(obj.listEntries)
                    if (idx != null && idx in nextList.indices) {
                        if (recv.isDefNonNull) ctx.mayThrow = false
                        prev = nextList[idx]
                        nextList[idx] = v
                    } else {
                        nextList.add(v)
                    }
                    obj.copy(listEntries = nextList, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                }
                listOf(prev)
            }
            "contains" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val target = args.getOrNull(1)
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null || target == null) return emitMany(ctx, listOf(SymVal.INT_UNKNOWN))
                var maybeUnknown = obj.listUnknown != null
                for (elem in obj.listEntries) {
                    when (symValEqualsExact(elem, target, ctx.heap)) {
                        true -> return emitMany(ctx, listOf(SymVal.intConst(1L)))
                        null -> maybeUnknown = true
                        false -> {}
                    }
                }
                listOf(if (maybeUnknown) SymVal.INT_UNKNOWN else SymVal.intConst(0L))
            }
            "indexOf", "lastIndexOf" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val target = args.getOrNull(1)
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null || target == null) return emitMany(ctx, listOf(SymVal.INT_UNKNOWN))
                val indices = if (mn == "lastIndexOf") obj.listEntries.indices.reversed() else obj.listEntries.indices
                var maybeUnknown = obj.listUnknown != null
                for (i in indices) {
                    when (symValEqualsExact(obj.listEntries[i], target, ctx.heap)) {
                        true -> return emitMany(ctx, listOf(if (maybeUnknown) SymVal.INT_UNKNOWN else SymVal.intConst(i.toLong())))
                        null -> maybeUnknown = true
                        false -> {}
                    }
                }
                listOf(if (maybeUnknown) SymVal.INT_UNKNOWN else SymVal.intConst(-1L))
            }
            "remove" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (params.size == 1 && params[0] == "Ljava/lang/Object;") {
                    if (recv.isDefNonNull) ctx.mayThrow = false
                    val target = args.getOrNull(1)
                    if (obj == null || target == null) return emitMany(ctx, listOf(SymVal.INT_UNKNOWN))
                    val matchIdx = obj.listEntries.indexOfFirst { symValEqualsExact(it, target, ctx.heap) == true }
                    if (matchIdx >= 0) {
                        val nextList = ArrayList(obj.listEntries)
                        nextList.removeAt(matchIdx)
                        ctx.heap = ctx.heap.put(recv.objId, obj.copy(listEntries = nextList))
                        return emitMany(ctx, listOf(SymVal.intConst(1L)))
                    }
                    val anyUnknown = obj.listUnknown != null || obj.listEntries.any { symValEqualsExact(it, target, ctx.heap) == null }
                    return emitMany(ctx, listOf(if (anyUnknown) SymVal.INT_UNKNOWN else SymVal.intConst(0L)))
                }
                if (obj == null) return emitMany(ctx, listOf(SymVal.UNKNOWN))
                val idx = if (params.size == 1 && params[0] == "I") args.getOrNull(1)?.intVal?.toInt() else 0
                if (idx != null && idx in obj.listEntries.indices) {
                    if (recv.isDefNonNull) ctx.mayThrow = false
                    val elem = obj.listEntries[idx]
                    val nextList = ArrayList(obj.listEntries)
                    nextList.removeAt(idx)
                    ctx.heap = ctx.heap.put(recv.objId, obj.copy(listEntries = nextList))
                    return emitMany(ctx, listOf(elem))
                }
                val distinct = LinkedHashSet<SymVal>()
                distinct.addAll(obj.listEntries)
                obj.listUnknown?.let { distinct.add(it) }
                if (distinct.isNotEmpty()) distinct.toList() else listOf(SymVal(taint = obj.taint, sourceTags = obj.sourceTags))
            }
            "get", "elementAt", "getFirst", "firstElement", "getLast", "lastElement", "peek", "peekFirst", "peekLast",
            "poll", "pollFirst", "pollLast", "pop", "removeFirst", "removeLast" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val isTail = mn == "getLast" || mn == "lastElement" || mn == "peekLast" || mn == "pollLast" || mn == "removeLast"
                val isMutating = mn == "poll" || mn == "pollFirst" || mn == "pollLast" ||
                    mn == "pop" || mn == "removeFirst" || mn == "removeLast"
                val isNullOnEmpty = mn == "peek" || mn == "peekFirst" || mn == "peekLast" ||
                    mn == "poll" || mn == "pollFirst" || mn == "pollLast"
                if (isNullOnEmpty && recv.isDefNonNull) ctx.mayThrow = false
                if (obj == null) return emitMany(ctx, listOf(SymVal.UNKNOWN))
                val idx = when {
                    mn == "get" || mn == "elementAt" -> args.getOrNull(1)?.intVal?.toInt()
                    isTail -> obj.listEntries.lastIndex
                    else -> 0
                }
                if (obj.listEntries.isEmpty() && obj.listUnknown == null && isNullOnEmpty) {
                    return emitMany(ctx, listOf(SymVal.NULL))
                }
                if (idx != null && idx in obj.listEntries.indices) {
                    if (recv.isDefNonNull) ctx.mayThrow = false
                    val elem = obj.listEntries[idx]
                    if (isMutating) {
                        val nextList = ArrayList(obj.listEntries)
                        nextList.removeAt(idx)
                        ctx.heap = ctx.heap.put(recv.objId, obj.copy(listEntries = nextList))
                    }
                    return emitMany(ctx, listOf(elem))
                }
                val distinct = LinkedHashSet<SymVal>()
                distinct.addAll(obj.listEntries)
                obj.listUnknown?.let { distinct.add(it) }
                if (distinct.isNotEmpty()) distinct.toList() else listOf(SymVal(taint = obj.taint, sourceTags = obj.sourceTags))
            }
            "clear", "removeAllElements" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val curObj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val subParentId = curObj?.fields?.get("\$subParent")?.objId ?: -1
                if (curObj != null && subParentId >= 0) {
                    val off = curObj.fields["\$subOff"]?.intVal?.toInt() ?: 0
                    val len = curObj.fields["\$subLen"]?.intVal?.toInt() ?: curObj.listEntries.size
                    ctx.heap[subParentId]?.let { parentObj ->
                        if (off in 0..parentObj.listEntries.size && (off + len) in off..parentObj.listEntries.size) {
                            val nextParent = ArrayList(parentObj.listEntries)
                            nextParent.subList(off, off + len).clear()
                            ctx.heap = ctx.heap.put(subParentId, parentObj.copy(listEntries = nextParent))
                        }
                    }
                    ctx.heap = ctx.heap.put(
                        recv.objId,
                        curObj.copy(
                            fields = curObj.fields + ("\$subLen" to SymVal.intConst(0L)),
                            listEntries = emptyList(),
                            listUnknown = null
                        )
                    )
                } else {
                    ctx.updateObj(recv.objId) { it.copy(listEntries = emptyList(), listUnknown = null, taint = TaintBits.NONE, sourceTags = emptySet()) }
                }
                listOf(SymVal.UNKNOWN)
            }
            "size" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                listOf(if (obj != null && obj.listUnknown == null) SymVal.intConst(obj.listEntries.size.toLong()) else SymVal.NON_NEG_INT)
            }
            "isEmpty" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                listOf(if (obj != null && obj.listUnknown == null) SymVal.intConst(if (obj.listEntries.isEmpty()) 1L else 0L) else SymVal.BOOL_UNKNOWN)
            }
            "iterator", "listIterator", "elements" -> {
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val startIdx = if (mn == "listIterator" && args.size >= 2) args[1].intVal?.toInt() ?: 0 else 0
                if (recv.isDefNonNull && (mn != "listIterator" || args.size < 2 || (obj != null && startIdx in 0..obj.listEntries.size))) {
                    ctx.mayThrow = false
                }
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
                if (recv.isDefNonNull && (destVal == null || destVal.isDefNonNull)) ctx.mayThrow = false
                val destObj = if (destVal != null && destVal.objId >= 0) ctx.heap[destVal.objId] else null
                if (destObj != null && obj != null && destObj.concreteClassId >= 0) {
                    val destDesc = source.classDescriptor(destObj.concreteClassId)
                    if (destDesc.startsWith("[") && destDesc != "[Ljava/lang/Object;") {
                        val compCid = source.internClassId(destDesc.substring(1))
                        for (ev in obj.listEntries) {
                            if (ev.isDefNull) continue
                            val evCid = when {
                                ev.objId >= 0 -> ctx.heap[ev.objId]?.concreteClassId ?: -1
                                ev.strVal != null -> source.classIdOf("Ljava/lang/String;")
                                ev.exactClassId >= 0 -> ev.exactClassId
                                ev.classId >= 0 -> source.classIdOf("Ljava/lang/Class;")
                                else -> -1
                            }
                            if (evCid >= 0 && !source.isSubclassOfId(evCid, compCid)) {
                                return ModelOutcome.Throws(
                                    source.internClassId("Ljava/lang/ArrayStoreException;"),
                                    ctx.heap,
                                    ctx.statics,
                                    ctx.crypto
                                )
                            }
                        }
                    }
                }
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
        return listRes?.let { emitMany(ctx, it) }
    }

    internal fun tryInlineCompare(a: SymVal, b: SymVal, heap: PersistentIntMap<HeapObj>): Int? {
        val s0 = DomainOps.exactStringOf(a, heap)
        val s1 = DomainOps.exactStringOf(b, heap)
        if (s0 != null && s1 != null) return s0.compareTo(s1)
        if (a.intVal != null && b.intVal != null && a.objId < 0 && b.objId < 0) {
            return a.intVal.compareTo(b.intVal)
        }
        val o0 = if (a.objId >= 0) heap[a.objId] else null
        val o1 = if (b.objId >= 0) heap[b.objId] else null
        if (o0 != null && o1 != null && o0.concreteClassId >= 0 && o0.concreteClassId == o1.concreteClassId) {
            val v0 = o0.fields["\$val"]?.intVal
            val v1 = o1.fields["\$val"]?.intVal
            if (v0 != null && v1 != null) {
                return when (source.classDescriptor(o0.concreteClassId)) {
                    "Ljava/lang/Float;" -> java.lang.Float.intBitsToFloat(v0.toInt()).compareTo(java.lang.Float.intBitsToFloat(v1.toInt()))
                    "Ljava/lang/Double;" -> java.lang.Double.longBitsToDouble(v0).compareTo(java.lang.Double.longBitsToDouble(v1))
                    "Ljava/lang/Integer;", "Ljava/lang/Short;", "Ljava/lang/Byte;", "Ljava/lang/Character;" -> v0.toInt().compareTo(v1.toInt())
                    else -> v0.compareTo(v1)
                }
            }
            val ord0 = o0.fields["\$enumOrdinal"]?.intVal
            val ord1 = o1.fields["\$enumOrdinal"]?.intVal
            if (ord0 != null && ord1 != null) return ord0.compareTo(ord1)
        }
        return null
    }

    private fun tryInlineSort(elems: List<SymVal>, heap: PersistentIntMap<HeapObj>): List<SymVal>? {
        val arr = ArrayList(elems)
        for (i in 1 until arr.size) {
            var j = i
            while (j > 0) {
                val cmp = tryInlineCompare(arr[j - 1], arr[j], heap) ?: return null
                if (cmp > 0) {
                    val tmp = arr[j - 1]
                    arr[j - 1] = arr[j]
                    arr[j] = tmp
                    j--
                } else {
                    break
                }
            }
        }
        return arr
    }

    internal fun resolveCompareDispatch(
        a: SymVal,
        b: SymVal,
        comparatorVal: SymVal?,
        heap: PersistentIntMap<HeapObj>
    ): Pair<Int, List<SymVal>>? {
        if (comparatorVal != null && !comparatorVal.isDefNull && comparatorVal.objId >= 0) {
            val cCid = heap[comparatorVal.objId]?.concreteClassId ?: -1
            if (cCid >= 0 && source.isDefinedInDex(cCid)) {
                val sig = source.internSignature("compare", listOf("Ljava/lang/Object;", "Ljava/lang/Object;"), "I")
                val mid = source.resolveConcreteMethod(cCid, sig)
                if (mid >= 0) return mid to listOf(comparatorVal, a, b)
            }
            return null
        }
        if (a.objId >= 0) {
            val aCid = heap[a.objId]?.concreteClassId ?: -1
            if (aCid >= 0 && source.isDefinedInDex(aCid)) {
                val sig = source.internSignature("compareTo", listOf("Ljava/lang/Object;"), "I")
                val mid = source.resolveConcreteMethod(aCid, sig)
                if (mid >= 0) return mid to listOf(a, b)
            }
        }
        return null
    }

    private fun startListSort(listObjId: Int, comparatorVal: SymVal?, ctx: CallCtx): ModelOutcome? {
        val obj = ctx.heap[listObjId] ?: return null
        if (obj.listUnknown != null || obj.listEntries.size <= 1) {
            ctx.mayThrow = false
            return null
        }
        if (comparatorVal == null || comparatorVal.isDefNull) {
            val inlineSorted = tryInlineSort(obj.listEntries, ctx.heap)
            if (inlineSorted != null) {
                ctx.heap = ctx.heap.put(listObjId, obj.copy(listEntries = inlineSorted))
                ctx.mayThrow = false
                return null
            }
        }
        val a = obj.listEntries[0]
        val b = obj.listEntries[1]
        val dispatch = resolveCompareDispatch(a, b, comparatorVal, ctx.heap) ?: return null
        return ModelOutcome.DispatchDex(
            targetMethodIds = intArrayOf(dispatch.first),
            callArgs = dispatch.second,
            heap = ctx.heap,
            statics = ctx.statics,
            cryptoState = ctx.crypto,
            overrideReturnVal = null,
            postReturn = ModelOutcome.PostReturnAction.SortListStep(
                listObjId = listObjId,
                i = 1,
                j = 1,
                comparatorVal = comparatorVal?.takeIf { !it.isDefNull }
            )
        )
    }

    private fun startListBinarySearch(
        listObjId: Int,
        keyVal: SymVal,
        comparatorVal: SymVal?,
        ctx: CallCtx
    ): ModelOutcome? {
        val obj = ctx.heap[listObjId] ?: return null
        if (obj.listUnknown != null) return null
        val n = obj.listEntries.size
        if (n == 0) {
            ctx.mayThrow = false
            return emitOne(ctx, SymVal.intConst(-1L))
        }
        if (comparatorVal == null || comparatorVal.isDefNull) {
            var lo = 0
            var hi = n - 1
            var allInline = true
            while (lo <= hi) {
                val mid = (lo + hi) ushr 1
                val cmp = tryInlineCompare(obj.listEntries[mid], keyVal, ctx.heap)
                if (cmp == null) {
                    allInline = false
                    break
                }
                when {
                    cmp < 0 -> lo = mid + 1
                    cmp > 0 -> hi = mid - 1
                    else -> {
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.intConst(mid.toLong()))
                    }
                }
            }
            if (allInline) {
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.intConst((-(lo + 1)).toLong()))
            }
        }
        val mid = (n - 1) ushr 1
        val dispatch = resolveCompareDispatch(obj.listEntries[mid], keyVal, comparatorVal, ctx.heap) ?: return null
        return ModelOutcome.DispatchDex(
            targetMethodIds = intArrayOf(dispatch.first),
            callArgs = dispatch.second,
            heap = ctx.heap,
            statics = ctx.statics,
            cryptoState = ctx.crypto,
            overrideReturnVal = null,
            postReturn = ModelOutcome.PostReturnAction.BinarySearchStep(
                listObjId = listObjId,
                keyVal = keyVal,
                lo = 0,
                hi = n - 1,
                mid = mid,
                comparatorVal = comparatorVal?.takeIf { !it.isDefNull }
            )
        )
    }

    private fun decodeByteArraySlice(arrVal: SymVal?, off: Int?, len: Int?, heap: PersistentIntMap<HeapObj>): String? {
        if (arrVal == null) return null
        val arrObj = if (arrVal.objId >= 0) heap[arrVal.objId] else null
        if (arrObj != null && arrObj.arrayElems.size > 0) {
            val start = (off ?: 0).coerceAtLeast(0)
            val totalLen = len ?: arrObj.arrayLength ?: (arrObj.arrayElems.size + start)
            val count = totalLen.coerceIn(0, 4096)
            if (count > 0) {
                val sb = StringBuilder(count)
                val byteBuf = ArrayList<Byte>(count)
                var hasConcrete = false
                fun flushBytes() {
                    if (byteBuf.isNotEmpty()) {
                        val b = ByteArray(byteBuf.size) { byteBuf[it] }
                        sb.append(String(b, Charsets.UTF_8))
                        byteBuf.clear()
                    }
                }
                for (k in 0 until count) {
                    val ev = arrObj.arrayElems[start + k]
                    val iv = ev?.intVal
                    if (iv != null) {
                        byteBuf.add(iv.toInt().toByte())
                        hasConcrete = true
                    } else if ((arrObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 && ev == null && arrObj.arrayUnknown == null) {
                        byteBuf.add(0)
                    } else {
                        flushBytes()
                        if (!sb.endsWith("{*}")) sb.append("{*}")
                    }
                }
                flushBytes()
                if (hasConcrete) return sb.toString()
            }
        }
        val raw = DomainOps.stringOrTemplateOf(arrVal, heap) ?: return null
        if (off != null && len != null && off >= 0 && len >= 0 && off <= raw.length) {
            return raw.substring(off, minOf(off + len, raw.length))
        }
        return raw
    }

    private fun decodeCharArraySlice(arrVal: SymVal?, off: Int?, len: Int?, heap: PersistentIntMap<HeapObj>): String? {
        if (arrVal == null) return null
        val arrObj = if (arrVal.objId >= 0) heap[arrVal.objId] else null
        if (arrObj != null && arrObj.arrayElems.size > 0) {
            val start = (off ?: 0).coerceAtLeast(0)
            val totalLen = len ?: arrObj.arrayLength ?: (arrObj.arrayElems.size + start)
            val count = totalLen.coerceIn(0, 4096)
            if (count > 0) {
                val sb = StringBuilder(count)
                var hasConcrete = false
                for (k in 0 until count) {
                    val iv = arrObj.arrayElems[start + k]?.intVal
                    if (iv != null) {
                        sb.append(iv.toInt().toChar())
                        hasConcrete = true
                    } else {
                        if (!sb.endsWith("{*}")) sb.append("{*}")
                    }
                }
                if (hasConcrete) return sb.toString()
            }
        }
        val raw = DomainOps.stringOrTemplateOf(arrVal, heap) ?: return null
        if (off != null && len != null && off >= 0 && len >= 0 && off <= raw.length) {
            return raw.substring(off, minOf(off + len, raw.length))
        }
        return raw
    }

    private fun modelMap(
        mn: String,
        params: Array<String>,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): ModelOutcome? {
        val recv = args.firstOrNull() ?: return null
        val recvDesc = recv.objId.takeIf { it >= 0 }?.let { oid ->
            ctx.heap[oid]?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
        }
        val rejectsNull = recvDesc == "Ljava/util/concurrent/ConcurrentHashMap;" || recvDesc == "Ljava/util/Hashtable;"
        if (mn == "forEach" || mn == "replaceAll") {
            val fnArg = args.getOrNull(1)
            if (fnArg == null || fnArg.isDefNull) {
                return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
            }
            val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] } ?: return emitOne(ctx, SymVal.UNKNOWN)
            if (obj.mapUnknown != null) return emitOne(ctx, SymVal.UNKNOWN)
            val keys = obj.mapEntries.keys.toList()
            if (keys.isEmpty()) {
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            val targetName = if (mn == "forEach") "accept" else "apply"
            val targets = resolveDexTargetsOnReceiver(fnArg, targetName, ctx.heap)
            val targetMid = targets.firstOrNull() ?: return emitOne(ctx, SymVal.UNKNOWN)
            val k0 = keys[0]
            val kSym = obj.fields["\$mk:$k0"] ?: mapKeyToSymVal(k0)
            val vSym = obj.mapEntries[k0] ?: SymVal.NULL
            return ModelOutcome.DispatchDex(
                targetMethodIds = intArrayOf(targetMid),
                callArgs = listOf(fnArg, kSym, vSym),
                heap = ctx.heap,
                statics = ctx.statics,
                cryptoState = ctx.crypto,
                overrideReturnVal = null,
                postReturn = ModelOutcome.PostReturnAction.MapForEachStep(
                    mapObjId = recv.objId,
                    keys = keys,
                    idx = 0,
                    biFuncVal = fnArg,
                    biFuncMid = targetMid,
                    isReplaceAll = mn == "replaceAll"
                )
            )
        }
        val res: List<SymVal>? = when (mn) {
            "<init>" -> {
                if (params.size == 1 && params[0] == "Ljava/util/Map;") {
                    val other = args.getOrNull(1)
                    if (recv.isDefNonNull && other?.isDefNonNull == true) ctx.mayThrow = false
                    val otherObj = other?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    ctx.updateObj(recv.objId) { obj ->
                        if (otherObj != null) {
                            val mkFields = otherObj.fields.filterKeys { it.startsWith("\$mk:") }
                            obj.copy(
                                fields = if (mkFields.isNotEmpty()) obj.fields + mkFields else obj.fields,
                                mapEntries = otherObj.mapEntries,
                                mapUnknown = otherObj.mapUnknown,
                                taint = obj.taint or otherObj.taint,
                                sourceTags = obj.sourceTags + otherObj.sourceTags
                            )
                        } else {
                            obj.copy(mapUnknown = SymVal.UNKNOWN)
                        }
                    }
                } else if (recv.isDefNonNull && (params.isEmpty() || (params[0] == "I" && (args.getOrNull(1)?.intVal?.let { it >= 0L } == true)))) {
                    ctx.mayThrow = false
                }
                listOf(SymVal.UNKNOWN)
            }
            "put" -> {
                val rawKey = args.getOrNull(1)
                if (rejectsNull && (rawKey?.isDefNull == true || args.getOrNull(2)?.isDefNull == true)) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (recv.isDefNonNull && (!rejectsNull || (rawKey?.isDefNonNull == true && args.getOrNull(2)?.isDefNonNull == true))) {
                    ctx.mayThrow = false
                }
                val key = mapKeyOf(rawKey, ctx.heap)
                val v = args.getOrNull(2) ?: SymVal.UNKNOWN
                val t = DomainOps.combinedTaint(v, ctx.heap)
                val tags = DomainOps.combinedSourceTags(v, ctx.heap)
                var prev = SymVal.NULL
                ctx.updateObj(recv.objId) { obj ->
                    if (key != null) {
                        val existing = obj.mapEntries[key]
                        prev = existing ?: obj.mapUnknown ?: SymVal.NULL
                        val needMk = rawKey != null && rawKey.strVal != key
                        val nextFields = if (needMk) obj.fields + ("\$mk:$key" to rawKey!!) else obj.fields
                        if (existing == v &&
                            nextFields === obj.fields &&
                            (t and obj.taint.inv()) == 0L &&
                            (tags.isEmpty() || obj.sourceTags.containsAll(tags))
                        ) {
                            obj
                        } else {
                            obj.copy(
                                fields = nextFields,
                                mapEntries = obj.mapEntries + (key to v),
                                taint = obj.taint or t,
                                sourceTags = if (tags.isEmpty()) obj.sourceTags else obj.sourceTags + tags
                            )
                        }
                    } else {
                        prev = obj.mapUnknown ?: SymVal.UNKNOWN
                        if (obj.mapUnknown == v &&
                            (t and obj.taint.inv()) == 0L &&
                            (tags.isEmpty() || obj.sourceTags.containsAll(tags))
                        ) {
                            obj
                        } else {
                            obj.copy(
                                mapUnknown = v,
                                taint = obj.taint or t,
                                sourceTags = if (tags.isEmpty()) obj.sourceTags else obj.sourceTags + tags
                            )
                        }
                    }
                }
                listOf(prev)
            }
            "putIfAbsent" -> {
                val rawKey = args.getOrNull(1)
                if (recv.isDefNonNull && (!rejectsNull || (rawKey?.isDefNonNull == true && args.getOrNull(2)?.isDefNonNull == true))) {
                    ctx.mayThrow = false
                }
                val key = mapKeyOf(rawKey, ctx.heap)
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
                            val nextFields = if (rawKey != null && rawKey.strVal != key) obj.fields + ("\$mk:$key" to rawKey) else obj.fields
                            obj.copy(fields = nextFields, mapEntries = obj.mapEntries + (key to v), taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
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
                if (recv.isDefNonNull && other?.isDefNonNull == true) ctx.mayThrow = false
                val otherObj = other?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                if (otherObj != null) {
                    val mkFields = otherObj.fields.filterKeys { it.startsWith("\$mk:") }
                    ctx.updateObj(recv.objId) { obj ->
                        obj.copy(
                            fields = if (mkFields.isNotEmpty()) obj.fields + mkFields else obj.fields,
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
                if (recv.isDefNonNull && (!rejectsNull || args.getOrNull(1)?.isDefNonNull == true)) ctx.mayThrow = false
                val key = mapKeyOf(args.getOrNull(1), ctx.heap)
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null) return emitMany(ctx, listOf(SymVal.INT_UNKNOWN))
                if (key != null) {
                    when {
                        key in obj.mapEntries -> return emitMany(ctx, listOf(SymVal.intConst(1L)))
                        obj.mapUnknown != null -> return emitMany(ctx, listOf(SymVal.INT_UNKNOWN))
                        else -> return emitMany(ctx, listOf(SymVal.intConst(0L)))
                    }
                }
                if (obj.mapEntries.isEmpty() && obj.mapUnknown == null) return emitMany(ctx, listOf(SymVal.intConst(0L)))
                listOf(SymVal.INT_UNKNOWN)
            }
            "containsValue" -> {
                if (recv.isDefNonNull && (!rejectsNull || args.getOrNull(1)?.isDefNonNull == true)) ctx.mayThrow = false
                val target = args.getOrNull(1)
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null || target == null) return emitMany(ctx, listOf(SymVal.INT_UNKNOWN))
                var maybeUnknown = obj.mapUnknown != null
                for (mv in obj.mapEntries.values) {
                    when (symValEqualsExact(mv, target, ctx.heap)) {
                        true -> return emitMany(ctx, listOf(SymVal.intConst(1L)))
                        null -> maybeUnknown = true
                        false -> {}
                    }
                }
                listOf(if (maybeUnknown) SymVal.INT_UNKNOWN else SymVal.intConst(0L))
            }
            "size" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                listOf(if (obj != null && obj.mapUnknown == null) SymVal.intConst(obj.mapEntries.size.toLong()) else SymVal.NON_NEG_INT)
            }
            "isEmpty" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                listOf(if (obj != null && obj.mapUnknown == null) SymVal.intConst(if (obj.mapEntries.isEmpty()) 1L else 0L) else SymVal.BOOL_UNKNOWN)
            }
            "get", "getOrDefault" -> {
                if (recv.isDefNonNull && (!rejectsNull || args.getOrNull(1)?.isDefNonNull == true)) ctx.mayThrow = false
                val key = mapKeyOf(args.getOrNull(1), ctx.heap)
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                if (obj == null) return emitMany(ctx, listOf(args.getOrNull(2) ?: SymVal.UNKNOWN))
                if (key != null) {
                    obj.mapEntries[key]?.let { return emitMany(ctx, listOf(it)) }
                    obj.mapUnknown?.let { return emitMany(ctx, listOf(it)) }
                    return emitMany(ctx, listOf(args.getOrNull(2) ?: SymVal.NULL))
                }
                val distinct = LinkedHashSet<SymVal>()
                distinct.addAll(obj.mapEntries.values)
                obj.mapUnknown?.let { distinct.add(it) }
                if (distinct.isNotEmpty()) distinct.toList() else listOf(args.getOrNull(2) ?: SymVal.NULL)
            }
            "remove" -> {
                if (recv.isDefNonNull && (!rejectsNull || args.getOrNull(1)?.isDefNonNull == true)) ctx.mayThrow = false
                val key = mapKeyOf(args.getOrNull(1), ctx.heap)
                var prev = SymVal.NULL
                ctx.updateObj(recv.objId) { obj ->
                    if (key != null) {
                        prev = obj.mapEntries[key] ?: obj.mapUnknown ?: SymVal.NULL
                        obj.copy(mapEntries = obj.mapEntries - key, fields = obj.fields - "\$mk:$key")
                    } else obj
                }
                listOf(prev)
            }
            "clear" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                ctx.updateObj(recv.objId) {
                    it.copy(
                        fields = it.fields.filterKeys { fk -> !fk.startsWith("\$mk:") },
                        mapEntries = emptyMap(),
                        mapUnknown = null,
                        taint = TaintBits.NONE,
                        sourceTags = emptySet()
                    )
                }
                listOf(SymVal.UNKNOWN)
            }
            "equals" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val other = args.getOrNull(1)
                if (other == null || other.isDefNull) return emitMany(ctx, listOf(SymVal.intConst(0L)))
                if (recv.objId >= 0 && recv.objId == other.objId) return emitMany(ctx, listOf(SymVal.intConst(1L)))
                val o0 = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val o1 = other.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (o0 != null && o1 != null && o0.mapUnknown == null && o1.mapUnknown == null) {
                    val d1 = if (o1.concreteClassId >= 0) source.classDescriptor(o1.concreteClassId) else ""
                    if (d1.isNotEmpty() && d1 !in MAP_CLASSES && !d1.contains("Map")) {
                        return emitMany(ctx, listOf(SymVal.intConst(0L)))
                    }
                    if (o0.mapEntries.size != o1.mapEntries.size) return emitMany(ctx, listOf(SymVal.intConst(0L)))
                    for ((k, v0) in o0.mapEntries) {
                        if (k !in o1.mapEntries) return emitMany(ctx, listOf(SymVal.intConst(0L)))
                        val eq = symValEqualsExact(v0, o1.mapEntries[k]!!, ctx.heap)
                        if (eq == false) return emitMany(ctx, listOf(SymVal.intConst(0L)))
                        if (eq == null) return emitMany(ctx, listOf(SymVal.BOOL_UNKNOWN))
                    }
                    return emitMany(ctx, listOf(SymVal.intConst(1L)))
                }
                listOf(SymVal.BOOL_UNKNOWN)
            }
            "hashCode" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val o0 = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (o0 != null && o0.mapUnknown == null) {
                    var sum = 0
                    for ((k, v) in o0.mapEntries) {
                        val kSym = o0.fields["\$mk:$k"] ?: mapKeyToSymVal(k)
                        val kh = if (kSym.isDefNull) 0 else evalObjectHashCode(kSym, ctx.heap) ?: return emitMany(ctx, listOf(SymVal.INT_UNKNOWN))
                        val vh = if (v.isDefNull) 0 else evalObjectHashCode(v, ctx.heap) ?: return emitMany(ctx, listOf(SymVal.INT_UNKNOWN))
                        sum += kh xor vh
                    }
                    return emitMany(ctx, listOf(SymVal.intConst(sum.toLong())))
                }
                listOf(SymVal.INT_UNKNOWN)
            }
            "values", "keySet", "entrySet", "elements", "keys" -> {
                if (recv.isDefNonNull) ctx.mayThrow = false
                val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                val entries = ArrayList<SymVal>()
                if (obj != null) {
                    when (mn) {
                        "values", "elements" -> entries.addAll(obj.mapEntries.values)
                        "keySet", "keys" -> for (k in obj.mapEntries.keys) {
                            entries.add(obj.fields["\$mk:$k"] ?: mapKeyToSymVal(k))
                        }
                        "entrySet" -> {
                            for ((k, v) in obj.mapEntries) {
                                val eid = allocSiteId()
                                val origK = obj.fields["\$mk:$k"] ?: mapKeyToSymVal(k)
                                ctx.heap = ctx.heap.put(
                                    eid,
                                    HeapObj(
                                        concreteClassId = source.classIdOf("Ljava/util/Map\$Entry;"),
                                        fields = mapOf("\$key" to origK, "\$val" to v),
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
        return res?.let { emitMany(ctx, it) }
    }

    private fun modelMapEntry(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        if (recv.isDefNonNull) ctx.mayThrow = false
        val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
        return when (mn) {
            "<init>" -> {
                if (recv.objId >= 0) {
                    val (kVal, vVal) = if (params.size == 1 && params[0] == "Ljava/util/Map\$Entry;") {
                        val otherObj = args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                        (otherObj?.fields?.get("\$key") ?: SymVal.UNKNOWN) to (otherObj?.fields?.get("\$val") ?: SymVal.UNKNOWN)
                    } else {
                        (args.getOrNull(1) ?: SymVal.UNKNOWN) to (args.getOrNull(2) ?: SymVal.UNKNOWN)
                    }
                    val t = DomainOps.combinedTaint(kVal, ctx.heap) or DomainOps.combinedTaint(vVal, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(kVal, ctx.heap) + DomainOps.combinedSourceTags(vVal, ctx.heap)
                    ctx.updateOrCreateObj(recv.objId, source.internClassId(dc)) {
                        it.copy(
                            fields = it.fields + ("\$key" to kVal) + ("\$val" to vVal),
                            taint = it.taint or t,
                            sourceTags = it.sourceTags + tags
                        )
                    }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "getKey" -> emitOne(ctx, obj?.fields?.get("\$key") ?: SymVal(taint = obj?.taint ?: 0L, sourceTags = obj?.sourceTags.orEmpty()))
            "getValue" -> emitOne(ctx, obj?.fields?.get("\$val") ?: SymVal(taint = obj?.taint ?: 0L, sourceTags = obj?.sourceTags.orEmpty()))
            "setValue" -> {
                if (dc == "Ljava/util/AbstractMap\$SimpleImmutableEntry;") {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/UnsupportedOperationException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val newVal = args.getOrNull(1) ?: SymVal.UNKNOWN
                val oldVal = obj?.fields?.get("\$val") ?: SymVal.UNKNOWN
                if (recv.objId >= 0) {
                    val t = DomainOps.combinedTaint(newVal, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(newVal, ctx.heap)
                    ctx.updateObj(recv.objId) {
                        it.copy(fields = it.fields + ("\$val" to newVal), taint = it.taint or t, sourceTags = it.sourceTags + tags)
                    }
                }
                emitOne(ctx, oldVal)
            }
            "equals" -> {
                val other = args.getOrNull(1)
                if (other == null || other.isDefNull) return emitOne(ctx, SymVal.intConst(0L))
                val o2 = if (other.objId >= 0) ctx.heap[other.objId] else null
                if (obj != null && o2 != null) {
                    val kEq = symValEqualsExact(obj.fields["\$key"] ?: SymVal.UNKNOWN, o2.fields["\$key"] ?: SymVal.UNKNOWN, ctx.heap)
                    val vEq = symValEqualsExact(obj.fields["\$val"] ?: SymVal.UNKNOWN, o2.fields["\$val"] ?: SymVal.UNKNOWN, ctx.heap)
                    if (kEq != null && vEq != null) {
                        return emitOne(ctx, SymVal.intConst(if (kEq && vEq) 1L else 0L))
                    }
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "toString" -> {
                val s = formatObjectToString(recv, ctx.heap)
                emitOne(ctx, if (s != null) SymVal.strConst(s) else SymVal.NON_NULL_UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelCollectionFactories(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        if (dc == "Ljava/util/Map;") {
            when (mn) {
                "entry" -> if (args.size >= 2) {
                    val k = args[0]
                    val v = args[1]
                    if (k.isDefNull || v.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId("Ljava/util/AbstractMap\$SimpleImmutableEntry;"),
                            fields = mapOf("\$key" to k, "\$val" to v),
                            taint = DomainOps.combinedTaint(k, ctx.heap) or DomainOps.combinedTaint(v, ctx.heap),
                            sourceTags = DomainOps.combinedSourceTags(k, ctx.heap) + DomainOps.combinedSourceTags(v, ctx.heap),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                "of" -> {
                    val entries = LinkedHashMap<String, SymVal>()
                    var mapUnknown: SymVal? = null
                    var taint = 0L
                    val tags = LinkedHashSet<String>()
                    var i = 0
                    while (i + 1 < args.size) {
                        val k = args[i]
                        val v = args[i + 1]
                        if (k.isDefNull || v.isDefNull) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        taint = taint or DomainOps.combinedTaint(v, ctx.heap)
                        tags.addAll(DomainOps.combinedSourceTags(v, ctx.heap))
                        val kStr = mapKeyOf(k, ctx.heap)
                        if (kStr != null) {
                            if (entries.containsKey(kStr)) {
                                return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            entries[kStr] = v
                        } else {
                            mapUnknown = v
                        }
                        i += 2
                    }
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/Map;"),
                            mapEntries = entries,
                            mapUnknown = mapUnknown,
                            taint = taint,
                            sourceTags = tags,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                "ofEntries" -> {
                    val arrArg = args.firstOrNull() ?: return null
                    if (arrArg.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val arrObj = if (arrArg.objId >= 0) ctx.heap[arrArg.objId] else null
                    val entries = LinkedHashMap<String, SymVal>()
                    var mapUnknown: SymVal? = null
                    var taint = 0L
                    val tags = LinkedHashSet<String>()
                    if (arrObj != null) {
                        val n = arrObj.arrayLength ?: arrObj.arrayElems.size
                        for (k in 0 until minOf(n, 64)) {
                            val elem = arrObj.arrayElems[k] ?: continue
                            if (elem.isDefNull) {
                                return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            val eObj = if (elem.objId >= 0) ctx.heap[elem.objId] else null
                            val ek = eObj?.fields?.get("\$key") ?: SymVal.UNKNOWN
                            val ev = eObj?.fields?.get("\$val") ?: SymVal.UNKNOWN
                            if (ek.isDefNull || ev.isDefNull) {
                                return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            taint = taint or DomainOps.combinedTaint(ev, ctx.heap)
                            tags.addAll(DomainOps.combinedSourceTags(ev, ctx.heap))
                            val kStr = mapKeyOf(ek, ctx.heap)
                            if (kStr != null) {
                                if (entries.containsKey(kStr)) {
                                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                                }
                                entries[kStr] = ev
                            } else {
                                mapUnknown = ev
                            }
                        }
                        if (arrObj.arrayUnknown != null) mapUnknown = SymVal.UNKNOWN
                    } else {
                        mapUnknown = SymVal.UNKNOWN
                    }
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/Map;"),
                            mapEntries = entries,
                            mapUnknown = mapUnknown,
                            taint = taint,
                            sourceTags = tags,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                "copyOf" -> {
                    val other = args.firstOrNull() ?: return null
                    if (other.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val otherObj = if (other.objId >= 0) ctx.heap[other.objId] else null
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/Map;"),
                            mapEntries = otherObj?.mapEntries ?: emptyMap(),
                            mapUnknown = if (otherObj == null) SymVal.UNKNOWN else otherObj.mapUnknown,
                            taint = otherObj?.taint ?: 0L,
                            sourceTags = otherObj?.sourceTags.orEmpty(),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
            }
        }
        if (dc == "Ljava/util/List;" || dc == "Ljava/util/Set;") {
            val isSet = dc == "Ljava/util/Set;"
            val targetCid = source.classIdOf(dc)
            when (mn) {
                "of" -> {
                    val items = ArrayList<SymVal>()
                    var listUnknown: SymVal? = null
                    var taint = 0L
                    val tags = LinkedHashSet<String>()
                    if (params.size == 1 && params[0] == "[Ljava/lang/Object;") {
                        val arrArg = args.firstOrNull() ?: return null
                        if (arrArg.isDefNull) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val arrObj = if (arrArg.objId >= 0) ctx.heap[arrArg.objId] else null
                        if (arrObj != null) {
                            val n = arrObj.arrayLength ?: arrObj.arrayElems.size
                            for (k in 0 until minOf(n, 64)) {
                                val elem = arrObj.arrayElems[k] ?: continue
                                if (elem.isDefNull) {
                                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                                }
                                if (isSet && items.any { symValEqualsExact(it, elem, ctx.heap) == true }) {
                                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                                }
                                items.add(elem)
                                taint = taint or DomainOps.combinedTaint(elem, ctx.heap)
                                tags.addAll(DomainOps.combinedSourceTags(elem, ctx.heap))
                            }
                            if (arrObj.arrayUnknown != null) listUnknown = arrObj.arrayUnknown
                        } else {
                            listUnknown = SymVal.UNKNOWN
                        }
                    } else {
                        for (elem in args) {
                            if (elem.isDefNull) {
                                return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            if (isSet && items.any { symValEqualsExact(it, elem, ctx.heap) == true }) {
                                return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            items.add(elem)
                            taint = taint or DomainOps.combinedTaint(elem, ctx.heap)
                            tags.addAll(DomainOps.combinedSourceTags(elem, ctx.heap))
                        }
                    }
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = targetCid,
                            listEntries = items,
                            listUnknown = listUnknown,
                            taint = taint,
                            sourceTags = tags,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                "copyOf" -> {
                    val other = args.firstOrNull() ?: return null
                    if (other.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val otherObj = if (other.objId >= 0) ctx.heap[other.objId] else null
                    val copied = ArrayList<SymVal>()
                    if (otherObj != null) {
                        for (elem in otherObj.listEntries) {
                            if (elem.isDefNull) {
                                return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            if (!isSet || copied.none { symValEqualsExact(it, elem, ctx.heap) == true }) {
                                copied.add(elem)
                            }
                        }
                    }
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = targetCid,
                            listEntries = copied,
                            listUnknown = if (otherObj == null) SymVal.UNKNOWN else otherObj.listUnknown,
                            taint = otherObj?.taint ?: 0L,
                            sourceTags = otherObj?.sourceTags.orEmpty(),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
            }
        }
        return null
    }

    private fun modelLocale(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        val locCid = source.internClassId("Ljava/util/Locale;")
        fun parseLocaleParts(obj: HeapObj?): Triple<String, String, String> {
            val l = obj?.fields?.get("\$language")?.strVal
            val c = obj?.fields?.get("\$country")?.strVal
            val v = obj?.fields?.get("\$variant")?.strVal
            if (l != null) return Triple(l, c ?: "", v ?: "")
            return when (obj?.stringContent) {
                "ROOT" -> Triple("", "", "")
                "ENGLISH" -> Triple("en", "", "")
                "US" -> Triple("en", "US", "")
                "UK" -> Triple("en", "GB", "")
                "CANADA" -> Triple("en", "CA", "")
                "FRENCH" -> Triple("fr", "", "")
                "FRANCE" -> Triple("fr", "FR", "")
                "GERMAN" -> Triple("de", "", "")
                "GERMANY" -> Triple("de", "DE", "")
                "JAPAN", "JAPANESE" -> Triple("ja", "JP", "")
                "CHINA", "PRC", "SIMPLIFIED_CHINESE" -> Triple("zh", "CN", "")
                else -> Triple("en", "US", "")
            }
        }
        fun allocLocale(lang: String, country: String, variant: String = ""): SymVal {
            val id = allocSiteId()
            val str = buildString {
                append(lang)
                if (country.isNotEmpty() || variant.isNotEmpty()) {
                    append('_').append(country)
                    if (variant.isNotEmpty()) append('_').append(variant)
                }
            }
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = locCid,
                    fields = mapOf(
                        "\$language" to SymVal.strConst(lang),
                        "\$country" to SymVal.strConst(country),
                        "\$variant" to SymVal.strConst(variant)
                    ),
                    stringContent = str,
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
            )
            return SymVal.obj(id)
        }
        return when (mn) {
            "<init>" -> {
                val recv = args.firstOrNull() ?: return null
                ctx.mayThrow = false
                val lang = DomainOps.stringOf(args.getOrNull(1), ctx.heap)?.lowercase() ?: "en"
                val country = DomainOps.stringOf(args.getOrNull(2), ctx.heap)?.uppercase() ?: ""
                val variant = DomainOps.stringOf(args.getOrNull(3), ctx.heap) ?: ""
                val str = buildString {
                    append(lang)
                    if (country.isNotEmpty() || variant.isNotEmpty()) {
                        append('_').append(country)
                        if (variant.isNotEmpty()) append('_').append(variant)
                    }
                }
                if (recv.objId >= 0) {
                    ctx.updateOrCreateObj(recv.objId, locCid) {
                        it.copy(
                            fields = it.fields +
                                ("\$language" to SymVal.strConst(lang)) +
                                ("\$country" to SymVal.strConst(country)) +
                                ("\$variant" to SymVal.strConst(variant)),
                            stringContent = str
                        )
                    }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "getDefault" -> {
                ctx.mayThrow = false
                emitOne(ctx, allocLocale("en", "US"))
            }
            "forLanguageTag" -> {
                ctx.mayThrow = false
                val tag = DomainOps.stringOf(args.firstOrNull(), ctx.heap) ?: "en-US"
                val parts = tag.replace('_', '-').split('-')
                val lang = parts.getOrNull(0)?.lowercase() ?: "en"
                val country = parts.getOrNull(1)?.takeIf { it.length == 2 }?.uppercase() ?: ""
                emitOne(ctx, allocLocale(lang, country))
            }
            "getLanguage" -> {
                ctx.mayThrow = false
                val obj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                emitOne(ctx, SymVal.strConst(parseLocaleParts(obj).first))
            }
            "getCountry" -> {
                ctx.mayThrow = false
                val obj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                emitOne(ctx, SymVal.strConst(parseLocaleParts(obj).second))
            }
            "getVariant" -> {
                ctx.mayThrow = false
                val obj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                emitOne(ctx, SymVal.strConst(parseLocaleParts(obj).third))
            }
            "getScript" -> {
                ctx.mayThrow = false
                emitOne(ctx, SymVal.strConst(""))
            }
            "toLanguageTag" -> {
                ctx.mayThrow = false
                val obj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val (l, c, _) = parseLocaleParts(obj)
                val tag = when {
                    l.isEmpty() -> "und"
                    c.isNotEmpty() -> "$l-$c"
                    else -> l
                }
                emitOne(ctx, SymVal.strConst(tag))
            }
            "toString" -> {
                ctx.mayThrow = false
                val obj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val (l, c, v) = parseLocaleParts(obj)
                val s = buildString {
                    append(l)
                    if (c.isNotEmpty() || v.isNotEmpty()) {
                        append('_').append(c)
                        if (v.isNotEmpty()) append('_').append(v)
                    }
                }
                emitOne(ctx, SymVal.strConst(s))
            }
            "getDisplayLanguage", "getDisplayCountry", "getDisplayName", "getISO3Language", "getISO3Country" -> {
                ctx.mayThrow = false
                val obj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val (l, c, _) = parseLocaleParts(obj)
                val out = when (mn) {
                    "getISO3Language" -> if (l == "en") "eng" else l
                    "getISO3Country" -> if (c == "US") "USA" else c
                    "getDisplayCountry" -> c.ifEmpty { "United States" }
                    else -> l.ifEmpty { "English" }
                }
                emitOne(ctx, SymVal.strConst(out))
            }
            "equals" -> {
                ctx.mayThrow = false
                val o0 = args.getOrNull(0)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val o1 = args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (args.getOrNull(1)?.isDefNull == true) return emitOne(ctx, SymVal.intConst(0L))
                if (o0 != null && o1 != null) {
                    val eq = o1.concreteClassId == locCid && parseLocaleParts(o0) == parseLocaleParts(o1)
                    return emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "hashCode" -> {
                ctx.mayThrow = false
                val obj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                emitOne(ctx, SymVal.intConst(parseLocaleParts(obj).hashCode().toLong()))
            }
            else -> null
        }
    }

    private fun modelReflection(ctx: CallCtx): ModelOutcome? = when (ctx.dc) {
        "Ljava/lang/Class;", "Ljava/lang/ClassLoader;", "Ljava/lang/Package;",
        "Ldalvik/system/DexClassLoader;", "Ldalvik/system/PathClassLoader;" -> {
            modelReflectClassBasic(ctx) ?: modelReflectClassMembers(ctx)
        }
        "Ljava/lang/reflect/Proxy;", "Ljava/lang/reflect/Method;" -> {
            modelReflectMethodAndProxy(ctx) ?: modelReflectCtorAndTypes(ctx)
        }
        "Ljava/lang/reflect/Field;" -> {
            modelReflectField(ctx) ?: modelReflectCtorAndTypes(ctx)
        }
        else -> modelReflectCtorAndTypes(ctx)
    }

    private fun computeClassModifiers(cid: Int): Int {
        val desc = source.classDescriptor(cid)
        if (desc.length == 1) return 0x0411 // PUBLIC | ABSTRACT | FINAL
        if (desc.startsWith("[")) {
            var elemDesc = desc
            while (elemDesc.startsWith("[")) elemDesc = elemDesc.substring(1)
            if (elemDesc.length == 1) return 0x0411
            val elemCid = source.internClassId(elemDesc)
            val elemMods = computeClassModifiers(elemCid)
            return (elemMods and 0x0007) or 0x0410
        }
        if (source.isDefinedInDex(cid)) {
            val rawClassFlags = source.classMeta(cid).accessFlags
            val innerAnno = source.classAnnotations(cid)
                .firstOrNull { it.typeDescriptor == "Ldalvik/annotation/InnerClass;" }
            val innerFlags = (innerAnno?.elements?.get("accessFlags") as? Number)?.toInt()
            val combined = innerFlags ?: rawClassFlags
            val isInterface = (combined and 0x0200) != 0 || (rawClassFlags and 0x0200) != 0
            val mask = if (isInterface) 0x360F else 0x741F
            return (combined and mask) or (if (isInterface) 0x0600 else 0)
        }
        if (desc.startsWith("Ljava/") || desc.startsWith("Ljavax/")) {
            descriptorToHostJavaClass(desc)?.let { return it.modifiers and 0x761F }
        }
        return 0x0001 // PUBLIC default for unknown external class
    }

    private fun hasInvalidFilledNewArray(cid: Int): Boolean {
        if (cid < 0 || !source.isDefinedInDex(cid)) return false
        for (mid in source.classMeta(cid).methodIds) {
            val mm = source.methodMeta(mid)
            if (!mm.hasImplementation) continue
            val ir = source.decodeMethod(mid) ?: continue
            val paramTypeByReg = HashMap<Int, String>(mm.paramDescriptors.size + 1)
            var pWord = 0
            if (!mm.isStatic && pWord < ir.paramRegs.size) {
                paramTypeByReg[ir.paramRegs[pWord]] = source.classDescriptor(cid)
                pWord++
            }
            for (pd in mm.paramDescriptors) {
                if (pWord >= ir.paramRegs.size) break
                paramTypeByReg[ir.paramRegs[pWord]] = pd
                pWord += if (pd == "J" || pd == "D") 2 else 1
            }
            val overwrittenRegs = HashSet<Int>(8)
            for (ins in ir.instructions) {
                if (ins.op == com.droidprobe.app.analysis.ir.IrOp.FILLED_NEW_ARRAY) {
                    val arrDesc = source.classDescriptor(ins.refId)
                    if (arrDesc == "[J" || arrDesc == "[D" || !arrDesc.startsWith("[")) return true
                    if (arrDesc.startsWith("[L") || arrDesc.startsWith("[[")) {
                        val elemCid = source.internClassId(arrDesc.substring(1))
                        val elemRegs = ins.args
                        if (elemRegs != null) {
                            for (r in elemRegs) {
                                if (r in overwrittenRegs) continue
                                val pDesc = paramTypeByReg[r] ?: continue
                                if (pDesc.startsWith("L") || pDesc.startsWith("[")) {
                                    val pCid = source.internClassId(pDesc)
                                    if (!source.isSubclassOfId(pCid, elemCid)) return true
                                } else {
                                    return true
                                }
                            }
                        }
                    }
                }
                if (ins.regA >= 0 && ins.op != com.droidprobe.app.analysis.ir.IrOp.RETURN &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.THROW &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.IF_CMP &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.IF_ZERO &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.SWITCH &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.APUT &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.IPUT &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.SPUT &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.MONITOR_ENTER &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.MONITOR_EXIT &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.FILL_ARRAY_DATA &&
                    ins.op != com.droidprobe.app.analysis.ir.IrOp.CHECK_CAST
                ) {
                    overwrittenRegs.add(ins.regA)
                }
            }
        }
        return false
    }

    private fun resolveBootBoxedStaticField(clsDesc: String, fieldName: String): Pair<String, SymVal>? = when (clsDesc) {
        "Ljava/lang/Boolean;" -> when (fieldName) {
            "TYPE" -> "Ljava/lang/Class;" to SymVal.classConst(source.internClassId("Z"))
            else -> null
        }
        "Ljava/lang/Byte;" -> when (fieldName) {
            "MIN_VALUE" -> "B" to SymVal.intConst(Byte.MIN_VALUE.toLong())
            "MAX_VALUE" -> "B" to SymVal.intConst(Byte.MAX_VALUE.toLong())
            "SIZE" -> "I" to SymVal.intConst(8L)
            "BYTES" -> "I" to SymVal.intConst(1L)
            "TYPE" -> "Ljava/lang/Class;" to SymVal.classConst(source.internClassId("B"))
            else -> null
        }
        "Ljava/lang/Character;" -> when (fieldName) {
            "MIN_VALUE" -> "C" to SymVal.intConst(Char.MIN_VALUE.code.toLong())
            "MAX_VALUE" -> "C" to SymVal.intConst(Char.MAX_VALUE.code.toLong())
            "SIZE" -> "I" to SymVal.intConst(16L)
            "BYTES" -> "I" to SymVal.intConst(2L)
            "TYPE" -> "Ljava/lang/Class;" to SymVal.classConst(source.internClassId("C"))
            else -> null
        }
        "Ljava/lang/Short;" -> when (fieldName) {
            "MIN_VALUE" -> "S" to SymVal.intConst(Short.MIN_VALUE.toLong())
            "MAX_VALUE" -> "S" to SymVal.intConst(Short.MAX_VALUE.toLong())
            "SIZE" -> "I" to SymVal.intConst(16L)
            "BYTES" -> "I" to SymVal.intConst(2L)
            "TYPE" -> "Ljava/lang/Class;" to SymVal.classConst(source.internClassId("S"))
            else -> null
        }
        "Ljava/lang/Integer;" -> when (fieldName) {
            "MIN_VALUE" -> "I" to SymVal.intConst(Int.MIN_VALUE.toLong())
            "MAX_VALUE" -> "I" to SymVal.intConst(Int.MAX_VALUE.toLong())
            "SIZE" -> "I" to SymVal.intConst(32L)
            "BYTES" -> "I" to SymVal.intConst(4L)
            "TYPE" -> "Ljava/lang/Class;" to SymVal.classConst(source.internClassId("I"))
            else -> null
        }
        "Ljava/lang/Long;" -> when (fieldName) {
            "MIN_VALUE" -> "J" to SymVal.intConst(Long.MIN_VALUE)
            "MAX_VALUE" -> "J" to SymVal.intConst(Long.MAX_VALUE)
            "SIZE" -> "I" to SymVal.intConst(64L)
            "BYTES" -> "I" to SymVal.intConst(8L)
            "TYPE" -> "Ljava/lang/Class;" to SymVal.classConst(source.internClassId("J"))
            else -> null
        }
        "Ljava/lang/Float;" -> when (fieldName) {
            "MIN_VALUE" -> "F" to SymVal.intConst(java.lang.Float.floatToRawIntBits(Float.MIN_VALUE).toLong())
            "MAX_VALUE" -> "F" to SymVal.intConst(java.lang.Float.floatToRawIntBits(Float.MAX_VALUE).toLong())
            "NaN" -> "F" to SymVal.intConst(java.lang.Float.floatToRawIntBits(Float.NaN).toLong())
            "POSITIVE_INFINITY" -> "F" to SymVal.intConst(java.lang.Float.floatToRawIntBits(Float.POSITIVE_INFINITY).toLong())
            "NEGATIVE_INFINITY" -> "F" to SymVal.intConst(java.lang.Float.floatToRawIntBits(Float.NEGATIVE_INFINITY).toLong())
            "SIZE" -> "I" to SymVal.intConst(32L)
            "BYTES" -> "I" to SymVal.intConst(4L)
            "TYPE" -> "Ljava/lang/Class;" to SymVal.classConst(source.internClassId("F"))
            else -> null
        }
        "Ljava/lang/Double;" -> when (fieldName) {
            "MIN_VALUE" -> "D" to SymVal.intConst(java.lang.Double.doubleToRawLongBits(Double.MIN_VALUE))
            "MAX_VALUE" -> "D" to SymVal.intConst(java.lang.Double.doubleToRawLongBits(Double.MAX_VALUE))
            "NaN" -> "D" to SymVal.intConst(java.lang.Double.doubleToRawLongBits(Double.NaN))
            "POSITIVE_INFINITY" -> "D" to SymVal.intConst(java.lang.Double.doubleToRawLongBits(Double.POSITIVE_INFINITY))
            "NEGATIVE_INFINITY" -> "D" to SymVal.intConst(java.lang.Double.doubleToRawLongBits(Double.NEGATIVE_INFINITY))
            "SIZE" -> "I" to SymVal.intConst(64L)
            "BYTES" -> "I" to SymVal.intConst(8L)
            "TYPE" -> "Ljava/lang/Class;" to SymVal.classConst(source.internClassId("D"))
            else -> null
        }
        else -> null
    }

    private fun modelReflectClassBasic(ctx: CallCtx): ModelOutcome? {
        val callerMethodId = ctx.callerMethodId
        val callerClassId = ctx.callerClassId
        val rootMethodId = ctx.rootMethodId
        val rootClassId = ctx.rootClassId
        val instrIdx = ctx.instrIdx
        val retDesc = ctx.retDesc
        val emitSinks = ctx.emitSinks
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val isStatic = ctx.isStaticInvoke
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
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
                val isBootAvail = smali != null && isBootClassLoaderOwner(smali) && (
                    (!smali.startsWith("Ljava/") && !smali.startsWith("Ljavax/")) ||
                        try {
                            Class.forName(rawName, false, Any::class.java.classLoader)
                            true
                        } catch (_: ClassNotFoundException) {
                            false
                        } catch (_: LinkageError) {
                            false
                        }
                    )
                if (isConcreteConstant &&
                    (cid < 0 || !source.isDefinedInDex(cid)) && !isBootAvail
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
                if (isConcreteConstant && cid >= 0 && source.isDefinedInDex(cid) && hasInvalidFilledNewArray(cid)) {
                    return ModelOutcome.Throws(
                        exceptionClassId = source.internClassId("Ljava/lang/VerifyError;"),
                        heap = ctx.heap,
                        statics = ctx.statics,
                        cryptoState = ctx.crypto
                    )
                }
                val definitelyFound = isConcreteConstant &&
                    ((cid >= 0 && source.isDefinedInDex(cid)) || isBootAvail)
                val shouldInit = dc == "Ljava/lang/Class;" && mn == "forName" &&
                    cid >= 0 && source.isDefinedInDex(cid) &&
                    (params.size == 1 || args.getOrNull(1)?.intVal != 0L)
                emitReflectHandled(ctx, 
                    SymVal(nullness = Nullness.NON_NULL, strVal = rawName, classId = cid, taint = t, sourceTags = tags),
                    mayThrow = !definitelyFound,
                    initClassId = if (shouldInit) cid else -1
                )
            }
            dc == "Ljava/lang/Class;" && mn == "getClassLoader" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = when {
                    cid >= 0 && source.isDefinedInDex(cid) ->
                        SymVal(nullness = Nullness.NON_NULL, classId = source.internClassId("Ldalvik/system/PathClassLoader;"))
                    cid >= 0 && isBootClassLoaderOwner(source.classDescriptor(cid)) -> SymVal.NULL
                    else -> SymVal.NON_NULL_UNKNOWN
                }
                emitReflectHandled(ctx, res, mayThrow = false)
            }
            ((dc == "Ljava/lang/ClassLoader;" || dc == "Ldalvik/system/DexClassLoader;" || dc == "Ldalvik/system/PathClassLoader;" || dc == "Ljava/lang/Class;") &&
                (mn == "getResourceAsStream" || mn == "getResource" || mn == "getResources")) -> {
                val rawPath = DomainOps.stringOf(args.getOrNull(if (isStatic) 0 else 1), ctx.heap)
                if (mn == "getResources") {
                    val entries = ArrayList<SymVal>(2)
                    if (rawPath != null) {
                        val clean = rawPath.removePrefix("/")
                        if (resources.hasBundledEntry(clean)) {
                            val urlId = allocSiteId()
                            val urlStr = "file:/$clean"
                            ctx.heap = ctx.heap.put(
                                urlId,
                                HeapObj(
                                    concreteClassId = source.classIdOf("Ljava/net/URL;"),
                                    stringContent = urlStr,
                                    taint = TaintBits.BYTE_CONSTANT
                                )
                            )
                            entries.add(SymVal.obj(urlId, TaintBits.BYTE_CONSTANT).copy(strVal = urlStr))
                        }
                    }
                    val enumId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        enumId,
                        HeapObj(
                            concreteClassId = source.classIdOf("Ljava/util/Enumeration;"),
                            fields = mapOf("\$iterIdx" to SymVal.intConst(0L)),
                            listEntries = entries
                        )
                    )
                    return emitReflectHandled(ctx, SymVal.obj(enumId), mayThrow = false)
                }
                if (rawPath != null) {
                    val resolvedPath = if (dc == "Ljava/lang/Class;" && !rawPath.startsWith("/")) {
                        val cid = args.firstOrNull()?.classId ?: -1
                        val pkgPrefix = if (cid >= 0) {
                            val d = source.classDescriptor(cid).removePrefix("L").removeSuffix(";")
                            val slash = d.lastIndexOf('/')
                            if (slash >= 0) d.substring(0, slash + 1) else ""
                        } else ""
                        pkgPrefix + rawPath
                    } else {
                        rawPath.removePrefix("/")
                    }
                    if (mn == "getResourceAsStream") {
                        val text = resources.resolveBundledTextResource(resolvedPath)
                            ?: resources.resolveBundledTextResource(rawPath.removePrefix("/"))
                        if (text != null) {
                            val id = allocSiteId()
                            ctx.heap = ctx.heap.put(
                                id,
                                HeapObj(
                                    concreteClassId = source.classIdOf("Ljava/io/ByteArrayInputStream;"),
                                    stringContent = text,
                                    taint = TaintBits.BYTE_CONSTANT
                                )
                            )
                            return emitReflectHandled(ctx, SymVal.obj(id, TaintBits.BYTE_CONSTANT), mayThrow = false)
                        }
                        if (resources.bundledEntryNames.isNotEmpty() && !resources.hasBundledEntry(resolvedPath) && !resources.hasBundledEntry(rawPath)) {
                            return emitReflectHandled(ctx, SymVal.NULL, mayThrow = false)
                        }
                    } else {
                        val hitPath = when {
                            resources.hasBundledEntry(resolvedPath) -> resolvedPath
                            resources.hasBundledEntry(rawPath) -> rawPath.removePrefix("/")
                            else -> null
                        }
                        if (hitPath != null) {
                            val id = allocSiteId()
                            val urlStr = "file:/$hitPath"
                            ctx.heap = ctx.heap.put(
                                id,
                                HeapObj(
                                    concreteClassId = source.classIdOf("Ljava/net/URL;"),
                                    stringContent = urlStr,
                                    taint = TaintBits.BYTE_CONSTANT
                                )
                            )
                            return emitReflectHandled(ctx, SymVal.obj(id, TaintBits.BYTE_CONSTANT).copy(strVal = urlStr), mayThrow = false)
                        }
                        if (resources.bundledEntryNames.isNotEmpty()) {
                            return emitReflectHandled(ctx, SymVal.NULL, mayThrow = false)
                        }
                    }
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/Class;" && (mn == "getName" || mn == "getCanonicalName" || mn == "getSimpleName") -> {
                val recv = args.firstOrNull()
                val out = if (recv != null && recv.classId >= 0) {
                    val desc = source.classDescriptor(recv.classId)
                    fun formatType(d: String, style: String): String {
                        if (d.startsWith("[")) {
                            return if (style == "getName") {
                                d.replace('/', '.')
                            } else {
                                formatType(d.substring(1), style) + "[]"
                            }
                        }
                        val prim = when (d) {
                            "Z" -> "boolean"
                            "B" -> "byte"
                            "C" -> "char"
                            "S" -> "short"
                            "I" -> "int"
                            "J" -> "long"
                            "F" -> "float"
                            "D" -> "double"
                            "V" -> "void"
                            else -> null
                        }
                        if (prim != null) return prim
                        val jn = DexBytecodeSource.smaliToJava(d)
                        return when (style) {
                            "getCanonicalName" -> jn.replace('$', '.')
                            "getSimpleName" -> jn.substringAfterLast('.').substringAfterLast('$')
                            else -> jn
                        }
                    }
                    formatType(desc, mn)
                } else {
                    DomainOps.stringOf(recv, ctx.heap)?.let { if (mn == "getSimpleName") it.substringAfterLast('.').substringAfterLast('$') else it }
                }
                emitReflectHandled(ctx, if (out != null) SymVal.strConst(out) else SymVal.UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/Class;" && mn == "toString" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val out = if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    val prim = when (desc) {
                        "Z" -> "boolean"; "B" -> "byte"; "C" -> "char"; "S" -> "short"
                        "I" -> "int"; "J" -> "long"; "F" -> "float"; "D" -> "double"; "V" -> "void"
                        else -> null
                    }
                    when {
                        prim != null -> prim
                        desc.startsWith("[") -> "class ${desc.replace('/', '.')}"
                        else -> {
                            val jn = DexBytecodeSource.smaliToJava(desc)
                            val isIface = source.isDefinedInDex(cid) && (source.classMeta(cid).accessFlags and 0x0200) != 0
                            if (isIface) "interface $jn" else "class $jn"
                        }
                    }
                } else null
                emitReflectHandled(ctx, if (out != null) SymVal.strConst(out) else SymVal.UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/Class;" && (mn == "getPackage" || mn == "getPackageName") -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    if (mn == "getPackageName") {
                        var elemDesc = desc
                        while (elemDesc.startsWith("[")) elemDesc = elemDesc.substring(1)
                        val pkgName = when {
                            elemDesc.length == 1 -> "java.lang"
                            elemDesc.startsWith("L") && elemDesc.endsWith(";") -> {
                                val jn = DexBytecodeSource.smaliToJava(elemDesc)
                                val lastDot = jn.lastIndexOf('.')
                                if (lastDot > 0) jn.substring(0, lastDot) else ""
                            }
                            else -> ""
                        }
                        return emitReflectHandled(ctx, SymVal.strConst(pkgName), mayThrow = false)
                    } else {
                        if (desc.length == 1 || desc.startsWith("[")) {
                            return emitReflectHandled(ctx, SymVal.NULL, mayThrow = false)
                        }
                        val jn = DexBytecodeSource.smaliToJava(desc)
                        val lastDot = jn.lastIndexOf('.')
                        if (lastDot <= 0) {
                            return emitReflectHandled(ctx, SymVal.NULL, mayThrow = false)
                        }
                        val pkgName = jn.substring(0, lastDot)
                        val pid = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            pid,
                            HeapObj(
                                concreteClassId = source.internClassId("Ljava/lang/Package;"),
                                fields = mapOf("\$name" to SymVal.strConst(pkgName)),
                                stringContent = pkgName
                            )
                        )
                        return emitReflectHandled(ctx, SymVal.obj(pid), mayThrow = false)
                    }
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/Package;" -> {
                val recv = args.firstOrNull()
                val obj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val pkgName = obj?.fields?.get("\$name")?.strVal ?: obj?.stringContent
                when (mn) {
                    "getName" -> emitReflectHandled(ctx, if (pkgName != null) SymVal.strConst(pkgName) else SymVal.NON_NULL_UNKNOWN, mayThrow = false)
                    "toString" -> emitReflectHandled(ctx, if (pkgName != null) SymVal.strConst("package $pkgName") else SymVal.NON_NULL_UNKNOWN, mayThrow = false)
                    "hashCode" -> emitReflectHandled(ctx, if (pkgName != null) SymVal.intConst(pkgName.hashCode().toLong()) else SymVal.INT_UNKNOWN, mayThrow = false)
                    "equals" -> {
                        val other = args.getOrNull(1)
                        val otherObj = other?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                        val otherName = otherObj?.fields?.get("\$name")?.strVal ?: otherObj?.stringContent
                        val eq = when {
                            other?.isDefNull == true -> 0L
                            pkgName != null && otherName != null -> if (pkgName == otherName) 1L else 0L
                            else -> null
                        }
                        emitReflectHandled(ctx, if (eq != null) SymVal.intConst(eq) else SymVal.BOOL_UNKNOWN, mayThrow = false)
                    }
                    else -> emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/Class;" && (mn == "getAnnotation" || mn == "getDeclaredAnnotation" ||
                mn == "getAnnotations" || mn == "getDeclaredAnnotations" ||
                mn == "getAnnotationsByType" || mn == "getDeclaredAnnotationsByType" ||
                mn == "isAnnotationPresent") -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0 && source.isDefinedInDex(cid)) {
                    emitReflectHandled(ctx, modelAnnotatedElement(mn, targetClassId = cid, targetMethodId = -1, args = args, ctx = ctx, allocSiteId = allocSiteId), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, if (mn == "isAnnotationPresent") SymVal.BOOL_UNKNOWN else SymVal.UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/Class;" && mn == "isArray" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) SymVal.intConst(if (source.classDescriptor(cid).startsWith("[")) 1L else 0L) else SymVal.INT_UNKNOWN
                emitReflectHandled(ctx, res)
            }
            dc == "Ljava/lang/Class;" && mn == "isPrimitive" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) SymVal.intConst(if (source.classDescriptor(cid).length == 1) 1L else 0L) else SymVal.INT_UNKNOWN
                emitReflectHandled(ctx, res)
            }
            dc == "Ljava/lang/Class;" && mn == "isInterface" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    val isIf = when {
                        desc.length == 1 || desc.startsWith("[") -> false
                        source.isDefinedInDex(cid) -> (source.classMeta(cid).accessFlags and 0x0200) != 0
                        else -> (computeClassModifiers(cid) and 0x0200) != 0
                    }
                    SymVal.intConst(if (isIf) 1L else 0L)
                } else SymVal.INT_UNKNOWN
                emitReflectHandled(ctx, res, mayThrow = false)
            }
            dc == "Ljava/lang/Class;" && mn == "getModifiers" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) SymVal.intConst(computeClassModifiers(cid).toLong()) else SymVal.INT_UNKNOWN
                emitReflectHandled(ctx, res, mayThrow = false)
            }
            dc == "Ljava/lang/Class;" && mn == "isSynthetic" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) {
                    val syn = source.isDefinedInDex(cid) && (source.classMeta(cid).accessFlags and 0x1000) != 0
                    SymVal.intConst(if (syn) 1L else 0L)
                } else SymVal.BOOL_UNKNOWN
                emitReflectHandled(ctx, res, mayThrow = false)
            }
            dc == "Ljava/lang/Class;" && mn == "isAnnotation" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) {
                    val ann = source.isDefinedInDex(cid) && (source.classMeta(cid).accessFlags and 0x2000) != 0
                    SymVal.intConst(if (ann) 1L else 0L)
                } else SymVal.BOOL_UNKNOWN
                emitReflectHandled(ctx, res, mayThrow = false)
            }
            dc == "Ljava/lang/Class;" && mn == "isMemberClass" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    val simple = desc.substringAfterLast('/').removeSuffix(";")
                    val lastDollar = simple.lastIndexOf('$')
                    val isMem = !desc.startsWith("[") && lastDollar > 0 &&
                        lastDollar < simple.length - 1 &&
                        !simple[lastDollar + 1].isDigit()
                    SymVal.intConst(if (isMem) 1L else 0L)
                } else SymVal.BOOL_UNKNOWN
                emitReflectHandled(ctx, res, mayThrow = false)
            }
            dc == "Ljava/lang/Class;" && mn == "isEnum" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                val res = if (cid >= 0) {
                    val isE = if (source.isDefinedInDex(cid)) {
                        (source.classMeta(cid).accessFlags and 0x4000) != 0 && source.isSubclassOf(cid, "Ljava/lang/Enum;")
                    } else {
                        resolveBootEnumConstants(source.classDescriptor(cid)) != null
                    }
                    SymVal.intConst(if (isE) 1L else 0L)
                } else SymVal.BOOL_UNKNOWN
                emitReflectHandled(ctx, res, mayThrow = false)
            }
            dc == "Ljava/lang/Class;" && mn == "getEnumConstants" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    if (!source.isDefinedInDex(cid)) {
                        val bootConsts = resolveBootEnumConstants(desc)
                        if (bootConsts != null) {
                            val arrId = allocSiteId()
                            var elems = PersistentIntMap.empty<SymVal>()
                            for ((idx, pair) in bootConsts.withIndex()) {
                                val eOid = allocSiteId()
                                ctx.heap = ctx.heap.put(
                                    eOid,
                                    HeapObj(
                                        concreteClassId = cid,
                                        fields = mapOf(
                                            "\$enumName" to SymVal.strConst(pair.first),
                                            "\$enumOrdinal" to SymVal.intConst(pair.second.toLong())
                                        ),
                                        stringContent = pair.first
                                    )
                                )
                                elems = elems.put(idx, SymVal.obj(eOid))
                            }
                            ctx.heap = ctx.heap.put(
                                arrId,
                                HeapObj(
                                    concreteClassId = source.internClassId("[$desc"),
                                    arrayElems = elems,
                                    arrayLength = bootConsts.size,
                                    flags = ObjFlags.FRESH_LOCAL_NEW
                                )
                            )
                            return emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                        }
                        return emitReflectHandled(ctx, SymVal.NULL, mayThrow = false)
                    } else if ((source.classMeta(cid).accessFlags and 0x4000) != 0 && source.isSubclassOf(cid, "Ljava/lang/Enum;")) {
                        val arrDesc = "[$desc"
                        val valuesSig = source.internSignature("values", emptyList(), arrDesc)
                        val valuesRes = source.resolveMethodDetailed(cid, valuesSig, isInterfaceStart = false, wantStatic = true)
                        val valuesMid = (valuesRes as? DexBytecodeSource.MethodResolution.Concrete)?.methodId ?: -1
                        if (valuesMid >= 0) {
                            return ModelOutcome.DispatchDex(
                                targetMethodIds = intArrayOf(valuesMid),
                                callArgs = emptyList(),
                                heap = ctx.heap,
                                statics = ctx.statics,
                                cryptoState = ctx.crypto
                            )
                        }
                        // Fallback for R8-shrunk enums whose values() method was stripped or renamed:
                        // inspect static $VALUES array or static enum constant fields initialized by <clinit>.
                        val clsMeta = source.classMeta(cid)
                        for (fid in clsMeta.fieldIds) {
                            val fm = source.fieldMeta(fid)
                            if (fm.isStatic && fm.typeDescriptor == arrDesc) {
                                val sv = ctx.statics[fid]
                                val arrObj = sv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                                if (arrObj != null && arrObj.arrayLength != null) {
                                    val cloneId = allocSiteId()
                                    ctx.heap = ctx.heap.put(cloneId, arrObj.copy(flags = ObjFlags.FRESH_LOCAL_NEW))
                                    return emitReflectHandled(ctx, SymVal.obj(cloneId), mayThrow = false)
                                }
                            }
                        }
                        val enumFieldVals = ArrayList<Pair<Long, SymVal>>()
                        for (fid in clsMeta.fieldIds) {
                            val fm = source.fieldMeta(fid)
                            if (fm.isStatic && fm.typeDescriptor == desc) {
                                val sv = ctx.statics[fid] ?: continue
                                if (sv.objId >= 0) {
                                    val ord = ctx.heap[sv.objId]?.fields?.get("\$enumOrdinal")?.intVal ?: enumFieldVals.size.toLong()
                                    enumFieldVals.add(ord to sv)
                                }
                            }
                        }
                        if (enumFieldVals.isNotEmpty()) {
                            enumFieldVals.sortBy { it.first }
                            val arrId = allocSiteId()
                            var elems = PersistentIntMap.empty<SymVal>()
                            for (i in enumFieldVals.indices) {
                                elems = elems.put(i, enumFieldVals[i].second)
                            }
                            ctx.heap = ctx.heap.put(
                                arrId,
                                HeapObj(
                                    concreteClassId = source.internClassId(arrDesc),
                                    arrayElems = elems,
                                    arrayLength = enumFieldVals.size,
                                    flags = ObjFlags.FRESH_LOCAL_NEW
                                )
                            )
                            return emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                        }
                        if (source.getClinitMethodId(cid) >= 0) {
                            return emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false, initClassId = cid)
                        }
                    } else {
                        return emitReflectHandled(ctx, SymVal.NULL, mayThrow = false)
                    }
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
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
                emitReflectHandled(ctx, res)
            }
            dc == "Ljava/lang/Class;" && (mn == "getEnclosingClass" || mn == "getDeclaringClass") -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    val idx = desc.lastIndexOf('$')
                    if (idx > 0 && !desc.startsWith("[")) {
                        val encDesc = desc.substring(0, idx) + ";"
                        val encId = source.classIdOf(encDesc)
                        if (encId >= 0) return emitReflectHandled(ctx, SymVal.classConst(encId))
                    }
                    return emitReflectHandled(ctx, SymVal.NULL)
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "getEnclosingMethod" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val simple = source.classDescriptor(cid).substringAfterLast('/').removeSuffix(";")
                    val lastSeg = simple.substringAfterLast('$', "")
                    if (lastSeg.isEmpty() || !lastSeg.all { it.isDigit() }) return emitReflectHandled(ctx, SymVal.NULL)
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "getEnclosingConstructor" -> emitReflectHandled(ctx, SymVal.NULL)
            else -> modelReflectClassHierarchy(ctx)
        }
    }

    private fun modelReflectClassHierarchy(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        return when {
            dc == "Ljava/lang/Class;" && mn == "getSuperclass" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    when {
                        desc == "Ljava/lang/Object;" || desc.length == 1 -> return emitReflectHandled(ctx, SymVal.NULL, mayThrow = false)
                        desc.startsWith("[") -> return emitReflectHandled(ctx, SymVal.classConst(source.internClassId("Ljava/lang/Object;")), mayThrow = false)
                        source.isDefinedInDex(cid) -> {
                            val cm = source.classMeta(cid)
                            if ((cm.accessFlags and 0x0200) != 0) return emitReflectHandled(ctx, SymVal.NULL, mayThrow = false)
                            val sup = cm.superClassId
                            return emitReflectHandled(ctx, if (sup >= 0) SymVal.classConst(sup) else SymVal.NULL, mayThrow = false)
                        }
                        else -> {
                            val supDesc = resolveBootSuperclassDescriptor(desc)
                            if (supDesc != null) {
                                return emitReflectHandled(ctx, 
                                    if (supDesc.isEmpty()) SymVal.NULL else SymVal.classConst(source.internClassId(supDesc)),
                                    mayThrow = false
                                )
                            }
                        }
                    }
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "getGenericSuperclass" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    when {
                        desc == "Ljava/lang/Object;" || desc.length == 1 -> return emitReflectHandled(ctx, SymVal.NULL, mayThrow = false)
                        desc.startsWith("[") -> return emitReflectHandled(ctx, SymVal.classConst(source.internClassId("Ljava/lang/Object;")), mayThrow = false)
                        source.isDefinedInDex(cid) -> {
                            val cm = source.classMeta(cid)
                            if ((cm.accessFlags and 0x0200) != 0) return emitReflectHandled(ctx, SymVal.NULL, mayThrow = false)
                            val sig = source.classGenericSignature(cid)
                            if (sig != null) {
                                val pos = intArrayOf(0)
                                skipGenericTypeParameters(sig, pos)
                                val parsed = parseGenericType(sig, pos, ctx, allocSiteId)
                                if (parsed != null) return emitReflectHandled(ctx, parsed, mayThrow = false)
                            }
                            val sup = cm.superClassId
                            return emitReflectHandled(ctx, if (sup >= 0) SymVal.classConst(sup) else SymVal.NULL, mayThrow = false)
                        }
                        else -> {
                            val supDesc = resolveBootSuperclassDescriptor(desc)
                            if (supDesc != null) {
                                return emitReflectHandled(ctx, 
                                    if (supDesc.isEmpty()) SymVal.NULL else SymVal.classConst(source.internClassId(supDesc)),
                                    mayThrow = false
                                )
                            }
                        }
                    }
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "getInterfaces" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0 && source.isDefinedInDex(cid)) {
                    val ifaces = source.classMeta(cid).interfaceIds
                    var elems = PersistentIntMap.empty<SymVal>()
                    for (k in ifaces.indices) {
                        elems = elems.put(k, SymVal.classConst(ifaces[k]))
                    }
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        arrId,
                        HeapObj(
                            concreteClassId = source.internClassId("[Ljava/lang/Class;"),
                            arrayElems = elems,
                            arrayLength = ifaces.size,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "getGenericInterfaces" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    if (desc.length == 1) {
                        val arrId = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            arrId,
                            HeapObj(
                                concreteClassId = source.internClassId("[Ljava/lang/reflect/Type;"),
                                arrayElems = PersistentIntMap.empty(),
                                arrayLength = 0,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                        return emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                    }
                    if (source.isDefinedInDex(cid)) {
                        val sig = source.classGenericSignature(cid)
                        val ifaceSyms = ArrayList<SymVal>()
                        if (sig != null) {
                            val pos = intArrayOf(0)
                            skipGenericTypeParameters(sig, pos)
                            // Skip SuperclassSignature
                            parseGenericType(sig, pos, ctx, allocSiteId)
                            while (pos[0] < sig.length) {
                                val prev = pos[0]
                                val ifaceSym = parseGenericType(sig, pos, ctx, allocSiteId) ?: break
                                ifaceSyms.add(ifaceSym)
                                if (pos[0] <= prev) break
                            }
                        }
                        if (ifaceSyms.isEmpty()) {
                            for (iid in source.classMeta(cid).interfaceIds) {
                                ifaceSyms.add(SymVal.classConst(iid))
                            }
                        }
                        var elems = PersistentIntMap.empty<SymVal>()
                        for (k in ifaceSyms.indices) elems = elems.put(k, ifaceSyms[k])
                        val arrId = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            arrId,
                            HeapObj(
                                concreteClassId = source.internClassId("[Ljava/lang/reflect/Type;"),
                                arrayElems = elems,
                                arrayLength = ifaceSyms.size,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                        return emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                    }
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "getTypeParameters" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0 && source.isDefinedInDex(cid) && !source.classMeta(cid).hasTypeParameters) {
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        arrId,
                        HeapObj(
                            concreteClassId = source.internClassId("[Ljava/lang/reflect/TypeVariable;"),
                            arrayElems = PersistentIntMap.empty(),
                            arrayLength = 0,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "getComponentType" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    if (!desc.startsWith("[")) return emitReflectHandled(ctx, SymVal.NULL)
                    val compCid = source.classIdOf(desc.substring(1))
                    if (compCid >= 0) return emitReflectHandled(ctx, SymVal.classConst(compCid))
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && mn == "isAssignableFrom" -> {
                val recvCid = args.firstOrNull()?.classId ?: -1
                val otherCid = args.getOrNull(1)?.classId ?: -1
                val res = if (recvCid >= 0 && otherCid >= 0) {
                    SymVal.intConst(if (source.isSubclassOfId(otherCid, recvCid)) 1L else 0L)
                } else SymVal.INT_UNKNOWN
                emitReflectHandled(ctx, res)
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
                emitReflectHandled(ctx, res)
            }
            dc == "Ljava/lang/Class;" && mn == "newInstance" -> {
                val recv = args.firstOrNull()
                val cid = recv?.classId?.takeIf { it >= 0 }
                    ?: DomainOps.stringOf(recv, ctx.heap)?.let { source.classIdOf(DexBytecodeSource.javaToSmali(it)) }?.takeIf { it >= 0 }
                if (cid != null) {
                    if (source.isDefinedInDex(cid) && (source.classMeta(cid).accessFlags and 0x0600) != 0) {
                        return ModelOutcome.Throws(
                            exceptionClassId = source.internClassId("Ljava/lang/InstantiationException;"),
                            heap = ctx.heap,
                            statics = ctx.statics,
                            cryptoState = ctx.crypto
                        )
                    }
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
                    return emitReflectHandled(ctx, SymVal.obj(id), mayThrow = false)
                }
                val rawName = DomainOps.stringOf(recv, ctx.heap)
                if (rawName != null) {
                    val id = allocSiteId()
                    val desc = DexBytecodeSource.javaToSmali(rawName)
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.classIdOf(desc), stringContent = desc))
                    return emitReflectHandled(ctx, SymVal.obj(id))
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelReflectClassMembers(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        return when {
            dc == "Ljava/lang/Class;" && (mn == "getMethod" || mn == "getDeclaredMethod") -> {
                val recv = args.firstOrNull()
                val targetCid = recv?.classId?.takeIf { it >= 0 }
                    ?: DomainOps.stringOf(recv, ctx.heap)?.let { source.classIdOf(DexBytecodeSource.javaToSmali(it)) }?.takeIf { it >= 0 }
                val mName = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                val paramTypesArg = args.getOrNull(2)
                val pTypesObj = paramTypesArg?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val paramCount = pTypesObj?.arrayLength ?: pTypesObj?.arrayElems?.size
                var exactParamDescs: List<String>? = null
                if (paramTypesArg == null || paramTypesArg.isDefNull) {
                    exactParamDescs = emptyList()
                } else if (pTypesObj != null && pTypesObj.arrayLength != null) {
                    val pList = ArrayList<String>(pTypesObj.arrayLength)
                    var allKnown = true
                    for (k in 0 until pTypesObj.arrayLength) {
                        val pcid = pTypesObj.arrayElems[k]?.classId ?: -1
                        if (pcid >= 0) pList.add(source.classDescriptor(pcid)) else { allKnown = false; break }
                    }
                    if (allKnown) exactParamDescs = pList
                }
                var foundMid = -1
                if (targetCid != null && source.isDefinedInDex(targetCid) && mName != null && exactParamDescs != null) {
                    fun matchesMethod(mm: com.droidprobe.app.analysis.ir.IrMethodMeta): Boolean {
                        if (mm.name != mName || mm.paramDescriptors.size != exactParamDescs.size) return false
                        for (k in exactParamDescs.indices) {
                            if (mm.paramDescriptors[k] != exactParamDescs[k]) return false
                        }
                        return true
                    }
                    if (mn == "getDeclaredMethod") {
                        for (mid in source.classMeta(targetCid).methodIds) {
                            val mm = source.methodMeta(mid)
                            if (mm.isDeclared && !mm.isConstructor && !mm.isClinit && matchesMethod(mm)) {
                                foundMid = mid
                                break
                            }
                        }
                        if (foundMid < 0) {
                            return ModelOutcome.Throws(
                                exceptionClassId = source.internClassId("Ljava/lang/NoSuchMethodException;"),
                                heap = ctx.heap,
                                statics = ctx.statics,
                                cryptoState = ctx.crypto
                            )
                        }
                    } else {
                        var cur: Int = targetCid
                        val visitedCids = HashSet<Int>(8)
                        var hasBootSuper = false
                        while (cur >= 0 && visitedCids.add(cur)) {
                            val cm = source.classMeta(cur)
                            if (!cm.isDefinedInDex) {
                                if (cm.descriptor != "Ljava/lang/Object;") hasBootSuper = true
                                break
                            }
                            for (mid in cm.methodIds) {
                                val mm = source.methodMeta(mid)
                                if (mm.isDeclared && mm.isPublic && !mm.isConstructor && !mm.isClinit && matchesMethod(mm)) {
                                    foundMid = mid
                                    break
                                }
                            }
                            if (foundMid >= 0) break
                            cur = cm.superClassId
                        }
                        if (foundMid < 0) {
                            val ifaces = ArrayList<Int>(source.ancestorIds(targetCid).asList())
                            for (ic in ifaces) {
                                if (!source.isDefinedInDex(ic)) continue
                                for (mid in source.classMeta(ic).methodIds) {
                                    val mm = source.methodMeta(mid)
                                    if (mm.isDeclared && mm.isPublic && !mm.isConstructor && !mm.isClinit && matchesMethod(mm)) {
                                        foundMid = mid
                                        break
                                    }
                                }
                                if (foundMid >= 0) break
                            }
                        }
                        if (foundMid < 0 && !hasBootSuper && mName !in setOf("toString", "equals", "hashCode", "getClass", "wait", "notify", "notifyAll")) {
                            return ModelOutcome.Throws(
                                exceptionClassId = source.internClassId("Ljava/lang/NoSuchMethodException;"),
                                heap = ctx.heap,
                                statics = ctx.statics,
                                cryptoState = ctx.crypto
                            )
                        }
                    }
                }
                var foundBootMethod: java.lang.reflect.Method? = null
                if (foundMid < 0 && targetCid != null && !source.isDefinedInDex(targetCid) && mName != null && exactParamDescs != null) {
                    foundBootMethod = lookupHostBootMethod(source.classDescriptor(targetCid), mName, exactParamDescs, declared = mn == "getDeclaredMethod")
                }
                val id = allocSiteId()
                val t = DomainOps.combinedTaint(recv, ctx.heap) or DomainOps.combinedTaint(args.getOrNull(1), ctx.heap)
                val fields = HashMap<String, SymVal>()
                if (foundMid >= 0) {
                    fields["\$cls"] = SymVal.classConst(source.methodMeta(foundMid).definingClassId)
                    fields["\$methodId"] = SymVal.intConst(foundMid.toLong())
                } else if (foundBootMethod != null) {
                    fields["\$cls"] = SymVal.classConst(source.internClassId(javaClassToDescriptor(foundBootMethod.declaringClass)))
                    fields["\$bootModifiers"] = SymVal.intConst((foundBootMethod.modifiers and 0xFFFF).toLong())
                    fields["\$bootRetDesc"] = SymVal.strConst(javaClassToDescriptor(foundBootMethod.returnType))
                    fields["\$bootParamDescs"] = SymVal.strConst(foundBootMethod.parameterTypes.joinToString(",") { javaClassToDescriptor(it) })
                } else if (recv != null) {
                    fields["\$cls"] = recv
                }
                if (mName != null) fields["\$name"] = SymVal.strConst(mName)
                if (paramTypesArg != null) fields["\$paramTypes"] = paramTypesArg
                if (paramCount != null) fields["\$paramCount"] = SymVal.intConst(paramCount.toLong())
                ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/lang/reflect/Method;"), fields = fields, taint = t))
                emitReflectHandled(ctx, SymVal.obj(id, t), mayThrow = foundMid < 0 && foundBootMethod == null)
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
                    emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.UNKNOWN)
                }
            }
            dc == "Ljava/lang/Class;" && (mn == "getDeclaredClasses" || mn == "getClasses") -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    val prefix = if (!desc.startsWith("[") && desc.endsWith(";")) desc.removeSuffix(";") + "$" else null
                    val onlyPublic = mn == "getClasses"
                    val nested = ArrayList<SymVal>()
                    if (prefix != null && source.isDefinedInDex(cid)) {
                        for (dcid in source.dexClassIds) {
                            val d = source.classDescriptor(dcid)
                            if (d.startsWith(prefix)) {
                                val rest = d.substring(prefix.length, d.length - 1)
                                if (rest.isNotEmpty() && '$' !in rest && !rest[0].isDigit()) {
                                    if (!onlyPublic || (source.classMeta(dcid).accessFlags and 0x0001) != 0) {
                                        nested.add(SymVal.classConst(dcid))
                                    }
                                }
                            }
                        }
                    }
                    var elems = PersistentIntMap.empty<SymVal>()
                    for (k in nested.indices) elems = elems.put(k, nested[k])
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        arrId,
                        HeapObj(
                            concreteClassId = source.internClassId("[Ljava/lang/Class;"),
                            arrayElems = elems,
                            arrayLength = nested.size,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/Class;" && (mn == "getField" || mn == "getDeclaredField") -> {
                val recv = args.firstOrNull()
                val fName = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                val id = allocSiteId()
                val fields = HashMap<String, SymVal>()
                if (recv != null) fields["\$cls"] = recv
                if (fName != null) fields["\$name"] = SymVal.strConst(fName)
                val recvDesc = when {
                    recv != null && recv.classId >= 0 -> source.classDescriptor(recv.classId)
                    recv?.strVal != null -> DexBytecodeSource.javaToSmali(recv.strVal)
                    else -> null
                }
                val bootBoxField = if (recvDesc != null && fName != null) resolveBootBoxedStaticField(recvDesc, fName) else null
                var definitelyExists = recvDesc == "Landroid/os/Build\$VERSION;" && fName == "SDK_INT"
                if (bootBoxField != null) {
                    fields["\$type"] = SymVal.classConst(source.internClassId(bootBoxField.first))
                    fields["\$modifiers"] = SymVal.intConst(0x19L) // public static final
                    definitelyExists = true
                } else if (recvDesc == "Lsun/misc/Unsafe;" && fName == "theUnsafe") {
                    val uCid = source.internClassId("Lsun/misc/Unsafe;")
                    fields["\$type"] = SymVal.classConst(uCid)
                    fields["\$modifiers"] = SymVal.intConst(0x1AL) // private static final
                    definitelyExists = true
                } else if (recv != null && recv.classId >= 0 && fName != null && source.isDefinedInDex(recv.classId)) {
                    var curCid = recv.classId
                    val publicOnly = mn == "getField"
                    var hasBootSuper = false
                    val visited = HashSet<Int>()
                    var found = false
                    while (curCid >= 0 && visited.add(curCid)) {
                        if (!source.isDefinedInDex(curCid)) {
                            if (source.classDescriptor(curCid) != "Ljava/lang/Object;") hasBootSuper = true
                            break
                        }
                        val meta = source.classMeta(curCid)
                        for (fid in meta.fieldIds) {
                            val fm = source.fieldMeta(fid)
                            if (fm.name == fName && (!publicOnly || (fm.accessFlags and 0x0001) != 0)) {
                                fields["\$cls"] = SymVal.classConst(curCid)
                                fields["\$type"] = SymVal.classConst(source.internClassId(fm.typeDescriptor))
                                val mods = if (fm.accessFlags != 0) fm.accessFlags else {
                                    (if (fm.isStatic) 0x8 else 0) or (if (fm.isFinal) 0x10 else 0)
                                }
                                fields["\$modifiers"] = SymVal.intConst(mods.toLong())
                                definitelyExists = true
                                found = true
                                break
                            }
                        }
                        if (found || !publicOnly) break
                        // Check superinterfaces for public fields too (JLS §8.3)
                        for (ifaceCid in meta.interfaceIds) {
                            if (source.isDefinedInDex(ifaceCid)) {
                                for (fid in source.classMeta(ifaceCid).fieldIds) {
                                    val fm = source.fieldMeta(fid)
                                    if (fm.name == fName && (fm.accessFlags and 0x0001) != 0) {
                                        fields["\$cls"] = SymVal.classConst(ifaceCid)
                                        fields["\$type"] = SymVal.classConst(source.internClassId(fm.typeDescriptor))
                                        fields["\$modifiers"] = SymVal.intConst(fm.accessFlags.toLong())
                                        definitelyExists = true
                                        found = true
                                        break
                                    }
                                }
                                if (found) break
                            }
                        }
                        if (found) break
                        curCid = meta.superClassId
                    }
                    if (!found && !hasBootSuper) {
                        return ModelOutcome.Throws(
                            exceptionClassId = source.internClassId("Ljava/lang/NoSuchFieldException;"),
                            heap = ctx.heap,
                            statics = ctx.statics,
                            cryptoState = ctx.crypto,
                            message = "$fName in ${source.classDescriptor(recv.classId)}"
                        )
                    }
                }
                ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/lang/reflect/Field;"), fields = fields))
                emitReflectHandled(ctx, SymVal.obj(id), mayThrow = !definitelyExists)
            }
            dc == "Ljava/lang/Class;" && (mn == "getFields" || mn == "getDeclaredFields") -> {
                val recv = args.firstOrNull()
                val recvDesc = when {
                    recv != null && recv.classId >= 0 -> source.classDescriptor(recv.classId)
                    recv?.strVal != null -> DexBytecodeSource.javaToSmali(recv.strVal)
                    else -> null
                }
                val fieldClsId = source.internClassId("Ljava/lang/reflect/Field;")
                val arrClsId = source.internClassId("[Ljava/lang/reflect/Field;")
                val fieldVals = ArrayList<SymVal>()
                if (recvDesc == "Lsun/misc/Unsafe;" || recvDesc == "Ljdk/internal/misc/Unsafe;") {
                    if (mn == "getDeclaredFields") {
                        val uCid = source.internClassId(recvDesc)
                        val fidObj = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            fidObj,
                            HeapObj(
                                concreteClassId = fieldClsId,
                                fields = mapOf(
                                    "\$cls" to SymVal.classConst(uCid),
                                    "\$name" to SymVal.strConst("theUnsafe"),
                                    "\$type" to SymVal.classConst(uCid),
                                    "\$modifiers" to SymVal.intConst(0x1AL)
                                )
                            )
                        )
                        fieldVals.add(SymVal.obj(fidObj))
                    }
                } else if (recv != null && recv.classId >= 0 && source.isDefinedInDex(recv.classId)) {
                    val onlyPublic = mn == "getFields"
                    val meta = source.classMeta(recv.classId)
                    for (fid in meta.fieldIds) {
                        val fm = source.fieldMeta(fid)
                        val mods = if (fm.accessFlags != 0) fm.accessFlags else {
                            (if (fm.isStatic) 0x8 else 0) or (if (fm.isFinal) 0x10 else 0)
                        }
                        if (onlyPublic && (mods and 0x1) == 0) continue
                        val fidObj = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            fidObj,
                            HeapObj(
                                concreteClassId = fieldClsId,
                                fields = mapOf(
                                    "\$cls" to recv,
                                    "\$name" to SymVal.strConst(fm.name),
                                    "\$type" to SymVal.classConst(source.internClassId(fm.typeDescriptor)),
                                    "\$modifiers" to SymVal.intConst(mods.toLong())
                                )
                            )
                        )
                        fieldVals.add(SymVal.obj(fidObj))
                    }
                }
                val arrId = allocSiteId()
                var elems = PersistentIntMap.empty<SymVal>()
                for (i in fieldVals.indices) elems = elems.put(i, fieldVals[i])
                ctx.heap = ctx.heap.put(
                    arrId,
                    HeapObj(
                        concreteClassId = arrClsId,
                        arrayElems = elems,
                        arrayLength = fieldVals.size,
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
            }
            dc == "Ljava/lang/Class;" && (mn == "getConstructor" || mn == "getDeclaredConstructor") -> {
                val recv = args.firstOrNull()
                val paramTypesArg = args.getOrNull(1)
                val pTypesObj = paramTypesArg?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val expectedCount = pTypesObj?.arrayLength ?: pTypesObj?.arrayElems?.size
                val requestedDescs: List<String>? = if (pTypesObj != null && expectedCount != null) {
                    val list = ArrayList<String>(expectedCount)
                    var allKnown = true
                    for (k in 0 until expectedCount) {
                        val pcid = pTypesObj.arrayElems[k]?.classId ?: -1
                        if (pcid >= 0) list.add(source.classDescriptor(pcid)) else { allKnown = false; break }
                    }
                    if (allKnown) list else null
                } else if (paramTypesArg == null || paramTypesArg.isDefNull) {
                    emptyList()
                } else null
                val cid = recv?.classId?.takeIf { it >= 0 }
                    ?: recv?.strVal?.let { source.classIdOf(DexBytecodeSource.javaToSmali(it)) }?.takeIf { it >= 0 }
                var foundMid = -1
                if (cid != null && source.isDefinedInDex(cid)) {
                    val inits = source.findMethodsByName(cid, "<init>")
                    for (mid in inits) {
                        val mm = source.methodMeta(mid)
                        if (mn == "getConstructor" && !mm.isPublic) continue
                        if (requestedDescs != null) {
                            if (mm.paramDescriptors.size == requestedDescs.size &&
                                mm.paramDescriptors.indices.all { mm.paramDescriptors[it] == requestedDescs[it] }
                            ) {
                                foundMid = mid
                                break
                            }
                        } else if (expectedCount == null || mm.paramDescriptors.size == expectedCount) {
                            foundMid = mid
                            break
                        }
                    }
                    if (foundMid < 0 && requestedDescs != null) {
                        return ModelOutcome.Throws(
                            exceptionClassId = source.internClassId("Ljava/lang/NoSuchMethodException;"),
                            heap = ctx.heap,
                            statics = ctx.statics,
                            cryptoState = ctx.crypto
                        )
                    }
                } else if (cid != null && requestedDescs != null) {
                    val clsDesc = source.classDescriptor(cid)
                    if (clsDesc == "Ljava/lang/reflect/Method;" || clsDesc == "Ljava/lang/reflect/Field;" ||
                        clsDesc == "Ljava/lang/Class;" || clsDesc == "Ljava/lang/reflect/Constructor;"
                    ) {
                        return ModelOutcome.Throws(
                            exceptionClassId = source.internClassId("Ljava/lang/NoSuchMethodException;"),
                            heap = ctx.heap,
                            statics = ctx.statics,
                            cryptoState = ctx.crypto
                        )
                    }
                }
                val id = allocSiteId()
                val fields = HashMap<String, SymVal>()
                if (recv != null) fields["\$cls"] = recv
                if (expectedCount != null) fields["\$paramCount"] = SymVal.intConst(expectedCount.toLong())
                if (foundMid >= 0) fields["\$methodId"] = SymVal.intConst(foundMid.toLong())
                ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/lang/reflect/Constructor;"), fields = fields))
                emitReflectHandled(ctx, SymVal.obj(id), mayThrow = foundMid < 0)
            }
            else -> null
        }
    }

    private fun modelReflectMethodAndProxy(ctx: CallCtx): ModelOutcome? {
        val callerMethodId = ctx.callerMethodId
        val callerClassId = ctx.callerClassId
        val rootMethodId = ctx.rootMethodId
        val rootClassId = ctx.rootClassId
        val instrIdx = ctx.instrIdx
        val retDesc = ctx.retDesc
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val emitSinks = ctx.emitSinks
        val allocSiteId = ctx.allocSiteId
        return when {
            dc == "Ljava/lang/reflect/Proxy;" && mn == "newProxyInstance" && args.size >= 3 -> {
                val ifacesArr = args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val firstIfaceCid = ifacesArr?.arrayElems?.get(0)?.classId?.takeIf { it >= 0 }
                    ?: source.classIdOf("Ljava/lang/Object;")
                val handler = args[2]
                val proxyId = allocSiteId()
                val ifaceIds = ArrayList<Int>(4)
                if (ifacesArr != null) {
                    val n = ifacesArr.arrayLength ?: ifacesArr.arrayElems.size
                    for (k in 0 until minOf(n, 32)) {
                        val icid = ifacesArr.arrayElems[k]?.classId ?: -1
                        if (icid >= 0) ifaceIds.add(icid)
                    }
                }
                val proxyFields = if (ifaceIds.isNotEmpty()) {
                    mapOf("\$proxyHandler" to handler, "\$proxyInterfaces" to SymVal.strConst(ifaceIds.joinToString(",")))
                } else {
                    mapOf("\$proxyHandler" to handler)
                }
                ctx.heap = ctx.heap.put(
                    proxyId,
                    HeapObj(
                        concreteClassId = firstIfaceCid,
                        fields = proxyFields
                    )
                )
                if (handler.objId >= 0 && ifacesArr != null) {
                    val hCid = ctx.heap[handler.objId]?.concreteClassId ?: -1
                    if (hCid >= 0 && source.isDefinedInDex(hCid)) {
                        val n = ifacesArr.arrayLength ?: ifacesArr.arrayElems.size
                        var registeredConcrete = false
                        var sawSymbolic = false
                        for (k in 0 until minOf(n, 16)) {
                            val elem = ifacesArr.arrayElems[k]
                            val icid = elem?.classId ?: -1
                            if (icid >= 0 && source.isDefinedInDex(icid)) {
                                ctx.registeredProxies.add(ModelOutcome.RegisteredProxy(icid, proxyId, handler.objId, callerMethodId))
                                registeredConcrete = true
                            } else if (elem != null && !elem.isDefNull) {
                                sawSymbolic = true
                            }
                        }
                        if (!registeredConcrete && (sawSymbolic || n == 0 || ifacesArr.arrayUnknown != null)) {
                            ctx.registeredProxies.add(
                                ModelOutcome.RegisteredProxy(
                                    ifaceClassId = -1,
                                    proxyObjId = proxyId,
                                    handlerObjId = handler.objId,
                                    factoryMethodId = callerMethodId
                                )
                            )
                        }
                    }
                }
                emitReflectHandled(ctx, SymVal.obj(proxyId), mayThrow = false)
            }
            dc == "Ljava/lang/reflect/Proxy;" && mn == "getInvocationHandler" -> {
                val pArg = args.firstOrNull()
                if (pArg != null && pArg.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val pObj = pArg?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val h = pObj?.fields?.get("\$proxyHandler")
                if (h != null) {
                    emitReflectHandled(ctx, h, mayThrow = false)
                } else if (pObj != null) {
                    ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                } else {
                    emitReflectHandled(ctx, SymVal.UNKNOWN)
                }
            }
            dc == "Ljava/lang/reflect/Proxy;" && mn == "isProxyClass" -> {
                val cid = args.firstOrNull()?.classId ?: -1
                if (cid >= 0) {
                    val desc = source.classDescriptor(cid)
                    val isProxy = desc.contains("\$Proxy")
                    emitReflectHandled(ctx, SymVal.intConst(if (isProxy) 1L else 0L), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.BOOL_UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/reflect/Method;" && mn == "getDeclaringClass" -> {
                val mObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                emitReflectHandled(ctx, mObj?.fields?.get("\$cls") ?: SymVal.UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/reflect/Method;" && mn == "getName" -> {
                val mObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                emitReflectHandled(ctx, mObj?.fields?.get("\$name") ?: SymVal.UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/reflect/Method;" && mn == "isDefault" -> {
                val mid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$methodId")?.intVal?.toInt() }
                if (mid != null && mid >= 0) {
                    val mm = source.methodMeta(mid)
                    val isIface = (source.classMeta(mm.definingClassId).accessFlags and 0x0200) != 0
                    val isDef = isIface && mm.isPublic && !mm.isAbstract && !mm.isStatic
                    emitReflectHandled(ctx, SymVal.intConst(if (isDef) 1L else 0L), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.BOOL_UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/reflect/Method;" && (mn == "isSynthetic" || mn == "isBridge" || mn == "isVarArgs") -> {
                val mObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val mid = mObj?.fields?.get("\$methodId")?.intVal?.toInt()
                val mods = when {
                    mid != null && mid >= 0 -> source.methodMeta(mid).accessFlags
                    else -> mObj?.fields?.get("\$bootModifiers")?.intVal?.toInt()
                }
                val mask = when (mn) {
                    "isSynthetic" -> 0x1000
                    "isBridge" -> 0x0040
                    else -> 0x0080
                }
                val out = if (mods != null) SymVal.intConst(if ((mods and mask) != 0) 1L else 0L) else SymVal.BOOL_UNKNOWN
                emitReflectHandled(ctx, out, mayThrow = false)
            }
            dc == "Ljava/lang/reflect/Method;" && mn == "getModifiers" -> {
                val mObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val mid = mObj?.fields?.get("\$methodId")?.intVal?.toInt()
                if (mid != null && mid >= 0) {
                    val raw = source.methodMeta(mid).accessFlags
                    val javaMods = (raw and 0x1DFF) or (if ((raw and 0x20000) != 0) 0x0020 else 0)
                    emitReflectHandled(ctx, SymVal.intConst(javaMods.toLong()), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, mObj?.fields?.get("\$bootModifiers") ?: SymVal.INT_UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/reflect/Method;" && (mn == "getReturnType" || mn == "getGenericReturnType") -> {
                val mid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$methodId")?.intVal?.toInt() }
                if (mid != null && mid >= 0) {
                    if (mn == "getGenericReturnType") {
                        val genSig = source.methodGenericSignature(mid)
                        if (genSig != null) {
                            val parsed = parseMethodGenericSignature(genSig, ctx, allocSiteId)?.second
                            if (parsed != null) return emitReflectHandled(ctx, parsed, mayThrow = false)
                        }
                    }
                    val retType = source.methodMeta(mid).returnDescriptor
                    emitReflectHandled(ctx, SymVal.classConst(source.internClassId(retType)), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/reflect/Method;" && (mn == "getParameterTypes" || mn == "getGenericParameterTypes") -> {
                val mObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val mid = mObj?.fields?.get("\$methodId")?.intVal?.toInt()
                if (mn == "getGenericParameterTypes" && mid != null && mid >= 0) {
                    val genSig = source.methodGenericSignature(mid)
                    if (genSig != null) {
                        val genParams = parseMethodGenericSignature(genSig, ctx, allocSiteId)?.first
                        if (genParams != null) {
                            var elems = PersistentIntMap.empty<SymVal>()
                            for (k in genParams.indices) elems = elems.put(k, genParams[k])
                            val arrId = allocSiteId()
                            ctx.heap = ctx.heap.put(
                                arrId,
                                HeapObj(
                                    concreteClassId = source.internClassId("[Ljava/lang/reflect/Type;"),
                                    arrayElems = elems,
                                    arrayLength = genParams.size,
                                    flags = ObjFlags.FRESH_LOCAL_NEW
                                )
                            )
                            return emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                        }
                    }
                }
                val stored = mObj?.fields?.get("\$paramTypes")
                if (stored != null) {
                    emitReflectHandled(ctx, stored, mayThrow = false)
                } else if (mid != null && mid >= 0) {
                    val pDescs = source.methodMeta(mid).paramDescriptors
                    var elems = PersistentIntMap.empty<SymVal>()
                    for (k in pDescs.indices) {
                        elems = elems.put(k, SymVal.classConst(source.internClassId(pDescs[k])))
                    }
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        arrId,
                        HeapObj(
                            concreteClassId = source.classIdOf("[Ljava/lang/Class;"),
                            arrayElems = elems,
                            arrayLength = pDescs.size,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
                }
            }
            (dc == "Ljava/lang/reflect/Method;" || dc == "Ljava/lang/reflect/Constructor;") &&
                (mn == "getExceptionTypes" || mn == "getGenericExceptionTypes") -> {
                val mid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$methodId")?.intVal?.toInt() }
                if (mid != null && mid >= 0) {
                    val throwsDescs = source.methodThrowsDescriptors(mid)
                    var elems = PersistentIntMap.empty<SymVal>()
                    for (k in throwsDescs.indices) {
                        elems = elems.put(k, SymVal.classConst(source.internClassId(throwsDescs[k])))
                    }
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        arrId,
                        HeapObj(
                            concreteClassId = source.internClassId("[Ljava/lang/Class;"),
                            arrayElems = elems,
                            arrayLength = throwsDescs.size,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
                }
            }
            (dc == "Ljava/lang/reflect/Method;" || dc == "Ljava/lang/reflect/AccessibleObject;" ||
                dc == "Ljava/lang/reflect/Field;" || dc == "Ljava/lang/reflect/Constructor;" ||
                dc == "Ljava/lang/reflect/Executable;") &&
                (mn == "getAnnotations" || mn == "getDeclaredAnnotations" ||
                    mn == "getAnnotation" || mn == "getDeclaredAnnotation" ||
                    mn == "getAnnotationsByType" || mn == "getDeclaredAnnotationsByType" ||
                    mn == "isAnnotationPresent") -> {
                val rObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val mid = rObj?.fields?.get("\$methodId")?.intVal?.toInt()
                if (mid != null && mid >= 0) {
                    emitReflectHandled(ctx, modelAnnotatedElement(mn, targetClassId = -1, targetMethodId = mid, args = args, ctx = ctx, allocSiteId = allocSiteId), mayThrow = false)
                } else {
                    val fClsCid = rObj?.fields?.get("\$cls")?.classId ?: -1
                    val fName = rObj?.fields?.get("\$name")?.strVal
                    if (fClsCid >= 0 && fName != null && source.isDefinedInDex(fClsCid)) {
                        val fAnnos = source.fieldAnnotations(fClsCid, fName)
                        emitReflectHandled(ctx, modelAnnotatedElement(mn, targetClassId = -1, targetMethodId = -1, args = args, ctx = ctx, allocSiteId = allocSiteId, overrideDirectAnnos = fAnnos), mayThrow = false)
                    } else {
                        emitReflectHandled(ctx, if (mn == "isAnnotationPresent") SymVal.BOOL_UNKNOWN else SymVal.UNKNOWN, mayThrow = false)
                    }
                }
            }
            dc == "Ljava/lang/reflect/Method;" && mn == "getParameterAnnotations" -> {
                val mid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$methodId")?.intVal?.toInt() }
                if (mid != null && mid >= 0) {
                    val paramAnnos = source.methodParamAnnotations(mid)
                    var outerElems = PersistentIntMap.empty<SymVal>()
                    for (pIdx in paramAnnos.indices) {
                        val pList = paramAnnos[pIdx]
                        var innerElems = PersistentIntMap.empty<SymVal>()
                        for (k in pList.indices) {
                            innerElems = innerElems.put(k, allocAnnotationProxy(pList[k], ctx, allocSiteId))
                        }
                        val innerId = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            innerId,
                            HeapObj(
                                concreteClassId = source.classIdOf("[Ljava/lang/annotation/Annotation;"),
                                arrayElems = innerElems,
                                arrayLength = pList.size,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                        outerElems = outerElems.put(pIdx, SymVal.obj(innerId))
                    }
                    val outerId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        outerId,
                        HeapObj(
                            concreteClassId = source.classIdOf("[[Ljava/lang/annotation/Annotation;"),
                            arrayElems = outerElems,
                            arrayLength = paramAnnos.size,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    emitReflectHandled(ctx, SymVal.obj(outerId), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/reflect/Method;" && mn == "invoke" -> {
                val methodObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val clsField = methodObj?.fields?.get("\$cls")
                val recvVal = args.getOrNull(1) ?: SymVal.UNKNOWN
                val recvObj = if (recvVal.objId >= 0) ctx.heap[recvVal.objId] else null

                val bootMods = methodObj?.fields?.get("\$bootModifiers")?.intVal?.toInt()
                val isBootStatic = bootMods != null && (bootMods and 0x0008) != 0
                val targetClsId = when {
                    !isBootStatic && recvObj != null && recvObj.concreteClassId >= 0 -> recvObj.concreteClassId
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

                fun unboxForParam(raw: SymVal, pDesc: String): SymVal {
                    if (pDesc.length != 1) return raw
                    if (raw.intVal != null) return raw
                    if (raw.objId >= 0) {
                        ctx.heap[raw.objId]?.fields?.get("\$val")?.let { return it }
                    }
                    return raw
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
                        val rawArg = unpackedArgs.getOrNull(k) ?: varArgsObj?.arrayElems?.get(k) ?: varArgsObj?.arrayUnknown ?: SymVal.UNKNOWN
                        callArgs.add(unboxForParam(rawArg, rm.paramDescriptors[k]))
                    }
                    emitEvent(ObserverEvent.InvokeEvent(callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc, args, ctx.heap, SymVal.UNKNOWN, emitSinks, ctx.crypto))
                    return ModelOutcome.DispatchDex(
                        intArrayOf(resolvedMid), callArgs, ctx.heap, ctx.statics, ctx.crypto,
                        overrideReturnVal = if (rm.returnDescriptor == "V") SymVal.NULL else null,
                        wrapInInvocationTargetException = true,
                        boxReturnPrimitive = rm.returnDescriptor.length == 1 && rm.returnDescriptor != "V"
                    )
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
                            val rawArg = unpackedArgs.getOrNull(k) ?: varArgsObj?.arrayElems?.get(k) ?: varArgsObj?.arrayUnknown ?: SymVal.UNKNOWN
                            callArgs.add(unboxForParam(rawArg, firstMeta.paramDescriptors[k]))
                        }
                        emitEvent(ObserverEvent.InvokeEvent(callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx, dc, mn, params, retDesc, args, ctx.heap, SymVal.UNKNOWN, emitSinks))
                        return ModelOutcome.DispatchDex(
                            targets, callArgs, ctx.heap, ctx.statics, ctx.crypto,
                            overrideReturnVal = if (firstMeta.returnDescriptor == "V") SymVal.NULL else null,
                            wrapInInvocationTargetException = true,
                            boxReturnPrimitive = firstMeta.returnDescriptor.length == 1 && firstMeta.returnDescriptor != "V"
                        )
                    }
                }

                // 2. Reflective call on Android OS / JDK bootclasspath class
                if (targetClsDesc != null && mName != null) {
                    val isStaticCall = isBootStatic || recvVal.isDefNull
                    val bootParamList = methodObj?.fields?.get("\$bootParamDescs")?.strVal?.split(',')?.filter { it.isNotEmpty() }
                    val reflArgs = ArrayList<SymVal>()
                    if (!isStaticCall) reflArgs.add(recvVal)
                    for (k in unpackedArgs.indices) {
                        val pDesc = bootParamList?.getOrNull(k) ?: "Ljava/lang/Object;"
                        reflArgs.add(unboxForParam(unpackedArgs[k], pDesc))
                    }
                    val synthParams = Array(unpackedArgs.size) { k -> bootParamList?.getOrNull(k) ?: "Ljava/lang/Object;" }
                    val bootRetDesc = methodObj?.fields?.get("\$bootRetDesc")?.strVal ?: "Ljava/lang/Object;"
                    val bootRes = modelBootclasspathSpecific(
                        callerMethodId, callerClassId, rootMethodId, rootClassId, instrIdx,
                        targetClsDesc, mName, synthParams, bootRetDesc,
                        isStaticCall, reflArgs, ctx.heap, ctx.statics, ctx.crypto, emitSinks, allocSiteId
                    )
                    if (bootRes is ModelOutcome.Throws) {
                        return ModelOutcome.Throws(
                            exceptionClassId = source.internClassId("Ljava/lang/reflect/InvocationTargetException;"),
                            heap = bootRes.heap,
                            statics = bootRes.statics,
                            cryptoState = bootRes.cryptoState,
                            message = bootRes.message
                        )
                    }
                    if (bootRes != null) return bootRes
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelReflectField(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        return when {
            (dc == "Ljava/lang/reflect/Method;" || dc == "Ljava/lang/reflect/AccessibleObject;" ||
                dc == "Ljava/lang/reflect/Field;" || dc == "Ljava/lang/reflect/Constructor;" ||
                dc == "Ljava/lang/reflect/Executable;") &&
                (mn == "getAnnotations" || mn == "getDeclaredAnnotations" ||
                    mn == "getAnnotation" || mn == "getDeclaredAnnotation" ||
                    mn == "getAnnotationsByType" || mn == "getDeclaredAnnotationsByType" ||
                    mn == "isAnnotationPresent") -> {
                val rObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val mid = rObj?.fields?.get("\$methodId")?.intVal?.toInt()
                if (mid != null && mid >= 0) {
                    emitReflectHandled(ctx, modelAnnotatedElement(mn, targetClassId = -1, targetMethodId = mid, args = args, ctx = ctx, allocSiteId = allocSiteId), mayThrow = false)
                } else {
                    val fClsCid = rObj?.fields?.get("\$cls")?.classId ?: -1
                    val fName = rObj?.fields?.get("\$name")?.strVal
                    if (fClsCid >= 0 && fName != null && source.isDefinedInDex(fClsCid)) {
                        val fAnnos = source.fieldAnnotations(fClsCid, fName)
                        emitReflectHandled(ctx, modelAnnotatedElement(mn, targetClassId = -1, targetMethodId = -1, args = args, ctx = ctx, allocSiteId = allocSiteId, overrideDirectAnnos = fAnnos), mayThrow = false)
                    } else {
                        emitReflectHandled(ctx, if (mn == "isAnnotationPresent") SymVal.BOOL_UNKNOWN else SymVal.UNKNOWN, mayThrow = false)
                    }
                }
            }
            dc == "Ljava/lang/reflect/Field;" && mn == "getModifiers" -> {
                val fObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val rawMods = fObj?.fields?.get("\$modifiers")?.intVal
                emitReflectHandled(ctx, if (rawMods != null) SymVal.intConst(rawMods and 0x50DFL) else SymVal.INT_UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/reflect/Field;" && (mn == "isSynthetic" || mn == "isEnumConstant") -> {
                val fObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val rawMods = fObj?.fields?.get("\$modifiers")?.intVal?.toInt()
                val mask = if (mn == "isSynthetic") 0x1000 else 0x4000
                val out = if (rawMods != null) SymVal.intConst(if ((rawMods and mask) != 0) 1L else 0L) else SymVal.BOOL_UNKNOWN
                emitReflectHandled(ctx, out, mayThrow = false)
            }
            dc == "Ljava/lang/reflect/Field;" && mn == "getType" -> {
                val fObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                emitReflectHandled(ctx, fObj?.fields?.get("\$type") ?: SymVal.UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/reflect/Field;" && mn == "getGenericType" -> {
                val fObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val clsCid = fObj?.fields?.get("\$cls")?.classId ?: -1
                val fName = fObj?.fields?.get("\$name")?.strVal
                if (clsCid >= 0 && fName != null && source.isDefinedInDex(clsCid)) {
                    val genSig = source.fieldGenericSignature(clsCid, fName)
                    if (genSig != null) {
                        val parsed = parseGenericType(genSig, intArrayOf(0), ctx, allocSiteId)
                        if (parsed != null) return emitReflectHandled(ctx, parsed, mayThrow = false)
                    }
                }
                emitReflectHandled(ctx, fObj?.fields?.get("\$type") ?: SymVal.UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/reflect/Field;" && mn == "getName" -> {
                val fObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                emitReflectHandled(ctx, fObj?.fields?.get("\$name") ?: SymVal.UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/reflect/Field;" && mn == "getDeclaringClass" -> {
                val fObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                emitReflectHandled(ctx, fObj?.fields?.get("\$cls") ?: SymVal.UNKNOWN, mayThrow = false)
            }
            dc == "Ljava/lang/reflect/Field;" && (mn == "get" || mn == "getInt" || mn == "getLong" || mn == "getFloat" ||
                mn == "getDouble" || mn == "getBoolean" || mn == "getByte" || mn == "getShort" || mn == "getChar") -> {
                val fObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val fName = fObj?.fields?.get("\$name")?.strVal
                val fTypeDesc = fObj?.fields?.get("\$type")?.classId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
                val fMods = fObj?.fields?.get("\$modifiers")?.intVal?.toInt() ?: 0
                val isStaticField = (fMods and 0x0008) != 0
                val targetArg = args.getOrNull(1)
                val targetObj = targetArg?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val declCid = fObj?.fields?.get("\$cls")?.classId ?: -1
                if (!isStaticField) {
                    if (targetArg == null || targetArg.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    if (targetObj != null && declCid >= 0 && targetObj.concreteClassId >= 0 &&
                        !source.isSubclassOfId(targetObj.concreteClassId, declCid)
                    ) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                }
                val getterPrim = when (mn) {
                    "getBoolean" -> "Z"; "getByte" -> "B"; "getChar" -> "C"; "getShort" -> "S"
                    "getInt" -> "I"; "getLong" -> "J"; "getFloat" -> "F"; "getDouble" -> "D"
                    else -> null
                }
                if (getterPrim != null && fTypeDesc != null && (fTypeDesc.length != 1 || !canWidenPrimitive(fTypeDesc, getterPrim))) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                fun adaptGetVal(raw: SymVal): SymVal {
                    if (getterPrim != null && fTypeDesc != null && fTypeDesc != getterPrim) {
                        return widenPrimitiveVal(raw, fTypeDesc, getterPrim)
                    }
                    if (mn != "get" || fTypeDesc == null || fTypeDesc.length != 1) return raw
                    val boxDesc = when (fTypeDesc) {
                        "Z" -> "Ljava/lang/Boolean;"; "B" -> "Ljava/lang/Byte;"; "C" -> "Ljava/lang/Character;"
                        "S" -> "Ljava/lang/Short;"; "I" -> "Ljava/lang/Integer;"; "J" -> "Ljava/lang/Long;"
                        "F" -> "Ljava/lang/Float;"; "D" -> "Ljava/lang/Double;"
                        else -> null
                    } ?: return raw
                    val boxId = allocSiteId()
                    ctx.heap = ctx.heap.put(boxId, HeapObj(concreteClassId = source.internClassId(boxDesc), fields = mapOf("\$val" to raw)))
                    return SymVal.obj(boxId, raw.taint)
                }
                if (fName != null) {
                    if (!isStaticField && targetObj != null) {
                        val foundVal = targetObj.fields[fName]
                        if (foundVal != null) return emitReflectHandled(ctx, adaptGetVal(foundVal), mayThrow = false)
                        val defaultVal = if (fTypeDesc != null && fTypeDesc.length == 1) SymVal.intConst(0L) else SymVal.NULL
                        return emitReflectHandled(ctx, adaptGetVal(defaultVal), mayThrow = false)
                    } else {
                        val clsField = fObj.fields["\$cls"]
                        val clsCid = clsField?.classId ?: -1
                        val clsDesc = when {
                            clsCid >= 0 -> source.classDescriptor(clsCid)
                            clsField?.strVal != null -> DexBytecodeSource.javaToSmali(clsField.strVal)
                            else -> null
                        }
                        if (clsDesc != null) {
                            resolveBootBoxedStaticField(clsDesc, fName)?.let { (_, bootVal) ->
                                return emitReflectHandled(ctx, adaptGetVal(bootVal), mayThrow = false)
                            }
                        }
                        if ((clsDesc == "Lsun/misc/Unsafe;" || clsDesc == "Ljdk/internal/misc/Unsafe;") && fName == "theUnsafe") {
                            val uId = allocSiteId()
                            ctx.heap = ctx.heap.put(uId, HeapObj(concreteClassId = source.internClassId(clsDesc)))
                            return emitReflectHandled(ctx, SymVal.obj(uId), mayThrow = false)
                        }
                        if (clsDesc == "Landroid/os/Build\$VERSION;" && fName == "SDK_INT") {
                            val sdkVal = SymVal.intConst(maxOf(34, resources.manifest.targetSdkVersion).toLong())
                            if (mn == "getInt") return emitReflectHandled(ctx, sdkVal, mayThrow = false)
                            val boxId = allocSiteId()
                            ctx.heap = ctx.heap.put(
                                boxId,
                                HeapObj(
                                    concreteClassId = source.internClassId("Ljava/lang/Integer;"),
                                    fields = mapOf("\$val" to sdkVal)
                                )
                            )
                            return emitReflectHandled(ctx, SymVal.obj(boxId), mayThrow = false)
                        }
                        if (clsCid >= 0 && source.isDefinedInDex(clsCid)) {
                            val meta = source.classMeta(clsCid)
                            for (fid in meta.fieldIds) {
                                val fm = source.fieldMeta(fid)
                                if (fm.isStatic && fm.name == fName) {
                                    val sv = ctx.statics[fid] ?: meta.staticInitialValues[fid]?.let { enc ->
                                        when (enc) {
                                            is Long -> SymVal.intConst(enc)
                                            is String -> SymVal.strConst(enc)
                                            is Boolean -> SymVal.intConst(if (enc) 1L else 0L)
                                            else -> null
                                        }
                                    } ?: if (fm.typeDescriptor.length == 1) SymVal.intConst(0L) else SymVal.NULL
                                    return emitReflectHandled(ctx, adaptGetVal(sv), mayThrow = false, initClassId = clsCid)
                                }
                            }
                        }
                    }
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/reflect/Field;" && (mn == "set" || mn == "setInt" || mn == "setLong" || mn == "setFloat" ||
                mn == "setDouble" || mn == "setBoolean" || mn == "setByte" || mn == "setShort" || mn == "setChar") -> {
                val fObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val fName = fObj?.fields?.get("\$name")?.strVal
                val fTypeCid = fObj?.fields?.get("\$type")?.classId ?: -1
                val fTypeDesc = fTypeCid.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
                val fMods = fObj?.fields?.get("\$modifiers")?.intVal?.toInt() ?: 0
                val isStaticField = (fMods and 0x0008) != 0
                val isFinalField = (fMods and 0x0010) != 0
                val isAccessible = (fObj?.fields?.get("\$accessible")?.intVal ?: 0L) != 0L
                val target = args.getOrNull(1)
                val targetObj = target?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val declCid = fObj?.fields?.get("\$cls")?.classId ?: -1
                if (!isStaticField) {
                    if (target == null || target.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    if (targetObj != null && declCid >= 0 && targetObj.concreteClassId >= 0 &&
                        !source.isSubclassOfId(targetObj.concreteClassId, declCid)
                    ) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                }
                val rawNew = args.getOrNull(2) ?: SymVal.UNKNOWN
                val setterPrim = when (mn) {
                    "setBoolean" -> "Z"; "setByte" -> "B"; "setChar" -> "C"; "setShort" -> "S"
                    "setInt" -> "I"; "setLong" -> "J"; "setFloat" -> "F"; "setDouble" -> "D"
                    else -> null
                }
                val newVal: SymVal = if (setterPrim != null) {
                    if (fTypeDesc != null && (fTypeDesc.length != 1 || !canWidenPrimitive(setterPrim, fTypeDesc))) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    if (fTypeDesc != null && fTypeDesc != setterPrim) widenPrimitiveVal(rawNew, setterPrim, fTypeDesc) else rawNew
                } else if (fTypeDesc != null && fTypeDesc.length == 1) {
                    if (rawNew.isDefNull) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val boxedDesc = when {
                        rawNew.objId >= 0 -> ctx.heap[rawNew.objId]?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
                        rawNew.strVal != null -> "Ljava/lang/String;"
                        rawNew.exactClassId >= 0 -> source.classDescriptor(rawNew.exactClassId)
                        else -> null
                    }
                    if (boxedDesc != null) {
                        val srcPrim = boxedDescriptorToPrim(boxedDesc)
                        if (srcPrim == null || !canWidenPrimitive(srcPrim, fTypeDesc)) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val unboxed = if (rawNew.objId >= 0) ctx.heap[rawNew.objId]?.fields?.get("\$val") ?: rawNew else rawNew
                        if (srcPrim != fTypeDesc) widenPrimitiveVal(unboxed, srcPrim, fTypeDesc) else unboxed
                    } else if (rawNew.objId >= 0) {
                        ctx.heap[rawNew.objId]?.fields?.get("\$val") ?: rawNew
                    } else rawNew
                } else {
                    if (fTypeDesc != null && !rawNew.isDefNull) {
                        val valCid = when {
                            rawNew.objId >= 0 -> ctx.heap[rawNew.objId]?.concreteClassId ?: -1
                            rawNew.strVal != null -> source.classIdOf("Ljava/lang/String;")
                            rawNew.exactClassId >= 0 -> rawNew.exactClassId
                            rawNew.classId >= 0 -> source.classIdOf("Ljava/lang/Class;")
                            else -> -1
                        }
                        if (valCid >= 0 && fTypeCid >= 0 && !source.isSubclassOfId(valCid, fTypeCid)) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                    }
                    rawNew
                }
                if (isFinalField && !isAccessible) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalAccessException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (fName != null) {
                    if (!isStaticField && target != null && target.objId >= 0) {
                        ctx.updateObj(target.objId) { it.copy(fields = it.fields + (fName to newVal)) }
                        return emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
                    } else if (isStaticField) {
                        val clsCid = fObj.fields["\$cls"]?.classId ?: -1
                        if (clsCid >= 0 && source.isDefinedInDex(clsCid)) {
                            for (fid in source.classMeta(clsCid).fieldIds) {
                                val fm = source.fieldMeta(fid)
                                if (fm.isStatic && fm.name == fName) {
                                    ctx.statics = ctx.statics.put(fid, newVal)
                                    return emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false, initClassId = clsCid)
                                }
                            }
                        }
                    }
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelReflectCtorAndTypes(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        return when {
            (dc == "Ljava/lang/reflect/Method;" || dc == "Ljava/lang/reflect/Constructor;") &&
                (mn == "getExceptionTypes" || mn == "getGenericExceptionTypes") -> {
                val mid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$methodId")?.intVal?.toInt() }
                if (mid != null && mid >= 0) {
                    val throwsDescs = source.methodThrowsDescriptors(mid)
                    var elems = PersistentIntMap.empty<SymVal>()
                    for (k in throwsDescs.indices) {
                        elems = elems.put(k, SymVal.classConst(source.internClassId(throwsDescs[k])))
                    }
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        arrId,
                        HeapObj(
                            concreteClassId = source.internClassId("[Ljava/lang/Class;"),
                            arrayElems = elems,
                            arrayLength = throwsDescs.size,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
                }
            }
            (dc == "Ljava/lang/reflect/Method;" || dc == "Ljava/lang/reflect/AccessibleObject;" ||
                dc == "Ljava/lang/reflect/Field;" || dc == "Ljava/lang/reflect/Constructor;" ||
                dc == "Ljava/lang/reflect/Executable;") &&
                (mn == "getAnnotations" || mn == "getDeclaredAnnotations" ||
                    mn == "getAnnotation" || mn == "getDeclaredAnnotation" ||
                    mn == "getAnnotationsByType" || mn == "getDeclaredAnnotationsByType" ||
                    mn == "isAnnotationPresent") -> {
                val rObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val mid = rObj?.fields?.get("\$methodId")?.intVal?.toInt()
                if (mid != null && mid >= 0) {
                    emitReflectHandled(ctx, modelAnnotatedElement(mn, targetClassId = -1, targetMethodId = mid, args = args, ctx = ctx, allocSiteId = allocSiteId), mayThrow = false)
                } else {
                    val fClsCid = rObj?.fields?.get("\$cls")?.classId ?: -1
                    val fName = rObj?.fields?.get("\$name")?.strVal
                    if (fClsCid >= 0 && fName != null && source.isDefinedInDex(fClsCid)) {
                        val fAnnos = source.fieldAnnotations(fClsCid, fName)
                        emitReflectHandled(ctx, modelAnnotatedElement(mn, targetClassId = -1, targetMethodId = -1, args = args, ctx = ctx, allocSiteId = allocSiteId, overrideDirectAnnos = fAnnos), mayThrow = false)
                    } else {
                        emitReflectHandled(ctx, if (mn == "isAnnotationPresent") SymVal.BOOL_UNKNOWN else SymVal.UNKNOWN, mayThrow = false)
                    }
                }
            }
            dc == "Ljava/lang/reflect/Constructor;" && mn == "getName" -> {
                val cObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val cid = cObj?.fields?.get("\$cls")?.classId ?: -1
                if (cid >= 0) {
                    emitReflectHandled(ctx, SymVal.strConst(DexBytecodeSource.smaliToJava(source.classDescriptor(cid))), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/reflect/Constructor;" && mn == "getModifiers" -> {
                val mid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$methodId")?.intVal?.toInt() }
                if (mid != null && mid >= 0) {
                    emitReflectHandled(ctx, SymVal.intConst((source.methodMeta(mid).accessFlags and 0x1087).toLong()), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.INT_UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/reflect/Constructor;" && (mn == "getParameterTypes" || mn == "getGenericParameterTypes") -> {
                val mid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$methodId")?.intVal?.toInt() }
                if (mid != null && mid >= 0) {
                    if (mn == "getGenericParameterTypes") {
                        val genSig = source.methodGenericSignature(mid)
                        if (genSig != null) {
                            val genParams = parseMethodGenericSignature(genSig, ctx, allocSiteId)?.first
                            if (genParams != null) {
                                var elems = PersistentIntMap.empty<SymVal>()
                                for (k in genParams.indices) elems = elems.put(k, genParams[k])
                                val arrId = allocSiteId()
                                ctx.heap = ctx.heap.put(
                                    arrId,
                                    HeapObj(
                                        concreteClassId = source.internClassId("[Ljava/lang/reflect/Type;"),
                                        arrayElems = elems,
                                        arrayLength = genParams.size,
                                        flags = ObjFlags.FRESH_LOCAL_NEW
                                    )
                                )
                                return emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                            }
                        }
                    }
                    val pDescs = source.methodMeta(mid).paramDescriptors
                    var elems = PersistentIntMap.empty<SymVal>()
                    for (k in pDescs.indices) elems = elems.put(k, SymVal.classConst(source.internClassId(pDescs[k])))
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        arrId,
                        HeapObj(
                            concreteClassId = source.internClassId("[Ljava/lang/Class;"),
                            arrayElems = elems,
                            arrayLength = pDescs.size,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/reflect/Constructor;" && mn == "newInstance" -> {
                val cObj = args.firstOrNull()?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val clsField = cObj?.fields?.get("\$cls")
                val exactMid = cObj?.fields?.get("\$methodId")?.intVal?.toInt()
                val cid = clsField?.classId?.takeIf { it >= 0 }
                    ?: clsField?.strVal?.let { source.classIdOf(DexBytecodeSource.javaToSmali(it)) }?.takeIf { it >= 0 }
                if (cid != null) {
                    channels.recordInstantiated(cid)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = cid, flags = ObjFlags.FRESH_LOCAL_NEW))
                    val varArgsObj = args.getOrNull(1)?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    fun unboxCtorArg(raw: SymVal, pDesc: String): SymVal {
                        if (pDesc.length != 1) return raw
                        if (raw.intVal != null) return raw
                        if (raw.objId >= 0) ctx.heap[raw.objId]?.fields?.get("\$val")?.let { return it }
                        return raw
                    }
                    val targets = if (exactMid != null && exactMid >= 0) {
                        intArrayOf(exactMid)
                    } else {
                        val inits = source.findMethodsByName(cid, "<init>")
                        val expectedArgs = varArgsObj?.arrayLength ?: varArgsObj?.arrayElems?.size
                        val matched = if (expectedArgs != null) {
                            inits.filter { source.methodMeta(it).paramDescriptors.size == expectedArgs }.toIntArray()
                        } else EMPTY_INTS
                        if (matched.isNotEmpty()) matched else inits
                    }
                    if (targets.isNotEmpty()) {
                        val firstMeta = source.methodMeta(targets[0])
                        val callArgs = ArrayList<SymVal>()
                        callArgs.add(SymVal.obj(id))
                        for (k in 0 until firstMeta.paramDescriptors.size) {
                            val raw = varArgsObj?.arrayElems?.get(k) ?: varArgsObj?.arrayUnknown ?: SymVal.UNKNOWN
                            callArgs.add(unboxCtorArg(raw, firstMeta.paramDescriptors[k]))
                        }
                        return ModelOutcome.DispatchDex(
                            targets, callArgs, ctx.heap, ctx.statics, ctx.crypto,
                            overrideReturnVal = SymVal.obj(id),
                            wrapInInvocationTargetException = true
                        )
                    }
                    return emitReflectHandled(ctx, SymVal.obj(id), mayThrow = false)
                }
                emitReflectHandled(ctx, SymVal.UNKNOWN)
            }
            dc == "Ljava/lang/reflect/Constructor;" && (mn == "isSynthetic" || mn == "isVarArgs") -> {
                val mid = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$methodId")?.intVal?.toInt() }
                val mask = if (mn == "isSynthetic") 0x1000 else 0x0080
                if (mid != null && mid >= 0) {
                    emitReflectHandled(ctx, SymVal.intConst(if ((source.methodMeta(mid).accessFlags and mask) != 0) 1L else 0L), mayThrow = false)
                } else {
                    emitReflectHandled(ctx, SymVal.BOOL_UNKNOWN, mayThrow = false)
                }
            }
            dc == "Ljava/lang/reflect/Modifier;" -> {
                val modVal = args.firstOrNull()?.intVal?.toInt()
                when (mn) {
                    "toString" -> {
                        val out = if (modVal != null) SymVal.strConst(java.lang.reflect.Modifier.toString(modVal)) else SymVal.NON_NULL_UNKNOWN
                        emitReflectHandled(ctx, out, mayThrow = false)
                    }
                    "classModifiers" -> emitReflectHandled(ctx, SymVal.intConst(java.lang.reflect.Modifier.classModifiers().toLong()), mayThrow = false)
                    "interfaceModifiers" -> emitReflectHandled(ctx, SymVal.intConst(java.lang.reflect.Modifier.interfaceModifiers().toLong()), mayThrow = false)
                    "constructorModifiers" -> emitReflectHandled(ctx, SymVal.intConst(java.lang.reflect.Modifier.constructorModifiers().toLong()), mayThrow = false)
                    "methodModifiers" -> emitReflectHandled(ctx, SymVal.intConst(java.lang.reflect.Modifier.methodModifiers().toLong()), mayThrow = false)
                    "fieldModifiers" -> emitReflectHandled(ctx, SymVal.intConst(java.lang.reflect.Modifier.fieldModifiers().toLong()), mayThrow = false)
                    "parameterModifiers" -> emitReflectHandled(ctx, SymVal.intConst(java.lang.reflect.Modifier.parameterModifiers().toLong()), mayThrow = false)
                    else -> {
                        val mask = when (mn) {
                            "isPublic" -> 0x0001
                            "isPrivate" -> 0x0002
                            "isProtected" -> 0x0004
                            "isStatic" -> 0x0008
                            "isFinal" -> 0x0010
                            "isSynchronized" -> 0x0020
                            "isVolatile" -> 0x0040
                            "isTransient" -> 0x0080
                            "isNative" -> 0x0100
                            "isInterface" -> 0x0200
                            "isAbstract" -> 0x0400
                            "isStrict" -> 0x0800
                            else -> 0
                        }
                        if (mask != 0) {
                            val out = if (modVal != null) SymVal.intConst(if ((modVal and mask) != 0) 1L else 0L) else SymVal.BOOL_UNKNOWN
                            emitReflectHandled(ctx, out, mayThrow = false)
                        } else null
                    }
                }
            }
            dc == "Ljava/lang/reflect/AccessibleObject;" || dc == "Ljava/lang/reflect/Method;" ||
                dc == "Ljava/lang/reflect/Field;" || dc == "Ljava/lang/reflect/Constructor;" -> {
                val r = args.firstOrNull()
                val rObj = r?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                when (mn) {
                    "setAccessible" -> {
                        val flag = args.getOrNull(1)?.intVal ?: 1L
                        if (r != null && r.objId >= 0) {
                            ctx.updateObj(r.objId) { it.copy(fields = it.fields + ("\$accessible" to SymVal.intConst(if (flag != 0L) 1L else 0L))) }
                        }
                        emitReflectHandled(ctx, SymVal.UNKNOWN, mayThrow = false)
                    }
                    "isAccessible" -> {
                        val flag = rObj?.fields?.get("\$accessible")?.intVal ?: 0L
                        emitReflectHandled(ctx, SymVal.intConst(if (flag != 0L) 1L else 0L), mayThrow = false)
                    }
                    "getParameterCount" -> {
                        val mid = rObj?.fields?.get("\$methodId")?.intVal?.toInt() ?: -1
                        if (mid >= 0) {
                            emitReflectHandled(ctx, SymVal.intConst(source.methodMeta(mid).paramDescriptors.size.toLong()), mayThrow = false)
                        } else {
                            val bp = rObj?.fields?.get("\$bootParamDescs")?.strVal
                            val cnt = bp?.split(',')?.count { it.isNotEmpty() }
                            emitReflectHandled(ctx, if (cnt != null) SymVal.intConst(cnt.toLong()) else SymVal.NON_NEG_INT, mayThrow = false)
                        }
                    }
                    "hashCode" -> {
                        val mid = rObj?.fields?.get("\$methodId")?.intVal?.toInt() ?: -1
                        val clsCid = if (mid >= 0) source.methodMeta(mid).definingClassId else (rObj?.fields?.get("\$cls")?.classId ?: -1)
                        val name = if (mid >= 0) source.methodMeta(mid).name else rObj?.fields?.get("\$name")?.strVal
                        if (clsCid >= 0) {
                            val clsName = DexBytecodeSource.smaliToJava(source.classDescriptor(clsCid))
                            val h = if (dc == "Ljava/lang/reflect/Constructor;") clsName.hashCode()
                            else if (name != null) clsName.hashCode() xor name.hashCode() else null
                            if (h != null) emitReflectHandled(ctx, SymVal.intConst(h.toLong()), mayThrow = false)
                            else emitReflectHandled(ctx, SymVal.INT_UNKNOWN, mayThrow = false)
                        } else emitReflectHandled(ctx, SymVal.INT_UNKNOWN, mayThrow = false)
                    }
                    "equals" -> {
                        val o = args.getOrNull(1)
                        if (o == null || o.isDefNull) {
                            emitReflectHandled(ctx, SymVal.intConst(0L), mayThrow = false)
                        } else if (r != null && r.objId >= 0 && o.objId == r.objId) {
                            emitReflectHandled(ctx, SymVal.intConst(1L), mayThrow = false)
                        } else {
                            val oObj = if (o.objId >= 0) ctx.heap[o.objId] else null
                            if (rObj != null && oObj != null && rObj.concreteClassId == oObj.concreteClassId) {
                                val rMid = rObj.fields["\$methodId"]?.intVal
                                val oMid = oObj.fields["\$methodId"]?.intVal
                                val eq = if (rMid != null && oMid != null) {
                                    rMid == oMid
                                } else {
                                    val rc = rObj.fields["\$cls"]?.classId
                                    val oc = oObj.fields["\$cls"]?.classId
                                    val rn = rObj.fields["\$name"]?.strVal
                                    val on = oObj.fields["\$name"]?.strVal
                                    val rp = rObj.fields["\$bootParamDescs"]?.strVal
                                    val op = oObj.fields["\$bootParamDescs"]?.strVal
                                    if (rc != null && oc != null && rn != null && on != null) {
                                        rc == oc && rn == on && rp == op
                                    } else null
                                }
                                emitReflectHandled(ctx, if (eq != null) SymVal.intConst(if (eq) 1L else 0L) else SymVal.BOOL_UNKNOWN, mayThrow = false)
                            } else if (rObj != null && oObj != null && rObj.concreteClassId >= 0 && oObj.concreteClassId >= 0) {
                                emitReflectHandled(ctx, SymVal.intConst(0L), mayThrow = false)
                            } else emitReflectHandled(ctx, SymVal.BOOL_UNKNOWN, mayThrow = false)
                        }
                    }
                    "toString" -> {
                        val formatted = formatReflectMemberToString(dc, rObj)
                        emitReflectHandled(ctx, if (formatted != null) SymVal.strConst(formatted) else SymVal.UNKNOWN, mayThrow = false)
                    }
                    else -> null
                }
            }
            dc == "Ljava/lang/reflect/Type;" || dc == "Ljava/lang/reflect/ParameterizedType;" ||
                dc == "Ljava/lang/reflect/GenericArrayType;" || dc == "Ljava/lang/reflect/TypeVariable;" ||
                dc == "Ljava/lang/reflect/WildcardType;" -> {
                val r = args.firstOrNull()
                val rObj = r?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                when (mn) {
                    "getRawType" -> emitReflectHandled(ctx, rObj?.fields?.get("\$rawType") ?: SymVal.UNKNOWN, mayThrow = false)
                    "getActualTypeArguments" -> emitReflectHandled(ctx, rObj?.fields?.get("\$typeArgs") ?: SymVal.UNKNOWN, mayThrow = false)
                    "getOwnerType" -> emitReflectHandled(ctx, rObj?.fields?.get("\$ownerType") ?: SymVal.NULL, mayThrow = false)
                    "getGenericComponentType" -> emitReflectHandled(ctx, rObj?.fields?.get("\$componentType") ?: SymVal.UNKNOWN, mayThrow = false)
                    "getUpperBounds", "getBounds" -> {
                        val b = rObj?.fields?.get("\$upperBound") ?: SymVal.classConst(source.internClassId("Ljava/lang/Object;"))
                        val arrId = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            arrId,
                            HeapObj(
                                concreteClassId = source.internClassId("[Ljava/lang/reflect/Type;"),
                                arrayElems = PersistentIntMap.empty<SymVal>().put(0, b),
                                arrayLength = 1,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                        emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                    }
                    "getLowerBounds" -> {
                        val b = rObj?.fields?.get("\$lowerBound")
                        val arrId = allocSiteId()
                        val elems = if (b != null) PersistentIntMap.empty<SymVal>().put(0, b) else PersistentIntMap.empty()
                        ctx.heap = ctx.heap.put(
                            arrId,
                            HeapObj(
                                concreteClassId = source.internClassId("[Ljava/lang/reflect/Type;"),
                                arrayElems = elems,
                                arrayLength = if (b != null) 1 else 0,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                        emitReflectHandled(ctx, SymVal.obj(arrId), mayThrow = false)
                    }
                    "getName" -> emitReflectHandled(ctx, rObj?.fields?.get("\$name") ?: SymVal.UNKNOWN, mayThrow = false)
                    "getTypeName", "toString" -> {
                        val s = rObj?.fields?.get("\$typeToString")?.strVal
                            ?: if (r != null && r.classId >= 0) {
                                if (mn == "getTypeName") formatReflectTypeName(source.classDescriptor(r.classId))
                                else formatClassToString(r.classId)
                            } else null
                        emitReflectHandled(ctx, if (s != null) SymVal.strConst(s) else SymVal.UNKNOWN, mayThrow = false)
                    }
                    "hashCode" -> {
                        val tk = rObj?.fields?.get("\$typeKey")?.strVal
                        if (tk != null) emitReflectHandled(ctx, SymVal.intConst(tk.hashCode().toLong()), mayThrow = false)
                        else if (r != null && r.classId >= 0) emitReflectHandled(ctx, SymVal.intConst(source.classDescriptor(r.classId).hashCode().toLong()), mayThrow = false)
                        else emitReflectHandled(ctx, SymVal.INT_UNKNOWN, mayThrow = false)
                    }
                    "equals" -> {
                        val o = args.getOrNull(1)
                        val oObj = o?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                        val tk0 = rObj?.fields?.get("\$typeKey")?.strVal
                        val tk1 = oObj?.fields?.get("\$typeKey")?.strVal
                        val eq = when {
                            o == null || o.isDefNull -> false
                            tk0 != null && tk1 != null -> tk0 == tk1
                            tk0 != null && (oObj != null || o.classId >= 0 || o.strVal != null) -> false
                            r != null && r.classId >= 0 && o.classId >= 0 -> r.classId == o.classId
                            else -> null
                        }
                        emitReflectHandled(ctx, if (eq != null) SymVal.intConst(if (eq) 1L else 0L) else SymVal.BOOL_UNKNOWN, mayThrow = false)
                    }
                    else -> null
                }
            }
            else -> null
        }
    }

    private fun canWidenPrimitive(fromDesc: String, toDesc: String): Boolean {
        if (fromDesc == toDesc) return true
        return when (fromDesc) {
            "B" -> toDesc == "S" || toDesc == "I" || toDesc == "J" || toDesc == "F" || toDesc == "D"
            "S", "C" -> toDesc == "I" || toDesc == "J" || toDesc == "F" || toDesc == "D"
            "I" -> toDesc == "J" || toDesc == "F" || toDesc == "D"
            "J" -> toDesc == "F" || toDesc == "D"
            "F" -> toDesc == "D"
            else -> false
        }
    }

    private fun boxedDescriptorToPrim(desc: String): String? = when (desc) {
        "Ljava/lang/Boolean;" -> "Z"
        "Ljava/lang/Byte;" -> "B"
        "Ljava/lang/Character;" -> "C"
        "Ljava/lang/Short;" -> "S"
        "Ljava/lang/Integer;" -> "I"
        "Ljava/lang/Long;" -> "J"
        "Ljava/lang/Float;" -> "F"
        "Ljava/lang/Double;" -> "D"
        else -> null
    }

    private fun widenPrimitiveVal(v: SymVal, fromDesc: String, toDesc: String): SymVal {
        val iv = v.intVal ?: return v
        val converted: Long = when (toDesc) {
            "S" -> iv.toInt().toByte().toShort().toLong()
            "I" -> when (fromDesc) {
                "B" -> iv.toInt().toByte().toInt().toLong()
                "S" -> iv.toInt().toShort().toInt().toLong()
                "C" -> (iv and 0xFFFFL)
                else -> iv.toInt().toLong()
            }
            "J" -> when (fromDesc) {
                "B" -> iv.toInt().toByte().toLong()
                "S" -> iv.toInt().toShort().toLong()
                "C" -> (iv and 0xFFFFL)
                "I" -> iv.toInt().toLong()
                else -> iv
            }
            "F" -> {
                val f = when (fromDesc) {
                    "B" -> iv.toInt().toByte().toFloat()
                    "S" -> iv.toInt().toShort().toFloat()
                    "C" -> (iv and 0xFFFFL).toFloat()
                    "I" -> iv.toInt().toFloat()
                    "J" -> iv.toFloat()
                    else -> java.lang.Float.intBitsToFloat(iv.toInt())
                }
                java.lang.Float.floatToRawIntBits(f).toLong()
            }
            "D" -> {
                val d = when (fromDesc) {
                    "B" -> iv.toInt().toByte().toDouble()
                    "S" -> iv.toInt().toShort().toDouble()
                    "C" -> (iv and 0xFFFFL).toDouble()
                    "I" -> iv.toInt().toDouble()
                    "J" -> iv.toDouble()
                    "F" -> java.lang.Float.intBitsToFloat(iv.toInt()).toDouble()
                    else -> java.lang.Double.longBitsToDouble(iv)
                }
                java.lang.Double.doubleToRawLongBits(d)
            }
            else -> iv
        }
        return SymVal.intConst(converted, v.taint, v.sourceTags)
    }

    private fun formatReflectTypeName(desc: String): String {
        return when (desc) {
            "Z" -> "boolean"; "B" -> "byte"; "C" -> "char"; "S" -> "short"
            "I" -> "int"; "J" -> "long"; "F" -> "float"; "D" -> "double"; "V" -> "void"
            else -> if (desc.startsWith("[")) "${formatReflectTypeName(desc.substring(1))}[]" else DexBytecodeSource.smaliToJava(desc)
        }
    }

    private fun javaClassToDescriptor(cls: Class<*>): String = when {
        cls == java.lang.Boolean.TYPE -> "Z"
        cls == java.lang.Byte.TYPE -> "B"
        cls == java.lang.Character.TYPE -> "C"
        cls == java.lang.Short.TYPE -> "S"
        cls == java.lang.Integer.TYPE -> "I"
        cls == java.lang.Long.TYPE -> "J"
        cls == java.lang.Float.TYPE -> "F"
        cls == java.lang.Double.TYPE -> "D"
        cls == java.lang.Void.TYPE -> "V"
        cls.isArray -> "[${cls.componentType?.let { javaClassToDescriptor(it) } ?: "Ljava/lang/Object;"}"
        else -> "L${cls.name.replace('.', '/')};"
    }

    private fun descriptorToHostJavaClass(desc: String): Class<*>? = when (desc) {
        "Z" -> java.lang.Boolean.TYPE
        "B" -> java.lang.Byte.TYPE
        "C" -> java.lang.Character.TYPE
        "S" -> java.lang.Short.TYPE
        "I" -> java.lang.Integer.TYPE
        "J" -> java.lang.Long.TYPE
        "F" -> java.lang.Float.TYPE
        "D" -> java.lang.Double.TYPE
        "V" -> java.lang.Void.TYPE
        else -> try {
            val name = if (desc.startsWith("[")) desc.replace('/', '.') else DexBytecodeSource.smaliToJava(desc)
            if (name.startsWith("java.") || name.startsWith("[L") || name.startsWith("[")) {
                Class.forName(name, false, null)
            } else null
        } catch (_: ClassNotFoundException) {
            null
        } catch (_: LinkageError) {
            null
        }
    }

    private fun lookupHostBootMethod(
        ownerDesc: String,
        methodName: String,
        paramDescs: List<String>,
        declared: Boolean
    ): java.lang.reflect.Method? {
        if (!ownerDesc.startsWith("Ljava/")) return null
        val ownerCls = descriptorToHostJavaClass(ownerDesc) ?: return null
        val pClasses = Array<Class<*>>(paramDescs.size) { i ->
            descriptorToHostJavaClass(paramDescs[i]) ?: return null
        }
        return try {
            if (declared) ownerCls.getDeclaredMethod(methodName, *pClasses)
            else ownerCls.getMethod(methodName, *pClasses)
        } catch (_: NoSuchMethodException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }

    private fun formatReflectMemberToString(dc: String, obj: HeapObj?): String? {
        if (obj == null) return null
        return when (dc) {
            "Ljava/lang/reflect/Field;" -> {
                val clsCid = obj.fields["\$cls"]?.classId ?: -1
                val typeCid = obj.fields["\$type"]?.classId ?: -1
                val name = obj.fields["\$name"]?.strVal ?: return null
                if (clsCid < 0 || typeCid < 0) return null
                val mods = obj.fields["\$modifiers"]?.intVal?.toInt() ?: 0
                val modStr = java.lang.reflect.Modifier.toString(mods and java.lang.reflect.Modifier.fieldModifiers())
                val prefix = if (modStr.isNotEmpty()) "$modStr " else ""
                "$prefix${formatReflectTypeName(source.classDescriptor(typeCid))} ${DexBytecodeSource.smaliToJava(source.classDescriptor(clsCid))}.$name"
            }
            "Ljava/lang/reflect/Method;" -> {
                val mid = obj.fields["\$methodId"]?.intVal?.toInt() ?: -1
                if (mid >= 0) {
                    val mm = source.methodMeta(mid)
                    val modStr = java.lang.reflect.Modifier.toString(mm.accessFlags and java.lang.reflect.Modifier.methodModifiers())
                    val prefix = if (modStr.isNotEmpty()) "$modStr " else ""
                    val retStr = formatReflectTypeName(mm.returnDescriptor)
                    val declStr = DexBytecodeSource.smaliToJava(source.classDescriptor(mm.definingClassId))
                    val pStr = mm.paramDescriptors.joinToString(",") { formatReflectTypeName(it) }
                    return "$prefix$retStr $declStr.${mm.name}($pStr)"
                }
                val bootMods = obj.fields["\$bootModifiers"]?.intVal?.toInt() ?: return null
                val bootRet = obj.fields["\$bootRetDesc"]?.strVal ?: return null
                val clsCid = obj.fields["\$cls"]?.classId ?: -1
                val name = obj.fields["\$name"]?.strVal ?: return null
                if (clsCid < 0) return null
                val modStr = java.lang.reflect.Modifier.toString(bootMods and java.lang.reflect.Modifier.methodModifiers())
                val prefix = if (modStr.isNotEmpty()) "$modStr " else ""
                val pList = obj.fields["\$bootParamDescs"]?.strVal?.split(',')?.filter { it.isNotEmpty() }.orEmpty()
                val pStr = pList.joinToString(",") { formatReflectTypeName(it) }
                "$prefix${formatReflectTypeName(bootRet)} ${DexBytecodeSource.smaliToJava(source.classDescriptor(clsCid))}.$name($pStr)"
            }
            "Ljava/lang/reflect/Constructor;" -> {
                val mid = obj.fields["\$methodId"]?.intVal?.toInt() ?: -1
                if (mid >= 0) {
                    val mm = source.methodMeta(mid)
                    val modStr = java.lang.reflect.Modifier.toString(mm.accessFlags and java.lang.reflect.Modifier.constructorModifiers())
                    val prefix = if (modStr.isNotEmpty()) "$modStr " else ""
                    val declStr = DexBytecodeSource.smaliToJava(source.classDescriptor(mm.definingClassId))
                    val pStr = mm.paramDescriptors.joinToString(",") { formatReflectTypeName(it) }
                    return "$prefix$declStr($pStr)"
                }
                val clsCid = obj.fields["\$cls"]?.classId ?: -1
                if (clsCid < 0) return null
                val bootMods = obj.fields["\$bootModifiers"]?.intVal?.toInt() ?: java.lang.reflect.Modifier.PUBLIC
                val modStr = java.lang.reflect.Modifier.toString(bootMods and java.lang.reflect.Modifier.constructorModifiers())
                val prefix = if (modStr.isNotEmpty()) "$modStr " else ""
                val pList = obj.fields["\$bootParamDescs"]?.strVal?.split(',')?.filter { it.isNotEmpty() }.orEmpty()
                val pStr = pList.joinToString(",") { formatReflectTypeName(it) }
                "$prefix${DexBytecodeSource.smaliToJava(source.classDescriptor(clsCid))}($pStr)"
            }
            else -> null
        }
    }

    private fun parseMethodGenericSignature(
        sig: String,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): Pair<List<SymVal>, SymVal?>? {
        val pos = intArrayOf(0)
        // Skip optional formal type parameters <...>
        skipGenericTypeParameters(sig, pos)
        if (pos[0] >= sig.length || sig[pos[0]] != '(') return null
        pos[0]++
        val paramsOut = ArrayList<SymVal>()
        while (pos[0] < sig.length && sig[pos[0]] != ')') {
            val pt = parseGenericType(sig, pos, ctx, allocSiteId) ?: return null
            paramsOut.add(pt)
        }
        if (pos[0] >= sig.length || sig[pos[0]] != ')') return null
        pos[0]++
        val retType = if (pos[0] < sig.length) parseGenericType(sig, pos, ctx, allocSiteId) else null
        return paramsOut to retType
    }

    private fun skipGenericTypeParameters(sig: String, pos: IntArray) {
        if (pos[0] < sig.length && sig[pos[0]] == '<') {
            var depth = 0
            while (pos[0] < sig.length) {
                val c = sig[pos[0]++]
                if (c == '<') depth++
                else if (c == '>') {
                    depth--
                    if (depth == 0) break
                }
            }
        }
    }

    private fun resolveBootSuperclassDescriptor(desc: String): String? {
        if (!desc.startsWith("L") || !desc.endsWith(";")) return null
        val jn = desc.substring(1, desc.length - 1).replace('/', '.')
        val cls = try {
            Class.forName(jn, false, RuntimeModels::class.java.classLoader)
        } catch (_: ClassNotFoundException) {
            return null
        } catch (_: LinkageError) {
            return null
        }
        val sup = cls.superclass ?: return ""
        return "L${sup.name.replace('.', '/')};"
    }

    private fun typeSymValDisplayName(v: SymVal, heap: PersistentIntMap<HeapObj>): String {
        if (v.classId >= 0) return formatReflectTypeName(source.classDescriptor(v.classId))
        if (v.objId >= 0) heap[v.objId]?.fields?.get("\$typeToString")?.strVal?.let { return it }
        return "java.lang.Object"
    }

    private fun typeSymValKey(v: SymVal, heap: PersistentIntMap<HeapObj>): String {
        if (v.classId >= 0) return "C:${source.classDescriptor(v.classId)}"
        if (v.objId >= 0) heap[v.objId]?.fields?.get("\$typeKey")?.strVal?.let { return it }
        return "C:Ljava/lang/Object;"
    }

    private fun parseGenericType(
        sig: String,
        pos: IntArray,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal? {
        if (pos[0] >= sig.length) return null
        return when (val ch = sig[pos[0]]) {
            'Z', 'B', 'C', 'S', 'I', 'J', 'F', 'D', 'V' -> {
                pos[0]++
                SymVal.classConst(source.internClassId(ch.toString()))
            }
            'T' -> {
                pos[0]++
                val semi = sig.indexOf(';', pos[0])
                if (semi < 0) return null
                val tvName = sig.substring(pos[0], semi)
                pos[0] = semi + 1
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.internClassId("Ljava/lang/reflect/TypeVariable;"),
                        fields = mapOf(
                            "\$name" to SymVal.strConst(tvName),
                            "\$typeToString" to SymVal.strConst(tvName),
                            "\$typeKey" to SymVal.strConst("TV:$tvName")
                        )
                    )
                )
                SymVal.obj(id)
            }
            '[' -> {
                pos[0]++
                val elem = parseGenericType(sig, pos, ctx, allocSiteId) ?: return null
                if (elem.classId >= 0) {
                    val elemDesc = source.classDescriptor(elem.classId)
                    SymVal.classConst(source.internClassId("[$elemDesc"))
                } else {
                    val elemStr = typeSymValDisplayName(elem, ctx.heap)
                    val elemKey = typeSymValKey(elem, ctx.heap)
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId("Ljava/lang/reflect/GenericArrayType;"),
                            fields = mapOf(
                                "\$componentType" to elem,
                                "\$typeToString" to SymVal.strConst("$elemStr[]"),
                                "\$typeKey" to SymVal.strConst("GA:[$elemKey")
                            )
                        )
                    )
                    SymVal.obj(id)
                }
            }
            'L' -> {
                pos[0]++
                val start = pos[0]
                val rawBuf = StringBuilder()
                var ownerSym: SymVal? = null
                var hasAnyTypeArgs = false
                var curArgs: List<SymVal> = emptyList()
                while (pos[0] < sig.length) {
                    val c = sig[pos[0]]
                    if (c == ';') {
                        pos[0]++
                        break
                    } else if (c == '<') {
                        hasAnyTypeArgs = true
                        pos[0]++
                        val argsList = ArrayList<SymVal>()
                        while (pos[0] < sig.length && sig[pos[0]] != '>') {
                            val wc = sig[pos[0]]
                            val argSym = when (wc) {
                                '*' -> {
                                    pos[0]++
                                    val wid = allocSiteId()
                                    ctx.heap = ctx.heap.put(
                                        wid,
                                        HeapObj(
                                            concreteClassId = source.internClassId("Ljava/lang/reflect/WildcardType;"),
                                            fields = mapOf(
                                                "\$typeToString" to SymVal.strConst("?"),
                                                "\$typeKey" to SymVal.strConst("W:*"),
                                                "\$upperBound" to SymVal.classConst(source.internClassId("Ljava/lang/Object;"))
                                            )
                                        )
                                    )
                                    SymVal.obj(wid)
                                }
                                '+', '-' -> {
                                    pos[0]++
                                    val bound = parseGenericType(sig, pos, ctx, allocSiteId) ?: return null
                                    val bStr = typeSymValDisplayName(bound, ctx.heap)
                                    val bKey = typeSymValKey(bound, ctx.heap)
                                    val wid = allocSiteId()
                                    val label = if (wc == '+') "? extends $bStr" else "? super $bStr"
                                    val wFields = if (wc == '+') {
                                        mapOf(
                                            "\$typeToString" to SymVal.strConst(label),
                                            "\$typeKey" to SymVal.strConst("W:$wc$bKey"),
                                            "\$upperBound" to bound
                                        )
                                    } else {
                                        mapOf(
                                            "\$typeToString" to SymVal.strConst(label),
                                            "\$typeKey" to SymVal.strConst("W:$wc$bKey"),
                                            "\$upperBound" to SymVal.classConst(source.internClassId("Ljava/lang/Object;")),
                                            "\$lowerBound" to bound
                                        )
                                    }
                                    ctx.heap = ctx.heap.put(
                                        wid,
                                        HeapObj(
                                            concreteClassId = source.internClassId("Ljava/lang/reflect/WildcardType;"),
                                            fields = wFields
                                        )
                                    )
                                    SymVal.obj(wid)
                                }
                                else -> parseGenericType(sig, pos, ctx, allocSiteId) ?: return null
                            }
                            argsList.add(argSym)
                        }
                        if (pos[0] < sig.length && sig[pos[0]] == '>') pos[0]++
                        curArgs = argsList
                        if (pos[0] < sig.length && sig[pos[0]] == '.') {
                            // Inner class following parameterized outer class
                            val outerDesc = "L${rawBuf};"
                            ownerSym = allocParameterizedType(outerDesc, curArgs, ownerSym, ctx, allocSiteId)
                            rawBuf.append('$')
                            pos[0]++
                            curArgs = emptyList()
                        }
                    } else if (c == '.') {
                        rawBuf.append('$')
                        pos[0]++
                    } else {
                        rawBuf.append(c)
                        pos[0]++
                    }
                }
                if (rawBuf.isEmpty() && start >= sig.length) return null
                val rawDesc = "L${rawBuf};"
                if (!hasAnyTypeArgs) {
                    SymVal.classConst(source.internClassId(rawDesc))
                } else {
                    allocParameterizedType(rawDesc, curArgs, ownerSym, ctx, allocSiteId)
                }
            }
            else -> null
        }
    }

    private fun allocParameterizedType(
        rawDesc: String,
        typeArgs: List<SymVal>,
        ownerType: SymVal?,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal {
        val rawCid = source.internClassId(rawDesc)
        val rawJava = DexBytecodeSource.smaliToJava(rawDesc)
        var argElems = PersistentIntMap.empty<SymVal>()
        val argStrs = ArrayList<String>(typeArgs.size)
        val argKeys = ArrayList<String>(typeArgs.size)
        for (i in typeArgs.indices) {
            val a = typeArgs[i]
            argElems = argElems.put(i, a)
            argStrs.add(typeSymValDisplayName(a, ctx.heap))
            argKeys.add(typeSymValKey(a, ctx.heap))
        }
        val argsArrId = allocSiteId()
        ctx.heap = ctx.heap.put(
            argsArrId,
            HeapObj(
                concreteClassId = source.internClassId("[Ljava/lang/reflect/Type;"),
                arrayElems = argElems,
                arrayLength = typeArgs.size,
                flags = ObjFlags.FRESH_LOCAL_NEW
            )
        )
        val display = if (argStrs.isNotEmpty()) "$rawJava<${argStrs.joinToString(", ")}>" else rawJava
        val key = "PT:$rawDesc<${argKeys.joinToString(",")}>"
        val id = allocSiteId()
        val fields = HashMap<String, SymVal>(6)
        fields["\$rawType"] = SymVal.classConst(rawCid)
        fields["\$typeArgs"] = SymVal.obj(argsArrId)
        fields["\$ownerType"] = ownerType ?: SymVal.NULL
        fields["\$typeToString"] = SymVal.strConst(display)
        fields["\$typeKey"] = SymVal.strConst(key)
        ctx.heap = ctx.heap.put(
            id,
            HeapObj(concreteClassId = source.internClassId("Ljava/lang/reflect/ParameterizedType;"), fields = fields)
        )
        return SymVal.obj(id)
    }

    private fun modelUnsafe(ctx: CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        fun readAt(objId: Int, offset: Long, isIntOrLong: Boolean): SymVal {
            val obj = ctx.heap[objId] ?: return if (isIntOrLong) SymVal.INT_UNKNOWN else SymVal.UNKNOWN
            val desc = source.classDescriptor(obj.concreteClassId)
            if (obj.arrayLength != null || desc.startsWith("[")) {
                val idx = ((offset - 16L) ushr 2).toInt()
                return obj.arrayElems[idx] ?: obj.arrayUnknown ?: if (isIntOrLong) SymVal.intConst(0L) else SymVal.NULL
            }
            val fName = unsafeFieldNameByOffset[offset]
            if (fName != null) {
                obj.fields[fName]?.let { return it }
                return if (isIntOrLong) SymVal.intConst(0L) else SymVal.NULL
            }
            return if (isIntOrLong) SymVal.INT_UNKNOWN else SymVal.UNKNOWN
        }

        fun writeAt(objId: Int, offset: Long, newVal: SymVal) {
            val obj = ctx.heap[objId] ?: return
            val desc = source.classDescriptor(obj.concreteClassId)
            if (obj.arrayLength != null || desc.startsWith("[")) {
                val idx = ((offset - 16L) ushr 2).toInt()
                if (idx >= 0) {
                    ctx.updateObj(objId) { it.copy(arrayElems = it.arrayElems.put(idx, newVal)) }
                }
                return
            }
            val fName = unsafeFieldNameByOffset[offset] ?: return
            ctx.updateObj(objId) { it.copy(fields = it.fields + (fName to newVal)) }
        }

        fun casAt(objId: Int, offset: Long, expect: SymVal, update: SymVal, isIntOrLong: Boolean): SymVal {
            val cur = readAt(objId, offset, isIntOrLong)
            val definitelyEqual = if (isIntOrLong) {
                cur.intVal != null && expect.intVal != null && cur.intVal == expect.intVal
            } else {
                (cur.isDefNull && expect.isDefNull) ||
                    (cur.objId >= 0 && expect.objId >= 0 && cur.objId == expect.objId)
            }
            val definitelyNotEqual = if (isIntOrLong) {
                cur.intVal != null && expect.intVal != null && cur.intVal != expect.intVal
            } else {
                (cur.isDefNull && expect.isDefNonNull) ||
                    (cur.isDefNonNull && expect.isDefNull) ||
                    (cur.objId >= 0 && expect.objId >= 0 && cur.objId != expect.objId)
            }
            return when {
                definitelyEqual -> {
                    writeAt(objId, offset, update)
                    SymVal.intConst(1L)
                }
                definitelyNotEqual -> SymVal.intConst(0L)
                else -> {
                    writeAt(objId, offset, update)
                    SymVal.intConst(1L)
                }
            }
        }

        ctx.mayThrow = false
        return when (mn) {
            "getUnsafe" -> {
                val id = allocSiteId()
                ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = source.internClassId("Lsun/misc/Unsafe;")))
                emitOne(ctx, SymVal.obj(id))
            }
            "objectFieldOffset" -> {
                val fObj = args.getOrNull(1)?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                val fName = fObj?.fields?.get("\$name")?.strVal
                val clsVal = fObj?.fields?.get("\$cls")
                val key = "${clsVal?.classId ?: -1}:${fName ?: "unk"}"
                val off = unsafeOffsetByKey.getOrPut(key) {
                    val assigned = nextUnsafeOffset
                    nextUnsafeOffset += 8L
                    if (fName != null) unsafeFieldNameByOffset[assigned] = fName
                    assigned
                }
                emitOne(ctx, SymVal.intConst(off))
            }
            "arrayBaseOffset" -> emitOne(ctx, SymVal.intConst(16L))
            "arrayIndexScale" -> emitOne(ctx, SymVal.intConst(4L))
            "addressSize" -> emitOne(ctx, SymVal.intConst(8L))
            "pageSize" -> emitOne(ctx, SymVal.intConst(4096L))
            "getObject", "getObjectVolatile", "getReference", "getReferenceVolatile" -> {
                val targetOid = args.getOrNull(1)?.objId ?: -1
                val off = args.getOrNull(2)?.intVal
                emitOne(ctx, if (targetOid >= 0 && off != null) readAt(targetOid, off, isIntOrLong = false) else SymVal.UNKNOWN)
            }
            "getInt", "getIntVolatile", "getLong", "getLongVolatile" -> {
                val targetOid = args.getOrNull(1)?.objId ?: -1
                val off = args.getOrNull(2)?.intVal
                emitOne(ctx, if (targetOid >= 0 && off != null) readAt(targetOid, off, isIntOrLong = true) else SymVal.INT_UNKNOWN)
            }
            "putObject", "putObjectVolatile", "putOrderedObject", "putReference", "putReferenceVolatile", "putReferenceRelease" -> {
                val targetOid = args.getOrNull(1)?.objId ?: -1
                val off = args.getOrNull(2)?.intVal
                val newVal = args.getOrNull(3) ?: SymVal.UNKNOWN
                if (targetOid >= 0 && off != null) writeAt(targetOid, off, newVal)
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "putInt", "putIntVolatile", "putOrderedInt", "putLong", "putLongVolatile", "putOrderedLong" -> {
                val targetOid = args.getOrNull(1)?.objId ?: -1
                val off = args.getOrNull(2)?.intVal
                val newVal = args.getOrNull(3) ?: SymVal.INT_UNKNOWN
                if (targetOid >= 0 && off != null) writeAt(targetOid, off, newVal)
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "compareAndSwapObject", "compareAndSetObject", "compareAndSetReference" -> {
                val targetOid = args.getOrNull(1)?.objId ?: -1
                val off = args.getOrNull(2)?.intVal
                val expect = args.getOrNull(3) ?: SymVal.UNKNOWN
                val update = args.getOrNull(4) ?: SymVal.UNKNOWN
                emitOne(ctx, if (targetOid >= 0 && off != null) casAt(targetOid, off, expect, update, isIntOrLong = false) else SymVal.BOOL_UNKNOWN)
            }
            "compareAndSwapInt", "compareAndSetInt", "compareAndSwapLong", "compareAndSetLong" -> {
                val targetOid = args.getOrNull(1)?.objId ?: -1
                val off = args.getOrNull(2)?.intVal
                val expect = args.getOrNull(3) ?: SymVal.INT_UNKNOWN
                val update = args.getOrNull(4) ?: SymVal.INT_UNKNOWN
                emitOne(ctx, if (targetOid >= 0 && off != null) casAt(targetOid, off, expect, update, isIntOrLong = true) else SymVal.BOOL_UNKNOWN)
            }
            "getAndAddInt", "getAndAddLong" -> {
                val targetOid = args.getOrNull(1)?.objId ?: -1
                val off = args.getOrNull(2)?.intVal
                val delta = args.getOrNull(3)?.intVal
                if (targetOid >= 0 && off != null) {
                    val prev = readAt(targetOid, off, isIntOrLong = true)
                    val next = if (prev.intVal != null && delta != null) SymVal.intConst(prev.intVal + delta) else SymVal.INT_UNKNOWN
                    writeAt(targetOid, off, next)
                    emitOne(ctx, prev)
                } else emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "getAndSetObject", "getAndSetReference", "getAndSetInt", "getAndSetLong" -> {
                val targetOid = args.getOrNull(1)?.objId ?: -1
                val off = args.getOrNull(2)?.intVal
                val isNum = mn.endsWith("Int") || mn.endsWith("Long")
                val newVal = args.getOrNull(3) ?: if (isNum) SymVal.INT_UNKNOWN else SymVal.UNKNOWN
                if (targetOid >= 0 && off != null) {
                    val prev = readAt(targetOid, off, isIntOrLong = isNum)
                    writeAt(targetOid, off, newVal)
                    emitOne(ctx, prev)
                } else emitOne(ctx, if (isNum) SymVal.INT_UNKNOWN else SymVal.UNKNOWN)
            }
            "park", "unpark", "loadFence", "storeFence", "fullFence", "ensureClassInitialized" -> emitOne(ctx, SymVal.UNKNOWN)
            else -> null
        }
    }

    private fun isLookupFieldAccessible(
        lookupObj: HeapObj?,
        ownerCid: Int,
        fieldAccessFlags: Int
    ): Boolean {
        if (ownerCid < 0 || !source.isDefinedInDex(ownerCid)) return true
        val publicOnly = lookupObj?.fields?.get("\$lookupPublicOnly")?.intVal == 1L
        val callerCid = lookupObj?.fields?.get("\$lookupCallerCid")?.intVal?.toInt() ?: -1
        if (publicOnly) {
            return (source.classMeta(ownerCid).accessFlags and 0x0001) != 0 && (fieldAccessFlags and 0x0001) != 0
        }
        if (callerCid < 0 || callerCid == ownerCid) return true
        val ownerFlags = source.classMeta(ownerCid).accessFlags
        val callerDesc = source.classDescriptor(callerCid)
        val ownerDesc = source.classDescriptor(ownerCid)
        val samePkg = callerDesc.substringBeforeLast('/', "") == ownerDesc.substringBeforeLast('/', "")
        if ((ownerFlags and 0x0001) == 0 && !samePkg) return false
        if ((fieldAccessFlags and 0x0001) != 0) return true
        if ((fieldAccessFlags and 0x0002) != 0) return false
        if ((fieldAccessFlags and 0x0004) != 0) {
            return samePkg || source.isSubclassOfId(callerCid, ownerCid)
        }
        return samePkg
    }

    private fun buildFieldAccessorHandle(
        ctx: CallCtx,
        lookupObj: HeapObj?,
        ownerCid: Int,
        ownerArg: SymVal,
        fieldName: String,
        reqTypeArg: SymVal,
        wantStatic: Boolean,
        isSetter: Boolean,
        accessibleOverride: Boolean
    ): ModelOutcome {
        val allocSiteId = ctx.allocSiteId
        val reqTypeCid = reqTypeArg.classId
        val reqTypeDesc = if (reqTypeCid >= 0) source.classDescriptor(reqTypeCid) else null
        var resolvedFid = -1
        var resolvedOwnerCid = ownerCid
        var resolvedStatic = wantStatic
        var resolvedFinal = false
        var resolvedMods = 0
        var resolvedTypeDesc = reqTypeDesc
        if (ownerCid >= 0 && source.isDefinedInDex(ownerCid)) {
            var cur = ownerCid
            val visited = HashSet<Int>()
            while (cur >= 0 && visited.add(cur)) {
                if (!source.isDefinedInDex(cur)) break
                val meta = source.classMeta(cur)
                for (fid in meta.fieldIds) {
                    val fm = source.fieldMeta(fid)
                    if (fm.name == fieldName) {
                        resolvedFid = fid
                        resolvedOwnerCid = cur
                        resolvedStatic = fm.isStatic
                        resolvedFinal = fm.isFinal
                        resolvedMods = fm.accessFlags
                        resolvedTypeDesc = fm.typeDescriptor
                        break
                    }
                }
                if (resolvedFid >= 0) break
                for (ifaceCid in meta.interfaceIds) {
                    if (source.isDefinedInDex(ifaceCid)) {
                        for (fid in source.classMeta(ifaceCid).fieldIds) {
                            val fm = source.fieldMeta(fid)
                            if (fm.name == fieldName) {
                                resolvedFid = fid
                                resolvedOwnerCid = ifaceCid
                                resolvedStatic = fm.isStatic
                                resolvedFinal = fm.isFinal
                                resolvedMods = fm.accessFlags
                                resolvedTypeDesc = fm.typeDescriptor
                                break
                            }
                        }
                        if (resolvedFid >= 0) break
                    }
                }
                if (resolvedFid >= 0) break
                cur = meta.superClassId
            }
            if (resolvedFid < 0 || (reqTypeDesc != null && resolvedTypeDesc != reqTypeDesc)) {
                return ModelOutcome.Throws(
                    exceptionClassId = source.internClassId("Ljava/lang/NoSuchFieldException;"),
                    heap = ctx.heap,
                    statics = ctx.statics,
                    cryptoState = ctx.crypto
                )
            }
            if (resolvedStatic != wantStatic) {
                return ModelOutcome.Throws(
                    exceptionClassId = source.internClassId("Ljava/lang/IllegalAccessException;"),
                    heap = ctx.heap,
                    statics = ctx.statics,
                    cryptoState = ctx.crypto
                )
            }
            if (!accessibleOverride && !isLookupFieldAccessible(lookupObj, resolvedOwnerCid, resolvedMods)) {
                return ModelOutcome.Throws(
                    exceptionClassId = source.internClassId("Ljava/lang/IllegalAccessException;"),
                    heap = ctx.heap,
                    statics = ctx.statics,
                    cryptoState = ctx.crypto
                )
            }
            if (isSetter && resolvedFinal && !accessibleOverride) {
                return ModelOutcome.Throws(
                    exceptionClassId = source.internClassId("Ljava/lang/IllegalAccessException;"),
                    heap = ctx.heap,
                    statics = ctx.statics,
                    cryptoState = ctx.crypto
                )
            }
        }
        val finalTypeCid = resolvedTypeDesc?.let { source.internClassId(it) } ?: reqTypeCid
        val finalTypeVal = if (finalTypeCid >= 0) SymVal.classConst(finalTypeCid) else reqTypeArg
        val voidClassVal = SymVal.classConst(source.internClassId("V"))
        val kind = when {
            wantStatic && !isSetter -> "sget"
            wantStatic && isSetter -> "sput"
            !wantStatic && !isSetter -> "iget"
            else -> "iput"
        }
        val mtParams = when (kind) {
            "sget" -> emptyList()
            "sput" -> listOf(finalTypeVal)
            "iget" -> listOf(ownerArg)
            else -> listOf(ownerArg, finalTypeVal)
        }
        val mtRet = if (isSetter) voidClassVal else finalTypeVal
        val mtId = allocSiteId()
        ctx.heap = ctx.heap.put(
            mtId,
            HeapObj(
                concreteClassId = source.internClassId("Ljava/lang/invoke/MethodType;"),
                fields = mapOf("\$retType" to mtRet),
                listEntries = mtParams
            )
        )
        val mhId = allocSiteId()
        ctx.heap = ctx.heap.put(
            mhId,
            HeapObj(
                concreteClassId = source.internClassId("Ljava/lang/invoke/MethodHandle;"),
                fields = mapOf(
                    "\$mhKind" to SymVal.strConst(kind),
                    "\$mhOwner" to SymVal.classConst(resolvedOwnerCid),
                    "\$mhName" to SymVal.strConst(fieldName),
                    "\$mhFieldId" to SymVal.intConst(resolvedFid.toLong()),
                    "\$mhFieldType" to finalTypeVal,
                    "\$mhType" to SymVal.obj(mtId)
                )
            )
        )
        ctx.mayThrow = false
        return emitOne(ctx, SymVal.obj(mhId))
    }

    private fun modelMethodHandles(ctx: CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val allocSiteId = ctx.allocSiteId
        return when {
        dc == "Ljava/lang/invoke/MethodHandles;" && (mn == "publicLookup" || mn == "lookup") -> {
            ctx.mayThrow = false
            val id = allocSiteId()
            val lookupFields = mapOf(
                "\$lookupCallerCid" to SymVal.intConst(ctx.callerClassId.toLong()),
                "\$lookupPublicOnly" to SymVal.intConst(if (mn == "publicLookup") 1L else 0L)
            )
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.internClassId("Ljava/lang/invoke/MethodHandles\$Lookup;"),
                    fields = lookupFields
                )
            )
            emitOne(ctx, SymVal.obj(id))
        }
        dc == "Ljava/lang/invoke/MethodHandle;" && mn == "type" -> {
            val mhObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            ctx.mayThrow = false
            emitOne(ctx, mhObj?.fields?.get("\$mhType") ?: SymVal.UNKNOWN)
        }
        dc == "Ljava/lang/invoke/MethodHandles\$Lookup;" && mn == "lookupClass" -> {
            val lObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            val cid = lObj?.fields?.get("\$lookupCallerCid")?.intVal?.toInt() ?: -1
            ctx.mayThrow = false
            emitOne(ctx, if (cid >= 0) SymVal.classConst(cid) else SymVal.UNKNOWN)
        }
        dc == "Ljava/lang/invoke/MethodType;" && mn == "methodType" && args.isNotEmpty() -> {
            ctx.mayThrow = false
            val retType = args[0]
            val pTypes = ArrayList<SymVal>(4)
            fun appendArrayArg(arg: SymVal?) {
                val obj = arg?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] } ?: return
                val len = obj.arrayLength ?: obj.arrayElems.size
                for (i in 0 until len) {
                    pTypes.add(obj.arrayElems[i] ?: SymVal.UNKNOWN)
                }
            }
            when (params.size) {
                1 -> Unit
                2 -> when (params[1]) {
                    "Ljava/lang/Class;" -> pTypes.add(args[1])
                    "[Ljava/lang/Class;" -> appendArrayArg(args[1])
                    "Ljava/util/List;", "Ljava/lang/invoke/MethodType;" -> {
                        val obj = args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                        if (obj != null) pTypes.addAll(obj.listEntries)
                    }
                }
                3 -> {
                    pTypes.add(args[1])
                    if (params[2] == "[Ljava/lang/Class;") appendArrayArg(args[2]) else pTypes.add(args[2])
                }
                else -> {
                    for (k in 1 until args.size) {
                        if (params.getOrNull(k) == "[Ljava/lang/Class;") appendArrayArg(args[k]) else pTypes.add(args[k])
                    }
                }
            }
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.internClassId("Ljava/lang/invoke/MethodType;"),
                    fields = mapOf("\$retType" to retType),
                    listEntries = pTypes
                )
            )
            emitOne(ctx, SymVal.obj(id))
        }
        dc == "Ljava/lang/invoke/MethodType;" && (mn == "returnType" || mn == "parameterCount" || mn == "parameterType") -> {
            val mtObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            when (mn) {
                "returnType" -> {
                    ctx.mayThrow = false
                    emitOne(ctx, mtObj?.fields?.get("\$retType") ?: SymVal.UNKNOWN)
                }
                "parameterCount" -> {
                    ctx.mayThrow = false
                    emitOne(ctx, if (mtObj != null) SymVal.intConst(mtObj.listEntries.size.toLong()) else SymVal.NON_NEG_INT)
                }
                else -> {
                    val idx = args.getOrNull(1)?.intVal?.toInt()
                    if (mtObj != null && idx != null && idx in mtObj.listEntries.indices) {
                        ctx.mayThrow = false
                        emitOne(ctx, mtObj.listEntries[idx])
                    } else {
                        emitOne(ctx, SymVal.UNKNOWN)
                    }
                }
            }
        }
        dc == "Ljava/lang/invoke/MethodHandles\$Lookup;" &&
            (mn == "findGetter" || mn == "findSetter" || mn == "findStaticGetter" || mn == "findStaticSetter") -> {
            val lookupObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            val ownerArg = args.getOrNull(1) ?: SymVal.UNKNOWN
            val nameArg = args.getOrNull(2)
            val typeArg = args.getOrNull(3) ?: SymVal.UNKNOWN
            if (ownerArg.isDefNull || nameArg == null || nameArg.isDefNull || typeArg.isDefNull) {
                return ModelOutcome.Throws(
                    exceptionClassId = source.internClassId("Ljava/lang/NullPointerException;"),
                    heap = ctx.heap,
                    statics = ctx.statics,
                    cryptoState = ctx.crypto
                )
            }
            val fieldName = DomainOps.stringOf(nameArg, ctx.heap) ?: return emitOne(ctx, SymVal.UNKNOWN)
            buildFieldAccessorHandle(
                ctx = ctx,
                lookupObj = lookupObj,
                ownerCid = ownerArg.classId,
                ownerArg = ownerArg,
                fieldName = fieldName,
                reqTypeArg = typeArg,
                wantStatic = mn == "findStaticGetter" || mn == "findStaticSetter",
                isSetter = mn == "findSetter" || mn == "findStaticSetter",
                accessibleOverride = false
            )
        }
        dc == "Ljava/lang/invoke/MethodHandles\$Lookup;" &&
            (mn == "unreflectGetter" || mn == "unreflectSetter") -> {
            val lookupObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            val fieldArg = args.getOrNull(1)
            if (fieldArg == null || fieldArg.isDefNull) {
                return ModelOutcome.Throws(
                    exceptionClassId = source.internClassId("Ljava/lang/NullPointerException;"),
                    heap = ctx.heap,
                    statics = ctx.statics,
                    cryptoState = ctx.crypto
                )
            }
            val fObj = if (fieldArg.objId >= 0) ctx.heap[fieldArg.objId] else null
            val ownerArg = fObj?.fields?.get("\$cls") ?: return emitOne(ctx, SymVal.UNKNOWN)
            val fieldName = fObj.fields["\$name"]?.strVal ?: return emitOne(ctx, SymVal.UNKNOWN)
            val typeArg = fObj.fields["\$type"] ?: SymVal.UNKNOWN
            val mods = fObj.fields["\$modifiers"]?.intVal?.toInt() ?: 0
            val isStaticField = (mods and 0x0008) != 0
            val accessibleOverride = fObj.fields["\$accessible"]?.intVal == 1L
            buildFieldAccessorHandle(
                ctx = ctx,
                lookupObj = lookupObj,
                ownerCid = ownerArg.classId,
                ownerArg = ownerArg,
                fieldName = fieldName,
                reqTypeArg = typeArg,
                wantStatic = isStaticField,
                isSetter = mn == "unreflectSetter",
                accessibleOverride = accessibleOverride
            )
        }
        dc == "Ljava/lang/invoke/MethodHandles\$Lookup;" && mn == "unreflect" -> {
            val mArg = args.getOrNull(1)
            if (mArg == null || mArg.isDefNull) {
                return ModelOutcome.Throws(
                    exceptionClassId = source.internClassId("Ljava/lang/NullPointerException;"),
                    heap = ctx.heap,
                    statics = ctx.statics,
                    cryptoState = ctx.crypto
                )
            }
            val mObj = if (mArg.objId >= 0) ctx.heap[mArg.objId] else null
            val mid = mObj?.fields?.get("\$methodId")?.intVal?.toInt() ?: -1
            if (mid < 0) return emitOne(ctx, SymVal.UNKNOWN)
            val mm = source.methodMeta(mid)
            val mtId = allocSiteId()
            ctx.heap = ctx.heap.put(
                mtId,
                HeapObj(
                    concreteClassId = source.internClassId("Ljava/lang/invoke/MethodType;"),
                    fields = mapOf("\$retType" to SymVal.classConst(source.internClassId(mm.returnDescriptor))),
                    listEntries = mm.paramDescriptors.map { SymVal.classConst(source.internClassId(it)) }
                )
            )
            val mhId = allocSiteId()
            ctx.heap = ctx.heap.put(
                mhId,
                HeapObj(
                    concreteClassId = source.internClassId("Ljava/lang/invoke/MethodHandle;"),
                    fields = mapOf(
                        "\$mhKind" to SymVal.strConst(if (mm.isStatic) "static" else "virtual"),
                        "\$mhOwner" to SymVal.classConst(mm.definingClassId),
                        "\$mhName" to SymVal.strConst(mm.name),
                        "\$mhType" to SymVal.obj(mtId)
                    )
                )
            )
            ctx.mayThrow = false
            emitOne(ctx, SymVal.obj(mhId))
        }
        dc == "Ljava/lang/invoke/MethodHandles\$Lookup;" &&
            (mn == "findVirtual" || mn == "findStatic" || mn == "findSpecial" || mn == "findConstructor") -> {
            ctx.mayThrow = false
            val ownerArg = args.getOrNull(1) ?: SymVal.UNKNOWN
            val isCtor = mn == "findConstructor"
            val nameArg = if (isCtor) SymVal.strConst("<init>") else (args.getOrNull(2) ?: SymVal.UNKNOWN)
            val typeArg = if (isCtor) (args.getOrNull(2) ?: SymVal.UNKNOWN) else (args.getOrNull(3) ?: SymVal.UNKNOWN)
            val kind = when (mn) {
                "findStatic" -> "static"
                "findSpecial" -> "special"
                "findConstructor" -> "constructor"
                else -> "virtual"
            }
            val id = allocSiteId()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.internClassId("Ljava/lang/invoke/MethodHandle;"),
                    fields = mapOf(
                        "\$mhKind" to SymVal.strConst(kind),
                        "\$mhOwner" to ownerArg,
                        "\$mhName" to nameArg,
                        "\$mhType" to typeArg
                    )
                )
            )
            emitOne(ctx, SymVal.obj(id))
        }
        else -> null
    }
    }

    private fun modelAnnotatedElement(
        mn: String,
        targetClassId: Int,
        targetMethodId: Int,
        args: List<SymVal>,
        ctx: CallCtx,
        allocSiteId: () -> Int,
        overrideDirectAnnos: List<com.droidprobe.app.analysis.ir.IrAnnotation>? = null
    ): SymVal {
        val isClass = targetClassId >= 0
        val directAnnos: List<com.droidprobe.app.analysis.ir.IrAnnotation> = overrideDirectAnnos
            ?: if (isClass) source.classAnnotations(targetClassId)
            else if (targetMethodId >= 0) source.methodMeta(targetMethodId).annotations
            else emptyList()

        fun isAnnotationInherited(annoTypeDesc: String): Boolean {
            val aCid = source.classIdOf(annoTypeDesc)
            if (aCid < 0 || !source.isDefinedInDex(aCid)) return false
            return source.classAnnotations(aCid).any { it.typeDescriptor == "Ljava/lang/annotation/Inherited;" }
        }

        fun repeatableContainerDesc(annoTypeDesc: String): String? {
            val aCid = source.classIdOf(annoTypeDesc)
            if (aCid < 0 || !source.isDefinedInDex(aCid)) return null
            val rep = source.classAnnotations(aCid).firstOrNull { it.typeDescriptor == "Ljava/lang/annotation/Repeatable;" }
                ?: return null
            return (rep.elements["value"] as? com.droidprobe.app.analysis.ir.IrTypeRef)?.descriptor
        }

        fun unpackRepeatable(
            annos: List<com.droidprobe.app.analysis.ir.IrAnnotation>,
            reqDesc: String,
            containerDesc: String?
        ): List<com.droidprobe.app.analysis.ir.IrAnnotation> {
            val out = ArrayList<com.droidprobe.app.analysis.ir.IrAnnotation>(2)
            for (a in annos) {
                if (a.typeDescriptor == reqDesc) {
                    out.add(a)
                } else if (containerDesc != null && a.typeDescriptor == containerDesc) {
                    val vals = a.elements["value"] as? List<*> ?: continue
                    for (item in vals) {
                        if (item is com.droidprobe.app.analysis.ir.IrAnnotation && item.typeDescriptor == reqDesc) {
                            out.add(item)
                        }
                    }
                }
            }
            return out
        }

        fun canInheritSuper(): Boolean =
            isClass && (source.classMeta(targetClassId).accessFlags and 0x0200) == 0

        fun allocAnnoArray(
            list: List<com.droidprobe.app.analysis.ir.IrAnnotation>,
            arrayDesc: String
        ): SymVal {
            var elems = PersistentIntMap.empty<SymVal>()
            for (k in list.indices) {
                elems = elems.put(k, allocAnnotationProxy(list[k], ctx, allocSiteId))
            }
            val arrId = allocSiteId()
            ctx.heap = ctx.heap.put(
                arrId,
                HeapObj(
                    concreteClassId = source.internClassId(arrayDesc),
                    arrayElems = elems,
                    arrayLength = list.size,
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
            )
            return SymVal.obj(arrId)
        }

        val reqCid = args.getOrNull(1)?.classId ?: -1
        val reqDesc = if (reqCid >= 0) source.classDescriptor(reqCid) else null

        return when (mn) {
            "isAnnotationPresent" -> {
                if (reqDesc == null) return SymVal.BOOL_UNKNOWN
                var found = directAnnos.any { it.typeDescriptor == reqDesc }
                if (!found && canInheritSuper() && isAnnotationInherited(reqDesc)) {
                    var cur = source.classMeta(targetClassId).superClassId
                    val visited = HashSet<Int>()
                    while (!found && cur >= 0 && source.isDefinedInDex(cur) && visited.add(cur)) {
                        found = source.classAnnotations(cur).any { it.typeDescriptor == reqDesc }
                        cur = source.classMeta(cur).superClassId
                    }
                }
                SymVal.intConst(if (found) 1L else 0L)
            }
            "getDeclaredAnnotation" -> {
                if (reqDesc == null) return SymVal.UNKNOWN
                val match = directAnnos.firstOrNull { it.typeDescriptor == reqDesc }
                if (match != null) allocAnnotationProxy(match, ctx, allocSiteId) else SymVal.NULL
            }
            "getAnnotation" -> {
                if (reqDesc == null) return SymVal.UNKNOWN
                var match = directAnnos.firstOrNull { it.typeDescriptor == reqDesc }
                if (match == null && canInheritSuper() && isAnnotationInherited(reqDesc)) {
                    var cur = source.classMeta(targetClassId).superClassId
                    val visited = HashSet<Int>()
                    while (match == null && cur >= 0 && source.isDefinedInDex(cur) && visited.add(cur)) {
                        match = source.classAnnotations(cur).firstOrNull { it.typeDescriptor == reqDesc }
                        cur = source.classMeta(cur).superClassId
                    }
                }
                if (match != null) allocAnnotationProxy(match, ctx, allocSiteId) else SymVal.NULL
            }
            "getDeclaredAnnotations" -> {
                allocAnnoArray(directAnnos, "[Ljava/lang/annotation/Annotation;")
            }
            "getAnnotations" -> {
                val collected = ArrayList(directAnnos)
                if (canInheritSuper()) {
                    val seenTypes = HashSet<String>(collected.size * 2)
                    for (a in collected) seenTypes.add(a.typeDescriptor)
                    var cur = source.classMeta(targetClassId).superClassId
                    val visited = HashSet<Int>()
                    while (cur >= 0 && source.isDefinedInDex(cur) && visited.add(cur)) {
                        for (a in source.classAnnotations(cur)) {
                            if (a.typeDescriptor !in seenTypes && isAnnotationInherited(a.typeDescriptor)) {
                                seenTypes.add(a.typeDescriptor)
                                collected.add(a)
                            }
                        }
                        cur = source.classMeta(cur).superClassId
                    }
                }
                allocAnnoArray(collected, "[Ljava/lang/annotation/Annotation;")
            }
            "getDeclaredAnnotationsByType" -> {
                if (reqDesc == null) return SymVal.UNKNOWN
                val containerDesc = repeatableContainerDesc(reqDesc)
                val unpacked = unpackRepeatable(directAnnos, reqDesc, containerDesc)
                allocAnnoArray(unpacked, "[$reqDesc")
            }
            "getAnnotationsByType" -> {
                if (reqDesc == null) return SymVal.UNKNOWN
                val containerDesc = repeatableContainerDesc(reqDesc)
                var unpacked = unpackRepeatable(directAnnos, reqDesc, containerDesc)
                if (unpacked.isEmpty() && canInheritSuper() && isAnnotationInherited(reqDesc)) {
                    var cur = source.classMeta(targetClassId).superClassId
                    val visited = HashSet<Int>()
                    while (unpacked.isEmpty() && cur >= 0 && source.isDefinedInDex(cur) && visited.add(cur)) {
                        unpacked = unpackRepeatable(source.classAnnotations(cur), reqDesc, containerDesc)
                        cur = source.classMeta(cur).superClassId
                    }
                }
                allocAnnoArray(unpacked, "[$reqDesc")
            }
            else -> SymVal.UNKNOWN
        }
    }

    private fun allocAnnotationProxy(
        anno: com.droidprobe.app.analysis.ir.IrAnnotation,
        ctx: CallCtx,
        allocSiteId: () -> Int
    ): SymVal {
        val annoCid = source.internClassId(anno.typeDescriptor)
        val defaults = if (source.isDefinedInDex(annoCid)) source.annotationDefaults(annoCid) else emptyMap()
        val memberRetDescs: Map<String, String> = if (source.isDefinedInDex(annoCid)) {
            val m = HashMap<String, String>()
            for (mid in source.classMeta(annoCid).methodIds) {
                val mm = source.methodMeta(mid)
                if (mm.paramDescriptors.isEmpty()) m[mm.name] = mm.returnDescriptor
            }
            m
        } else emptyMap()

        fun encodeAnnoVal(v: Any?, expectedDesc: String?): SymVal = when (v) {
            is String -> SymVal.strConst(v)
            is Boolean -> SymVal.intConst(if (v) 1L else 0L)
            is Int -> SymVal.intConst(v.toLong())
            is Long -> SymVal.intConst(v)
            is Float -> SymVal.intConst(java.lang.Float.floatToRawIntBits(v).toLong())
            is Double -> SymVal.intConst(java.lang.Double.doubleToRawLongBits(v))
            is com.droidprobe.app.analysis.ir.IrTypeRef -> SymVal.classConst(source.internClassId(v.descriptor))
            is com.droidprobe.app.analysis.ir.IrAnnotation -> allocAnnotationProxy(v, ctx, allocSiteId)
            is com.droidprobe.app.analysis.ir.IrEnumRef -> {
                val eCid = source.internClassId(v.ownerDescriptor)
                val eOid = allocSiteId()
                ctx.heap = ctx.heap.put(
                    eOid,
                    HeapObj(
                        concreteClassId = eCid,
                        fields = mapOf("\$enumName" to SymVal.strConst(v.fieldName)),
                        stringContent = v.fieldName
                    )
                )
                SymVal.obj(eOid)
            }
            is List<*> -> {
                val arrId = allocSiteId()
                var elems = PersistentIntMap.empty<SymVal>()
                val compDesc = if (expectedDesc != null && expectedDesc.startsWith("[")) expectedDesc.substring(1) else null
                for (idx in v.indices) {
                    elems = elems.put(idx, encodeAnnoVal(v[idx], compDesc))
                }
                val arrDesc = expectedDesc?.takeIf { it.startsWith("[") } ?: when (v.firstOrNull()) {
                    is com.droidprobe.app.analysis.ir.IrAnnotation -> "[${(v.first() as com.droidprobe.app.analysis.ir.IrAnnotation).typeDescriptor}"
                    is com.droidprobe.app.analysis.ir.IrTypeRef -> "[Ljava/lang/Class;"
                    is Long -> "[I"
                    else -> "[Ljava/lang/String;"
                }
                ctx.heap = ctx.heap.put(
                    arrId,
                    HeapObj(
                        concreteClassId = source.internClassId(arrDesc),
                        arrayElems = elems,
                        arrayLength = v.size,
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                SymVal.obj(arrId)
            }
            else -> SymVal.UNKNOWN
        }

        val f = HashMap<String, SymVal>(defaults.size + anno.elements.size + 1)
        f["\$isAnnotation"] = SymVal.intConst(1L)
        for ((k, v) in defaults) {
            f["\$anno:$k"] = encodeAnnoVal(v, memberRetDescs[k])
        }
        for ((k, v) in anno.elements) {
            f["\$anno:$k"] = encodeAnnoVal(v, memberRetDescs[k])
        }
        val id = allocSiteId()
        ctx.heap = ctx.heap.put(id, HeapObj(concreteClassId = annoCid, fields = f))
        return SymVal.obj(id)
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
            if (mn == "toString") {
                if (recv?.isDefNonNull == true) ctx.mayThrow = false
                val s = DomainOps.stringOf(recv, ctx.heap)
                if (s != null) {
                    SymVal.strConst(s, t).copy(sourceTags = tags)
                } else {
                    val tmpl = DomainOps.stringOrTemplateOf(recv, ctx.heap)
                    if (tmpl != null) {
                        val strId = allocSiteId()
                        ctx.heap = ctx.heap.put(
                            strId,
                            HeapObj(
                                concreteClassId = source.classIdOf("Ljava/lang/String;"),
                                fields = mapOf("\$template" to SymVal.strConst(tmpl)),
                                taint = t,
                                sourceTags = tags
                            )
                        )
                        SymVal.obj(strId, t).copy(sourceTags = tags)
                    } else {
                        SymVal(
                            nullness = Nullness.NON_NULL,
                            exactClassId = source.classIdOf("Ljava/lang/String;"),
                            taint = t,
                            sourceTags = tags
                        )
                    }
                }
            } else {
                val qKey = if (mn == "getQueryParameter" || mn == "getBooleanQueryParameter") DomainOps.stringOf(args.getOrNull(1), ctx.heap) else null
                SymVal(nullness = if (mn == "getBooleanQueryParameter") Nullness.NON_NULL else Nullness.MAYBE_NULL, taint = t, sourceTags = tags)
                    .withExtraProvenance(qKey, callerClassId)
            }
        }
        dc == "Landroid/net/Uri;" && mn == "buildUpon" -> {
            val recv = args.firstOrNull()
            val id = allocSiteId()
            val s = DomainOps.stringOf(recv, ctx.heap)
            val tmpl = if (s == null) DomainOps.stringOrTemplateOf(recv, ctx.heap) else null
            val t = DomainOps.combinedTaint(recv, ctx.heap)
            val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
            val fields = if (tmpl != null) mapOf("\$template" to SymVal.strConst(tmpl)) else emptyMap()
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.classIdOf("Landroid/net/Uri\$Builder;"),
                    fields = fields,
                    stringContent = s,
                    taint = t,
                    sourceTags = tags
                )
            )
            SymVal.obj(id, t).copy(sourceTags = tags)
        }
        dc == "Landroid/net/Uri\$Builder;" -> {
            val recv = args.firstOrNull() ?: return null
            when (mn) {
                "scheme", "authority", "encodedAuthority", "host", "path", "encodedPath",
                "appendPath", "appendEncodedPath", "query", "encodedQuery",
                "fragment", "encodedFragment", "opaquePart", "encodedOpaquePart" -> {
                    val arg1 = args.getOrNull(1)
                    val seg = DomainOps.stringOf(arg1, ctx.heap)
                    val segTmpl = seg ?: DomainOps.stringOrTemplateOf(arg1, ctx.heap) ?: "{*}"
                    val t = DomainOps.combinedTaint(arg1, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(arg1, ctx.heap)
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                        val exactBase = obj.stringContent
                        val tmplBase = exactBase ?: obj.fields["\$template"]?.strVal
                        fun combineUriPart(base: String, part: String): String = when (mn) {
                            "scheme" -> "$part://"
                            "authority", "encodedAuthority", "host" ->
                                if (base.endsWith("://")) "$base$part" else "$base//$part"
                            "query", "encodedQuery" -> if (base.isEmpty()) "?$part" else "$base?$part"
                            "fragment", "encodedFragment" -> if (base.isEmpty()) "#$part" else "$base#$part"
                            else -> if (base.isEmpty()) part else "${base.trimEnd('/')}/${part.trimStart('/')}"
                        }
                        if (seg != null && (exactBase != null || tmplBase == null)) {
                            val nextStr = combineUriPart(exactBase ?: "", seg)
                            obj.copy(
                                stringContent = nextStr,
                                fields = if (obj.fields.containsKey("\$template")) obj.fields - "\$template" else obj.fields,
                                taint = obj.taint or t,
                                sourceTags = if (tags.isEmpty()) obj.sourceTags else obj.sourceTags + tags
                            )
                        } else if (tmplBase != null || segTmpl != "{*}") {
                            val nextTmpl = combineUriPart(tmplBase ?: "", segTmpl)
                            obj.copy(
                                stringContent = null,
                                fields = obj.fields + ("\$template" to SymVal.strConst(nextTmpl)),
                                taint = obj.taint or t,
                                sourceTags = if (tags.isEmpty()) obj.sourceTags else obj.sourceTags + tags
                            )
                        } else {
                            obj.copy(
                                stringContent = null,
                                taint = obj.taint or t,
                                sourceTags = if (tags.isEmpty()) obj.sourceTags else obj.sourceTags + tags
                            )
                        }
                    }
                    if (t != 0L || tags.isNotEmpty()) {
                        recv.copy(taint = recv.taint or t, sourceTags = recv.sourceTags + tags)
                    } else {
                        recv
                    }
                }
                "appendQueryParameter" -> {
                    val a1 = args.getOrNull(1)
                    val a2 = args.getOrNull(2)
                    val qk = DomainOps.stringOf(a1, ctx.heap)
                    val qvExact = DomainOps.stringOf(a2, ctx.heap)
                    val qvTmpl = qvExact ?: DomainOps.stringOrTemplateOf(a2, ctx.heap) ?: "{*}"
                    val t = DomainOps.combinedTaint(a1, ctx.heap) or DomainOps.combinedTaint(a2, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(a1, ctx.heap) + DomainOps.combinedSourceTags(a2, ctx.heap)
                    ctx.updateOrCreateObj(recv.objId, source.classIdOf(dc)) { obj ->
                        if (qk.isNullOrBlank()) {
                            obj.copy(
                                taint = obj.taint or t,
                                sourceTags = if (tags.isEmpty()) obj.sourceTags else obj.sourceTags + tags
                            )
                        } else {
                            val exactBase = obj.stringContent
                            val tmplBase = exactBase ?: obj.fields["\$template"]?.strVal
                            if (exactBase != null && qvExact != null) {
                                val sep = if ('?' in exactBase) '&' else '?'
                                obj.copy(
                                    stringContent = "$exactBase$sep$qk=$qvExact",
                                    taint = obj.taint or t,
                                    sourceTags = if (tags.isEmpty()) obj.sourceTags else obj.sourceTags + tags
                                )
                            } else if (tmplBase != null) {
                                val sep = if ('?' in tmplBase) '&' else '?'
                                obj.copy(
                                    stringContent = null,
                                    fields = obj.fields + ("\$template" to SymVal.strConst("$tmplBase$sep$qk=$qvTmpl")),
                                    taint = obj.taint or t,
                                    sourceTags = if (tags.isEmpty()) obj.sourceTags else obj.sourceTags + tags
                                )
                            } else {
                                val prevPending = obj.fields["\$pendingQuery"]?.strVal
                                val pairStr = "$qk=$qvTmpl"
                                val nextPending = if (prevPending.isNullOrEmpty()) pairStr else "$prevPending&$pairStr"
                                obj.copy(
                                    fields = obj.fields + ("\$pendingQuery" to SymVal.strConst(nextPending)),
                                    taint = obj.taint or t,
                                    sourceTags = if (tags.isEmpty()) obj.sourceTags else obj.sourceTags + tags
                                )
                            }
                        }
                    }
                    if (t != 0L || tags.isNotEmpty()) {
                        recv.copy(taint = recv.taint or t, sourceTags = recv.sourceTags + tags)
                    } else {
                        recv
                    }
                }
                "build" -> {
                    val obj = if (recv.objId >= 0) ctx.heap[recv.objId] else null
                    val id = allocSiteId()
                    val t = (obj?.taint ?: 0L) or recv.taint
                    val tags = obj?.sourceTags.orEmpty() + recv.sourceTags
                    val pendingQ = obj?.fields?.get("\$pendingQuery")?.strVal
                    val rawExact = obj?.stringContent
                    val rawTmpl = obj?.fields?.get("\$template")?.strVal
                    val finalExact: String?
                    val finalTmpl: String?
                    if (pendingQ.isNullOrEmpty()) {
                        finalExact = rawExact
                        finalTmpl = if (rawExact == null) rawTmpl else null
                    } else if (rawExact != null && "{*}" !in pendingQ) {
                        val sep = if ('?' in rawExact) '&' else '?'
                        finalExact = "$rawExact$sep$pendingQ"
                        finalTmpl = null
                    } else {
                        val base = rawExact ?: rawTmpl
                        finalExact = null
                        finalTmpl = if (base != null) {
                            val sep = if ('?' in base) '&' else '?'
                            "$base$sep$pendingQ"
                        } else null
                    }
                    val uriFields = if (finalExact == null && finalTmpl != null) mapOf("\$template" to SymVal.strConst(finalTmpl)) else emptyMap()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("Landroid/net/Uri;"),
                            fields = uriFields,
                            stringContent = finalExact,
                            taint = t,
                            sourceTags = tags
                        )
                    )
                    SymVal.obj(id, t).copy(strVal = finalExact, sourceTags = tags)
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
            val uriArg = args.getOrNull(1)
            val u = DomainOps.stringOf(uriArg, ctx.heap)
            var t = 0L
            val tags = LinkedHashSet<String>()
            val uriAttacker = DomainOps.combinedTaint(uriArg, ctx.heap) and TaintBits.ATTACKER_MASK
            if (uriAttacker != 0L) {
                t = t or uriAttacker
                tags.addAll(DomainOps.combinedSourceTags(uriArg, ctx.heap))
                tags.add("ContentResolver.query(<untrusted-uri>)")
            }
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
    ): ModelOutcome? = when {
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
            emitOne(ctx, SymVal.obj(id, TaintBits.EXTERNAL_STORAGE_PATH))
        }
        dc == "Ljava/io/File;" && mn == "<init>" -> {
            val recv = args.firstOrNull() ?: return emitOne(ctx, SymVal.UNKNOWN)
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
                var f = if (rootHint != null) obj.fields + ("\$root" to rootHint) else obj.fields
                if (a2 != null && a1 != null && a1.objId >= 0 && a1Obj?.concreteClassId == source.classIdOf("Ljava/io/File;")) {
                    f = f + ("\$parent" to a1)
                }
                obj.copy(
                    fields = f,
                    stringContent = nameStr ?: obj.stringContent,
                    taint = obj.taint or t or (if (isExt) TaintBits.EXTERNAL_STORAGE_PATH else 0L),
                    sourceTags = obj.sourceTags + tags,
                    flags = obj.flags or (if (isExt) ObjFlags.FILE_EXTERNAL else 0)
                )
            }
            emitOne(ctx, SymVal.UNKNOWN)
        }
        dc == "Ljava/io/File;" && mn == "getParentFile" -> {
            val recv = args.firstOrNull()
            val recvObj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            val parent = recvObj?.fields?.get("\$parent")
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            if (parent != null) {
                emitOne(ctx, parent)
            } else {
                val id = allocSiteId()
                val t = DomainOps.combinedTaint(recv, ctx.heap)
                val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/io/File;"), taint = t, sourceTags = tags))
                emitOne(ctx, SymVal.obj(id, t).copy(sourceTags = tags))
            }
        }
        dc == "Ljava/io/File;" && mn == "exists" -> {
            val recv = args.firstOrNull()
            val recvObj = recv?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            val knownExists = recvObj?.fields?.get("\$exists")?.intVal
            when (knownExists) {
                1L -> emitOne(ctx, SymVal.intConst(1L))
                0L -> emitOne(ctx, SymVal.intConst(0L))
                else -> {
                    val isTainted = TaintBits.hasSecurityTaint(DomainOps.combinedTaint(recv, ctx.heap))
                    if (isTainted) {
                        emitMany(ctx, listOf(SymVal.intConst(1L), SymVal.intConst(0L)))
                    } else {
                        emitMany(ctx, listOf(SymVal.intConst(0L), SymVal.intConst(1L)))
                    }
                }
            }
        }
        dc == "Ljava/io/File;" && mn == "delete" -> {
            val recv = args.firstOrNull()
            if (recv != null && recv.objId >= 0) {
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$exists" to SymVal.intConst(0L))) }
            }
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            emitMany(ctx, listOf(SymVal.intConst(1L), SymVal.intConst(0L)))
        }
        dc == "Ljava/io/File;" && mn == "renameTo" -> {
            val recv = args.firstOrNull()
            val dest = args.getOrNull(1)
            if (recv != null && recv.objId >= 0) {
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$exists" to SymVal.intConst(0L))) }
            }
            if (dest != null && dest.objId >= 0) {
                ctx.updateObj(dest.objId) { it.copy(fields = it.fields + ("\$exists" to SymVal.intConst(1L))) }
            }
            if (recv?.isDefNonNull == true && dest?.isDefNonNull == true) ctx.mayThrow = false
            emitMany(ctx, listOf(SymVal.intConst(1L), SymVal.intConst(0L)))
        }
        dc == "Ljava/io/File;" && (mn == "mkdir" || mn == "mkdirs" || mn == "createNewFile") -> {
            val recv = args.firstOrNull()
            if (recv != null && recv.objId >= 0) {
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$exists" to SymVal.intConst(1L))) }
            }
            if (recv?.isDefNonNull == true && mn != "createNewFile") ctx.mayThrow = false
            emitMany(ctx, listOf(SymVal.intConst(1L), SymVal.intConst(0L)))
        }
        dc == "Ljava/io/File;" && (mn == "isDirectory" || mn == "isFile") -> {
            val recv = args.firstOrNull()
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            val isTainted = TaintBits.hasSecurityTaint(DomainOps.combinedTaint(recv, ctx.heap))
            if (mn == "isFile" || isTainted) {
                emitMany(ctx, listOf(SymVal.intConst(1L), SymVal.intConst(0L)))
            } else {
                emitMany(ctx, listOf(SymVal.intConst(0L), SymVal.intConst(1L)))
            }
        }
        dc == "Ljava/io/File;" && (mn == "listFiles" || mn == "list") -> {
            val recv = args.firstOrNull()
            if (recv?.isDefNonNull == true) ctx.mayThrow = false
            val t = DomainOps.combinedTaint(recv, ctx.heap)
            val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
            val arrDesc = if (mn == "listFiles") "[Ljava/io/File;" else "[Ljava/lang/String;"
            val arrCid = source.internClassId(arrDesc)
            val emptyId = allocSiteId()
            val symId = allocSiteId()
            ctx.heap = ctx.heap
                .put(emptyId, HeapObj(arrCid, arrayLength = 0, taint = t, sourceTags = tags, flags = ObjFlags.FRESH_LOCAL_NEW))
                .put(symId, HeapObj(arrCid, arrayLength = null, taint = t, sourceTags = tags))
            val emptyVal = SymVal.obj(emptyId, t).copy(sourceTags = tags)
            val symVal = SymVal.obj(symId, t).copy(sourceTags = tags)
            if (TaintBits.hasSecurityTaint(t)) {
                emitMany(ctx, listOf(symVal, emptyVal, SymVal.NULL))
            } else {
                emitMany(ctx, listOf(emptyVal, symVal, SymVal.NULL))
            }
        }
        dc == "Ljava/io/File;" && (mn == "getCanonicalPath" || mn == "getCanonicalFile") -> {
            val recv = args.firstOrNull()
            val t = DomainOps.combinedTaint(recv, ctx.heap) or TaintBits.CANONICAL_PATH_CHECKED
            val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
            val str = DomainOps.stringOf(recv, ctx.heap)
            val v = if (recv != null && recv.objId >= 0) {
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
            emitOne(ctx, v)
        }
        dc == "Ljava/io/File;" && (mn == "getPath" || mn == "getAbsolutePath" || mn == "getName" || mn == "toString") -> {
            val recv = args.firstOrNull()
            emitOne(
                ctx,
                SymVal(
                    nullness = Nullness.NON_NULL,
                    strVal = DomainOps.stringOf(recv, ctx.heap),
                    taint = DomainOps.combinedTaint(recv, ctx.heap),
                    sourceTags = DomainOps.combinedSourceTags(recv, ctx.heap)
                )
            )
        }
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
                    val cid = args.getOrNull(0)?.objId ?: -1
                    val cipherAlgo = if (cid >= 0) ctx.heap[cid]?.cryptoAlgo?.uppercase() else null
                    val cipherMode = cipherAlgo?.split('/')?.getOrNull(1)
                    val isStreamOrAead = cipherMode in setOf("CTR", "OFB", "CFB", "GCM", "CCM") ||
                        cipherAlgo?.startsWith("CHACHA20") == true ||
                        cipherAlgo == "RC4" || cipherAlgo == "ARC4" || cipherAlgo == "ARCFOUR"
                    if (cid >= 0) {
                        ctx.crypto = ctx.crypto.markCipherUsed(cid)
                    }
                    for (k in 2 until args.size) {
                        val pid = args[k].objId
                        if (pid >= 0) {
                            ctx.crypto = ctx.crypto.markIvUsed(pid, isStrictlyDecrypt)
                            if (!isStrictlyDecrypt && isStreamOrAead) {
                                val ivSite = ctx.crypto.ivs[pid]
                                val bytesId = ivSite?.ivBytesObjId ?: -1
                                if (bytesId >= 0) {
                                    val bytesObj = ctx.heap[bytesId]
                                    if (bytesObj != null) {
                                        if ((bytesObj.flags and ObjFlags.STREAM_IV_USED) != 0) {
                                            ctx.crypto = ctx.crypto.markIvReusedStream(pid)
                                        } else {
                                            ctx.heap = ctx.heap.put(bytesId, bytesObj.copy(flags = bytesObj.flags or ObjFlags.STREAM_IV_USED))
                                        }
                                    }
                                }
                            }
                        }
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
                        val ivBytesObjId = ivArg?.objId ?: -1
                        if (id >= 0) ctx.crypto = ctx.crypto.withIv(id, PathIvSite(callerClassId, mName, apiName, origin, ivBytesObjId = ivBytesObjId))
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
            "Ljava/security/KeyPairGenerator;", "Ljavax/crypto/KeyGenerator;", "Ljava/security/AlgorithmParameterGenerator;" -> when (mn) {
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
                "initialize", "init", "generateKeyPair", "generateParameters" -> SymVal.UNKNOWN
                else -> null
            }
            "Ljava/security/MessageDigest;" ->
                modelMessageDigest(callerClassId, mName, mn, ctx)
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
            "Ljavax/net/ssl/TrustManagerFactory;" -> when (mn) {
                "getDefaultAlgorithm" -> {
                    ctx.mayThrow = false
                    SymVal.strConst("PKIX")
                }
                "getInstance" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId(dc)))
                    SymVal.obj(id)
                }
                "init" -> {
                    ctx.mayThrow = false
                    SymVal.UNKNOWN
                }
                "getTrustManagers" -> {
                    ctx.mayThrow = false
                    val tmId = allocSiteId()
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap
                        .put(tmId, HeapObj(source.internClassId("Ljavax/net/ssl/X509TrustManager;")))
                        .put(
                            arrId,
                            HeapObj(
                                concreteClassId = source.internClassId("[Ljavax/net/ssl/TrustManager;"),
                                arrayElems = PersistentIntMap.empty<SymVal>().put(0, SymVal.obj(tmId)),
                                arrayLength = 1,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                    SymVal.obj(arrId)
                }
                else -> null
            }
            else -> modelSslAndPrng(callerMethodId, callerClassId, dc, mn, args, ctx, emitSinks, allocSiteId)
        }
    }

    private fun modelSslAndPrng(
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
            "Ljavax/net/ssl/X509TrustManager;", "Ljavax/net/ssl/X509ExtendedTrustManager;" -> when (mn) {
                "getAcceptedIssuers" -> {
                    ctx.mayThrow = false
                    val arrId = allocSiteId()
                    ctx.heap = ctx.heap.put(
                        arrId,
                        HeapObj(
                            concreteClassId = source.internClassId("[Ljava/security/cert/X509Certificate;"),
                            arrayLength = 0,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    SymVal.obj(arrId)
                }
                "checkClientTrusted", "checkServerTrusted" -> {
                    ctx.mayThrow = false
                    SymVal.UNKNOWN
                }
                else -> null
            }
            "Landroid/net/http/X509TrustManagerExtensions;" -> when (mn) {
                "<init>" -> {
                    ctx.mayThrow = false
                    SymVal.UNKNOWN
                }
                "checkServerTrusted" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    val certArr = args.getOrNull(1)
                    val certArrObj = certArr?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                    val entries = ArrayList<SymVal>()
                    if (certArrObj != null && certArrObj.arrayLength != null) {
                        for (k in 0 until minOf(certArrObj.arrayLength, 16)) {
                            certArrObj.arrayElems[k]?.let { entries.add(it) }
                        }
                    }
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/util/List;"), listEntries = entries))
                    SymVal.obj(id)
                }
                else -> null
            }
            "Landroid/net/ssl/SSLSockets;" -> when (mn) {
                "isSupportedSocket" -> {
                    ctx.mayThrow = false
                    val sock = args.getOrNull(0)
                    val sockCid = sock?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.concreteClassId } ?: -1
                    val isSsl = sockCid >= 0 && source.isSubclassOf(sockCid, "Ljavax/net/ssl/SSLSocket;")
                    SymVal.intConst(if (isSsl) 1L else 0L)
                }
                "setUseSessionTickets" -> {
                    ctx.mayThrow = false
                    SymVal.UNKNOWN
                }
                else -> null
            }
            "Ljavax/net/ssl/SSLContext;" -> when (mn) {
                "getInstance" -> {
                    val proto = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                    if (proto != null) ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf(dc), cryptoAlgo = proto))
                    SymVal.obj(id)
                }
                "getProtocol" -> {
                    ctx.mayThrow = false
                    val proto = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.cryptoAlgo }
                    if (proto != null) SymVal.strConst(proto) else SymVal.UNKNOWN
                }
                "init" -> {
                    ctx.mayThrow = false
                    SymVal.UNKNOWN
                }
                "getSocketFactory" -> {
                    ctx.mayThrow = false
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
                "getDefault" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    if (dc == "Ljavax/net/ssl/SSLSocketFactory;") {
                        ctx.heap = ctx.heap.put(
                            id,
                            HeapObj(source.classIdOf("Ljavax/net/ssl/SSLSocketFactory;"), flags = ObjFlags.SSL_SOCKET_FACTORY)
                        )
                    } else {
                        ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/net/SocketFactory;")))
                    }
                    SymVal.obj(id)
                }
                "createSocket" -> {
                    val recv = args.firstOrNull()
                    val recvObj = if (recv != null && recv.objId >= 0) ctx.heap[recv.objId] else null
                    val isSslFactory = dc == "Ljavax/net/ssl/SSLSocketFactory;" ||
                        ((recvObj?.flags ?: 0) and ObjFlags.SSL_SOCKET_FACTORY) != 0
                    val isAndroidCertFactory = recvObj != null && recvObj.concreteClassId >= 0 &&
                        source.classDescriptor(recvObj.concreteClassId) == "Landroid/net/SSLCertificateSocketFactory;"
                    if (isSslFactory && !isAndroidCertFactory) {
                        if (recv?.isDefNonNull == true) ctx.mayThrow = false
                        val id = allocSiteId()
                        val sockFields = HashMap<String, SymVal>(3)
                        sockFields["\$isTls"] = SymVal.intConst(1L)
                        if (args.size >= 3) {
                            val a1Str = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                            val a1Host = a1Str ?: args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$host")?.strVal }
                            val hostStr = a1Host ?: DomainOps.stringOf(args.getOrNull(2), ctx.heap)
                            val portVal = if (a1Host != null && args.size == 3) args.getOrNull(2)?.intVal
                                else if (a1Str != null) args.getOrNull(2)?.intVal
                                else args.getOrNull(3)?.intVal
                            if (hostStr != null) sockFields["\$host"] = SymVal.strConst(hostStr)
                            if (portVal != null) sockFields["\$port"] = SymVal.intConst(portVal)
                        }
                        ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/net/ssl/SSLSocket;"), fields = sockFields))
                        if (emitSinks && args.size >= 3) {
                            ctx.crypto = ctx.crypto.withSslSocket(id, PathSslSocketSite(callerClassId, mName))
                        }
                        SymVal.obj(id)
                    } else if (!isSslFactory) {
                        if (recv?.isDefNonNull == true) ctx.mayThrow = false
                        val id = allocSiteId()
                        val sockFields = HashMap<String, SymVal>(2)
                        if (args.size >= 3) {
                            val hostStr = DomainOps.stringOf(args.getOrNull(1), ctx.heap)
                                ?: args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$host")?.strVal }
                            val portVal = args.getOrNull(2)?.intVal
                            if (hostStr != null) sockFields["\$host"] = SymVal.strConst(hostStr)
                            if (portVal != null) sockFields["\$port"] = SymVal.intConst(portVal)
                        }
                        ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/net/Socket;"), fields = sockFields))
                        SymVal.obj(id)
                    } else null
                }
                else -> null
            }
            "Ljavax/net/ssl/SSLSocket;", "Ljava/net/Socket;" -> when (mn) {
                "getSession" -> if (dc == "Ljavax/net/ssl/SSLSocket;") {
                    ctx.mayThrow = false
                    val recvId = args.firstOrNull()?.objId ?: -1
                    val id = allocSiteId()
                    val fields = if (recvId >= 0) mapOf("\$sslSocketId" to SymVal.intConst(recvId.toLong())) else emptyMap()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/net/ssl/SSLSession;"), fields = fields))
                    SymVal.obj(id)
                } else null
                "startHandshake", "setEnabledProtocols", "setEnabledCipherSuites",
                "setUseClientMode", "setNeedClientAuth", "setWantClientAuth" -> if (dc == "Ljavax/net/ssl/SSLSocket;") {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    SymVal.UNKNOWN
                } else null
                "getApplicationProtocol" -> if (dc == "Ljavax/net/ssl/SSLSocket;") {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    SymVal.strConst("http/1.1")
                } else null
                "getSupportedProtocols", "getEnabledProtocols" -> if (dc == "Ljavax/net/ssl/SSLSocket;") {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    val id = allocSiteId()
                    val elems = PersistentIntMap.empty<SymVal>()
                        .put(0, SymVal.strConst("TLSv1.3"))
                        .put(1, SymVal.strConst("TLSv1.2"))
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("[Ljava/lang/String;"),
                            arrayElems = elems,
                            arrayLength = 2,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    SymVal.obj(id)
                } else null
                "getSupportedCipherSuites", "getEnabledCipherSuites" -> if (dc == "Ljavax/net/ssl/SSLSocket;") {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    val id = allocSiteId()
                    val elems = PersistentIntMap.empty<SymVal>()
                        .put(0, SymVal.strConst("TLS_AES_128_GCM_SHA256"))
                        .put(1, SymVal.strConst("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"))
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.classIdOf("[Ljava/lang/String;"),
                            arrayElems = elems,
                            arrayLength = 2,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    SymVal.obj(id)
                } else null
                "setSoTimeout" -> {
                    val recv = args.firstOrNull()
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val timeoutArg = args.getOrNull(1)
                    if (recv != null && recv.objId >= 0 && timeoutArg != null) {
                        ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$soTimeout" to timeoutArg)) }
                    }
                    SymVal.UNKNOWN
                }
                "getSoTimeout" -> {
                    val recv = args.firstOrNull()
                    if (recv?.isDefNonNull == true) ctx.mayThrow = false
                    val saved = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$soTimeout") }
                    saved ?: SymVal.intConst(0L)
                }
                "setTcpNoDelay", "setKeepAlive", "close", "shutdownInput", "shutdownOutput" -> {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    SymVal.UNKNOWN
                }
                "isClosed", "isInputShutdown", "isOutputShutdown" -> {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    SymVal.intConst(0L)
                }
                "isConnected" -> {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    SymVal.intConst(1L)
                }
                "getInputStream" -> {
                    val recvId = args.firstOrNull()?.objId ?: -1
                    if (recvId >= 0 && recvId in ctx.crypto.sslSockets) {
                        ctx.crypto = ctx.crypto.markSslSocketIoUsed(recvId)
                        val id = allocSiteId()
                        ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljava/io/InputStream;"), taint = TaintBits.NETWORK_INPUT))
                        SymVal.obj(id, TaintBits.NETWORK_INPUT)
                    } else null
                }
                "getOutputStream" -> {
                    val recvId = args.firstOrNull()?.objId ?: -1
                    if (recvId >= 0 && recvId in ctx.crypto.sslSockets) {
                        ctx.crypto = ctx.crypto.markSslSocketIoUsed(recvId)
                    }
                    null
                }
                "getSSLParameters" -> if (dc == "Ljavax/net/ssl/SSLSocket;") {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("Ljavax/net/ssl/SSLParameters;")))
                    SymVal.obj(id)
                } else null
                "setSSLParameters" -> if (dc == "Ljavax/net/ssl/SSLSocket;") {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                    val recvId = args.firstOrNull()?.objId ?: -1
                    val paramObj = args.getOrNull(1)?.let { if (it.objId >= 0) ctx.heap[it.objId] else null }
                    if (recvId >= 0 && paramObj != null && (paramObj.flags and ObjFlags.SSL_ENDPOINT_ID_VERIFIED) != 0) {
                        ctx.crypto = ctx.crypto.markSslSocketVerified(recvId)
                    }
                    SymVal.UNKNOWN
                } else null
                else -> null
            }
            else -> modelSslSessionAndPrng(callerMethodId, callerClassId, dc, mn, args, ctx, emitSinks, allocSiteId)
        }
    }

    private fun extractConcreteByteSlice(
        arrArg: SymVal?,
        off: Int?,
        len: Int?,
        heap: PersistentIntMap<HeapObj>
    ): ByteArray? {
        if (arrArg == null || arrArg.objId < 0) return null
        val obj = heap[arrArg.objId] ?: return null
        val aLen = obj.arrayLength ?: return null
        val start = off ?: 0
        val count = len ?: aLen
        if (start < 0 || count < 0 || start + count > aLen) return null
        val isFresh = (obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0
        val out = ByteArray(count)
        for (k in 0 until count) {
            val ev = obj.arrayElems[start + k]
            val iv = ev?.intVal ?: if (ev == null && isFresh) 0L else return null
            out[k] = iv.toByte()
        }
        return out
    }

    private fun modelMessageDigest(
        callerClassId: Int,
        mName: String,
        mn: String,
        ctx: CallCtx
    ): SymVal? {
        val args = ctx.args
        val params = ctx.params
        fun appendToDigest(did: Int, srcBytes: ByteArray?, srcTaint: Long, srcTags: Set<String>) {
            val obj = ctx.heap[did] ?: return
            val mergedTaint = obj.taint or srcTaint
            val mergedTags = obj.sourceTags + srcTags
            if (srcBytes != null && obj.arrayLength != null && "\$sym" !in obj.fields) {
                var elems = obj.arrayElems
                val base = obj.arrayLength
                for (k in srcBytes.indices) {
                    elems = elems.put(base + k, SymVal.intConst(srcBytes[k].toLong()))
                }
                ctx.heap = ctx.heap.put(
                    did,
                    obj.copy(
                        arrayElems = elems,
                        arrayLength = base + srcBytes.size,
                        taint = mergedTaint,
                        sourceTags = mergedTags
                    )
                )
            } else {
                ctx.heap = ctx.heap.put(
                    did,
                    obj.copy(
                        arrayElems = PersistentIntMap.empty(),
                        arrayLength = null,
                        fields = obj.fields + ("\$sym" to SymVal.intConst(1L)),
                        taint = mergedTaint,
                        sourceTags = mergedTags
                    )
                )
            }
        }
        return when (mn) {
            "getInstance" -> {
                val algo = DomainOps.stringOf(args.getOrNull(0), ctx.heap)
                val jmd = if (algo != null) runCatching { java.security.MessageDigest.getInstance(algo) }.getOrNull() else null
                if (jmd != null && params.size == 1) ctx.mayThrow = false
                val id = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.internClassId(ctx.dc),
                        cryptoAlgo = algo,
                        arrayLength = if (jmd != null) 0 else null
                    )
                )
                if (ctx.emitSinks && algo != null) {
                    ctx.crypto = ctx.crypto.withDigest(id, PathDigestSite(callerClassId, mName, algo))
                }
                SymVal.obj(id)
            }
            "update" -> {
                val did = args.getOrNull(0)?.objId ?: -1
                if (did >= 0) {
                    ctx.crypto = ctx.crypto.markDigestUsed(did)
                    val inputBytes: ByteArray? = when {
                        params.size == 1 && params[0] == "B" ->
                            args.getOrNull(1)?.intVal?.let { byteArrayOf(it.toByte()) }
                        params.size == 1 && params[0] == "[B" ->
                            extractConcreteByteSlice(args.getOrNull(1), null, null, ctx.heap)
                        params.size == 3 && params[0] == "[B" -> {
                            val o = args.getOrNull(2)?.intVal?.toInt()
                            val l = args.getOrNull(3)?.intVal?.toInt()
                            if (o != null && l != null) extractConcreteByteSlice(args.getOrNull(1), o, l, ctx.heap) else null
                        }
                        else -> null
                    }
                    val srcArg = args.getOrNull(1)
                    appendToDigest(
                        did,
                        inputBytes,
                        DomainOps.combinedTaint(srcArg, ctx.heap),
                        DomainOps.combinedSourceTags(srcArg, ctx.heap)
                    )
                    if (inputBytes != null && args.getOrNull(0)?.isDefNonNull == true) ctx.mayThrow = false
                }
                SymVal.UNKNOWN
            }
            "digest" -> {
                val did = args.getOrNull(0)?.objId ?: -1
                if (did >= 0) {
                    ctx.crypto = ctx.crypto.markDigestUsed(did)
                    if (params.size == 1 && params[0] == "[B") {
                        val extraArg = args.getOrNull(1)
                        val extraBytes = extractConcreteByteSlice(extraArg, null, null, ctx.heap)
                        appendToDigest(
                            did,
                            extraBytes,
                            DomainOps.combinedTaint(extraArg, ctx.heap),
                            DomainOps.combinedSourceTags(extraArg, ctx.heap)
                        )
                    }
                }
                val obj = if (did >= 0) ctx.heap[did] else null
                val algo = obj?.cryptoAlgo
                val jmd = if (algo != null) runCatching { java.security.MessageDigest.getInstance(algo) }.getOrNull() else null
                val t = obj?.taint ?: TaintBits.NONE
                val tags = obj?.sourceTags ?: emptySet()
                val digestBytes: ByteArray? = if (jmd != null && obj != null && obj.arrayLength != null && "\$sym" !in obj.fields) {
                    val buf = ByteArray(obj.arrayLength)
                    var ok = true
                    for (k in 0 until obj.arrayLength) {
                        val iv = obj.arrayElems[k]?.intVal
                        if (iv == null) { ok = false; break }
                        buf[k] = iv.toByte()
                    }
                    if (ok) jmd.digest(buf) else null
                } else null
                if (did >= 0 && obj != null) {
                    ctx.heap = ctx.heap.put(
                        did,
                        obj.copy(
                            arrayElems = PersistentIntMap.empty(),
                            arrayLength = if (jmd != null) 0 else null,
                            fields = obj.fields - "\$sym",
                            taint = TaintBits.NONE,
                            sourceTags = emptySet()
                        )
                    )
                }
                if (params.size == 3 && params[0] == "[B") {
                    val bufArg = args.getOrNull(1)
                    val off = args.getOrNull(2)?.intVal?.toInt()
                    val len = args.getOrNull(3)?.intVal?.toInt()
                    if (digestBytes != null && bufArg != null && bufArg.objId >= 0 && off != null && len != null &&
                        off >= 0 && len >= digestBytes.size
                    ) {
                        val bufObj = ctx.heap[bufArg.objId]
                        if (bufObj != null && (bufObj.arrayLength == null || off + digestBytes.size <= bufObj.arrayLength)) {
                            var elems = bufObj.arrayElems
                            for (k in digestBytes.indices) {
                                elems = elems.put(off + k, SymVal.intConst(digestBytes[k].toLong(), t, tags))
                            }
                            ctx.heap = ctx.heap.put(
                                bufArg.objId,
                                bufObj.copy(arrayElems = elems, taint = bufObj.taint or t, sourceTags = bufObj.sourceTags + tags)
                            )
                            ctx.mayThrow = false
                            return SymVal.intConst(digestBytes.size.toLong())
                        }
                    }
                    jmd?.digestLength?.let { SymVal.intConst(it.toLong()) } ?: SymVal.UNKNOWN
                } else {
                    val arrId = ctx.allocSiteId()
                    if (digestBytes != null) {
                        var elems = PersistentIntMap.empty<SymVal>()
                        for (k in digestBytes.indices) {
                            elems = elems.put(k, SymVal.intConst(digestBytes[k].toLong(), t, tags))
                        }
                        ctx.heap = ctx.heap.put(
                            arrId,
                            HeapObj(
                                concreteClassId = source.internClassId("[B"),
                                arrayElems = elems,
                                arrayLength = digestBytes.size,
                                taint = t,
                                sourceTags = tags,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                        ctx.mayThrow = false
                    } else {
                        ctx.heap = ctx.heap.put(
                            arrId,
                            HeapObj(
                                concreteClassId = source.internClassId("[B"),
                                arrayLength = jmd?.digestLength,
                                taint = t,
                                sourceTags = tags
                            )
                        )
                    }
                    SymVal.obj(arrId, t).copy(sourceTags = tags)
                }
            }
            "reset" -> {
                val did = args.getOrNull(0)?.objId ?: -1
                if (did >= 0) {
                    val obj = ctx.heap[did]
                    if (obj != null) {
                        val algo = obj.cryptoAlgo
                        val validAlgo = algo != null && runCatching { java.security.MessageDigest.getInstance(algo) }.isSuccess
                        ctx.heap = ctx.heap.put(
                            did,
                            obj.copy(
                                arrayElems = PersistentIntMap.empty(),
                                arrayLength = if (validAlgo) 0 else null,
                                fields = obj.fields - "\$sym",
                                taint = TaintBits.NONE,
                                sourceTags = emptySet()
                            )
                        )
                    }
                    if (args.getOrNull(0)?.isDefNonNull == true) ctx.mayThrow = false
                }
                SymVal.UNKNOWN
            }
            "getDigestLength" -> {
                val did = args.firstOrNull()?.objId ?: -1
                val algo = if (did >= 0) ctx.heap[did]?.cryptoAlgo else null
                val len = if (algo != null) runCatching { java.security.MessageDigest.getInstance(algo).digestLength }.getOrNull() else null
                if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                if (len != null) SymVal.intConst(len.toLong()) else SymVal.UNKNOWN
            }
            "getAlgorithm" -> {
                val did = args.firstOrNull()?.objId ?: -1
                if (did >= 0) ctx.crypto = ctx.crypto.markDigestUsed(did)
                val algo = if (did >= 0) ctx.heap[did]?.cryptoAlgo else null
                if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
                if (algo != null) SymVal.strConst(algo) else SymVal.UNKNOWN
            }
            "isEqual" -> {
                val a = args.getOrNull(0)
                val b = args.getOrNull(1)
                ctx.mayThrow = false
                when {
                    a?.isDefNull == true && b?.isDefNull == true -> SymVal.intConst(1L)
                    (a?.isDefNull == true && b?.isDefNonNull == true) ||
                        (a?.isDefNonNull == true && b?.isDefNull == true) -> SymVal.intConst(0L)
                    else -> {
                        val ba = extractConcreteByteSlice(a, null, null, ctx.heap)
                        val bb = extractConcreteByteSlice(b, null, null, ctx.heap)
                        if (ba != null && bb != null) SymVal.intConst(if (ba.contentEquals(bb)) 1L else 0L)
                        else SymVal.UNKNOWN
                    }
                }
            }
            "clone" -> {
                val did = args.firstOrNull()?.objId ?: -1
                val obj = if (did >= 0) ctx.heap[did] else null
                if (obj != null) {
                    val cloneId = ctx.allocSiteId()
                    ctx.heap = ctx.heap.put(cloneId, obj)
                    ctx.mayThrow = false
                    SymVal.obj(cloneId)
                } else SymVal.UNKNOWN
            }
            else -> null
        }
    }

    private fun modelSslSessionAndPrng(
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
            "Ljavax/net/ssl/SSLSession;" -> when (mn) {
                "getCipherSuite" -> {
                    ctx.mayThrow = false
                    SymVal.strConst("TLS_AES_128_GCM_SHA256")
                }
                "getProtocol" -> {
                    ctx.mayThrow = false
                    SymVal.strConst("TLSv1.3")
                }
                "isValid" -> {
                    ctx.mayThrow = false
                    SymVal.intConst(1L)
                }
                "getPeerCertificates" -> {
                    ctx.mayThrow = false
                    val certId = allocSiteId()
                    val arrId = allocSiteId()
                    val recvObj = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                    val sockId = recvObj?.fields?.get("\$sslSocketId")?.intVal?.toInt()
                    val host = sockId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$host") }
                    val certFields = if (host != null) mapOf("\$host" to host) else emptyMap()
                    ctx.heap = ctx.heap
                        .put(certId, HeapObj(source.internClassId("Ljava/security/cert/X509Certificate;"), fields = certFields))
                        .put(
                            arrId,
                            HeapObj(
                                concreteClassId = source.internClassId("[Ljava/security/cert/Certificate;"),
                                arrayElems = PersistentIntMap.empty<SymVal>().put(0, SymVal.obj(certId)),
                                arrayLength = 1,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                    SymVal.obj(arrId)
                }
                "getLocalCertificates" -> {
                    ctx.mayThrow = false
                    SymVal.NULL
                }
                else -> null
            }
            "Ljava/security/cert/X509Certificate;", "Ljava/security/cert/Certificate;" -> when (mn) {
                "getSubjectAlternativeNames" -> {
                    ctx.mayThrow = false
                    val host = args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$host") }
                    val outerId = allocSiteId()
                    if (host != null) {
                        val intObjId = allocSiteId()
                        val entryId = allocSiteId()
                        ctx.heap = ctx.heap
                            .put(
                                intObjId,
                                HeapObj(
                                    concreteClassId = source.classIdOf("Ljava/lang/Integer;"),
                                    fields = mapOf("\$val" to SymVal.intConst(2L))
                                )
                            )
                            .put(
                                entryId,
                                HeapObj(
                                    concreteClassId = source.classIdOf("Ljava/util/List;"),
                                    listEntries = listOf(SymVal.obj(intObjId), host),
                                    flags = ObjFlags.FRESH_LOCAL_NEW
                                )
                            )
                            .put(
                                outerId,
                                HeapObj(
                                    concreteClassId = source.classIdOf("Ljava/util/List;"),
                                    listEntries = listOf(SymVal.obj(entryId)),
                                    flags = ObjFlags.FRESH_LOCAL_NEW
                                )
                            )
                    } else {
                        ctx.heap = ctx.heap.put(
                            outerId,
                            HeapObj(source.classIdOf("Ljava/util/List;"), flags = ObjFlags.FRESH_LOCAL_NEW)
                        )
                    }
                    SymVal.obj(outerId)
                }
                "getPublicKey" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/security/PublicKey;")))
                    SymVal.obj(id)
                }
                "getEncoded" -> {
                    ctx.mayThrow = false
                    val id = allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.classIdOf("[B"), arrayLength = 0, flags = ObjFlags.FRESH_LOCAL_NEW))
                    SymVal.obj(id)
                }
                else -> null
            }
            "Ljavax/net/ssl/SSLParameters;" -> when (mn) {
                "setEndpointIdentificationAlgorithm" -> {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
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
                "setApplicationProtocols" -> {
                    if (args.firstOrNull()?.isDefNonNull == true) ctx.mayThrow = false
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
                    val isPredictable = (seedOrigin and (TaintBits.BYTE_CONSTANT or TaintBits.BYTE_PREDICTABLE_SEED or TaintBits.BYTE_INSECURE_RANDOM)) != 0L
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
                    val isPredictable = seedArg != null && (seedArg.intVal != null || (seedOrigin and (TaintBits.BYTE_CONSTANT or TaintBits.BYTE_PREDICTABLE_SEED or TaintBits.BYTE_INSECURE_RANDOM)) != 0L)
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
                        it.copy(
                            taint = (it.taint and TaintBits.BYTE_ORIGIN_MASK.inv()) or byteBit,
                            flags = it.flags and ObjFlags.STREAM_IV_USED.inv()
                        )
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
        "Ljava/io/DataOutputStream;", "Ljava/io/BufferedOutputStream;", "Ljava/io/FilterOutputStream;",
        "Ljava/util/zip/GZIPOutputStream;", "Ljava/util/zip/DeflaterOutputStream;", "Ljava/io/ObjectOutputStream;",
        "Ljava/io/ObjectOutput;", "Ljava/io/DataOutput;",
        "Ljava/io/FileInputStream;", "Ljava/io/InputStream;", "Ljava/io/BufferedInputStream;",
        "Ljava/io/ByteArrayInputStream;", "Ljava/io/DataInputStream;", "Ljava/io/FilterInputStream;",
        "Ljava/io/PushbackInputStream;", "Ljava/io/InputStreamReader;", "Ljava/io/BufferedReader;",
        "Ljava/io/LineNumberReader;", "Ljava/io/StringReader;", "Ljava/io/CharArrayReader;", "Ljava/io/ObjectInputStream;",
        "Ljava/io/ObjectInput;", "Ljava/io/DataInput;",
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
        internal const val SYNTH_PROXY_TYPE_DIRECT_FID = -1004
        internal const val SYNTH_PROXY_NO_PROXY_FID = -1005
        internal const val SYNTH_JSON_TOKEN_BASE_FID = -2_100_000
        internal const val SYNTH_JSON_NULL_FID = -2_100_100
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
            "Ljava/util/concurrent/CopyOnWriteArraySet;", "Ljava/util/concurrent/ConcurrentSkipListSet;",
            "Landroid/util/ArraySet;"
        )
        private val LIST_CLASSES = setOf(
            "Ljava/lang/Iterable;", "Ljava/util/Collection;", "Ljava/util/AbstractCollection;",
            "Ljava/util/List;", "Ljava/util/AbstractList;", "Ljava/util/ArrayList;",
            "Ljava/util/LinkedList;", "Ljava/util/Vector;", "Ljava/util/Stack;",
            "Ljava/util/ArrayDeque;", "Ljava/util/Queue;", "Ljava/util/Deque;",
            "Ljava/util/AbstractQueue;", "Ljava/util/PriorityQueue;",
            "Ljava/util/concurrent/CopyOnWriteArrayList;", "Ljava/util/concurrent/ConcurrentLinkedQueue;",
            "Ljava/util/concurrent/ConcurrentLinkedDeque;", "Ljava/util/concurrent/BlockingQueue;",
            "Ljava/util/concurrent/LinkedBlockingQueue;", "Ljava/util/concurrent/LinkedBlockingDeque;",
            "Ljava/util/concurrent/ArrayBlockingQueue;", "Ljava/util/concurrent/PriorityBlockingQueue;"
        ) + SET_CLASSES
        private val MAP_CLASSES = setOf(
            "Ljava/util/Map;", "Ljava/util/AbstractMap;", "Ljava/util/HashMap;",
            "Ljava/util/LinkedHashMap;", "Ljava/util/WeakHashMap;", "Ljava/util/IdentityHashMap;",
            "Ljava/util/TreeMap;", "Ljava/util/SortedMap;", "Ljava/util/NavigableMap;",
            "Ljava/util/Hashtable;", "Ljava/util/Properties;", "Ljava/util/concurrent/ConcurrentMap;",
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
        private val EXECUTOR_CLASSES = setOf(
            "Ljava/util/concurrent/Executor;",
            "Ljava/util/concurrent/ExecutorService;",
            "Ljava/util/concurrent/ScheduledExecutorService;",
            "Ljava/util/concurrent/AbstractExecutorService;",
            "Ljava/util/concurrent/ThreadPoolExecutor;",
            "Ljava/util/concurrent/ScheduledThreadPoolExecutor;",
            "Ljava/util/concurrent/ForkJoinPool;",
            "Ljava/util/concurrent/ExecutorCompletionService;"
        )

        private val NO_BOOT_ENUM = emptyList<Pair<String, Int>>()
        private val bootEnumCache = java.util.concurrent.ConcurrentHashMap<String, List<Pair<String, Int>>>()

        /**
         * Resolves enum `(name, ordinal)` constants for any non-DEX JDK / Android OS bootclasspath
         * enum class descriptor via runtime class metadata (`Class.forName(..., false, loader)`).
         * Returns `null` if [desc] is not a loadable bootclasspath enum.
         */
        fun resolveBootEnumConstants(desc: String): List<Pair<String, Int>>? {
            if (desc == "Landroid/util/JsonToken;") {
                return BootJsonModels.JSON_TOKEN_NAMES.mapIndexed { idx, name -> name to idx }
            }
            if (!desc.startsWith("L") || !desc.endsWith(";")) return null
            bootEnumCache[desc]?.let { return if (it === NO_BOOT_ENUM) null else it }
            val javaName = desc.substring(1, desc.length - 1).replace('/', '.')
            val constants = try {
                val cls = Class.forName(javaName, false, RuntimeModels::class.java.classLoader)
                if (cls.isEnum) {
                    val arr = cls.enumConstants
                    if (arr != null && arr.isNotEmpty()) {
                        arr.mapIndexed { idx, c -> (c as Enum<*>).name to idx }
                    } else null
                } else null
            } catch (_: ClassNotFoundException) {
                null
            } catch (_: LinkageError) {
                null
            }
            bootEnumCache[desc] = constants ?: NO_BOOT_ENUM
            return constants
        }
    }
}
