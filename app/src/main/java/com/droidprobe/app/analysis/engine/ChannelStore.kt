package com.droidprobe.app.analysis.engine

/**
 * Exact reactive inter-callback and inter-component communication store.
 *
 * Stores **distinct exact flattened [ChannelFact]s** per channel key (zero widening, zero lossy joins)
 * and wakes up registered reader continuations whenever a brand-new distinct fact is published.
 */
class ChannelStore {

    /** Strongly typed channel identifier. */
    data class ChannelKey(val kind: Int, val idA: Int, val idB: Int, val strA: String?, val strB: String?)

    /** Heap-independent exact value published across callbacks/components. */
    data class ChannelFact(
        val value: SymVal,
        val concreteClassId: Int = -1,
        val stringContent: String? = null,
        val flags: Int = ObjFlags.NONE,
        val mapEntries: Map<String, SymVal> = emptyMap(),
        val fields: Map<String, SymVal> = emptyMap(),
        val cryptoAlgo: String? = null,
        val arrayLength: Int? = null
    )

    /** Opaque continuation handle registered by [UnifiedEngine] when a path reads a channel. */
    interface ReaderContinuation

    private val factsByKey = HashMap<ChannelKey, LinkedHashSet<ChannelFact>>(512)
    private val readersByKey = HashMap<ChannelKey, LinkedHashSet<ReaderContinuation>>(512)
    private val fieldConcreteTypes = HashMap<Long, LinkedHashSet<Int>>(256)
    private val fieldTypeReaders = HashMap<Long, LinkedHashSet<ReaderContinuation>>(256)

    // Component lifecycle & IPC metadata tables
    private val instantiatedClasses = HashSet<Int>(512)
    private val dynamicReceiverClasses = HashSet<Int>(32)
    private val registeredListenerClasses = HashSet<Int>(64)
    private val clearedListenerClasses = HashSet<Int>(32)
    private val messengerHandlersByService = HashMap<Int, MutableSet<Int>>(16)
    private val boundServicesByCaller = HashMap<Int, MutableSet<Int>>(16)
    private val activityResultCallersByTarget = HashMap<Int, MutableSet<Int>>(16)
    private val prefChangeListenersByFile = HashMap<String, MutableSet<Int>>(16)
    private val retrofitBaseUrls = LinkedHashSet<String>()
    private val retrofitBaseUrlsByInterface = HashMap<Int, MutableSet<String>>()

    private fun fieldTypeSlot(fieldId: Int, receiverClassId: Int): Long =
        (fieldId.toLong() shl 32) or (receiverClassId.toLong() and 0xFFFFFFFFL)

    /** Result of publishing a brand-new exact [fact] at 0-based [factIndex] with waiting [readers]. */
    data class PublishResult(
        val fact: ChannelFact,
        val factIndex: Int,
        val readers: List<ReaderContinuation>
    )

    /**
     * Publishes exact value [v] (flattened against [heap]) to [key].
     * Returns [PublishResult] if [fact] is strictly new for [key], or `null` if already known.
     */
    fun publish(
        key: ChannelKey,
        v: SymVal,
        heap: PersistentIntMap<HeapObj>
    ): PublishResult? = publishFact(key, flatten(v, heap))

    /**
     * Publishes an already-flattened [ChannelFact] directly to [key] (used for reactive channel bridges).
     */
    fun publishFact(key: ChannelKey, fact: ChannelFact): PublishResult? {
        val set = factsByKey.getOrPut(key) { LinkedHashSet() }
        if (!set.add(fact)) return null
        val factIndex = set.size - 1
        val readers = readersByKey[key]?.toList().orEmpty()
        return PublishResult(fact, factIndex, readers)
    }

    /**
     * Registers [continuation] as a subscriber of [key] and returns all distinct exact facts
     * published to [key] so far.
     */
    fun registerReader(key: ChannelKey, continuation: ReaderContinuation): List<ChannelFact> {
        readersByKey.getOrPut(key) { LinkedHashSet() }.add(continuation)
        return factsByKey[key]?.toList().orEmpty()
    }

    fun readFacts(key: ChannelKey): List<ChannelFact> = factsByKey[key]?.toList().orEmpty()

    /** Records exact concrete class IDs observed being written to `(fieldId, receiverClassId)`. */
    fun recordFieldConcreteType(
        fieldId: Int,
        receiverClassId: Int,
        v: SymVal,
        heap: PersistentIntMap<HeapObj>
    ): Pair<Int, List<ReaderContinuation>>? {
        if (v.objId < 0) return null
        val cid = heap[v.objId]?.concreteClassId ?: -1
        if (cid < 0) return null
        val slot = fieldTypeSlot(fieldId, receiverClassId)
        val set = fieldConcreteTypes.getOrPut(slot) { LinkedHashSet() }
        if (!set.add(cid)) return null
        val readers = fieldTypeReaders[slot]?.toList().orEmpty()
        return cid to readers
    }

    fun registerFieldTypeReader(
        fieldId: Int,
        receiverClassId: Int,
        continuation: ReaderContinuation
    ): List<Int> {
        val slot = fieldTypeSlot(fieldId, receiverClassId)
        fieldTypeReaders.getOrPut(slot) { LinkedHashSet() }.add(continuation)
        return fieldConcreteTypes[slot]?.toList().orEmpty()
    }

    fun fieldConcreteTypesOf(fieldId: Int, receiverClassId: Int = -1): Set<Int> =
        fieldConcreteTypes[fieldTypeSlot(fieldId, receiverClassId)].orEmpty()

    fun recordInstantiated(classId: Int) {
        if (classId >= 0) instantiatedClasses.add(classId)
    }

    fun isInstantiated(classId: Int): Boolean = classId in instantiatedClasses

    fun recordDynamicReceiver(classId: Int) {
        if (classId >= 0) dynamicReceiverClasses.add(classId)
    }

    fun isDynamicReceiver(classId: Int): Boolean = classId in dynamicReceiverClasses

    fun markListenerRegistered(classId: Int) {
        if (classId >= 0) registeredListenerClasses.add(classId)
    }

    fun markListenerCleared(classId: Int) {
        if (classId >= 0) clearedListenerClasses.add(classId)
    }

    fun isListenerExclusivelyCleared(classId: Int): Boolean =
        classId in clearedListenerClasses && classId !in registeredListenerClasses

    fun recordMessengerHandler(serviceClassId: Int, handlerClassId: Int) {
        if (serviceClassId >= 0 && handlerClassId >= 0) {
            messengerHandlersByService.getOrPut(serviceClassId) { LinkedHashSet() }.add(handlerClassId)
        }
    }

    fun messengerHandlersFor(serviceClassId: Int): Set<Int> =
        messengerHandlersByService[serviceClassId].orEmpty()

    fun recordBoundService(callerClassId: Int, serviceClassId: Int) {
        if (callerClassId >= 0 && serviceClassId >= 0) {
            boundServicesByCaller.getOrPut(callerClassId) { LinkedHashSet() }.add(serviceClassId)
        }
    }

    fun boundServicesFor(callerClassId: Int): Set<Int> =
        boundServicesByCaller[callerClassId].orEmpty()

    fun recordActivityResultTarget(callerClassId: Int, targetClassId: Int) {
        if (callerClassId >= 0 && targetClassId >= 0) {
            activityResultCallersByTarget.getOrPut(targetClassId) { LinkedHashSet() }.add(callerClassId)
        }
    }

    fun activityResultCallersFor(targetClassId: Int): Set<Int> =
        activityResultCallersByTarget[targetClassId].orEmpty()

    fun registerPrefChangeListener(fileName: String, listenerClassId: Int) {
        if (listenerClassId >= 0) {
            prefChangeListenersByFile.getOrPut(fileName) { LinkedHashSet() }.add(listenerClassId)
            prefChangeListenersByFile.getOrPut("*") { LinkedHashSet() }.add(listenerClassId)
        }
    }

    fun prefChangeListenersFor(fileName: String): Set<Int> =
        prefChangeListenersByFile[fileName].orEmpty() + prefChangeListenersByFile["*"].orEmpty()

    fun recordRetrofitBaseUrl(url: String, interfaceClassId: Int = -1) {
        if (url.isNotBlank()) {
            retrofitBaseUrls.add(url)
            if (interfaceClassId >= 0) {
                retrofitBaseUrlsByInterface.getOrPut(interfaceClassId) { LinkedHashSet() }.add(url)
            }
        }
    }

    fun retrofitBaseUrlsFor(interfaceClassId: Int): Set<String> =
        retrofitBaseUrlsByInterface[interfaceClassId]?.takeIf { it.isNotEmpty() } ?: retrofitBaseUrls

    /** Flattens a path-local [SymVal] into a self-contained heap-independent [ChannelFact]. */
    fun flatten(v: SymVal, heap: PersistentIntMap<HeapObj>): ChannelFact {
        val obj = if (v.objId >= 0) heap[v.objId] else null
        val t = DomainOps.combinedTaint(v, heap)
        val tags = DomainOps.combinedSourceTags(v, heap)
        val str = DomainOps.stringOf(v, heap)
        val flatVal = SymVal(
            nullness = v.nullness,
            intVal = v.intVal,
            intMin = v.intMin,
            intMax = v.intMax,
            strVal = str,
            objId = -1,
            classId = v.classId,
            taint = t,
            sourceTags = tags,
            extraKeyTag = v.extraKeyTag,
            extraOwnerClassId = v.extraOwnerClassId
        )
        val flatMap = if (obj != null && obj.mapEntries.isNotEmpty()) {
            val out = LinkedHashMap<String, SymVal>(obj.mapEntries.size)
            for ((k, mv) in obj.mapEntries) {
                out[k] = flattenShallowVal(mv, heap)
            }
            out
        } else emptyMap()
        val flatFields = if (obj != null && (obj.flags and ObjFlags.CARRY_FIELDS) != 0 && obj.fields.isNotEmpty()) {
            val out = LinkedHashMap<String, SymVal>(obj.fields.size)
            for ((k, fv) in obj.fields) {
                if (!k.startsWith("$")) out[k] = flattenShallowVal(fv, heap)
            }
            out
        } else emptyMap()
        return ChannelFact(
            value = flatVal,
            concreteClassId = obj?.concreteClassId ?: -1,
            stringContent = obj?.stringContent,
            flags = obj?.flags ?: ObjFlags.NONE,
            mapEntries = flatMap,
            fields = flatFields,
            cryptoAlgo = obj?.cryptoAlgo,
            arrayLength = obj?.arrayLength
        )
    }

    private fun flattenShallowVal(v: SymVal, heap: PersistentIntMap<HeapObj>): SymVal = SymVal(
        nullness = v.nullness,
        intVal = v.intVal,
        intMin = v.intMin,
        intMax = v.intMax,
        strVal = DomainOps.stringOf(v, heap),
        objId = -1,
        classId = v.classId,
        taint = DomainOps.combinedTaint(v, heap),
        sourceTags = DomainOps.combinedSourceTags(v, heap),
        extraKeyTag = v.extraKeyTag,
        extraOwnerClassId = v.extraOwnerClassId
    )

    companion object {
        private const val KIND_FIELD = 1
        private const val KIND_INTENT_EXTRA = 2
        private const val KIND_ACTION_EXTRA = 3
        private const val KIND_ACTIVITY_RESULT = 4
        private const val KIND_SAVED_STATE = 5
        private const val KIND_PREF = 6
        private const val KIND_PREF_ANY = 7
        private const val KIND_CONTENT_URI = 8
        private const val KIND_MESSENGER = 9
        private const val KIND_HANDLER_MSG = 10
        private const val KIND_ORDERED_BROADCAST = 11
        private const val KIND_CLIPBOARD = 12
        private const val KIND_APP_FILE = 13
        private const val KIND_VIEW_PROP = 14
        private const val KIND_PREF_CHANGED = 15
        private const val KIND_MESSENGER_SERVICE = 16
        private const val KIND_MESSENGER_CALLER = 17

        fun fieldKey(fieldId: Int, receiverClassId: Int = -1) = ChannelKey(KIND_FIELD, fieldId, receiverClassId, null, null)
        fun intentExtraKey(componentName: String, extraKey: String) = ChannelKey(KIND_INTENT_EXTRA, 0, -1, componentName, extraKey)
        fun actionExtraKey(action: String, extraKey: String) = ChannelKey(KIND_ACTION_EXTRA, 0, -1, action, extraKey)
        fun activityResultKey(activityClassId: Int, extraKey: String) = ChannelKey(KIND_ACTIVITY_RESULT, activityClassId, -1, extraKey, null)
        fun savedStateKey(classId: Int, key: String) = ChannelKey(KIND_SAVED_STATE, classId, -1, key, null)
        fun prefKey(fileName: String, key: String) = ChannelKey(KIND_PREF, 0, -1, fileName, key)
        fun prefAnyKey(key: String) = ChannelKey(KIND_PREF_ANY, 0, -1, key, null)
        fun prefChangedKey(listenerClassId: Int) = ChannelKey(KIND_PREF_CHANGED, listenerClassId, -1, null, null)
        fun contentUriKey(uriOrAuth: String) = ChannelKey(KIND_CONTENT_URI, 0, -1, uriOrAuth, null)
        fun messengerKey(handlerClassId: Int) = ChannelKey(KIND_MESSENGER, handlerClassId, -1, null, null)
        fun messengerServiceKey(serviceClassId: Int) = ChannelKey(KIND_MESSENGER_SERVICE, serviceClassId, -1, null, null)
        fun messengerCallerKey(callerClassId: Int) = ChannelKey(KIND_MESSENGER_CALLER, callerClassId, -1, null, null)
        fun handlerMsgKey(handlerClassId: Int) = ChannelKey(KIND_HANDLER_MSG, handlerClassId, -1, null, null)
        fun orderedBroadcastKey(action: String) = ChannelKey(KIND_ORDERED_BROADCAST, 0, -1, action, null)
        fun clipboardKey() = ChannelKey(KIND_CLIPBOARD, 0, -1, null, null)
        fun appFileKey(name: String) = ChannelKey(KIND_APP_FILE, 0, -1, name, null)
        fun viewPropKey(key: String) = ChannelKey(KIND_VIEW_PROP, 0, -1, key, null)
    }
}
