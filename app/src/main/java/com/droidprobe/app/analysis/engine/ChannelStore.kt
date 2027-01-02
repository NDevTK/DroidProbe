package com.droidprobe.app.analysis.engine

/**
 * Exact reactive inter-callback and inter-component communication store.
 *
 * Stores **distinct exact flattened [ChannelFact]s** per channel key (zero widening, zero lossy joins)
 * and wakes up registered reader continuations whenever a brand-new distinct fact is published.
 */
class ChannelStore {

    /** Strongly typed channel identifier. */
    data class ChannelKey(
        val kind: Int,
        val idA: Int,
        val idB: Int,
        val strA: String?,
        val strB: String?,
        val idC: Int = -1
    )

    /** Heap-independent flattened list element retaining concrete class and scalar fields. */
    data class ListEntryFact(
        val value: SymVal,
        val concreteClassId: Int = -1,
        val fields: Map<String, SymVal> = emptyMap()
    )

    /** Heap-independent exact value published across callbacks/components. */
    data class ChannelFact(
        val value: SymVal,
        val concreteClassId: Int = -1,
        val stringContent: String? = null,
        val flags: Int = ObjFlags.NONE,
        val mapEntries: Map<String, SymVal> = emptyMap(),
        val fields: Map<String, SymVal> = emptyMap(),
        val listEntries: List<ListEntryFact> = emptyList(),
        val hasExactList: Boolean = false,
        val cryptoAlgo: String? = null,
        val arrayLength: Int? = null,
        val arrayElems: Map<Int, ListEntryFact> = emptyMap(),
        val ownerTagField: String? = null,
        val ownerTagValue: Long = 0L
    )

    /** Opaque continuation handle registered by [UnifiedEngine] when a path reads a channel. */
    interface ReaderContinuation

    private val factsByKey = HashMap<ChannelKey, LinkedHashSet<ChannelFact>>(512)
    private val readersByKey = HashMap<ChannelKey, LinkedHashSet<ReaderContinuation>>(512)

    // Component lifecycle & IPC metadata tables
    private val instantiatedClasses = HashSet<Int>(512)
    private val dynamicReceiverClasses = HashSet<Int>(32)
    private val jsBridgeClasses = HashSet<Int>(16)
    private val registeredListenerClasses = HashSet<Int>(64)
    private val clearedListenerClasses = HashSet<Int>(32)
    private val messengerHandlersByService = HashMap<Int, MutableSet<Int>>(16)
    private val boundServicesByCaller = HashMap<Int, MutableSet<Int>>(16)
    private val activityResultCallersByTarget = HashMap<Int, MutableSet<Int>>(16)
    private val activityResultTargetKeysByTarget = HashMap<Int, MutableSet<String>>(16)
    private val activityResultBouncesIncoming = HashSet<Int>(16)
    private val activityResultSentExtrasByTarget = HashMap<Int, MutableSet<Pair<Int, String>>>(16)
    private val prefChangeListenersByFile = HashMap<String, MutableSet<Int>>(16)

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
        heap: PersistentIntMap<HeapObj>,
        ownerTagField: String? = null,
        ownerTagValue: Long = 0L
    ): PublishResult? = publishFact(key, flatten(v, heap, ownerTagField, ownerTagValue))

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

    fun recordInstantiated(classId: Int) {
        if (classId >= 0) instantiatedClasses.add(classId)
    }

    fun isInstantiated(classId: Int): Boolean = classId in instantiatedClasses

    fun recordDynamicReceiver(classId: Int) {
        if (classId >= 0) dynamicReceiverClasses.add(classId)
    }

    fun isDynamicReceiver(classId: Int): Boolean = classId in dynamicReceiverClasses

    fun recordJsBridge(classId: Int) {
        if (classId >= 0) jsBridgeClasses.add(classId)
    }

    fun isJsBridge(classId: Int): Boolean = classId in jsBridgeClasses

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

    fun recordActivityResultTargetKey(targetClassId: Int, extraKey: String) {
        if (targetClassId >= 0) {
            activityResultTargetKeysByTarget.getOrPut(targetClassId) { LinkedHashSet() }.add(extraKey)
        }
    }

    fun activityResultTargetKeysFor(targetClassId: Int): Set<String> =
        activityResultTargetKeysByTarget[targetClassId].orEmpty()

    fun recordActivityResultBouncesIncoming(targetClassId: Int) {
        if (targetClassId >= 0) activityResultBouncesIncoming.add(targetClassId)
    }

    fun doesActivityResultBounceIncoming(targetClassId: Int): Boolean =
        targetClassId in activityResultBouncesIncoming

    fun recordActivityResultSentExtra(callerClassId: Int, targetClassId: Int, extraKey: String) {
        if (callerClassId >= 0 && targetClassId >= 0) {
            activityResultSentExtrasByTarget.getOrPut(targetClassId) { LinkedHashSet() }.add(callerClassId to extraKey)
        }
    }

    fun activityResultSentExtrasFor(targetClassId: Int): Set<Pair<Int, String>> =
        activityResultSentExtrasByTarget[targetClassId].orEmpty()

    fun registerPrefChangeListener(fileName: String, listenerClassId: Int) {
        if (listenerClassId >= 0) {
            prefChangeListenersByFile.getOrPut(fileName) { LinkedHashSet() }.add(listenerClassId)
            prefChangeListenersByFile.getOrPut("*") { LinkedHashSet() }.add(listenerClassId)
        }
    }

    fun prefChangeListenersFor(fileName: String): Set<Int> =
        prefChangeListenersByFile[fileName].orEmpty() + prefChangeListenersByFile["*"].orEmpty()

    /** Flattens a path-local [SymVal] into a self-contained heap-independent [ChannelFact]. */
    fun flatten(
        v: SymVal,
        heap: PersistentIntMap<HeapObj>,
        ownerTagField: String? = null,
        ownerTagValue: Long = 0L
    ): ChannelFact {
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
        val carryAllFields = obj != null && (obj.flags and ObjFlags.CARRY_FIELDS) != 0
        val carryScalarFields = obj != null && (obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0
        val flatFields = if (obj != null && (carryAllFields || carryScalarFields) && obj.fields.isNotEmpty()) {
            val out = LinkedHashMap<String, SymVal>(obj.fields.size)
            for ((k, fv) in obj.fields) {
                if (k.startsWith("$")) continue
                if (carryAllFields || fv.objId < 0) {
                    out[k] = flattenShallowVal(fv, heap)
                }
            }
            out
        } else emptyMap()
        val flatList = if (obj != null && obj.listEntries.isNotEmpty()) {
            obj.listEntries.map { lv ->
                val lObj = if (lv.objId >= 0) heap[lv.objId] else null
                val lCid = lObj?.concreteClassId ?: -1
                val lFields = if (lObj != null && lObj.fields.isNotEmpty()) {
                    val fOut = LinkedHashMap<String, SymVal>(lObj.fields.size)
                    for ((fk, fv) in lObj.fields) {
                        if (fk.startsWith("$") || fv.objId >= 0) continue
                        fOut[fk] = flattenShallowVal(fv, heap)
                    }
                    fOut
                } else emptyMap()
                ListEntryFact(flattenShallowVal(lv, heap), lCid, lFields)
            }
        } else emptyList()
        val flatArray = if (obj != null && !obj.arrayElems.isEmpty()) {
            val out = LinkedHashMap<Int, ListEntryFact>(obj.arrayElems.size)
            obj.arrayElems.forEach { idx, av ->
                val aObj = if (av.objId >= 0) heap[av.objId] else null
                val aCid = aObj?.concreteClassId ?: -1
                val aFields = if (aObj != null && aObj.fields.isNotEmpty()) {
                    val fOut = LinkedHashMap<String, SymVal>(aObj.fields.size)
                    for ((fk, fv) in aObj.fields) {
                        if (fk.startsWith("$") || fv.objId >= 0) continue
                        fOut[fk] = flattenShallowVal(fv, heap)
                    }
                    fOut
                } else emptyMap()
                out[idx] = ListEntryFact(flattenShallowVal(av, heap), aCid, aFields)
            }
            out
        } else emptyMap()
        val hasExactList = obj != null &&
            (obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 &&
            obj.listUnknown == null
        return ChannelFact(
            value = flatVal,
            concreteClassId = obj?.concreteClassId ?: -1,
            stringContent = obj?.stringContent,
            flags = (obj?.flags ?: ObjFlags.NONE) and ObjFlags.PREINIT_CONSTRUCTED.inv(),
            mapEntries = flatMap,
            fields = flatFields,
            listEntries = flatList,
            hasExactList = hasExactList,
            cryptoAlgo = obj?.cryptoAlgo,
            arrayLength = obj?.arrayLength,
            arrayElems = flatArray,
            ownerTagField = ownerTagField,
            ownerTagValue = ownerTagValue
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
        private const val KIND_ACTIVITY_TARGET_RESULT = 18
        private const val KIND_ACTIVITY_CALL_EXTRA = 19
        private const val KIND_ENUM_CONST = 20

        fun fieldKey(fieldId: Int, receiverClassId: Int = -1, ownerScopeId: Int = -1) =
            ChannelKey(KIND_FIELD, fieldId, receiverClassId, null, null, ownerScopeId)
        fun intentExtraKey(componentName: String, extraKey: String) = ChannelKey(KIND_INTENT_EXTRA, 0, -1, componentName, extraKey)
        fun actionExtraKey(action: String, extraKey: String) = ChannelKey(KIND_ACTION_EXTRA, 0, -1, action, extraKey)
        fun activityResultKey(activityClassId: Int, extraKey: String) = ChannelKey(KIND_ACTIVITY_RESULT, activityClassId, -1, extraKey, null)
        fun activityTargetResultKey(targetClassId: Int, extraKey: String) = ChannelKey(KIND_ACTIVITY_TARGET_RESULT, targetClassId, -1, extraKey, null)
        fun activityCallExtraKey(callerClassId: Int, targetClassId: Int, extraKey: String) = ChannelKey(KIND_ACTIVITY_CALL_EXTRA, callerClassId, targetClassId, extraKey, null)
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
        fun enumConstKey(enumClassId: Int) = ChannelKey(KIND_ENUM_CONST, enumClassId, -1, null, null)
    }
}
