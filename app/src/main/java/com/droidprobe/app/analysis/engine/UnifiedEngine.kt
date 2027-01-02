package com.droidprobe.app.analysis.engine

import com.droidprobe.app.analysis.ir.ArithOp
import com.droidprobe.app.analysis.ir.CmpCond
import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.analysis.ir.InvokeKind
import com.droidprobe.app.analysis.ir.IrInstr
import com.droidprobe.app.analysis.ir.IrMethod
import com.droidprobe.app.analysis.ir.IrMethodMeta
import com.droidprobe.app.analysis.ir.IrOp
import com.droidprobe.app.analysis.observers.AnalysisObserver
import com.droidprobe.app.analysis.observers.ApkResourceContext
import com.droidprobe.app.analysis.observers.ObserverEvent
import java.util.PriorityQueue

/**
 * True un-widened, hierarchical Group-CFS fair-BFS bytecode execution engine.
 *
 * Architectural guarantees:
 * - **Zero FIFO queues**: class metadata scanning uses a priority-ordered [scanFrontier]
 *   ([PriorityQueue]); outer execution uses a 4-group Hierarchical Weighted Fair Queueing
 *   (Group-CFS `vruntime`) scheduler over per-group [PriorityQueue]s of [EntrypointQueue]s;
 *   inner exploration per entrypoint uses a 2-band fair-BFS [PriorityQueue] of [ExecPath]s
 *   prioritizing novel uncovered bytecode ahead of revisited/secondary paths.
 * - **Zero widening, zero CFG merging, zero arbitrary caps**: branches (`if`, `switch`, loop
 *   back-edges vs exits, polymorphic targets, `ChannelStore` facts, exception edges) split into
 *   independent exact [ExecPath]s sharing immutable [PersistentIntMap] heaps/statics and
 *   immutable singly-linked [SavedFrame] call stacks in O(1).
 * - **Zero forced termination**: loops and deep call trees expand progressively at increasing
 *   fair-BFS cost while shallow paths and sibling entrypoints run immediately and stream live
 *   findings until natural exhaustion or cooperative caller cancellation.
 * - **Zero JVM call-stack recursion**: interprocedural calls, `<clinit>`, `<init>` pre-init,
 *   and exception unwinding operate strictly over heap-allocated [SavedFrame] chains.
 * - **Uniform bytecode treatment**: every DEX class across base, split, and embedded APKs is
 *   scanned and traced identically with zero library blocklists or package exclusions.
 */
class UnifiedEngine(
    val source: DexBytecodeSource,
    val resources: ApkResourceContext,
    val channels: ChannelStore = ChannelStore(),
    private val observers: List<AnalysisObserver> = emptyList(),
    private val explicitEntrypoints: List<Pair<Int, Int>>? = null
) {
    private val runtimeModels = RuntimeModels(source, resources, channels, ::emitEvent)

    private val scanFrontier = PriorityQueue<ScanClassItem>()
    private val schedGroups = Array(SchedGroup.entries.size) { GroupBucket(SchedGroup.entries[it]) }
    private var minActiveGroupVruntime = 0L
    private var execQuantaSinceBgScan = 0
    private var quantaExecuted = 0L
    private var currentExecutingEp: EntrypointQueue? = null
    private var lastQuantumChurnMult = 1L
    private var nextOuterId = 0L
    private var nextPathId = 0L

    private val scannedClasses = BooleanArray(source.classCount())
    private val bestScanDepth = IntArray(source.classCount()) { Int.MAX_VALUE }
    private val scheduledRootMethods = HashSet<Long>(2048)
    private val executedAsCallee = HashSet<Int>(4096)
    private val scheduledStandaloneSnaps = HashSet<Long>(512)
    private val scheduledInflatedFragments = HashSet<Long>(64)
    private val scheduledClickListeners = HashSet<Long>(128)
    private val scheduledProxies = HashSet<Long>(128)
    private val scheduledProxyFactories = HashSet<Long>(128)
    private val scheduledProxyCallerMids = HashSet<Int>(32)
    private val publishedEnumClasses = HashSet<Int>(64)
    private val asyncEpByTarget = HashMap<Long, EntrypointQueue>(64)
    private val hasInternalDexInvokeObserver: Boolean = observers.any { it.observesInternalDexInvokes }
    private val isSingleExplicitEp: Boolean = explicitEntrypoints != null && explicitEntrypoints.size == 1
    private val qCursor = QuantumCursor()

    private val arrayOobClassId = source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;")
    private val npeClassId = source.internClassId("Ljava/lang/NullPointerException;")
    private val classCastExClassId = source.internClassId("Ljava/lang/ClassCastException;")
    private val arithmeticExClassId = source.internClassId("Ljava/lang/ArithmeticException;")
    private val negativeArraySizeExClassId = source.internClassId("Ljava/lang/NegativeArraySizeException;")
    private val arrayStoreExClassId = source.internClassId("Ljava/lang/ArrayStoreException;")
    private val instantiationErrorClassId = source.internClassId("Ljava/lang/InstantiationError;")
    private val exceptionInInitializerErrorClassId = source.internClassId("Ljava/lang/ExceptionInInitializerError;")
    private val stringClassId = source.internClassId("Ljava/lang/String;")
    private val classClassId = source.internClassId("Ljava/lang/Class;")
    private val objectClassId = source.internClassId("Ljava/lang/Object;")
    private val booleanBoxClassId = source.internClassId("Ljava/lang/Boolean;")
    private val byteBoxClassId = source.internClassId("Ljava/lang/Byte;")
    private val charBoxClassId = source.internClassId("Ljava/lang/Character;")
    private val shortBoxClassId = source.internClassId("Ljava/lang/Short;")
    private val intBoxClassId = source.internClassId("Ljava/lang/Integer;")
    private val longBoxClassId = source.internClassId("Ljava/lang/Long;")
    private val floatBoxClassId = source.internClassId("Ljava/lang/Float;")
    private val doubleBoxClassId = source.internClassId("Ljava/lang/Double;")
    private val noSuchFieldErrorClassId = source.internClassId("Ljava/lang/NoSuchFieldError;")
    private val noSuchMethodErrorClassId = source.internClassId("Ljava/lang/NoSuchMethodError;")
    private val abstractMethodErrorClassId = source.internClassId("Ljava/lang/AbstractMethodError;")
    private val illegalAccessErrorClassId = source.internClassId("Ljava/lang/IllegalAccessError;")
    private val noClassDefFoundErrorClassId = source.internClassId("Ljava/lang/NoClassDefFoundError;")
    private val incompatibleClassChangeErrorClassId = source.internClassId("Ljava/lang/IncompatibleClassChangeError;")
    private val unsatisfiedLinkErrorClassId = source.internClassId("Ljava/lang/UnsatisfiedLinkError;")
    private val illegalMonitorStateExClassId = source.internClassId("Ljava/lang/IllegalMonitorStateException;")
    private val stackOverflowErrorClassId = source.internClassId("Ljava/lang/StackOverflowError;")
    private val internalErrorClassId = source.internClassId("Ljava/lang/InternalError;")
    private val verifyErrorClassId = source.internClassId("Ljava/lang/VerifyError;")
    private val wrongMethodTypeExClassId = source.internClassId("Ljava/lang/invoke/WrongMethodTypeException;")
    private val stringBuilderClassId = source.internClassId("Ljava/lang/StringBuilder;")
    private val stringBufferClassId = source.internClassId("Ljava/lang/StringBuffer;")

    private val clinitCache = HashMap<Int, SummaryMemoizer.ClinitSummary>(256)
    private val clinitInProgress = HashMap<Int, ClinitInProgress>(64)
    private val methodSummaries = HashMap<SummaryMemoizer.SummaryKey, SummaryMemoizer.SummaryEntry>(512)
    private val methodCallCounts = HashMap<Int, Int>(256)
    private val pureSingleSummaryMethods = HashSet<Int>(128)
    private val hierarchyFieldsCache = HashMap<Int, Set<String>>(256)
    private val methodAllowedFieldsCache = HashMap<Int, Set<String>>(512)
    private val activeEpById = HashMap<Long, EntrypointQueue>(256)
    private val bootClassAvailableCache = HashMap<String, Boolean>(128)
    private val finalIntFieldNameByClass = HashMap<Int, String?>(256)
    private val proxyClassId = source.internClassId("Ljava/lang/reflect/Proxy;")

    var exploredClassCount: Int = 0
        private set
    val totalClassCount: Int = source.dexClassIds.size
    var completedPathCount: Long = 0L
        private set
    var totalStepsExecuted: Long = 0L
        private set
    var currentPhase: String = "Initializing bytecode frontier"
        private set

    private var hasMainMethod = false

    init {
        seedInitialFrontier()
    }

    val isExhausted: Boolean
        get() = scanFrontier.isEmpty() && schedGroups.all { it.queue.isEmpty() }

    /**
     * Advances exploration by ONE fair-BFS quantum (scanning 1 class's metadata OR stepping
     * the highest-priority [ExecPath] of the lowest-vruntime active [EntrypointQueue]).
     */
    fun stepQuantum(): Boolean {
        // 1. Drain high-priority metadata-only class scans (depth <= 1: manifest components,
        //    security callbacks, bootclasspath network types, @JavascriptInterface, layouts, touched classes).
        val hiScan = pollNextScanItem(maxDepth = 1)
        if (hiScan != null) {
            scanClass(hiScan.classId)
            return true
        }

        // 2. Interleave a small batch of background metadata-only class scans every EXEC_QUANTA_PER_BG_SCAN
        //    execution quanta so large multi-DEX APKs discover all classes rapidly without freezing active execution.
        if (execQuantaSinceBgScan >= EXEC_QUANTA_PER_BG_SCAN) {
            var scanned = 0
            while (scanned < BG_SCAN_BATCH) {
                val bgScan = pollNextScanItem(maxDepth = Int.MAX_VALUE) ?: break
                scanClass(bgScan.classId)
                scanned++
            }
            if (scanned > 0) {
                execQuantaSinceBgScan = 0
                return true
            }
        }

        // 3. Execute 1 fair-BFS quantum from the lowest-vruntime non-empty scheduling group (Group-CFS).
        while (true) {
            val bucket = selectNextGroupBucket() ?: break
            minActiveGroupVruntime = maxOf(minActiveGroupVruntime, bucket.groupVruntime)
            val ep = bucket.queue.poll()!!
            ep.queuedInOuter = false
            bucket.minEpVruntime = maxOf(bucket.minEpVruntime, ep.vruntime)
            currentExecutingEp = ep
            try {
                if (!ep.seeded) {
                    if (shouldSkipEntrypoint(ep)) continue
                    ep.seeded = true
                    activeEpById[ep.id] = ep
                    val snap = ep.initialSnapshot
                    ep.initialSnapshot = null
                    val ir = source.decodeMethod(ep.rootMethodId) ?: continue
                    seedEntrypointInitialPaths(ep, ir, snap)
                }
                val paths = ep.paths ?: continue
                if (paths.isEmpty()) {
                    activeEpById.remove(ep.id)
                    releaseClinitsOwnedBy(ep.id)
                    continue
                }
                if (ep.totalSteps == 0L && shouldSkipEntrypoint(ep)) {
                    paths.clear()
                    activeEpById.remove(ep.id)
                    releaseClinitsOwnedBy(ep.id)
                    continue
                }
                val path = paths.poll()!!
                val ln = path.lazyNext
                if (ln != null) {
                    path.lazyNext = null
                    advanceLazyNext(ln)
                }
                val stepsDone = stepExecPath(ep, path)
                val chargedSteps = maxOf(stepsDone, 1).toLong()
                ep.totalSteps += chargedSteps
                ep.vruntime += chargedSteps * lastQuantumChurnMult
                bucket.groupVruntime += chargedSteps * bucket.group.invWeight
                totalStepsExecuted += stepsDone
                execQuantaSinceBgScan++
                quantaExecuted++
                if ((quantaExecuted and 0xFFL) == 0L) {
                    currentPhase = "Tracing bytecode ($exploredClassCount/$totalClassCount classes, $completedPathCount paths)"
                }
                if (paths.isNotEmpty()) {
                    if (!ep.queuedInOuter) {
                        ep.queuedInOuter = true
                        activeEpById[ep.id] = ep
                        bucket.queue.add(ep)
                    }
                } else {
                    activeEpById.remove(ep.id)
                    releaseClinitsOwnedBy(ep.id)
                    if (!ep.emittedAllDone) {
                        ep.emittedAllDone = true
                        emitEvent(
                            ObserverEvent.PathFinishedEvent(
                                rootMethodId = ep.rootMethodId,
                                rootClassId = ep.effectiveRootClassId,
                                returnVal = SymVal.UNKNOWN,
                                heap = PersistentIntMap.empty(),
                                threwException = false,
                                reachedReturn = false,
                                cryptoState = PathCryptoState.EMPTY,
                                emitSinks = ep.emitSinks,
                                allPathsForRootDone = true
                            )
                        )
                    }
                }
                return true
            } finally {
                currentExecutingEp = null
            }
        }

        // 4. All execution groups are idle — drain remaining background class scans.
        val tailScan = pollNextScanItem(maxDepth = Int.MAX_VALUE)
        if (tailScan != null) {
            execQuantaSinceBgScan = 0
            scanClass(tailScan.classId)
            return true
        }

        currentPhase = "Exhausted ($exploredClassCount/$totalClassCount classes)"
        return false
    }

    fun close() {
        scanFrontier.clear()
        for (b in schedGroups) b.queue.clear()
        clinitCache.clear()
        clinitInProgress.clear()
        methodSummaries.clear()
        methodCallCounts.clear()
        pureSingleSummaryMethods.clear()
        hierarchyFieldsCache.clear()
        methodAllowedFieldsCache.clear()
        activeEpById.clear()
        source.clearIrCache()
    }

    // ==================== Seeding & Metadata-Only Class Scanning ====================

    private fun seedInitialFrontier() {
        val explicit = explicitEntrypoints
        if (explicit != null) {
            for ((cid, mid) in explicit) {
                enqueueEntrypoint(mid, SchedGroup.PRIMARY, emitSinks = true, receiverClassId = cid)
            }
            return
        }
        val dexClasses = source.dexClassIds
        if (!resources.hasManifestComponents) {
            outer@ for (cid in dexClasses) {
                for (mid in source.classMeta(cid).methodIds) {
                    val mm = source.methodMeta(mid)
                    if (mm.name == "main" && mm.isStatic &&
                        (mm.paramDescriptors.isEmpty() || (mm.paramDescriptors.size == 1 && mm.paramDescriptors[0] == "[Ljava/lang/String;"))
                    ) {
                        hasMainMethod = true
                        break@outer
                    }
                }
            }
        }
        val isStandaloneLibMode = !resources.hasManifestComponents && !hasMainMethod

        for (cid in resources.componentNameByClassId.keys) {
            if (source.isDefinedInDex(cid)) enqueueClassScan(cid, depth = 0, priorityRank = 0)
        }
        for (cid in resources.xmlLayoutClassIds) {
            if (source.isDefinedInDex(cid)) enqueueClassScan(cid, depth = 1, priorityRank = 1)
        }
        for (cid in dexClasses) {
            val meta = source.classMeta(cid)
            var hasMain = false
            var hasJs = false
            var hasStandaloneRoot = false
            var hasNetMeta = meta.staticInitialValues.values.any { it is String && DexBytecodeSource.isHttpUrlLiteral(it) }
            for (mid in meta.methodIds) {
                val mm = source.methodMeta(mid)
                if (!hasMain && mm.name == "main" && mm.isStatic &&
                    (mm.paramDescriptors.isEmpty() || (mm.paramDescriptors.size == 1 && mm.paramDescriptors[0] == "[Ljava/lang/String;"))
                ) {
                    hasMain = true
                }
                if (isStandaloneLibMode && !hasStandaloneRoot && mm.hasImplementation && mm.isPublic &&
                    ((mm.isConstructor && mm.paramDescriptors.isEmpty()) || (!mm.isConstructor && !mm.isClinit))
                ) {
                    hasStandaloneRoot = true
                }
                if (!hasNetMeta && (mm.returnDescriptor in DexBytecodeSource.BOOT_NETWORK_TYPE_DESCS ||
                        mm.paramDescriptors.any { it in DexBytecodeSource.BOOT_NETWORK_TYPE_DESCS })
                ) {
                    hasNetMeta = true
                }
                if (!hasJs) {
                    for (a in mm.annotations) {
                        if (a.typeDescriptor == "Landroid/webkit/JavascriptInterface;") hasJs = true
                    }
                }
            }
            if (hasJs) {
                val desc = meta.descriptor
                if ('$' in desc) {
                    val outerCid = source.classIdOf(desc.substringBefore('$') + ";")
                    if (outerCid >= 0 && source.isDefinedInDex(outerCid)) {
                        enqueueClassScan(outerCid, depth = 0, priorityRank = 1)
                    }
                }
            }
            when {
                (!resources.hasManifestComponents && hasMain) || source.isSubclassOf(cid, "Landroid/app/Application;") ->
                    enqueueClassScan(cid, depth = 0, priorityRank = 0)
                hasJs || isSecurityCriticalType(cid) ->
                    enqueueClassScan(cid, depth = 0, priorityRank = 1)
                isAppCallbackType(cid) || hasStandaloneRoot || hasNetMeta ->
                    enqueueClassScan(cid, depth = 1, priorityRank = 1)
                isAsyncOrViewType(cid) ->
                    enqueueClassScan(cid, depth = 2, priorityRank = 2)
                else ->
                    enqueueClassScan(cid, depth = 2, priorityRank = 3)
            }
        }
    }

    private fun enqueueClassScan(classId: Int, depth: Int, priorityRank: Int) {
        if (explicitEntrypoints != null) return
        if (classId !in scannedClasses.indices || scannedClasses[classId] || !source.isDefinedInDex(classId)) return
        if (depth >= bestScanDepth[classId]) return
        bestScanDepth[classId] = depth
        scanFrontier.add(ScanClassItem(nextOuterId++, depth, priorityRank, classId))
    }

    private fun promoteClassScan(classId: Int) {
        if (explicitEntrypoints != null) return
        if (classId in scannedClasses.indices && !scannedClasses[classId] && source.isDefinedInDex(classId)) {
            enqueueClassScan(classId, depth = 1, priorityRank = 1)
        }
    }

    private fun pollNextScanItem(maxDepth: Int): ScanClassItem? {
        while (scanFrontier.isNotEmpty()) {
            val head = scanFrontier.peek()!!
            if (head.depth > maxDepth) return null
            scanFrontier.poll()
            if (head.classId !in scannedClasses.indices || scannedClasses[head.classId]) continue
            return head
        }
        return null
    }

    private fun scanClass(classId: Int) {
        scannedClasses[classId] = true
        exploredClassCount++
        currentPhase = "Exploring bytecode ($exploredClassCount/$totalClassCount classes)"

        val clsMeta = source.classMeta(classId)
        emitEvent(ObserverEvent.ClassScannedEvent(classId))

        val isRegisteredComp = classId in resources.componentNameByClassId ||
            source.isSubclassOf(classId, "Landroid/app/Application;")
        val isManifestSuper = classId in resources.manifestComponentHierarchyIds && !isRegisteredComp
        val isUnregisteredManifestComp = resources.hasManifestComponents &&
            !isRegisteredComp &&
            !isManifestSuper &&
            (source.isSubclassOf(classId, "Landroid/app/Activity;") ||
                source.isSubclassOf(classId, "Landroid/app/Service;") ||
                source.isSubclassOf(classId, "Landroid/content/ContentProvider;") ||
                (source.isSubclassOf(classId, "Landroid/content/BroadcastReceiver;") && !channels.isDynamicReceiver(classId)))
        val isSecCritical = !isUnregisteredManifestComp && !isManifestSuper && isSecurityCriticalType(classId)
        val isAppCb = !isUnregisteredManifestComp && !isManifestSuper && isAppCallbackType(classId)
        val isXmlLayout = !isUnregisteredManifestComp && !isManifestSuper && classId in resources.xmlLayoutClassIds
        val isAsyncOrView = !isUnregisteredManifestComp && !isManifestSuper && isAsyncOrViewType(classId)
        val isStandaloneLibMode = !resources.hasManifestComponents && !hasMainMethod

        val canHaveNetSignal = !isManifestSuper && !isUnregisteredManifestComp
        val methodIds = clsMeta.methodIds
        val netFlags = IntArray(methodIds.size)
        val primaryNetMask = DexBytecodeSource.SIGNAL_HTTP_URL or
            DexBytecodeSource.SIGNAL_BOOT_NET or
            DexBytecodeSource.SIGNAL_URI_OR_JSON or
            DexBytecodeSource.SIGNAL_API_PATH
        var classHasStaticUrl = canHaveNetSignal &&
            clsMeta.staticInitialValues.values.any { it is String && DexBytecodeSource.isHttpUrlLiteral(it) }
        var classHasNetSignal = classHasStaticUrl
        if (canHaveNetSignal) {
            for (i in methodIds.indices) {
                val mid = methodIds[i]
                val mm = source.methodMeta(mid)
                if (!mm.hasImplementation) continue
                val f = source.bootNetworkSignalFlags(mid)
                if (f != 0) {
                    netFlags[i] = f
                    if ((f and primaryNetMask) != 0) classHasNetSignal = true
                    if (mm.isClinit && (f and DexBytecodeSource.SIGNAL_HTTP_URL) != 0) {
                        classHasStaticUrl = true
                    }
                }
            }
        }

        val declaredSigs = HashSet<Int>(methodIds.size * 2)
        for (i in methodIds.indices) {
            val mid = methodIds[i]
            declaredSigs.add(source.methodSigId(mid))
            val mm = source.methodMeta(mid)
            if (!mm.hasImplementation) continue
            val mFlags = netFlags[i]
            val hasPrimaryNetSig = (mFlags and primaryNetMask) != 0

            val isMain = mm.name == "main" && mm.isStatic &&
                (mm.paramDescriptors.isEmpty() || (mm.paramDescriptors.size == 1 && mm.paramDescriptors[0] == "[Ljava/lang/String;"))
            val isJvmMain = !resources.hasManifestComponents && isMain
            val hasJsAnno = mm.annotations.any { it.typeDescriptor == "Landroid/webkit/JavascriptInterface;" }
            val isXmlOnClick = isRegisteredComp && mm.name in resources.xmlOnClickMethods &&
                mm.paramDescriptors.size == 1 && mm.paramDescriptors[0] == "Landroid/view/View;"
            when {
                isJvmMain || hasJsAnno || isXmlOnClick || (isRegisteredComp && isEntrypointMethod(mm)) ||
                    (isSecCritical && isEntrypointMethod(mm)) ->
                    enqueueEntrypoint(mid, SchedGroup.PRIMARY, emitSinks = true, receiverClassId = classId)
                (isAppCb || (isXmlLayout && mm.name !in VIEW_RENDER_CALLBACKS)) && isEntrypointMethod(mm) ->
                    enqueueEntrypoint(mid, SchedGroup.CALLBACK, emitSinks = true, receiverClassId = classId)
                (isAsyncOrView || isXmlLayout) && isEntrypointMethod(mm) -> {
                    val isLowPriViewRender = mm.name in VIEW_RENDER_CALLBACKS &&
                        !isXmlLayout &&
                        source.isSubclassOf(classId, "Landroid/view/View;")
                    enqueueEntrypoint(
                        mid,
                        SchedGroup.HELPER,
                        emitSinks = true,
                        receiverClassId = classId,
                        skipIfCalledAsCallee = isLowPriViewRender
                    )
                }
                isStandaloneLibMode && mm.isConstructor && mm.isPublic && mm.paramDescriptors.isEmpty() ->
                    enqueueEntrypoint(mid, SchedGroup.PRIMARY, emitSinks = true, receiverClassId = classId)
                isStandaloneLibMode && !mm.isConstructor && !mm.isClinit && mm.isStatic && mm.isPublic ->
                    enqueueEntrypoint(mid, SchedGroup.CALLBACK, emitSinks = true, receiverClassId = classId)
                isStandaloneLibMode && !isUnregisteredManifestComp && !isManifestSuper && !mm.isConstructor && !mm.isClinit ->
                    enqueueEntrypoint(
                        mid,
                        SchedGroup.HELPER,
                        emitSinks = true,
                        receiverClassId = classId,
                        skipIfCalledAsCallee = true
                    )
                mm.isClinit ->
                    enqueueEntrypoint(
                        mid,
                        if (hasPrimaryNetSig || classHasNetSignal) SchedGroup.NETWORK else SchedGroup.BACKGROUND,
                        emitSinks = false,
                        receiverClassId = classId,
                        skipIfCalledAsCallee = true,
                        isClinitRoot = true
                    )
                canHaveNetSignal && !mm.isConstructor && (hasPrimaryNetSig || classHasStaticUrl) -> {
                    val hasBootNetSig = (mFlags and DexBytecodeSource.SIGNAL_BOOT_NET) != 0
                    val hasHttpUrlSig = (mFlags and DexBytecodeSource.SIGNAL_HTTP_URL) != 0
                    val hasUriJsonSig = (mFlags and DexBytecodeSource.SIGNAL_URI_OR_JSON) != 0
                    val isPrivateHelper = !mm.isPublic
                    enqueueEntrypoint(
                        mid,
                        SchedGroup.NETWORK,
                        emitSinks = false,
                        receiverClassId = classId,
                        skipIfCalledAsCallee = isPrivateHelper,
                        vruntimeOffset = when {
                            isPrivateHelper -> QUANTUM_STEPS * 8L
                            hasBootNetSig -> 0L
                            hasHttpUrlSig -> QUANTUM_STEPS * 2L
                            hasUriJsonSig -> QUANTUM_STEPS * 4L
                            else -> QUANTUM_STEPS * 6L
                        }
                    )
                }
                !isManifestSuper && !mm.isConstructor && (mm.isPublic || classHasNetSignal) ->
                    enqueueEntrypoint(
                        mid,
                        SchedGroup.BACKGROUND,
                        emitSinks = false,
                        receiverClassId = classId,
                        skipIfCalledAsCallee = true
                    )
            }
        }

        // For concrete registered components and concrete Binder stubs, also schedule non-overridden
        // inherited lifecycle/RPC methods (e.g. BaseActivity.onResume, IRemoteService$Stub.onTransact).
        val isConcreteBinderStub = !isManifestSuper && (clsMeta.accessFlags and 0x0600) == 0 &&
            source.isSubclassOf(classId, "Landroid/os/Binder;")
        if (isRegisteredComp || isConcreteBinderStub) {
            val seenSigs = HashSet<Int>(declaredSigs)
            var curSuper = clsMeta.superClassId
            val visitedSupers = HashSet<Int>(8)
            while (curSuper >= 0 && visitedSupers.add(curSuper) && source.isDefinedInDex(curSuper)) {
                val superMeta = source.classMeta(curSuper)
                for (smid in superMeta.methodIds) {
                    val sig = source.methodSigId(smid)
                    if (!seenSigs.add(sig)) continue
                    val smm = source.methodMeta(smid)
                    if (!smm.hasImplementation || smm.isStatic || smm.isConstructor || smm.isClinit) continue
                    val isXmlClick = isRegisteredComp && smm.name in resources.xmlOnClickMethods &&
                        smm.paramDescriptors.size == 1 && smm.paramDescriptors[0] == "Landroid/view/View;"
                    if (isXmlClick || (isRegisteredComp && isEntrypointMethod(smm)) ||
                        (isConcreteBinderStub && smm.name == "onTransact")
                    ) {
                        val isCoreInherited = isXmlClick ||
                            (isConcreteBinderStub && smm.name == "onTransact") ||
                            smm.name in CORE_INHERITED_ENTRYPOINT_NAMES
                        enqueueEntrypoint(
                            smid,
                            if (isCoreInherited) SchedGroup.CALLBACK else SchedGroup.HELPER,
                            emitSinks = true,
                            receiverClassId = classId
                        )
                    }
                }
                curSuper = superMeta.superClassId
            }
        }
    }

    private fun selectNextGroupBucket(): GroupBucket? {
        var best: GroupBucket? = null
        for (bucket in schedGroups) {
            if (bucket.queue.isEmpty()) continue
            if (best == null || bucket.groupVruntime < best.groupVruntime) {
                best = bucket
            }
        }
        return best
    }

    private fun shouldSkipEntrypoint(ep: EntrypointQueue): Boolean {
        if (ep.skipIfCalledAsCallee && ep.rootMethodId in executedAsCallee) return true
        if (ep.isClinitRoot && ep.rootClassId in clinitCache) return true
        if (channels.isListenerExclusivelyCleared(ep.rootClassId)) return true
        return false
    }

    private fun enqueueEntrypoint(
        methodId: Int,
        group: SchedGroup,
        emitSinks: Boolean,
        receiverClassId: Int = source.methodMeta(methodId).definingClassId,
        snapshot: ReceiverSnapshot? = null,
        hostComponentClassId: Int = -1,
        skipIfCalledAsCallee: Boolean = false,
        isClinitRoot: Boolean = false,
        vruntimeOffset: Long = 0L
    ) {
        if (!source.methodMeta(methodId).hasImplementation) return
        val rootKey = (receiverClassId.toLong() shl 32) or (methodId.toLong() and 0xFFFFFFFFL)
        if (snapshot == null && !scheduledRootMethods.add(rootKey)) return
        val bucket = schedGroups[group.ordinal]
        if (bucket.queue.isEmpty() && currentExecutingEp?.group != bucket.group) {
            bucket.groupVruntime = maxOf(bucket.groupVruntime, minActiveGroupVruntime)
        }
        val effectiveOffset = when {
            vruntimeOffset > 0L -> vruntimeOffset
            skipIfCalledAsCallee && snapshot == null -> QUANTUM_STEPS * 4L
            else -> 0L
        }
        val ep = EntrypointQueue(
            id = nextOuterId++,
            group = group,
            rootMethodId = methodId,
            rootClassId = receiverClassId,
            emitSinks = emitSinks,
            isStandaloneSnap = snapshot != null,
            initialSnapshot = snapshot,
            hostComponentClassId = hostComponentClassId,
            skipIfCalledAsCallee = skipIfCalledAsCallee,
            isClinitRoot = isClinitRoot,
            vruntime = bucket.minEpVruntime + effectiveOffset
        )
        ep.queuedInOuter = true
        bucket.queue.add(ep)
    }

    private fun requeueEntrypoint(ep: EntrypointQueue) {
        if (ep === currentExecutingEp) return
        if (!ep.queuedInOuter && ep.paths?.isNotEmpty() == true) {
            val bucket = schedGroups[ep.group.ordinal]
            if (bucket.queue.isEmpty() && currentExecutingEp?.group != bucket.group) {
                bucket.groupVruntime = maxOf(bucket.groupVruntime, minActiveGroupVruntime)
            }
            ep.queuedInOuter = true
            activeEpById[ep.id] = ep
            bucket.queue.add(ep)
        }
    }

    /**
     * CFS wakeup lag-clamping for reactive channel deliveries and summary return wakeups:
     * brings a sleeping or older entrypoint cleanly to the front of its group's `minEpVruntime`
     * without ever mutating a `PriorityQueue` key in-place or granting unbounded back-credit.
     */
    private fun wakeEntrypoint(ep: EntrypointQueue) {
        if (ep === currentExecutingEp || ep.queuedInOuter) return
        val bucket = schedGroups[ep.group.ordinal]
        if (ep.paths?.isNotEmpty() == true) {
            if (bucket.queue.isEmpty() && currentExecutingEp?.group != bucket.group) {
                bucket.groupVruntime = maxOf(bucket.groupVruntime, minActiveGroupVruntime)
            }
            ep.vruntime = bucket.minEpVruntime
            ep.queuedInOuter = true
            activeEpById[ep.id] = ep
            bucket.queue.add(ep)
        }
    }

    private fun seedEntrypointInitialPaths(
        ep: EntrypointQueue,
        ir: IrMethod,
        snapshot: ReceiverSnapshot?
    ) {
        val meta = source.methodMeta(ep.rootMethodId)
        val classId = ep.rootClassId
        var nextAlloc = 1
        fun alloc(): Int = nextAlloc++

        var initHeap = PersistentIntMap.empty<HeapObj>()
        var initStatics = PersistentIntMap.empty<SymVal>()
        var initClasses = PersistentIntMap.empty<Unit>()

        for ((fid, enc) in source.classMeta(classId).staticInitialValues) {
            initStatics = initStatics.put(fid, encodedToSymVal(enc))
        }

        val isStaticSelfReceiver = snapshot == null && meta.isStatic && !meta.isClinit &&
            source.isDefinedInDex(classId) && (source.classMeta(classId).accessFlags and 0x0600) == 0 &&
            meta.paramDescriptors.firstOrNull() == source.classDescriptor(classId)
        val entryThisId: Int
        if (snapshot != null) {
            initHeap = snapshot.heap
            initStatics = snapshot.statics
            initClasses = snapshot.initClasses
            entryThisId = snapshot.thisObjId
            nextAlloc = maxOf(nextAlloc, snapshot.nextAllocId)
        } else if (!meta.isStatic || isStaticSelfReceiver) {
            entryThisId = alloc()
            var thisFields = emptyMap<String, SymVal>()
            if (source.isDefinedInDex(classId)) {
                val this0Fid = source.classMeta(classId).fieldIds.firstOrNull {
                    val fm = source.fieldMeta(it)
                    !fm.isStatic && fm.name == "this\$0" && source.isDefinedInDex(fm.typeId)
                }
                if (this0Fid != null) {
                    val outerCid = source.fieldMeta(this0Fid).typeId
                    val outerOid = alloc()
                    initHeap = initHeap.put(outerOid, HeapObj(concreteClassId = outerCid))
                    thisFields = mapOf("this\$0" to SymVal.obj(outerOid))
                }
            }
            initHeap = initHeap.put(entryThisId, HeapObj(concreteClassId = classId, fields = thisFields))
        } else {
            entryThisId = -1
        }

        val slots = arrayOfNulls<SymVal?>(ir.registerCount + 2)
        var wordIdx = 0
        if (!meta.isStatic && wordIdx < ir.paramRegs.size) {
            val reg = ir.paramRegs[wordIdx]
            if (reg in 0 until ir.registerCount) slots[reg] = SymVal.obj(entryThisId)
            wordIdx++
        }

        val isProvider = source.isSubclassOf(classId, "Landroid/content/ContentProvider;")
        val isService = source.isSubclassOf(classId, "Landroid/app/Service;")
        val isReceiver = source.isSubclassOf(classId, "Landroid/content/BroadcastReceiver;")
        val isActivity = source.isSubclassOf(classId, "Landroid/app/Activity;")
        val isApplication = source.isSubclassOf(classId, "Landroid/app/Application;")
        val isHandler = source.isSubclassOf(classId, "Landroid/os/Handler;")
        val isJsMethod = meta.annotations.any { it.typeDescriptor == "Landroid/webkit/JavascriptInterface;" }
        val isLocationListener = source.isSubclassOf(classId, "Landroid/location/LocationListener;")
        val isPrefListener = source.isSubclassOf(classId, "Landroid/content/SharedPreferences\$OnSharedPreferenceChangeListener;")
        val hasAttachBaseOverride = source.isDefinedInDex(classId) &&
            source.classMeta(classId).methodIds.any { source.methodMeta(it).name == "attachBaseContext" }
        ep.isFreshComponentOnCreate = snapshot == null && meta.name == "onCreate" && !hasAttachBaseOverride &&
            (isActivity || isApplication || isService || isProvider)

        var messageParamReg = -1
        var prefKeyParamReg = -1
        var savedStateBundleReg = -1
        var enumParamRegs: ArrayList<Pair<Int, Int>>? = null

        for ((pIdx, pDesc) in meta.paramDescriptors.withIndex()) {
            if (wordIdx >= ir.paramRegs.size) break
            val reg = ir.paramRegs[wordIdx]
            if (reg in 0 until ir.registerCount) {
                if (snapshot?.overrideArgs != null && pIdx < snapshot.overrideArgs.size) {
                    slots[reg] = snapshot.overrideArgs[pIdx]
                } else if (isStaticSelfReceiver && pIdx == 0) {
                    slots[reg] = SymVal.obj(entryThisId)
                } else if (snapshot?.hostActivityVal != null && meta.name == "onAttach" &&
                    (pDesc == "Landroid/app/Activity;" || pDesc == "Landroid/content/Context;")
                ) {
                    slots[reg] = snapshot.hostActivityVal
                } else {
                    val (pv, updatedHeap) = seedEntrypointParam(
                        metaName = meta.name,
                        classId = classId,
                        pIdx = pIdx,
                        pDesc = pDesc,
                        isProvider = isProvider,
                        isService = isService,
                        isReceiver = isReceiver,
                        isActivity = isActivity,
                        isHandler = isHandler,
                        isJsMethod = isJsMethod,
                        isLocationListener = isLocationListener,
                        heap = initHeap,
                        alloc = ::alloc
                    )
                    initHeap = updatedHeap
                    slots[reg] = pv
                    if (snapshot == null && pDesc.startsWith("L") && pDesc.endsWith(";")) {
                        val pCid = source.classIdOf(pDesc)
                        val isDexEnum = pCid >= 0 && source.isDefinedInDex(pCid) && source.isSubclassOf(pCid, "Ljava/lang/Enum;")
                        val isBootEnum = pCid >= 0 && !source.isDefinedInDex(pCid) && RuntimeModels.resolveBootEnumConstants(pDesc) != null
                        if (isDexEnum || isBootEnum) {
                            (enumParamRegs ?: ArrayList<Pair<Int, Int>>(2).also { enumParamRegs = it }).add(reg to pCid)
                        }
                    }
                }
                if (isHandler && meta.name == "handleMessage" && pDesc == "Landroid/os/Message;") {
                    messageParamReg = reg
                }
                if (isPrefListener && meta.name == "onSharedPreferenceChanged" && pIdx == 1 && pDesc == "Ljava/lang/String;") {
                    prefKeyParamReg = reg
                }
                if (meta.name == "onCreate" && pDesc == "Landroid/os/Bundle;") {
                    savedStateBundleReg = reg
                }
            }
            wordIdx += if (pDesc == "J" || pDesc == "D") 2 else 1
        }

        val rootRegs = RegFile(slots)

        // Subscribe Handler.handleMessage(Message) to handlerMsgKey & messengerKey channels
        if (messageParamReg >= 0) {
            val cont = ChannelContinuation.EntryParam(
                ep = ep,
                ir = ir,
                baseRegs = rootRegs,
                baseHeap = initHeap,
                initStatics = initStatics,
                initClasses = initClasses,
                nextAllocId = nextAlloc,
                entryThisId = entryThisId,
                paramReg = messageParamReg,
                runPreInit = (!meta.isStatic || isStaticSelfReceiver) && !meta.isConstructor && !meta.isClinit && snapshot == null && entryThisId >= 0
            )
            val f1 = channels.registerReader(ChannelStore.handlerMsgKey(classId), cont)
            val f2 = channels.registerReader(ChannelStore.messengerKey(classId), cont)
            val desc = source.classDescriptor(classId)
            val f3 = if ('$' in desc) {
                val outerCid = source.classIdOf(desc.substringBefore('$') + ";")
                if (outerCid >= 0 && source.isSubclassOf(outerCid, "Landroid/app/Service;")) {
                    channels.registerReader(ChannelStore.messengerServiceKey(outerCid), cont)
                } else emptyList()
            } else emptyList()
            val allFacts = (f1 + f2 + f3).distinct()
            if (allFacts.isNotEmpty()) {
                deliverNextFromList(cont, allFacts, 0)
            }
        }

        // Subscribe OnSharedPreferenceChangeListener.onSharedPreferenceChanged(prefs, key)
        if (prefKeyParamReg >= 0) {
            val cont = ChannelContinuation.EntryParam(
                ep = ep,
                ir = ir,
                baseRegs = rootRegs,
                baseHeap = initHeap,
                initStatics = initStatics,
                initClasses = initClasses,
                nextAllocId = nextAlloc,
                entryThisId = entryThisId,
                paramReg = prefKeyParamReg,
                runPreInit = (!meta.isStatic || isStaticSelfReceiver) && !meta.isConstructor && !meta.isClinit && snapshot == null && entryThisId >= 0
            )
            val facts = channels.registerReader(ChannelStore.prefChangedKey(classId), cont)
            if (facts.isNotEmpty()) {
                deliverNextFromList(cont, facts, 0)
            }
        }

        // Lazily deliver every concrete enum constant for both DEX-defined and bootclasspath enum parameters
        if (enumParamRegs != null) {
            val runPreInitFlag = (!meta.isStatic || isStaticSelfReceiver) && !meta.isConstructor && !meta.isClinit && snapshot == null && entryThisId >= 0
            for ((enumReg, enumCid) in enumParamRegs) {
                if (!source.isDefinedInDex(enumCid) && publishedEnumClasses.add(enumCid)) {
                    val bootConsts = RuntimeModels.resolveBootEnumConstants(source.classDescriptor(enumCid))
                    if (bootConsts != null) {
                        val key = ChannelStore.enumConstKey(enumCid)
                        var pubHeap = PersistentIntMap.empty<HeapObj>()
                        var oid = 1
                        for ((name, ord) in bootConsts) {
                            val obj = HeapObj(
                                concreteClassId = enumCid,
                                fields = mapOf(
                                    "\$enumName" to SymVal.strConst(name),
                                    "\$enumOrdinal" to SymVal.intConst(ord.toLong())
                                ),
                                stringContent = name
                            )
                            pubHeap = pubHeap.put(oid, obj)
                            channels.publish(key, SymVal.obj(oid), pubHeap)
                            oid++
                        }
                    }
                }
                val cont = ChannelContinuation.EntryParam(
                    ep = ep,
                    ir = ir,
                    baseRegs = rootRegs,
                    baseHeap = initHeap,
                    initStatics = initStatics,
                    initClasses = initClasses,
                    nextAllocId = nextAlloc,
                    entryThisId = entryThisId,
                    paramReg = enumReg,
                    runPreInit = runPreInitFlag
                )
                val facts = channels.registerReader(ChannelStore.enumConstKey(enumCid), cont)
                if (facts.isNotEmpty()) {
                    deliverNextFromList(cont, facts, 0)
                } else if (source.isDefinedInDex(enumCid) && enumCid !in clinitCache) {
                    val enumClinitMid = source.getClinitMethodId(enumCid)
                    if (enumClinitMid >= 0) {
                        enqueueEntrypoint(
                            methodId = enumClinitMid,
                            group = ep.group,
                            emitSinks = false,
                            receiverClassId = enumCid,
                            skipIfCalledAsCallee = true,
                            isClinitRoot = true
                        )
                    }
                }
            }
        }

        val runPreInit = (!meta.isStatic || isStaticSelfReceiver) && !meta.isConstructor && !meta.isClinit &&
            (snapshot == null || snapshot.runPreInit) && entryThisId >= 0
        enqueuePath(
            ep,
            buildStartPath(ep, ir, rootRegs, initHeap, initStatics, initClasses, nextAlloc, entryThisId, runPreInit)
        )
        if (savedStateBundleReg >= 0) {
            val bundleOid = alloc()
            val restoreHeap = initHeap.put(
                bundleOid,
                HeapObj(
                    concreteClassId = source.classIdOf("Landroid/os/Bundle;"),
                    flags = ObjFlags.SAVED_STATE_BUNDLE
                )
            )
            val restoreRegs = rootRegs.withReg(savedStateBundleReg, SymVal.obj(bundleOid))
            val restorePath = buildStartPath(
                ep, ir, restoreRegs, restoreHeap, initStatics, initClasses, nextAlloc, entryThisId, runPreInit
            )
            enqueuePath(ep, restorePath.copy(isSecondary = true))
        }
    }

    private fun buildStartPath(
        ep: EntrypointQueue,
        ir: IrMethod,
        regs: RegFile,
        heap: PersistentIntMap<HeapObj>,
        statics: PersistentIntMap<SymVal>,
        initClasses: PersistentIntMap<Unit>,
        allocCounter: Int,
        entryThisId: Int,
        runPreInit: Boolean
    ): ExecPath {
        val rootFpHi = stateEntryFpHi(regs, heap, statics)
        val rootFpLo = stateEntryFpLo(regs, heap, statics)
        val basePath = ExecPath(
            id = nextPathId++,
            methodId = ep.rootMethodId,
            ir = ir,
            pc = 0,
            regs = regs,
            heap = heap,
            statics = statics,
            initClasses = initClasses,
            cryptoState = PathCryptoState.EMPTY,
            callerStack = null,
            callDepth = 0,
            steps = 0,
            nextAllocId = allocCounter,
            entryThisObjId = entryThisId,
            emitSinks = ep.emitSinks,
            localWrittenThisFields = emptySet(),
            localWrittenStatics = emptySet(),
            entryFpHi = rootFpHi,
            entryFpLo = rootFpLo
        )
        if (runPreInit && entryThisId >= 0) {
            val initMid = source.getSimplestInitMethodId(ep.rootClassId)
            if (initMid >= 0 && initMid != ep.rootMethodId) {
                val initIr = source.decodeMethod(initMid)
                if (initIr != null) {
                    val initMeta = source.methodMeta(initMid)
                    val initSlots = arrayOfNulls<SymVal?>(initIr.registerCount + 2)
                    if (initIr.paramRegs.isNotEmpty()) {
                        val r0 = initIr.paramRegs[0]
                        if (r0 in 0 until initIr.registerCount) initSlots[r0] = SymVal.obj(entryThisId)
                    }
                    var wordIdx = 1
                    for (pDesc in initMeta.paramDescriptors) {
                        if (wordIdx < initIr.paramRegs.size) {
                            val r = initIr.paramRegs[wordIdx]
                            if (r in 0 until initIr.registerCount) {
                                initSlots[r] = if (pDesc.length == 1) SymVal.INT_UNKNOWN else SymVal.NON_NULL_UNKNOWN
                            }
                        }
                        wordIdx += if (pDesc == "J" || pDesc == "D") 2 else 1
                    }
                    val initRegs = RegFile(initSlots)
                    val savedRoot = SavedFrame(
                        callerMethodId = ep.rootMethodId,
                        callerIr = ir,
                        returnPc = 0,
                        callPc = 0,
                        regs = regs,
                        emitSinks = ep.emitSinks,
                        isVoidReturn = true,
                        overrideReturnVal = null,
                        isPreInit = true,
                        isClinit = false,
                        clinitClassId = -1,
                        localWrittenThisFields = emptySet(),
                        localWrittenStatics = emptySet(),
                        callerEntryFpHi = rootFpHi,
                        callerEntryFpLo = rootFpLo,
                        parent = null
                    )
                    ep.preInitRan = true
                    return basePath.copy(
                        methodId = initMid,
                        ir = initIr,
                        pc = 0,
                        regs = initRegs,
                        callerStack = savedRoot,
                        callDepth = 1,
                        emitSinks = false,
                        entryFpHi = stateEntryFpHi(initRegs, heap, statics),
                        entryFpLo = stateEntryFpLo(initRegs, heap, statics)
                    )
                }
            }
        }
        return basePath
    }

    private fun seedEntrypointParam(
        metaName: String,
        classId: Int,
        pIdx: Int,
        pDesc: String,
        isProvider: Boolean,
        isService: Boolean,
        isReceiver: Boolean,
        isActivity: Boolean,
        isHandler: Boolean,
        isJsMethod: Boolean,
        isLocationListener: Boolean,
        heap: PersistentIntMap<HeapObj>,
        alloc: () -> Int
    ): Pair<SymVal, PersistentIntMap<HeapObj>> {
        var h = heap
        if (isJsMethod) {
            return SymVal.tainted(TaintBits.WEBVIEW_JS_INPUT, "@JavascriptInterface.$metaName(arg$pIdx)") to h
        }
        if (isProvider && metaName in PROVIDER_ENTRY_METHODS) {
            if (pDesc == "Landroid/net/Uri;") {
                val oid = alloc()
                h = h.put(
                    oid,
                    HeapObj(
                        concreteClassId = source.classIdOf("Landroid/net/Uri;"),
                        taint = TaintBits.URI_INPUT or TaintBits.PROVIDER_PARAM,
                        sourceTags = setOf("ContentProvider.$metaName(uri)"),
                        flags = ObjFlags.URI_INCOMING
                    )
                )
                return SymVal.obj(oid, TaintBits.URI_INPUT or TaintBits.PROVIDER_PARAM, "ContentProvider.$metaName(uri)") to h
            }
            if (pDesc == "Ljava/lang/String;" || pDesc == "[Ljava/lang/String;") {
                return SymVal.tainted(TaintBits.PROVIDER_PARAM, "ContentProvider.$metaName(arg$pIdx)") to h
            }
            if (pDesc == "Landroid/content/ContentValues;") {
                val oid = alloc()
                h = h.put(
                    oid,
                    HeapObj(
                        concreteClassId = source.classIdOf("Landroid/content/ContentValues;"),
                        taint = TaintBits.PROVIDER_PARAM,
                        sourceTags = setOf("ContentProvider.$metaName(values)")
                    )
                )
                return SymVal.obj(oid, TaintBits.PROVIDER_PARAM, "ContentProvider.$metaName(values)") to h
            }
            if (pDesc == "Landroid/os/Bundle;") {
                val oid = alloc()
                h = h.put(
                    oid,
                    HeapObj(
                        concreteClassId = source.classIdOf("Landroid/os/Bundle;"),
                        taint = TaintBits.PROVIDER_PARAM,
                        sourceTags = setOf("ContentProvider.$metaName(extras)"),
                        flags = ObjFlags.INTENT_INCOMING
                    )
                )
                return SymVal.obj(oid, TaintBits.PROVIDER_PARAM, "ContentProvider.$metaName(extras)") to h
            }
        }
        if (pDesc == "Landroid/content/Intent;" &&
            (isReceiver || (isService && metaName in SERVICE_IPC_METHODS) || (isActivity && metaName in ACTIVITY_IPC_METHODS))
        ) {
            val oid = alloc()
            h = h.put(
                oid,
                HeapObj(
                    concreteClassId = source.classIdOf("Landroid/content/Intent;"),
                    taint = TaintBits.INTENT_EXTRA,
                    sourceTags = setOf("IncomingIntent.$metaName()"),
                    flags = ObjFlags.INTENT_INCOMING
                )
            )
            return SymVal.obj(oid, TaintBits.INTENT_EXTRA, "IncomingIntent.$metaName()") to h
        }
        if (pDesc == "Landroid/os/Bundle;" && metaName == "onCreate") {
            return SymVal.NULL to h
        }
        if (pDesc == "Landroid/os/Bundle;" && metaName == "onRestoreInstanceState") {
            val oid = alloc()
            h = h.put(
                oid,
                HeapObj(
                    concreteClassId = source.classIdOf("Landroid/os/Bundle;"),
                    flags = ObjFlags.SAVED_STATE_BUNDLE
                )
            )
            return SymVal.obj(oid) to h
        }
        if (pDesc == "Landroid/os/Message;" && isHandler && metaName == "handleMessage") {
            val oid = alloc()
            h = h.put(oid, HeapObj(concreteClassId = source.classIdOf("Landroid/os/Message;")))
            return SymVal.obj(oid) to h
        }
        if (pDesc == "Landroid/location/Location;" && isLocationListener && metaName == "onLocationChanged") {
            val oid = alloc()
            h = h.put(oid, HeapObj(concreteClassId = source.classIdOf("Landroid/location/Location;")))
            return SymVal.obj(oid) to h
        }
        if (pDesc == "Landroid/content/SharedPreferences;" && metaName == "onSharedPreferenceChanged") {
            val oid = alloc()
            h = h.put(
                oid,
                HeapObj(
                    concreteClassId = source.classIdOf("Landroid/content/SharedPreferences;"),
                    stringContent = "*",
                    flags = ObjFlags.SHARED_PREFS
                )
            )
            return SymVal.obj(oid) to h
        }
        if (pDesc == "Landroid/webkit/WebResourceRequest;" || pDesc == "Ljava/lang/String;" && metaName == "shouldOverrideUrlLoading") {
            return SymVal.tainted(TaintBits.URI_INPUT, "WebViewClient.shouldOverrideUrlLoading()") to h
        }
        return SymVal.UNKNOWN to h
    }

    // ==================== Fair-BFS Path Stepping ====================

    private fun visitedKeyOf(path: ExecPath): VisitedStateKey =
        visitedKeyOfRaw(path, path.pc, path.heap, path.regs.fpHi, path.regs.fpLo)

    private fun visitedKeyOfLive(
        path: ExecPath,
        slots: Array<SymVal?>,
        regsDirty: Boolean,
        pc: Int,
        heap: PersistentIntMap<HeapObj>
    ): VisitedStateKey {
        val regHi: Long
        val regLo: Long
        if (!regsDirty) {
            regHi = path.regs.fpHi
            regLo = path.regs.fpLo
        } else {
            var h1 = Hash128.combineHi(Hash128.SEED_HI, slots.size.toLong())
            var h2 = Hash128.combineLo(Hash128.SEED_LO, slots.size.toLong())
            for (i in slots.indices) {
                val v = slots[i] ?: continue
                h1 = Hash128.combineHi(h1, (i.toLong() shl 48) xor v.fpHi)
                h2 = Hash128.combineLo(h2, (i.toLong() * 0x517cc1b727220a95L) xor v.fpLo)
            }
            regHi = h1
            regLo = h2
        }
        return visitedKeyOfRaw(path, pc, heap, regHi, regLo)
    }

    private fun visitedKeyOfRaw(
        path: ExecPath,
        pc: Int,
        heap: PersistentIntMap<HeapObj>,
        regHi: Long,
        regLo: Long
    ): VisitedStateKey {
        val stackHi = path.callerStack?.fpHi ?: 0L
        val stackLo = path.callerStack?.fpLo ?: 0L
        var h1 = Hash128.combineHi(stackHi, regHi)
        h1 = Hash128.combineHi(h1, heap.fpHi)
        h1 = Hash128.combineHi(h1, path.statics.fpHi)
        h1 = Hash128.combineHi(h1, path.cryptoState.fpHi)
        var h2 = Hash128.combineLo(stackLo, regLo)
        h2 = Hash128.combineLo(h2, heap.fpLo)
        h2 = Hash128.combineLo(h2, path.statics.fpLo)
        h2 = Hash128.combineLo(h2, path.cryptoState.fpLo)
        if (path.initClasses.isNotEmpty()) {
            h1 = Hash128.combineHi(h1, path.initClasses.fpHi)
            h2 = Hash128.combineLo(h2, path.initClasses.fpLo)
        }
        if (path.failedInitClasses.isNotEmpty()) {
            h1 = Hash128.combineHi(h1, path.failedInitClasses.fpHi xor -0x517cc1b727220a95L)
            h2 = Hash128.combineLo(h2, path.failedInitClasses.fpLo xor 0x9e3779b97f4a7c15uL.toLong())
        }
        if (path.heldMonitors.isNotEmpty()) {
            var monHi = 0L
            var monLo = 0L
            for ((k, cnt) in path.heldMonitors) {
                val x = (k.toLong() shl 32) xor cnt.toLong()
                monHi = monHi xor (x * -7046029254386353131L)
                monLo = monLo + (x * -4658895280553007687L)
            }
            h1 = Hash128.combineHi(h1, monHi)
            h2 = Hash128.combineLo(h2, monLo)
        }
        return VisitedStateKey(path.methodId, pc, h1, h2)
    }

    private fun stateEntryFpHi(regs: RegFile, heap: PersistentIntMap<HeapObj>, statics: PersistentIntMap<SymVal>): Long =
        Hash128.combineHi(Hash128.combineHi(regs.fpHi, heap.fpHi), statics.fpHi)

    private fun stateEntryFpLo(regs: RegFile, heap: PersistentIntMap<HeapObj>, statics: PersistentIntMap<SymVal>): Long =
        Hash128.combineLo(Hash128.combineLo(regs.fpLo, heap.fpLo), statics.fpLo)

    private fun liveTaintSig(path: ExecPath): Long =
        liveTaintSigRaw(path.regs.slots, path.heap, path.cryptoState)

    private fun liveTaintSigRaw(slots: Array<SymVal?>, heap: PersistentIntMap<HeapObj>, cs: PathCryptoState): Long {
        var mask = 0L
        for (i in slots.indices) {
            val v = slots[i] ?: continue
            mask = mask or v.taint
            if (v.objId >= 0) {
                heap[v.objId]?.let { obj -> mask = mask or obj.taint }
            }
        }
        if (cs.ciphers.isNotEmpty()) mask = mask or (1L shl 60)
        if (cs.ivs.isNotEmpty()) mask = mask or (1L shl 61)
        if (cs.digests.isNotEmpty()) mask = mask or (1L shl 62)
        return mask
    }

    private fun coverageKeyOf(path: ExecPath): CoverageKey =
        CoverageKey(
            callSiteStackHash = path.callerStack?.callSiteStackHash ?: 0L,
            methodId = path.methodId,
            pc = path.pc,
            taintSig = liveTaintSig(path)
        )

    private fun coverageKeyOfLive(
        path: ExecPath,
        slots: Array<SymVal?>,
        pc: Int,
        heap: PersistentIntMap<HeapObj>
    ): CoverageKey =
        CoverageKey(
            callSiteStackHash = path.callerStack?.callSiteStackHash ?: 0L,
            methodId = path.methodId,
            pc = pc,
            taintSig = liveTaintSigRaw(slots, heap, path.cryptoState)
        )

    private fun enqueuePath(
        ep: EntrypointQueue,
        path: ExecPath,
        checkCoverage: Boolean = false,
        skipCoverage: Boolean = false,
        isBackEdge: Boolean = false
    ): Boolean {
        val cfg = path.ir.cfg
        if (path.pc !in 0 until cfg.size) return false
        val visited = ep.ensureVisitedStates()
        if (!visited.add(visitedKeyOf(path))) return false
        val toEnqueue = if (!skipCoverage && (checkCoverage || cfg.isBlockLeader[path.pc])) {
            val prevHits = ep.recordCoverageHit(coverageKeyOf(path))
            val nextRevisit = when {
                prevHits == 0 || isCurrentlyUncachedClinit(path) -> 0
                isBackEdge -> path.revisitCount + 1
                else -> maxOf(path.revisitCount, 1)
            }
            if (path.revisitCount != nextRevisit) path.copy(revisitCount = nextRevisit) else path
        } else {
            path
        }
        ep.ensurePaths().add(toEnqueue)
        var sf = toEnqueue.callerStack
        while (sf != null) {
            sf.summaryEntry?.forkedOrPending = true
            sf = sf.parent
        }
        ep.emittedAllDone = false
        return true
    }

    /**
     * Advances [startPath] for up to [QUANTUM_STEPS] straight-line instructions, returning the
     * exact number of instructions executed. Preempts immediately on band escalation (e.g. a
     * novel path hitting an already-covered loop header while uncovered paths wait in `ep.paths`).
     */
    private fun stepExecPath(ep: EntrypointQueue, startPath: ExecPath): Int {
        val startBand = startPath.band
        var maxChurn = churnMultiplierOf(startPath)
        val q = qCursor
        q.init(startPath)
        var stepsInQuantum = 0

        try {
            while (stepsInQuantum < QUANTUM_STEPS) {
                val ir = q.cur.ir
                val pc = q.pc
                if (pc !in ir.instructions.indices) {
                    val flushed = q.flush()
                    val retRes = finishFrameReturn(ep, flushed, SymVal.UNKNOWN, isNormalReturn = true, returnPc = pc)
                    if (retRes is StepResult.Continue) {
                        enqueuePath(ep, retRes.nextPath, checkCoverage = retRes.checkCoverage, skipCoverage = retRes.skipCoverage)
                    }
                    lastQuantumChurnMult = maxChurn
                    return stepsInQuantum
                }
                val ins = ir.instructions[pc]
                val prevMid = q.cur.methodId
                stepsInQuantum++
                q.steps++

                var fastHandled = false
                var forceCheckCov = false
                var forceSkipCov = false
                val slots = q.slots

                when (ins.op) {
                    IrOp.NOP, IrOp.OTHER_NOOP -> {
                        q.lastCmp = null
                        q.pc = pc + 1
                        q.dirty = true
                        fastHandled = true
                    }
                    IrOp.MOVE -> {
                        val prevPred = q.lastCharPred
                        q.lastCharPred = when {
                            prevPred == null -> null
                            ins.regB == prevPred.destReg -> prevPred.copy(destReg = ins.regA)
                            ins.regA == prevPred.destReg || ins.regA == prevPred.charReg -> null
                            else -> prevPred
                        }
                        val v = if (ins.regB in slots.indices) (slots[ins.regB] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        if (ins.regA in slots.indices) {
                            slots[ins.regA] = v
                            q.regsDirty = true
                        }
                        q.lastCmp = null
                        q.pendingCharSafeReg = -1
                        q.pc = pc + 1
                        q.dirty = true
                        fastHandled = true
                    }
                    IrOp.MOVE_RESULT -> {
                        q.lastCharPred = if (q.pendingCharSafeReg >= 0) {
                            CharPredOrigin(destReg = ins.regA, charReg = q.pendingCharSafeReg)
                        } else null
                        val v = slots[slots.size - 2] ?: SymVal.UNKNOWN
                        if (ins.regA in slots.indices) {
                            slots[ins.regA] = v
                            q.regsDirty = true
                        }
                        q.lastCmp = null
                        q.pendingCharSafeReg = -1
                        q.pc = pc + 1
                        q.dirty = true
                        fastHandled = true
                    }
                    IrOp.CONST_INT -> {
                        val v = if (ins.longLit == 0L) SymVal.INT_CONST_ZERO_NULL else SymVal.intConst(ins.longLit)
                        if (ins.regA in slots.indices) {
                            slots[ins.regA] = v
                            q.regsDirty = true
                        }
                        q.clearBranchMeta(pc + 1)
                        fastHandled = true
                    }
                    IrOp.CONST_STRING -> {
                        val v = SymVal.strConst(source.stringValue(ins.refId))
                        if (ins.regA in slots.indices) {
                            slots[ins.regA] = v
                            q.regsDirty = true
                        }
                        q.clearBranchMeta(pc + 1)
                        fastHandled = true
                    }
                    IrOp.UNARY_OP -> {
                        val src = if (ins.regB in slots.indices) (slots[ins.regB] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        val v = DomainOps.evalUnary(ins.arithOp ?: ArithOp.OTHER, src)
                        if (ins.regA in slots.indices) {
                            slots[ins.regA] = v
                            q.regsDirty = true
                        }
                        q.clearBranchMeta(pc + 1)
                        fastHandled = true
                    }
                    IrOp.BINARY_OP -> {
                        val op = ins.arithOp ?: ArithOp.OTHER
                        val rhs = if (ins.regC in slots.indices) (slots[ins.regC] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        val isIntDiv = op == ArithOp.DIV_INT || op == ArithOp.REM_INT
                        val isLongDiv = op == ArithOp.DIV_LONG || op == ArithOp.REM_LONG
                        val divSafe = (!isIntDiv && !isLongDiv) ||
                            (isIntDiv && rhs.intVal != null && rhs.intVal.toInt() != 0) ||
                            (isLongDiv && rhs.intVal != null && rhs.intVal != 0L)
                        if (divSafe) {
                            val lhs = if (ins.regB in slots.indices) (slots[ins.regB] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                            val v = DomainOps.evalBinary(op, lhs, rhs)
                            if (ins.regA in slots.indices) {
                                slots[ins.regA] = v
                                q.regsDirty = true
                            }
                            q.clearBranchMeta(pc + 1)
                            fastHandled = true
                        }
                    }
                    IrOp.BINARY_LIT -> {
                        val op = ins.arithOp ?: ArithOp.OTHER
                        val isIntDiv = op == ArithOp.DIV_INT || op == ArithOp.REM_INT
                        if (!isIntDiv || ins.longLit.toInt() != 0) {
                            val lhs = if (ins.regB in slots.indices) (slots[ins.regB] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                            val v = DomainOps.evalBinary(op, lhs, SymVal.intConst(ins.longLit))
                            if (ins.regA in slots.indices) {
                                slots[ins.regA] = v
                                q.regsDirty = true
                            }
                            q.clearBranchMeta(pc + 1)
                            fastHandled = true
                        }
                    }
                    IrOp.CMP -> {
                        val op = ins.arithOp ?: ArithOp.CMP_LONG
                        val lhs = if (ins.regB in slots.indices) (slots[ins.regB] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        val rhs = if (ins.regC in slots.indices) (slots[ins.regC] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        val v = DomainOps.evalBinary(op, lhs, rhs)
                        if (ins.regA in slots.indices) {
                            slots[ins.regA] = v
                            q.regsDirty = true
                        }
                        q.lastCmp = CmpOrigin(ins.regA, op, ins.regB, ins.regC)
                        q.lastCharPred = null
                        q.pendingCharSafeReg = -1
                        q.pc = pc + 1
                        q.dirty = true
                        fastHandled = true
                    }
                    IrOp.GOTO -> {
                        val gcNeeded = ins.targetIdx <= pc && q.heap.size >= maxOf(16, q.cur.lastGcHeapSize * 2)
                        if (!gcNeeded) {
                            q.clearBranchMeta(ins.targetIdx)
                            fastHandled = true
                        }
                    }
                    IrOp.IF_ZERO -> {
                        val v = if (ins.regA in slots.indices) (slots[ins.regA] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        if (v.extraKeyTag == null) {
                            val dec = DomainOps.evalIfZero(ins.cond!!, v)
                            if (dec != null) {
                                val nextTarget = if (dec) ins.targetIdx else pc + 1
                                val gcNeeded = dec && ins.targetIdx <= pc && q.heap.size >= maxOf(16, q.cur.lastGcHeapSize * 2)
                                if (!gcNeeded) {
                                    q.clearBranchMeta(nextTarget)
                                    fastHandled = true
                                }
                            }
                        }
                    }
                    IrOp.IF_CMP -> {
                        val lhs = if (ins.regA in slots.indices) (slots[ins.regA] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        val rhs = if (ins.regB in slots.indices) (slots[ins.regB] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        if (lhs.extraKeyTag == null && rhs.extraKeyTag == null) {
                            val dec = DomainOps.evalIfCmp(ins.cond!!, ins.regA, ins.regB, lhs, rhs)
                            if (dec != null) {
                                val nextTarget = if (dec) ins.targetIdx else pc + 1
                                val gcNeeded = dec && ins.targetIdx <= pc && q.heap.size >= maxOf(16, q.cur.lastGcHeapSize * 2)
                                if (!gcNeeded) {
                                    q.clearBranchMeta(nextTarget)
                                    fastHandled = true
                                }
                            }
                        }
                    }
                    IrOp.ARRAY_LENGTH -> {
                        val arrVal = if (ins.regB in slots.indices) (slots[ins.regB] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        if (arrVal.isDefNonNull && arrVal.objId >= 0) {
                            val len = q.heap[arrVal.objId]?.arrayLength
                            if (len != null) {
                                if (ins.regA in slots.indices) {
                                    slots[ins.regA] = SymVal.intConst(len.toLong())
                                    q.regsDirty = true
                                }
                                q.clearBranchMeta(pc + 1)
                                fastHandled = true
                            }
                        }
                    }
                    IrOp.AGET -> {
                        val arrVal = if (ins.regB in slots.indices) (slots[ins.regB] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        val idxVal = if (ins.regC in slots.indices) (slots[ins.regC] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        val exactIdx = idxVal.intVal?.toInt()
                        if (arrVal.isDefNonNull && arrVal.objId >= 0 && exactIdx != null &&
                            arrVal.taint == 0L && arrVal.sourceTags.isEmpty() && arrVal.extraKeyTag == null
                        ) {
                            val obj = q.heap[arrVal.objId]
                            if (obj != null && obj.arrayLength != null && exactIdx in 0 until obj.arrayLength &&
                                obj.taint == 0L && obj.sourceTags.isEmpty()
                            ) {
                                val elem = obj.arrayElems[exactIdx] ?: obj.arrayUnknown ?: if (ins.isObject) SymVal.NULL else SymVal.intConst(0L)
                                if (ins.regA in slots.indices) {
                                    slots[ins.regA] = elem
                                    q.regsDirty = true
                                }
                                q.clearBranchMeta(pc + 1)
                                fastHandled = true
                            }
                        }
                    }
                    IrOp.SWITCH -> {
                        val keyVal = if (ins.regA in slots.indices) (slots[ins.regA] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        val exact = keyVal.intVal?.toInt()
                        val tbl = ir.switchTables.getOrNull(ins.targetIdx)
                        if (exact != null && tbl != null && keyVal.extraKeyTag == null && keyVal.sourceTags.isEmpty()) {
                            var matchedTarget = pc + 1
                            for (k in tbl.keys.indices) {
                                if (tbl.keys[k] == exact) {
                                    matchedTarget = tbl.targets[k]
                                    break
                                }
                            }
                            val gcNeeded = matchedTarget <= pc && q.heap.size >= maxOf(16, q.cur.lastGcHeapSize * 2)
                            if (!gcNeeded) {
                                q.clearBranchMeta(matchedTarget)
                                fastHandled = true
                            }
                        }
                    }
                    IrOp.NEW_INSTANCE -> fastHandled = tryFastNewInstance(q, pc, ins)
                    IrOp.APUT -> fastHandled = tryFastAput(q, pc, ins)
                    IrOp.SGET -> fastHandled = tryFastSget(q, pc, ins)
                    IrOp.IGET -> fastHandled = tryFastIget(ep, q, pc, ins)
                    IrOp.INVOKE -> fastHandled = tryFastDexInvoke(q, pc, ins) || tryFastBootInvoke(q, pc, ins)
                    IrOp.RETURN, IrOp.RETURN_VOID -> fastHandled = tryFastReturn(q, ins)
                    else -> Unit
                }

                if (!fastHandled) {
                    val flushed = q.flush()
                    when (val res = executeInstruction(ep, flushed, pc, ins)) {
                        is StepResult.Continue -> {
                            q.load(res.nextPath)
                            forceCheckCov = res.checkCoverage
                            forceSkipCov = res.skipCoverage
                        }
                        StepResult.YieldedOrTerminated -> {
                            lastQuantumChurnMult = maxChurn
                            return stepsInQuantum
                        }
                    }
                }

                val isBackEdge = q.cur.methodId == prevMid && q.pc <= pc
                val mergeMarks = q.cur.ir.cfg.isMergeOrLoopHeader
                val isMergeOrLoop = q.pc in mergeMarks.indices && mergeMarks[q.pc]
                if (isBackEdge || isMergeOrLoop || forceCheckCov) {
                    if (!ep.ensureVisitedStates().add(visitedKeyOfLive(q.cur, q.slots, q.regsDirty, q.pc, q.heap))) {
                        lastQuantumChurnMult = maxChurn
                        return stepsInQuantum
                    }
                    if (!forceSkipCov) {
                        val prevHits = ep.recordCoverageHit(coverageKeyOfLive(q.cur, q.slots, q.pc, q.heap))
                        val nextRevisit = when {
                            prevHits == 0 || isCurrentlyUncachedClinit(q.cur) -> 0
                            isBackEdge -> q.revisitCount + 1
                            else -> maxOf(q.revisitCount, 1)
                        }
                        if (q.revisitCount != nextRevisit) {
                            q.revisitCount = nextRevisit
                            q.dirty = true
                        }
                        val churn = when {
                            q.cur.isSecondary -> 16L
                            q.revisitCount > PRIMARY_LOOP_BAND_THRESHOLD -> 4L
                            q.revisitCount > 0 -> 2L
                            else -> 1L
                        }
                        if (churn > maxChurn) maxChurn = churn
                        val curBand = bandOf(q.cur.isSecondary, q.revisitCount)
                        if (curBand >= BAND_EXPLORED && curBand > startBand) {
                            val top = ep.paths?.peek()
                            if (top != null && top.band < curBand) {
                                ep.ensurePaths().add(q.flush())
                                lastQuantumChurnMult = maxChurn
                                return stepsInQuantum
                            }
                        }
                    }
                }
            }

            val finalCur = q.flush()
            if (finalCur.pc in 0 until finalCur.ir.cfg.size) {
                ep.ensurePaths().add(finalCur)
            }
            lastQuantumChurnMult = maxChurn
            return stepsInQuantum
        } finally {
            q.release()
        }
    }

    private fun tryFastAput(q: QuantumCursor, pc: Int, ins: IrInstr): Boolean {
        if (ins.isObject || hasActiveCacheableSummary(q.cur)) return false
        val slots = q.slots
        val arrVal = if (ins.regB in slots.indices) (slots[ins.regB] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
        val idxVal = if (ins.regC in slots.indices) (slots[ins.regC] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
        val exactIdx = idxVal.intVal?.toInt() ?: return false
        if (!arrVal.isDefNonNull || arrVal.objId < 0) return false
        val obj = q.heap[arrVal.objId] ?: return false
        if (obj.arrayLength == null || exactIdx !in 0 until obj.arrayLength) return false
        val arrDesc = if (obj.concreteClassId >= 0) source.classDescriptor(obj.concreteClassId) else ""
        if (arrDesc == "[B" && (obj.taint and TaintBits.BYTE_ZERO_INIT) != 0L) return false
        val rawElemVal = if (ins.regA in slots.indices) (slots[ins.regA] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
        val elemVal = if (rawElemVal.intVal != null) {
            val masked = when (arrDesc) {
                "[Z" -> rawElemVal.intVal and 1L
                "[B" -> rawElemVal.intVal.toInt().toByte().toLong()
                "[C" -> rawElemVal.intVal and 0xFFFFL
                "[S" -> rawElemVal.intVal.toInt().toShort().toLong()
                else -> rawElemVal.intVal
            }
            if (masked == rawElemVal.intVal) rawElemVal else SymVal.intConst(masked, rawElemVal.taint, rawElemVal.sourceTags)
        } else rawElemVal
        val prevElem = obj.arrayElems[exactIdx]
        val isSameVal = if (prevElem != null) {
            prevElem == elemVal
        } else {
            obj.arrayUnknown == null && elemVal.intVal == 0L && elemVal.taint == 0L && elemVal.sourceTags.isEmpty()
        }
        val taintUnchanged = (elemVal.taint and obj.taint.inv()) == 0L
        val tagsUnchanged = elemVal.sourceTags.isEmpty() || obj.sourceTags.containsAll(elemVal.sourceTags)
        if (!isSameVal || !taintUnchanged || !tagsUnchanged) {
            q.heap = q.heap.put(
                arrVal.objId,
                obj.copy(
                    arrayElems = if (isSameVal) obj.arrayElems else obj.arrayElems.put(exactIdx, elemVal),
                    taint = obj.taint or elemVal.taint,
                    sourceTags = if (tagsUnchanged) obj.sourceTags else obj.sourceTags + elemVal.sourceTags
                )
            )
        }
        q.clearBranchMeta(pc + 1)
        return true
    }

    private fun tryFastNewInstance(q: QuantumCursor, pc: Int, ins: IrInstr): Boolean {
        val cid = ins.refId
        val cur = q.cur
        if (cur.failedInitClasses.isNotEmpty() && cid in cur.failedInitClasses) return false
        val isDex = source.isDefinedInDex(cid)
        if (isDex) {
            if ((source.classMeta(cid).accessFlags and 0x0600) != 0) return false
            if (!isClassAccessibleFrom(cid, source.methodMeta(cur.methodId).definingClassId)) return false
            val clinitReady = cid in cur.initClasses ||
                source.getClinitMethodId(cid) < 0 ||
                (source.methodMeta(cur.methodId).isClinit && source.methodMeta(cur.methodId).definingClassId == cid)
            if (!clinitReady) return false
            if (!isSingleExplicitEp) promoteClassScan(cid)
            channels.recordInstantiated(cid)
        } else {
            if (!isKnownAvailableClass(cid)) return false
            if (!isSingleExplicitEp) channels.recordInstantiated(cid)
        }
        val oid = q.nextAllocId++
        q.heap = q.heap.put(oid, HeapObj(concreteClassId = cid, flags = ObjFlags.FRESH_LOCAL_NEW))
        val slots = q.slots
        if (ins.regA in slots.indices) {
            slots[ins.regA] = SymVal.obj(oid)
            q.regsDirty = true
        }
        q.clearBranchMeta(pc + 1)
        return true
    }

    private fun tryFastSget(q: QuantumCursor, pc: Int, ins: IrInstr): Boolean {
        val fid = source.resolveField(ins.refId)
        val fMeta = source.fieldMeta(fid)
        if (fMeta.isDeclared && !fMeta.isStatic) return false
        val defCid = fMeta.definingClassId
        val cur = q.cur
        if (!fMeta.isFinal && source.isDefinedInDex(defCid) && hasActiveCacheableSummary(cur)) return false
        val callerCid = source.methodMeta(cur.methodId).definingClassId
        if (!isClassAccessibleFrom(source.fieldMeta(ins.refId).definingClassId, callerCid) ||
            (fMeta.isDeclared && !isMemberAccessibleFrom(defCid, fMeta.accessFlags, callerCid))
        ) return false
        if (cur.failedInitClasses.isNotEmpty() && defCid in cur.failedInitClasses) return false
        val clinitReady = defCid in cur.initClasses ||
            !source.isDefinedInDex(defCid) ||
            source.getClinitMethodId(defCid) < 0 ||
            (source.methodMeta(cur.methodId).isClinit && callerCid == defCid)
        if (!clinitReady) return false
        var baseOut = cur.statics[fid]
        if (baseOut == null && source.isDefinedInDex(defCid)) {
            val enc = source.classMeta(defCid).staticInitialValues[fid]
            baseOut = if (enc != null) encodedToSymVal(enc) else defaultFieldValue(fMeta.typeDescriptor)
        }
        if (baseOut == null) return false
        val skipChannel = isSingleExplicitEp ||
            fid in cur.localWrittenStatics ||
            !source.isDefinedInDex(defCid) ||
            fMeta.isFinal
        if (!skipChannel) return false
        if (!isSingleExplicitEp) promoteClassScan(defCid)
        val slots = q.slots
        if (ins.regA in slots.indices) {
            slots[ins.regA] = baseOut
            q.regsDirty = true
        }
        q.clearBranchMeta(pc + 1)
        return true
    }

    private fun tryFastIget(ep: EntrypointQueue, q: QuantumCursor, pc: Int, ins: IrInstr): Boolean {
        val slots = q.slots
        val objVal = if (ins.regB in slots.indices) (slots[ins.regB] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
        if (!objVal.isDefNonNull || objVal.objId < 0) return false
        val fid = source.resolveField(ins.refId)
        val fMeta = source.fieldMeta(fid)
        if (fMeta.isDeclared && fMeta.isStatic) return false
        val cur = q.cur
        if (!fMeta.isFinal && cur.callerStack != null) {
            var sf = cur.callerStack
            while (sf != null) {
                val e = sf.summaryEntry
                if (e != null && !e.uncacheable && e.thisObjId < 0 && objVal.objId < e.entryNextAllocId) return false
                sf = sf.parent
            }
        }
        val callerCid = source.methodMeta(cur.methodId).definingClassId
        if (!isClassAccessibleFrom(source.fieldMeta(ins.refId).definingClassId, callerCid) ||
            (fMeta.isDeclared && !isMemberAccessibleFrom(fMeta.definingClassId, fMeta.accessFlags, callerCid))
        ) return false
        val obj = q.heap[objVal.objId] ?: return false
        val localVal = obj.fields[fMeta.name]
        val isFreshLocal = (obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 ||
            (objVal.objId == cur.entryThisObjId &&
                (isCurrentlyPreInit(cur) || (ep.isFreshComponentOnCreate && ep.preInitRan)))
        val isFinalInitField = fMeta.isFinal && localVal != null &&
            (localVal.objId >= 0 || localVal.strVal != null || localVal.intVal != null ||
                localVal.classId >= 0 || localVal.isDefNull)
        val isSymbolicLocalVal = localVal != null &&
            localVal.objId < 0 &&
            localVal.strVal == null &&
            localVal.intVal == null &&
            localVal.classId < 0 &&
            !localVal.isDefNull &&
            localVal.taint == 0L
        val noChannelNeeded = isFreshLocal || isFinalInitField ||
            (localVal != null && !isSymbolicLocalVal && (objVal.objId != cur.entryThisObjId || fid in cur.localWrittenThisFields))
        if (!noChannelNeeded) return false
        if (!isSingleExplicitEp) {
            promoteClassScan(fMeta.definingClassId)
            promoteClassScan(obj.concreteClassId)
        }
        val out = localVal ?: if (source.isDefinedInDex(fMeta.definingClassId)) {
            defaultFieldValue(fMeta.typeDescriptor)
        } else {
            SymVal.UNKNOWN
        }
        if (ins.regA in slots.indices) {
            slots[ins.regA] = out
            q.regsDirty = true
        }
        q.clearBranchMeta(pc + 1)
        return true
    }

    private fun isIntBoxedClassId(cid: Int): Boolean =
        cid == booleanBoxClassId || cid == byteBoxClassId || cid == charBoxClassId ||
            cid == shortBoxClassId || cid == intBoxClassId || cid == longBoxClassId

    private fun isBoxedClassId(cid: Int): Boolean =
        isIntBoxedClassId(cid) || cid == floatBoxClassId || cid == doubleBoxClassId

    private fun tryFastDexInvoke(q: QuantumCursor, pc: Int, ins: IrInstr): Boolean {
        val kind = ins.invokeKind!!
        if ((kind != InvokeKind.STATIC && kind != InvokeKind.DIRECT) ||
            hasInternalDexInvokeObserver ||
            hasActiveCacheableSummary(q.cur)
        ) return false
        val targetMid = ins.refId
        val mMeta = source.methodMeta(targetMid)
        val isStatic = kind == InvokeKind.STATIC
        val defCid = mMeta.definingClassId
        if (!mMeta.isDeclared || !mMeta.hasImplementation || mMeta.isStatic != isStatic ||
            mMeta.isSynchronized ||
            !source.isDefinedInDex(defCid) ||
            runtimeModels.isBootClassLoaderClass(defCid)
        ) return false
        val cur = q.cur
        val callerCid = source.methodMeta(cur.methodId).definingClassId
        if (!isClassAccessibleFrom(defCid, callerCid) ||
            !isMemberAccessibleFrom(defCid, mMeta.accessFlags, callerCid)
        ) return false
        if (cur.callDepth >= JVM_STACK_FRAME_LIMIT) return false
        if (isStatic && cur.failedInitClasses.isNotEmpty() && defCid in cur.failedInitClasses) return false
        val clinitReady = !isStatic ||
            defCid in cur.initClasses ||
            source.getClinitMethodId(defCid) < 0 ||
            (source.methodMeta(cur.methodId).isClinit && source.methodMeta(cur.methodId).definingClassId == defCid)
        if (!clinitReady) return false
        val slots = q.slots
        val argRegs = ins.args ?: EMPTY_INTS

        // Zero-allocation in-quantum lookup for completed pure single-return static DEX summaries.
        if (isStatic && targetMid in pureSingleSummaryMethods) {
            var aHi = Hash128.SEED_HI
            var aLo = Hash128.SEED_LO
            var scalarOk = true
            var aWord = 0
            for (pDesc in mMeta.paramDescriptors) {
                val aVal = if (aWord < argRegs.size) {
                    val r = argRegs[aWord]
                    if (r in slots.indices) (slots[r] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                } else SymVal.UNKNOWN
                if (aVal.objId >= 0 || (aVal.taint and SummaryMemoizer.FORBIDDEN_SUMMARY_TAINT) != 0L) {
                    scalarOk = false
                    break
                }
                aHi = Hash128.combineHi(aHi, aVal.fpHi)
                aLo = Hash128.combineLo(aLo, aVal.fpLo)
                aWord += if (pDesc == "J" || pDesc == "D") 2 else 1
            }
            if (scalarOk) {
                val entry = methodSummaries[SummaryMemoizer.SummaryKey(targetMid, aHi, aLo, 0L, 0L)]
                    ?: return false
                if (entry.isCompleteSinglePure && !entry.uncacheable && entry.returns.size == 1) {
                    val retSum = entry.returns[0]
                    var initsOk = true
                    for (ic in retSum.initClasses) {
                        if (ic !in cur.initClasses) {
                            initsOk = false
                            break
                        }
                    }
                    if (initsOk) {
                        slots[slots.size - 2] = if (mMeta.returnDescriptor == "V") {
                            null
                        } else {
                            clampReturnRange(retSum.returnVal, mMeta.returnDescriptor)
                        }
                        q.regsDirty = true
                        q.clearBranchMeta(pc + 1)
                        return true
                    }
                }
            }
        }

        val recvVal = if (!isStatic) {
            val r0 = argRegs.firstOrNull() ?: -1
            if (r0 in slots.indices) slots[r0] else null
        } else null
        val recvOk = isStatic || (
            recvVal != null && recvVal.isDefNonNull &&
                (mMeta.isConstructor || recvVal.objId < 0 ||
                    q.heap[recvVal.objId]?.let { (it.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 || it.concreteClassId == defCid } == true)
            )
        if (!recvOk) return false
        val calleeIr = source.decodeMethod(targetMid) ?: return false
        if (isStatic && !mMeta.isConstructor && calleeIr.instructions.size >= 4) {
            val prevCalls = methodCallCounts[targetMid] ?: 0
            if (prevCalls < 3) {
                methodCallCounts[targetMid] = prevCalls + 1
            }
            if (prevCalls == 1) return false
        }
        if (calleeIr.instructions.size > 8) return false
        if (cur.methodId == targetMid) return false
        var sf = cur.callerStack
        while (sf != null) {
            if (sf.callerMethodId == targetMid) return false
            sf = sf.parent
        }
        if (!isSingleExplicitEp) {
            promoteClassScan(defCid)
            executedAsCallee.add(targetMid)
        }
        val callerRegs = if (q.regsDirty) RegFile(slots) else cur.regs
        val calleeSlots = arrayOfNulls<SymVal?>(calleeIr.registerCount + 2)
        var aWord = 0
        var pWord = 0
        if (!isStatic && aWord < argRegs.size && pWord < calleeIr.paramRegs.size) {
            val pReg = calleeIr.paramRegs[pWord]
            if (pReg in 0 until calleeIr.registerCount) calleeSlots[pReg] = recvVal
            aWord++
            pWord++
        }
        for (pDesc in mMeta.paramDescriptors) {
            if (aWord >= argRegs.size || pWord >= calleeIr.paramRegs.size) break
            val aReg = argRegs[aWord]
            val pReg = calleeIr.paramRegs[pWord]
            if (pReg in 0 until calleeIr.registerCount) {
                calleeSlots[pReg] = if (aReg in callerRegs.slots.indices) {
                    callerRegs.slots[aReg] ?: SymVal.UNKNOWN
                } else SymVal.UNKNOWN
            }
            val step = if (pDesc == "J" || pDesc == "D") 2 else 1
            aWord += step
            pWord += step
        }
        val saved = SavedFrame(
            callerMethodId = cur.methodId,
            callerIr = cur.ir,
            returnPc = pc + 1,
            callPc = pc,
            regs = callerRegs,
            emitSinks = cur.emitSinks,
            isVoidReturn = mMeta.returnDescriptor == "V",
            overrideReturnVal = null,
            isPreInit = false,
            isClinit = false,
            clinitClassId = -1,
            localWrittenThisFields = cur.localWrittenThisFields,
            localWrittenStatics = cur.localWrittenStatics,
            callerEntryFpHi = cur.entryFpHi,
            callerEntryFpLo = cur.entryFpLo,
            parent = cur.callerStack,
            callerSyncLockOid = cur.syncLockOid
        )
        val calleeFpHi: Long
        val calleeFpLo: Long
        if (calleeIr.isLeafMethod) {
            calleeFpHi = 0L
            calleeFpLo = 0L
        } else {
            var rh1 = Hash128.combineHi(Hash128.SEED_HI, calleeSlots.size.toLong())
            var rh2 = Hash128.combineLo(Hash128.SEED_LO, calleeSlots.size.toLong())
            for (si in calleeSlots.indices) {
                val sv = calleeSlots[si] ?: continue
                rh1 = Hash128.combineHi(rh1, (si.toLong() shl 48) xor sv.fpHi)
                rh2 = Hash128.combineLo(rh2, (si.toLong() * 0x517cc1b727220a95L) xor sv.fpLo)
            }
            calleeFpHi = Hash128.combineHi(Hash128.combineHi(rh1, q.heap.fpHi), cur.statics.fpHi)
            calleeFpLo = Hash128.combineLo(Hash128.combineLo(rh2, q.heap.fpLo), cur.statics.fpLo)
        }
        q.slots = calleeSlots
        q.cur = cur.copy(
            id = nextPathId++,
            methodId = targetMid,
            ir = calleeIr,
            pc = 0,
            regs = callerRegs,
            heap = q.heap,
            nextAllocId = q.nextAllocId,
            steps = q.steps,
            revisitCount = q.revisitCount,
            syncLockOid = Int.MIN_VALUE,
            callerStack = saved,
            callDepth = cur.callDepth + 1,
            entryFpHi = calleeFpHi,
            entryFpLo = calleeFpLo,
            lazyNext = null,
            lastCmp = null,
            lastCharPred = null,
            pendingCharSafeReg = -1
        )
        q.regsDirty = true
        q.clearBranchMeta(0)
        return true
    }

    private fun tryFastStringBuilderInvoke(
        q: QuantumCursor,
        pc: Int,
        mn: String,
        params: Array<String>,
        argRegs: IntArray,
        a0: SymVal
    ): Boolean {
        if (a0.objId < 0) return false
        val o0 = q.heap[a0.objId] ?: return false
        if (o0.taint != 0L || o0.sourceTags.isNotEmpty() || "\$template" in o0.fields) return false
        val slots = q.slots
        when (mn) {
            "<init>" -> {
                val initStr: String? = when {
                    params.isEmpty() -> ""
                    params.size == 1 && params[0] == "I" -> {
                        val r1 = if (argRegs.size >= 2) argRegs[1] else -1
                        val a1 = if (r1 in slots.indices) (slots[r1] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        if (a1.intVal != null && a1.intVal >= 0L && a1.taint == 0L && a1.sourceTags.isEmpty()) "" else null
                    }
                    params.size == 1 && params[0] == "Ljava/lang/String;" && argRegs.size >= 2 -> {
                        val r1 = argRegs[1]
                        val a1 = if (r1 in slots.indices) (slots[r1] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        if (a1.isDefNonNull && a1.taint == 0L && a1.sourceTags.isEmpty() && a1.extraKeyTag == null) {
                            val s1 = DomainOps.exactStringOf(a1, q.heap)
                            if (s1 != null && (s1.isEmpty() || s1[0] != '/')) s1 else null
                        } else null
                    }
                    else -> null
                }
                if (initStr != null) {
                    q.heap = q.heap.put(a0.objId, o0.copy(stringContent = initStr))
                    slots[slots.size - 2] = null
                    q.regsDirty = true
                    q.clearBranchMeta(pc + 1)
                    return true
                }
                return false
            }
            "append" -> {
                val base = o0.stringContent ?: return false
                if (base.isNotEmpty() && base[0] == '/') return false
                if (params.size != 1 || argRegs.size < 2) return false
                val r1 = argRegs[1]
                val a1 = if (r1 in slots.indices) (slots[r1] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                if (a1.taint != 0L || a1.sourceTags.isNotEmpty() || a1.extraKeyTag != null) return false
                val app: String = when (params[0]) {
                    "Ljava/lang/String;" -> {
                        if (a1.isDefNull) "null"
                        else {
                            if (a1.objId >= 0) {
                                val o1 = q.heap[a1.objId]
                                if (o1 != null && (o1.taint != 0L || o1.sourceTags.isNotEmpty())) return false
                            }
                            DomainOps.exactStringOf(a1, q.heap) ?: return false
                        }
                    }
                    "I", "B", "S" -> (a1.intVal ?: return false).toInt().toString()
                    "J" -> (a1.intVal ?: return false).toString()
                    "C" -> (a1.intVal ?: return false).toInt().toChar().toString()
                    "Z" -> if ((a1.intVal ?: return false) != 0L) "true" else "false"
                    else -> return false
                }
                val nextStr = base + app
                if (nextStr.isNotEmpty() && nextStr[0] == '/') return false
                q.heap = q.heap.put(a0.objId, o0.copy(stringContent = nextStr))
                slots[slots.size - 2] = a0
                q.regsDirty = true
                q.clearBranchMeta(pc + 1)
                return true
            }
            "toString" -> {
                if (params.isNotEmpty()) return false
                val s = o0.stringContent ?: return false
                slots[slots.size - 2] = SymVal.strConst(s)
                q.regsDirty = true
                q.clearBranchMeta(pc + 1)
                return true
            }
            "length" -> {
                if (params.isNotEmpty()) return false
                val s = o0.stringContent ?: return false
                slots[slots.size - 2] = SymVal.intConst(s.length.toLong())
                q.regsDirty = true
                q.clearBranchMeta(pc + 1)
                return true
            }
            else -> return false
        }
    }

    private fun tryFastBootInvoke(q: QuantumCursor, pc: Int, ins: IrInstr): Boolean {
        val kind = ins.invokeKind!!
        if (kind == InvokeKind.POLYMORPHIC || hasInternalDexInvokeObserver || hasActiveCacheableSummary(q.cur)) {
            return false
        }
        val mMeta = source.methodMeta(ins.refId)
        val defCid = mMeta.definingClassId
        if (defCid != objectClassId && defCid != stringClassId &&
            defCid != stringBuilderClassId && defCid != stringBufferClassId &&
            !isBoxedClassId(defCid)
        ) {
            return false
        }
        val mn = mMeta.name
        val slots = q.slots
        val argRegs = ins.args ?: EMPTY_INTS
        val isStatic = kind == InvokeKind.STATIC
        if (!isStatic) {
            if (argRegs.isEmpty()) return false
            val r0 = argRegs[0]
            val a0 = if (r0 in slots.indices) (slots[r0] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
            if (!a0.isDefNonNull || a0.taint != 0L || a0.sourceTags.isNotEmpty() || a0.extraKeyTag != null) {
                return false
            }
            if (defCid == stringBuilderClassId || defCid == stringBufferClassId) {
                return tryFastStringBuilderInvoke(q, pc, mn, mMeta.paramDescriptors, argRegs, a0)
            }
            if (defCid == objectClassId) {
                if (mn == "<init>" && mMeta.paramDescriptors.isEmpty()) {
                    slots[slots.size - 2] = null
                    q.regsDirty = true
                    q.clearBranchMeta(pc + 1)
                    return true
                }
                if (mn == "getClass" && mMeta.paramDescriptors.isEmpty()) {
                    val cid = when {
                        a0.strVal != null -> stringClassId
                        a0.classId >= 0 -> classClassId
                        a0.objId >= 0 -> {
                            val o0 = q.heap[a0.objId]
                            if (o0 != null && o0.fields["\$proxyHandler"] == null) o0.concreteClassId else -1
                        }
                        a0.exactClassId >= 0 -> a0.exactClassId
                        else -> -1
                    }
                    if (cid >= 0) {
                        slots[slots.size - 2] = SymVal.classConst(cid)
                        q.regsDirty = true
                        q.clearBranchMeta(pc + 1)
                        return true
                    }
                    return false
                }
                if (mn == "equals" && mMeta.paramDescriptors.size == 1 && argRegs.size >= 2) {
                    val r1 = argRegs[1]
                    val a1 = if (r1 in slots.indices) (slots[r1] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                    if (a1.taint != 0L || a1.sourceTags.isNotEmpty() || a1.extraKeyTag != null) return false
                    val eq: Boolean? = if (a0.strVal != null) {
                        when {
                            a1.isDefNull -> false
                            a1.strVal != null -> a0.strVal == a1.strVal
                            a1.objId >= 0 -> {
                                val o1 = q.heap[a1.objId]
                                if (o1 == null) null
                                else if (o1.concreteClassId != stringClassId) false
                                else o1.stringContent?.let { a0.strVal == it }
                            }
                            else -> null
                        }
                    } else if (a0.objId >= 0) {
                        val o0 = q.heap[a0.objId]
                        if (o0 != null && o0.taint == 0L && o0.sourceTags.isEmpty() && isIntBoxedClassId(o0.concreteClassId)) {
                            when {
                                a1.isDefNull -> false
                                a1.objId == a0.objId -> true
                                a1.objId >= 0 -> {
                                    val o1 = q.heap[a1.objId]
                                    if (o1 == null || o1.taint != 0L || o1.sourceTags.isNotEmpty()) null
                                    else if (o1.concreteClassId != o0.concreteClassId) false
                                    else {
                                        val v0 = o0.fields["\$val"]?.intVal
                                        val v1 = o1.fields["\$val"]?.intVal
                                        if (v0 != null && v1 != null) v0 == v1 else null
                                    }
                                }
                                a1.strVal != null || a1.classId >= 0 -> false
                                else -> null
                            }
                        } else null
                    } else null
                    if (eq != null) {
                        slots[slots.size - 2] = SymVal.intConst(if (eq) 1L else 0L)
                        q.regsDirty = true
                        q.clearBranchMeta(pc + 1)
                        return true
                    }
                }
                return false
            }
            if (defCid == stringClassId) {
                val s0 = DomainOps.exactStringOf(a0, q.heap) ?: return false
                if (a0.objId >= 0) {
                    val o0 = q.heap[a0.objId]
                    if (o0 != null && (o0.taint != 0L || o0.sourceTags.isNotEmpty())) return false
                }
                when (mn) {
                    "length" -> if (mMeta.paramDescriptors.isEmpty()) {
                        slots[slots.size - 2] = SymVal.intConst(s0.length.toLong())
                        q.regsDirty = true
                        q.clearBranchMeta(pc + 1)
                        return true
                    }
                    "isEmpty" -> if (mMeta.paramDescriptors.isEmpty()) {
                        slots[slots.size - 2] = SymVal.intConst(if (s0.isEmpty()) 1L else 0L)
                        q.regsDirty = true
                        q.clearBranchMeta(pc + 1)
                        return true
                    }
                    "charAt" -> if (mMeta.paramDescriptors.size == 1 && argRegs.size >= 2) {
                        val r1 = argRegs[1]
                        val a1 = if (r1 in slots.indices) (slots[r1] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        val idx = a1.intVal?.toInt()
                        if (idx != null && idx in s0.indices && a1.taint == 0L && a1.sourceTags.isEmpty()) {
                            slots[slots.size - 2] = SymVal.intConst(s0[idx].code.toLong())
                            q.regsDirty = true
                            q.clearBranchMeta(pc + 1)
                            return true
                        }
                    }
                    "equals" -> if (mMeta.paramDescriptors.size == 1 && argRegs.size >= 2) {
                        val r1 = argRegs[1]
                        val a1 = if (r1 in slots.indices) (slots[r1] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        if (a1.taint == 0L && a1.sourceTags.isEmpty() && a1.extraKeyTag == null) {
                            val eq: Boolean? = when {
                                a1.isDefNull -> false
                                a1.strVal != null -> s0 == a1.strVal
                                a1.objId >= 0 -> {
                                    val o1 = q.heap[a1.objId]
                                    if (o1 == null || o1.taint != 0L || o1.sourceTags.isNotEmpty()) null
                                    else if (o1.concreteClassId != stringClassId) false
                                    else o1.stringContent?.let { s0 == it }
                                }
                                else -> null
                            }
                            if (eq != null) {
                                slots[slots.size - 2] = SymVal.intConst(if (eq) 1L else 0L)
                                q.regsDirty = true
                                q.clearBranchMeta(pc + 1)
                                return true
                            }
                        }
                    }
                    "compareTo" -> if (mMeta.paramDescriptors.size == 1 && argRegs.size >= 2) {
                        val r1 = argRegs[1]
                        val a1 = if (r1 in slots.indices) (slots[r1] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                        if (a1.taint == 0L && a1.sourceTags.isEmpty() && a1.extraKeyTag == null) {
                            val s1 = DomainOps.exactStringOf(a1, q.heap)
                            if (s1 != null) {
                                slots[slots.size - 2] = SymVal.intConst(s0.compareTo(s1).toLong())
                                q.regsDirty = true
                                q.clearBranchMeta(pc + 1)
                                return true
                            }
                        }
                    }
                }
                return false
            }
            // Boxed primitive instance methods: <init>(exact prim) and *Value()
            if (mn == "<init>" && mMeta.paramDescriptors.size == 1 && a0.objId >= 0 && argRegs.size >= 2) {
                val p0 = mMeta.paramDescriptors[0]
                val exactPrim = (defCid == intBoxClassId && p0 == "I") ||
                    (defCid == longBoxClassId && p0 == "J") ||
                    (defCid == booleanBoxClassId && p0 == "Z") ||
                    (defCid == charBoxClassId && p0 == "C") ||
                    (defCid == byteBoxClassId && p0 == "B") ||
                    (defCid == shortBoxClassId && p0 == "S") ||
                    (defCid == floatBoxClassId && p0 == "F") ||
                    (defCid == doubleBoxClassId && p0 == "D")
                if (exactPrim) {
                    val r1 = argRegs[1]
                    val a1 = if (r1 in slots.indices) (slots[r1] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                    if (a1.taint == 0L && a1.sourceTags.isEmpty() && a1.extraKeyTag == null) {
                        val existing = q.heap[a0.objId]
                        if (existing != null) {
                            val inner = if (a1.nullness == Nullness.NON_NULL) a1 else a1.copy(nullness = Nullness.NON_NULL)
                            q.heap = q.heap.put(a0.objId, existing.copy(fields = existing.fields + ("\$val" to inner)))
                            slots[slots.size - 2] = null
                            q.regsDirty = true
                            q.clearBranchMeta(pc + 1)
                            return true
                        }
                    }
                }
            }
            if (mMeta.paramDescriptors.isEmpty() && a0.objId >= 0 &&
                (mn == "intValue" || mn == "longValue" || mn == "booleanValue" || mn == "charValue" ||
                    mn == "byteValue" || mn == "shortValue" || mn == "floatValue" || mn == "doubleValue")
            ) {
                val obj = q.heap[a0.objId]
                val v = obj?.fields?.get("\$val")
                if (obj != null && obj.taint == 0L && obj.sourceTags.isEmpty() && v != null &&
                    v.taint == 0L && v.sourceTags.isEmpty()
                ) {
                    val exactMatch = (defCid == intBoxClassId && mn == "intValue") ||
                        (defCid == longBoxClassId && mn == "longValue") ||
                        (defCid == booleanBoxClassId && mn == "booleanValue") ||
                        (defCid == charBoxClassId && mn == "charValue") ||
                        (defCid == byteBoxClassId && mn == "byteValue") ||
                        (defCid == shortBoxClassId && mn == "shortValue") ||
                        (defCid == floatBoxClassId && mn == "floatValue") ||
                        (defCid == doubleBoxClassId && mn == "doubleValue")
                    if (exactMatch) {
                        slots[slots.size - 2] = clampReturnRange(v, mMeta.returnDescriptor)
                        q.regsDirty = true
                        q.clearBranchMeta(pc + 1)
                        return true
                    }
                }
            }
            return false
        } else {
            // Static boxed valueOf(prim)
            if (isBoxedClassId(defCid) && mn == "valueOf" && mMeta.paramDescriptors.size == 1 &&
                mMeta.paramDescriptors[0].length == 1 && argRegs.isNotEmpty()
            ) {
                val r0 = argRegs[0]
                val a0 = if (r0 in slots.indices) (slots[r0] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
                if (a0.taint == 0L && a0.sourceTags.isEmpty() && a0.extraKeyTag == null) {
                    val inner = if (a0.nullness == Nullness.NON_NULL) a0 else a0.copy(nullness = Nullness.NON_NULL)
                    val oid = q.nextAllocId++
                    q.heap = q.heap.put(
                        oid,
                        HeapObj(
                            concreteClassId = defCid,
                            fields = mapOf("\$val" to inner),
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    slots[slots.size - 2] = SymVal.obj(oid)
                    q.regsDirty = true
                    q.clearBranchMeta(pc + 1)
                    return true
                }
            }
            return false
        }
    }

    private fun tryFastReturn(q: QuantumCursor, ins: IrInstr): Boolean {
        val cur = q.cur
        val parent = cur.callerStack ?: return false
        if (cur.syncLockOid != Int.MIN_VALUE ||
            parent.isPreInit ||
            parent.isClinit ||
            parent.summaryEntry != null ||
            parent.postReturn != null ||
            parent.overrideReturnVal != null ||
            parent.boxReturnPrimitive ||
            parent.proxyUnboxReturnDesc != null ||
            parent.savedMonitors != null ||
            (explicitEntrypoints == null && !resources.hasManifestComponents && !hasMainMethod && source.methodMeta(cur.methodId).isConstructor)
        ) return false
        val slots = q.slots
        val effectiveRet = if (parent.isVoidReturn || ins.op == IrOp.RETURN_VOID) {
            null
        } else {
            val rawRet = if (ins.regA in slots.indices) (slots[ins.regA] ?: SymVal.UNKNOWN) else SymVal.UNKNOWN
            clampReturnRange(rawRet, source.methodMeta(cur.methodId).returnDescriptor)
        }
        val nextSlots = parent.regs.slots.copyOf()
        nextSlots[nextSlots.size - 2] = effectiveRet
        q.slots = nextSlots
        q.cur = cur.copy(
            id = nextPathId++,
            methodId = parent.callerMethodId,
            ir = parent.callerIr,
            pc = parent.returnPc,
            regs = parent.regs,
            heap = q.heap,
            nextAllocId = q.nextAllocId,
            steps = q.steps,
            revisitCount = q.revisitCount,
            syncLockOid = parent.callerSyncLockOid,
            callerStack = parent.parent,
            callDepth = maxOf(cur.callDepth - 1, 0),
            emitSinks = parent.emitSinks,
            entryFpHi = parent.callerEntryFpHi,
            entryFpLo = parent.callerEntryFpLo,
            lastCmp = null,
            lastCharPred = null,
            pendingCharSafeReg = -1
        )
        q.regsDirty = true
        q.clearBranchMeta(parent.returnPc)
        return true
    }

    private class QuantumCursor {
        lateinit var cur: ExecPath
        var slots: Array<SymVal?> = EMPTY_SLOTS
        var pc: Int = 0
        var heap: PersistentIntMap<HeapObj> = PersistentIntMap.empty()
        var nextAllocId: Int = 0
        var steps: Int = 0
        var revisitCount: Int = 0
        var lastCmp: CmpOrigin? = null
        var lastCharPred: CharPredOrigin? = null
        var pendingCharSafeReg: Int = -1
        var regsDirty: Boolean = false
        var dirty: Boolean = false

        fun init(startPath: ExecPath) {
            cur = startPath
            slots = startPath.regs.slots.copyOf()
            pc = startPath.pc
            heap = startPath.heap
            nextAllocId = startPath.nextAllocId
            steps = startPath.steps
            revisitCount = startPath.revisitCount
            lastCmp = startPath.lastCmp
            lastCharPred = startPath.lastCharPred
            pendingCharSafeReg = startPath.pendingCharSafeReg
            regsDirty = false
            dirty = false
        }

        fun clearBranchMeta(nextPc: Int) {
            lastCmp = null
            lastCharPred = null
            pendingCharSafeReg = -1
            pc = nextPc
            dirty = true
        }

        fun flush(): ExecPath {
            if (dirty || regsDirty) {
                val nextRegs = if (regsDirty) RegFile(slots.copyOf()) else cur.regs
                cur = cur.copy(
                    pc = pc,
                    regs = nextRegs,
                    heap = heap,
                    nextAllocId = nextAllocId,
                    steps = steps,
                    revisitCount = revisitCount,
                    lastCmp = lastCmp,
                    lastCharPred = lastCharPred,
                    pendingCharSafeReg = pendingCharSafeReg
                )
                dirty = false
                regsDirty = false
            }
            return cur
        }

        fun load(next: ExecPath) {
            val regsChanged = next.regs !== cur.regs
            cur = next
            if (regsChanged) {
                slots = next.regs.slots.copyOf()
            }
            pc = next.pc
            heap = next.heap
            nextAllocId = next.nextAllocId
            steps = next.steps
            revisitCount = next.revisitCount
            lastCmp = next.lastCmp
            lastCharPred = next.lastCharPred
            pendingCharSafeReg = next.pendingCharSafeReg
            dirty = false
            regsDirty = false
        }

        fun release() {
            slots = EMPTY_SLOTS
            heap = PersistentIntMap.empty()
            lastCmp = null
            lastCharPred = null
        }

        companion object {
            private val EMPTY_SLOTS = emptyArray<SymVal?>()
        }
    }

    private fun churnMultiplierOf(path: ExecPath): Long = when {
        path.isSecondary -> 16L
        path.revisitCount > PRIMARY_LOOP_BAND_THRESHOLD -> 4L
        path.revisitCount > 0 -> 2L
        else -> 1L
    }

    private sealed interface StepResult {
        class Continue(
            val nextPath: ExecPath,
            val checkCoverage: Boolean = false,
            val skipCoverage: Boolean = false
        ) : StepResult
        data object YieldedOrTerminated : StepResult
    }

    private fun fallthroughStep(
        ep: EntrypointQueue,
        pc: Int,
        base: ExecPath,
        regs: RegFile = base.regs,
        heap: PersistentIntMap<HeapObj> = base.heap,
        statics: PersistentIntMap<SymVal> = base.statics,
        initClasses: PersistentIntMap<Unit> = base.initClasses,
        cryptoState: PathCryptoState = base.cryptoState,
        heldMonitors: Map<Int, Int> = base.heldMonitors,
        nextAllocId: Int = base.nextAllocId,
        writtenThis: Set<Int> = base.localWrittenThisFields,
        writtenStatics: Set<Int> = base.localWrittenStatics,
        mayThrow: Boolean = false,
        allowArrayOob: Boolean = true,
        lastCharPred: CharPredOrigin? = null,
        pendingCharSafeReg: Int = -1
    ): StepResult {
        val updated = base.copy(
            pc = pc + 1,
            regs = regs,
            heap = heap,
            statics = statics,
            initClasses = initClasses,
            cryptoState = cryptoState,
            heldMonitors = heldMonitors,
            nextAllocId = nextAllocId,
            localWrittenThisFields = writtenThis,
            localWrittenStatics = writtenStatics,
            lastCmp = null,
            lastCharPred = lastCharPred,
            pendingCharSafeReg = pendingCharSafeReg
        )
        if (mayThrow) {
            enqueueImplicitExceptionEdges(ep, base, pc, allowArrayOob = allowArrayOob)
        }
        return StepResult.Continue(updated)
    }

    private fun executeInstruction(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        ins: IrInstr
    ): StepResult {
        val callerMeta = source.methodMeta(path.methodId)
        val callerClassId = callerMeta.definingClassId
        val nextPc = pc + 1

        return when (ins.op) {
            IrOp.NOP, IrOp.OTHER_NOOP -> fallthroughStep(ep, pc, path, lastCharPred = path.lastCharPred, pendingCharSafeReg = path.pendingCharSafeReg)

            IrOp.OTHER_WRITE -> fallthroughStep(
                ep, pc, path,
                regs = path.regs.withReg(ins.regA, SymVal.UNKNOWN),
                mayThrow = ins.canThrow,
                allowArrayOob = false
            )

            IrOp.MOVE -> {
                val prevPred = path.lastCharPred
                val nextPred = when {
                    prevPred == null -> null
                    ins.regB == prevPred.destReg -> prevPred.copy(destReg = ins.regA)
                    ins.regA == prevPred.destReg || ins.regA == prevPred.charReg -> null
                    else -> prevPred
                }
                fallthroughStep(
                    ep, pc, path,
                    regs = path.regs.withReg(ins.regA, path.regs.getOrUnknown(ins.regB)),
                    lastCharPred = nextPred
                )
            }

            IrOp.MOVE_RESULT -> {
                val latchedPred = if (path.pendingCharSafeReg >= 0) {
                    CharPredOrigin(destReg = ins.regA, charReg = path.pendingCharSafeReg)
                } else null
                fallthroughStep(
                    ep, pc, path,
                    regs = path.regs.withReg(ins.regA, path.regs.resultOrUnknown()),
                    lastCharPred = latchedPred
                )
            }

            IrOp.MOVE_EXCEPTION -> fallthroughStep(ep, pc, path, regs = path.regs.withReg(ins.regA, path.regs.exceptionOrUnknown()))

            IrOp.RETURN_VOID -> finishFrameReturn(ep, path, SymVal.UNKNOWN, isNormalReturn = true, returnPc = pc)

            IrOp.RETURN -> {
                val rv = path.regs.getOrUnknown(ins.regA)
                finishFrameReturn(ep, path, rv, isNormalReturn = true, returnPc = pc)
            }

            IrOp.CONST_INT -> {
                val v = if (ins.longLit == 0L) SymVal.INT_CONST_ZERO_NULL else SymVal.intConst(ins.longLit)
                fallthroughStep(ep, pc, path, regs = path.regs.withReg(ins.regA, v))
            }

            IrOp.CONST_STRING -> {
                val s = source.stringValue(ins.refId)
                fallthroughStep(ep, pc, path, regs = path.regs.withReg(ins.regA, SymVal.strConst(s)))
            }

            IrOp.CONST_CLASS -> {
                if (!isKnownAvailableClass(ins.refId)) {
                    return throwBootException(ep, path, pc, noClassDefFoundErrorClassId)
                }
                if (!isClassAccessibleFrom(ins.refId, callerClassId)) {
                    return throwBootException(ep, path, pc, illegalAccessErrorClassId)
                }
                promoteClassScan(ins.refId)
                fallthroughStep(
                    ep, pc, path,
                    regs = path.regs.withReg(ins.regA, SymVal.classConst(ins.refId)),
                    mayThrow = false,
                    allowArrayOob = false
                )
            }

            IrOp.CHECK_CAST -> {
                val curVal = path.regs.getOrUnknown(ins.regA)
                if (curVal.objId >= 0) {
                    recordSummaryInstanceOfIfThis(path, curVal.objId, ins.refId, expectedResult = true)
                }
                val curObjForCast = if (curVal.objId >= 0) path.heap[curVal.objId] else null
                if (curVal.isDefNonNull && curObjForCast != null && curObjForCast.fields["\$proxyHandler"] != null) {
                    if (!DomainOps.isInstanceOfProxy(curObjForCast, ins.refId, source)) {
                        val actualName = DexBytecodeSource.smaliToJava(source.classDescriptor(curObjForCast.concreteClassId.coerceAtLeast(0)))
                        val targetName = DexBytecodeSource.smaliToJava(source.classDescriptor(ins.refId))
                        return throwBootException(ep, path, pc, classCastExClassId, "$actualName cannot be cast to $targetName")
                    }
                    return fallthroughStep(ep, pc, path, mayThrow = false, allowArrayOob = false)
                }
                val knownExactCid = when {
                    curObjForCast != null -> curObjForCast.concreteClassId
                    curVal.exactClassId >= 0 -> curVal.exactClassId
                    curVal.strVal != null -> stringClassId
                    curVal.classId >= 0 -> classClassId
                    else -> -1
                }
                val hasConcreteRuntimeType = curVal.objId >= 0 || curVal.strVal != null || curVal.classId >= 0 ||
                    (knownExactCid >= 0 && isFinalExactClass(knownExactCid))
                if (curVal.isDefNonNull && knownExactCid >= 0 && hasConcreteRuntimeType &&
                    !source.isSubclassOfId(knownExactCid, ins.refId)
                ) {
                    val actualName = DexBytecodeSource.smaliToJava(source.classDescriptor(knownExactCid))
                    val targetName = DexBytecodeSource.smaliToJava(source.classDescriptor(ins.refId))
                    return throwBootException(ep, path, pc, classCastExClassId, "$actualName cannot be cast to $targetName")
                }
                val provenSafe = curVal.isDefNull ||
                    (knownExactCid >= 0 && source.isSubclassOfId(knownExactCid, ins.refId))
                val nextRegs = if (curVal.objId < 0 && !curVal.isDefNull && curVal.exactClassId < 0 && isFinalExactClass(ins.refId)) {
                    path.regs.withReg(ins.regA, curVal.copy(exactClassId = ins.refId))
                } else {
                    path.regs
                }
                val nextHeap = if (curVal.objId >= 0 && !curVal.isDefNull && source.isDefinedInDex(ins.refId)) {
                    val curObj = path.heap[curVal.objId]
                    if (curObj != null && (curObj.flags and ObjFlags.FRESH_LOCAL_NEW) == 0 &&
                        curObj.concreteClassId != ins.refId &&
                        (curObj.concreteClassId < 0 || source.isSubclassOfId(ins.refId, curObj.concreteClassId))
                    ) {
                        markActiveSummariesUncacheable(path)
                        path.heap.put(curVal.objId, curObj.copy(concreteClassId = ins.refId))
                    } else {
                        path.heap
                    }
                } else {
                    path.heap
                }
                fallthroughStep(ep, pc, path, regs = nextRegs, heap = nextHeap, mayThrow = ins.canThrow && !provenSafe, allowArrayOob = false)
            }

            IrOp.INSTANCE_OF -> {
                if (!isKnownAvailableClass(ins.refId)) {
                    return throwBootException(ep, path, pc, noClassDefFoundErrorClassId)
                }
                if (!isClassAccessibleFrom(ins.refId, callerClassId)) {
                    return throwBootException(ep, path, pc, illegalAccessErrorClassId)
                }
                val objVal = path.regs.getOrUnknown(ins.regB)
                val res = DomainOps.evalInstanceOf(objVal, ins.refId, path.heap, source)
                if (objVal.objId >= 0 && res.intVal != null) {
                    recordSummaryInstanceOfIfThis(path, objVal.objId, ins.refId, expectedResult = res.intVal == 1L)
                }
                fallthroughStep(
                    ep, pc, path,
                    regs = path.regs.withReg(ins.regA, res),
                    mayThrow = false,
                    allowArrayOob = false
                )
            }

            IrOp.ARRAY_LENGTH -> {
                val arrVal = path.regs.getOrUnknown(ins.regB)
                if (arrVal.isDefNull) {
                    return throwBootException(ep, path, pc, npeClassId)
                }
                val knownLen = if (arrVal.objId >= 0) path.heap[arrVal.objId]?.arrayLength else null
                val lenSym = if (knownLen != null) SymVal.intConst(knownLen.toLong()) else SymVal.NON_NEG_INT
                fallthroughStep(
                    ep, pc, path,
                    regs = path.regs.withReg(ins.regA, lenSym),
                    mayThrow = ins.canThrow && !arrVal.isDefNonNull,
                    allowArrayOob = false
                )
            }

            IrOp.NEW_INSTANCE -> {
                if (!isClassAccessibleFrom(ins.refId, callerClassId)) {
                    return throwBootException(ep, path, pc, illegalAccessErrorClassId)
                }
                promoteClassScan(ins.refId)
                if (source.isDefinedInDex(ins.refId)) {
                    val flags = source.classMeta(ins.refId).accessFlags
                    if ((flags and 0x0600) != 0) {
                        return throwBootException(ep, path, pc, instantiationErrorClassId)
                    }
                }
                val p0 = maybePushClinit(ep, path, pc, ins.refId) ?: return StepResult.YieldedOrTerminated
                channels.recordInstantiated(ins.refId)
                val oid = p0.nextAllocId
                val obj = HeapObj(concreteClassId = ins.refId, flags = ObjFlags.FRESH_LOCAL_NEW)
                fallthroughStep(
                    ep, pc, p0,
                    regs = p0.regs.withReg(ins.regA, SymVal.obj(oid)),
                    heap = p0.heap.put(oid, obj),
                    nextAllocId = oid + 1,
                    mayThrow = ins.canThrow && !isKnownAvailableClass(ins.refId),
                    allowArrayOob = false
                )
            }

            IrOp.NEW_ARRAY -> {
                val oid = path.nextAllocId
                val lenVal = path.regs.getOrUnknown(ins.regB)
                val rawLen = lenVal.intVal?.toInt()
                if (rawLen != null && rawLen < 0) {
                    return throwBootException(ep, path, pc, negativeArraySizeExClassId)
                }
                val arrDesc = source.classDescriptor(ins.refId)
                val initTaint = if (arrDesc == "[B" || arrDesc == "[C") TaintBits.BYTE_ZERO_INIT else TaintBits.NONE
                val knownLen = rawLen?.takeIf { it >= 0 }
                val obj = HeapObj(
                    concreteClassId = ins.refId,
                    arrayLength = knownLen,
                    taint = initTaint,
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
                fallthroughStep(
                    ep, pc, path,
                    regs = path.regs.withReg(ins.regA, SymVal.obj(oid, initTaint)),
                    heap = path.heap.put(oid, obj),
                    nextAllocId = oid + 1,
                    mayThrow = ins.canThrow && knownLen == null,
                    allowArrayOob = false
                )
            }

            IrOp.FILLED_NEW_ARRAY -> {
                val arrDesc = source.classDescriptor(ins.refId)
                if (arrDesc == "[Z" || arrDesc == "[B" || arrDesc == "[C" || arrDesc == "[S" || arrDesc == "[F") {
                    return throwBootException(ep, path, pc, internalErrorClassId)
                }
                if (arrDesc == "[J" || arrDesc == "[D" || !arrDesc.startsWith("[")) {
                    return throwBootException(ep, path, pc, verifyErrorClassId)
                }
                val oid = path.nextAllocId
                val elemRegs = ins.args ?: EMPTY_INTS
                var elems = PersistentIntMap.empty<SymVal>()
                var unionTaint = TaintBits.NONE
                val unionTags = LinkedHashSet<String>()
                for (k in elemRegs.indices) {
                    val ev = path.regs.getOrUnknown(elemRegs[k])
                    elems = elems.put(k, ev)
                    unionTaint = unionTaint or DomainOps.combinedTaint(ev, path.heap)
                    unionTags.addAll(DomainOps.combinedSourceTags(ev, path.heap))
                }
                val obj = HeapObj(
                    concreteClassId = ins.refId,
                    arrayElems = elems,
                    arrayLength = elemRegs.size,
                    taint = unionTaint,
                    sourceTags = unionTags
                )
                fallthroughStep(
                    ep, pc, path,
                    regs = path.regs.withResult(SymVal.obj(oid, unionTaint).copy(sourceTags = unionTags)),
                    heap = path.heap.put(oid, obj),
                    nextAllocId = oid + 1
                )
            }

            IrOp.FILL_ARRAY_DATA -> {
                val arrVal = path.regs.getOrUnknown(ins.regA)
                if (arrVal.isDefNull) {
                    return throwBootException(ep, path, pc, npeClassId)
                }
                val payload = path.ir.arrayPayloads.getOrNull(ins.targetIdx)
                var nextHeap = path.heap
                var safeFill = false
                if (payload != null && arrVal.objId >= 0) {
                    checkSummaryExternalMutation(path, arrVal.objId)
                    val obj = path.heap[arrVal.objId]
                    if (obj != null) {
                        val raw = payload.elements
                        if (obj.arrayLength != null && raw.size > obj.arrayLength) {
                            return throwBootException(ep, path, pc, arrayOobClassId)
                        }
                        if (obj.arrayLength != null) safeFill = true
                        val arrDesc = if (obj.concreteClassId >= 0) source.classDescriptor(obj.concreteClassId) else ""
                        var elems = obj.arrayElems
                        for (k in raw.indices) {
                            val elemLong = when (arrDesc) {
                                "[Z" -> raw[k] and 1L
                                "[B" -> raw[k].toByte().toLong()
                                "[C" -> raw[k] and 0xFFFFL
                                "[S" -> raw[k].toShort().toLong()
                                else -> raw[k]
                            }
                            elems = elems.put(k, SymVal.intConst(elemLong))
                        }
                        val strContent = tryDecodePayloadString(payload.elementWidth, raw)
                        val nextTaint = (obj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or TaintBits.BYTE_CONSTANT
                        nextHeap = path.heap.put(
                            arrVal.objId,
                            obj.copy(
                                arrayElems = elems,
                                arrayLength = obj.arrayLength ?: raw.size,
                                taint = nextTaint,
                                stringContent = strContent ?: obj.stringContent
                            )
                        )
                    }
                }
                fallthroughStep(ep, pc, path, heap = nextHeap, mayThrow = ins.canThrow && !safeFill, allowArrayOob = !safeFill)
            }

            IrOp.MONITOR_ENTER -> {
                val objVal = path.regs.getOrUnknown(ins.regA)
                if (objVal.isDefNull) {
                    return throwBootException(ep, path, pc, npeClassId)
                }
                val lockId = lockIdOf(objVal)
                val nextMonitors = if (lockId != Int.MIN_VALUE) {
                    path.heldMonitors + (lockId to ((path.heldMonitors[lockId] ?: 0) + 1))
                } else {
                    path.heldMonitors
                }
                fallthroughStep(ep, pc, path, heldMonitors = nextMonitors, mayThrow = ins.canThrow && !objVal.isDefNonNull, allowArrayOob = false)
            }

            IrOp.MONITOR_EXIT -> {
                val objVal = path.regs.getOrUnknown(ins.regA)
                if (objVal.isDefNull) {
                    return throwBootException(ep, path, pc, npeClassId)
                }
                val lockId = lockIdOf(objVal)
                if (lockId != Int.MIN_VALUE) {
                    val count = path.heldMonitors[lockId] ?: 0
                    if (count <= 0) {
                        return throwBootException(ep, path, pc, illegalMonitorStateExClassId)
                    }
                    val nextMonitors = if (count == 1) {
                        path.heldMonitors - lockId
                    } else {
                        path.heldMonitors + (lockId to (count - 1))
                    }
                    fallthroughStep(ep, pc, path, heldMonitors = nextMonitors, mayThrow = false, allowArrayOob = false)
                } else {
                    fallthroughStep(ep, pc, path, mayThrow = ins.canThrow && !objVal.isDefNonNull, allowArrayOob = false)
                }
            }

            IrOp.THROW -> {
                val exVal = path.regs.getOrUnknown(ins.regA)
                if (exVal.isDefNull) {
                    return throwBootException(ep, path, pc, npeClassId)
                }
                unwindException(ep, path, pc, exVal)
                StepResult.YieldedOrTerminated
            }

            IrOp.GOTO -> {
                val (gcHeap, gcSz) = maybeGcHeapOnBackEdge(ins.targetIdx, pc, path.regs, path)
                StepResult.Continue(path.copy(pc = ins.targetIdx, heap = gcHeap, lastGcHeapSize = gcSz, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
            }

            IrOp.SWITCH -> {
                val keyVal = path.regs.getOrUnknown(ins.regA)
                val tbl = path.ir.switchTables.getOrNull(ins.targetIdx)
                if (tbl == null) {
                    StepResult.Continue(path.copy(pc = nextPc, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
                } else {
                    emitEvent(ObserverEvent.SwitchCompareEvent(path.methodId, callerClassId, keyVal, tbl.keys))
                    val exact = keyVal.intVal?.toInt()
                    if (exact != null) {
                        var matchedTarget = nextPc
                        for (k in tbl.keys.indices) {
                            if (tbl.keys[k] == exact) {
                                matchedTarget = tbl.targets[k]
                                break
                            }
                        }
                        val (gcHeap, gcSz) = maybeGcHeapOnBackEdge(matchedTarget, pc, path.regs, path)
                        StepResult.Continue(path.copy(pc = matchedTarget, heap = gcHeap, lastGcHeapSize = gcSz, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
                    } else {
                        val validCases = ArrayList<Int>(tbl.keys.size)
                        for (k in tbl.keys.indices) {
                            val caseKey = tbl.keys[k].toLong()
                            if (!keyVal.hasBoundedRange || caseKey in keyVal.intMin..keyVal.intMax) {
                                validCases.add(k)
                            }
                        }
                        deliverNextSwitchCase(
                            ep = ep,
                            basePath = path,
                            switchPc = pc,
                            keyReg = ins.regA,
                            keyVal = keyVal,
                            tbl = tbl,
                            caseIndices = validCases.toIntArray(),
                            nextPc = nextPc,
                            pos = 0
                        )
                        StepResult.YieldedOrTerminated
                    }
                }
            }

            IrOp.CMP -> {
                val op = ins.arithOp ?: ArithOp.OTHER
                val res = DomainOps.evalBinary(
                    op,
                    path.regs.getOrUnknown(ins.regB),
                    path.regs.getOrUnknown(ins.regC)
                )
                val nextPath = path.copy(
                    pc = nextPc,
                    regs = path.regs.withReg(ins.regA, res),
                    lastCmp = CmpOrigin(ins.regA, op, ins.regB, ins.regC),
                    lastCharPred = null,
                    pendingCharSafeReg = -1
                )
                StepResult.Continue(nextPath)
            }

            IrOp.IF_CMP -> {
                val lhs = path.regs.getOrUnknown(ins.regA)
                val rhs = path.regs.getOrUnknown(ins.regB)
                val cond = ins.cond!!
                emitEvent(ObserverEvent.BranchCompareEvent(path.methodId, callerClassId, lhs, rhs, cond))
                when (DomainOps.evalIfCmp(cond, ins.regA, ins.regB, lhs, rhs)) {
                    true -> {
                        val (gcHeap, gcSz) = maybeGcHeapOnBackEdge(ins.targetIdx, pc, path.regs, path)
                        StepResult.Continue(path.copy(pc = ins.targetIdx, heap = gcHeap, lastGcHeapSize = gcSz, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
                    }
                    false -> StepResult.Continue(path.copy(pc = nextPc, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
                    null -> {
                        val trueRegs = DomainOps.refineIntCmp(path.regs, cond, ins.regA, lhs, ins.regB, rhs)
                        val falseRegs = DomainOps.refineIntCmp(path.regs, DomainOps.negateCond(cond), ins.regA, lhs, ins.regB, rhs)
                        val (trueHeap, trueGcSz) = maybeGcHeapOnBackEdge(ins.targetIdx, pc, trueRegs, path)
                        enqueuePath(ep, path.copy(id = nextPathId++, pc = ins.targetIdx, regs = trueRegs, heap = trueHeap, lastGcHeapSize = trueGcSz, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
                        enqueuePath(ep, path.copy(id = nextPathId++, pc = nextPc, regs = falseRegs, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
                        StepResult.YieldedOrTerminated
                    }
                }
            }

            IrOp.IF_ZERO -> {
                val v = path.regs.getOrUnknown(ins.regA)
                val cond = ins.cond!!
                emitEvent(ObserverEvent.BranchCompareEvent(path.methodId, callerClassId, v, SymVal.intConst(0L), cond))
                when (DomainOps.evalIfZero(cond, v)) {
                    true -> {
                        val (gcHeap, gcSz) = maybeGcHeapOnBackEdge(ins.targetIdx, pc, path.regs, path)
                        StepResult.Continue(path.copy(pc = ins.targetIdx, heap = gcHeap, lastGcHeapSize = gcSz, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
                    }
                    false -> StepResult.Continue(path.copy(pc = nextPc, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
                    null -> {
                        val negCond = DomainOps.negateCond(cond)
                        var trueRegs = DomainOps.refineIntZero(path.regs, cond, ins.regA, v)
                        var falseRegs = DomainOps.refineIntZero(path.regs, negCond, ins.regA, v)
                        val origin = path.lastCmp
                        if (origin != null && origin.destReg == ins.regA) {
                            trueRegs = DomainOps.refineCmpOrigin(trueRegs, cond, origin.op, origin.regB, origin.regC)
                            falseRegs = DomainOps.refineCmpOrigin(falseRegs, negCond, origin.op, origin.regB, origin.regC)
                        }
                        val charOrigin = path.lastCharPred
                        if (charOrigin != null && charOrigin.destReg == ins.regA) {
                            when (cond) {
                                CmpCond.NE -> trueRegs = DomainOps.refineSafeAlphanumericChar(trueRegs, charOrigin.charReg)
                                CmpCond.EQ -> falseRegs = DomainOps.refineSafeAlphanumericChar(falseRegs, charOrigin.charReg)
                                else -> Unit
                            }
                        }
                        var (trueHeap, trueGcSz) = maybeGcHeapOnBackEdge(ins.targetIdx, pc, trueRegs, path)
                        var falseHeap = path.heap
                        val guardedFileId = v.guardedCanonicalFileObjId
                        if (guardedFileId >= 0) {
                            when (cond) {
                                CmpCond.NE -> trueHeap[guardedFileId]?.let { fObj ->
                                    trueHeap = trueHeap.put(guardedFileId, fObj.copy(taint = fObj.taint or TaintBits.CANONICAL_PATH_CHECKED))
                                }
                                CmpCond.EQ -> falseHeap[guardedFileId]?.let { fObj ->
                                    falseHeap = falseHeap.put(guardedFileId, fObj.copy(taint = fObj.taint or TaintBits.CANONICAL_PATH_CHECKED))
                                }
                                else -> Unit
                            }
                        }
                        enqueuePath(ep, path.copy(id = nextPathId++, pc = ins.targetIdx, regs = trueRegs, heap = trueHeap, lastGcHeapSize = trueGcSz, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
                        enqueuePath(ep, path.copy(id = nextPathId++, pc = nextPc, regs = falseRegs, heap = falseHeap, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
                        StepResult.YieldedOrTerminated
                    }
                }
            }

            IrOp.AGET, IrOp.APUT -> executeArrayAccessInstruction(ep, path, pc, ins)

            IrOp.IGET, IrOp.IPUT -> executeInstanceFieldInstruction(ep, path, pc, ins, callerMeta)

            IrOp.SGET, IrOp.SPUT -> executeStaticFieldInstruction(ep, path, pc, ins, callerMeta)

            IrOp.UNARY_OP -> {
                val res = DomainOps.evalUnary(ins.arithOp ?: ArithOp.OTHER, path.regs.getOrUnknown(ins.regB))
                fallthroughStep(ep, pc, path, regs = path.regs.withReg(ins.regA, res))
            }

            IrOp.BINARY_OP -> {
                val op = ins.arithOp ?: ArithOp.OTHER
                val lhs = path.regs.getOrUnknown(ins.regB)
                val rhs = path.regs.getOrUnknown(ins.regC)
                val isIntDiv = op == ArithOp.DIV_INT || op == ArithOp.REM_INT
                val isLongDiv = op == ArithOp.DIV_LONG || op == ArithOp.REM_LONG
                if ((isIntDiv && rhs.intVal?.toInt() == 0) || (isLongDiv && rhs.intVal == 0L)) {
                    return throwBootException(ep, path, pc, arithmeticExClassId)
                }
                val divSafe = (!isIntDiv && !isLongDiv) ||
                    (isIntDiv && rhs.intVal != null && rhs.intVal.toInt() != 0) ||
                    (isLongDiv && rhs.intVal != null && rhs.intVal != 0L)
                val res = DomainOps.evalBinary(op, lhs, rhs)
                fallthroughStep(ep, pc, path, regs = path.regs.withReg(ins.regA, res), mayThrow = ins.canThrow && !divSafe, allowArrayOob = false)
            }

            IrOp.BINARY_LIT -> {
                val op = ins.arithOp ?: ArithOp.OTHER
                val lhs = path.regs.getOrUnknown(ins.regB)
                val isIntDiv = op == ArithOp.DIV_INT || op == ArithOp.REM_INT
                if (isIntDiv && ins.longLit.toInt() == 0) {
                    return throwBootException(ep, path, pc, arithmeticExClassId)
                }
                val divSafe = !isIntDiv || ins.longLit.toInt() != 0
                val res = DomainOps.evalBinary(op, lhs, SymVal.intConst(ins.longLit))
                fallthroughStep(ep, pc, path, regs = path.regs.withReg(ins.regA, res), mayThrow = ins.canThrow && !divSafe, allowArrayOob = false)
            }

            IrOp.INVOKE -> executeInvoke(ep, path, pc, ins)
        }
    }

    private fun executeArrayAccessInstruction(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        ins: IrInstr
    ): StepResult {
        val nextPc = pc + 1
        if (ins.op == IrOp.AGET) {
            val arrVal = path.regs.getOrUnknown(ins.regB)
            if (arrVal.isDefNull) {
                return throwBootException(ep, path, pc, npeClassId)
            }
            val idxVal = path.regs.getOrUnknown(ins.regC)
            val safeBounds = isProvenSafeArrayAccess(arrVal, idxVal, path.heap)
            val arrObj = if (arrVal.objId >= 0) path.heap[arrVal.objId] else null
            val exactIdx = idxVal.intVal?.toInt()
            if (arrObj != null && exactIdx != null && arrObj.arrayLength != null &&
                (exactIdx < 0 || exactIdx >= arrObj.arrayLength)
            ) {
                return throwBootException(ep, path, pc, arrayOobClassId)
            }
            if (arrObj == null) {
                val out = SymVal(taint = arrVal.taint, sourceTags = arrVal.sourceTags)
                return fallthroughStep(
                    ep, pc, path,
                    regs = path.regs.withReg(ins.regA, out),
                    mayThrow = ins.canThrow && !safeBounds,
                    allowArrayOob = !safeBounds
                )
            } else if (exactIdx != null) {
                val exact = arrObj.arrayElems[exactIdx]
                val out = exact ?: arrObj.arrayUnknown ?: defaultFreshArrayElement(arrObj)
                return fallthroughStep(
                    ep, pc, path,
                    regs = path.regs.withReg(ins.regA, out),
                    mayThrow = ins.canThrow && !safeBounds,
                    allowArrayOob = !safeBounds
                )
            } else {
                // Unknown symbolic index: fork exact BFS path for each distinct element present in the array!
                val distinct = LinkedHashSet<SymVal>()
                arrObj.arrayElems.forEach { _, ev -> distinct.add(ev) }
                arrObj.arrayUnknown?.let { distinct.add(it) }
                if (distinct.isEmpty()) {
                    distinct.add(defaultFreshArrayElement(arrObj))
                }
                if (ins.canThrow && !safeBounds) {
                    enqueueImplicitExceptionEdges(ep, path, pc, allowArrayOob = true)
                }
                return if (distinct.size == 1) {
                    fallthroughStep(ep, pc, path, regs = path.regs.withReg(ins.regA, distinct.first()))
                } else {
                    val ordered = distinct.sortedByDescending { TaintBits.hasSecurityTaint(DomainOps.combinedTaint(it, path.heap)) }
                    deliverNextSymValChoice(ep, path, ins.regA, nextPc, ordered, 0)
                    StepResult.YieldedOrTerminated
                }
            }
        } else {
            val rawElemVal = path.regs.getOrUnknown(ins.regA)
            val arrVal = path.regs.getOrUnknown(ins.regB)
            if (arrVal.isDefNull) {
                return throwBootException(ep, path, pc, npeClassId)
            }
            val idxVal = path.regs.getOrUnknown(ins.regC)
            val safeBounds = isProvenSafeArrayAccess(arrVal, idxVal, path.heap)
            var safeStore = safeBounds
            var nextHeap = path.heap
            if (arrVal.objId >= 0) {
                checkSummaryExternalMutation(path, arrVal.objId)
                val obj = path.heap[arrVal.objId]
                if (obj != null) {
                    val exactIdx = idxVal.intVal?.toInt()
                    if (exactIdx != null && obj.arrayLength != null &&
                        (exactIdx < 0 || exactIdx >= obj.arrayLength)
                    ) {
                        return throwBootException(ep, path, pc, arrayOobClassId)
                    }
                    val arrDesc = if (obj.concreteClassId >= 0) source.classDescriptor(obj.concreteClassId) else ""
                    if (ins.isObject && (arrDesc.startsWith("[L") || arrDesc.startsWith("[[")) && !rawElemVal.isDefNull) {
                        val elemTargetCid = source.internClassId(arrDesc.substring(1))
                        val valCid = when {
                            rawElemVal.objId >= 0 -> path.heap[rawElemVal.objId]?.concreteClassId ?: -1
                            rawElemVal.strVal != null -> stringClassId
                            rawElemVal.classId >= 0 -> classClassId
                            rawElemVal.exactClassId >= 0 -> rawElemVal.exactClassId
                            else -> -1
                        }
                        if (valCid >= 0) {
                            if (!source.isSubclassOfId(valCid, elemTargetCid)) {
                                return throwBootException(ep, path, pc, arrayStoreExClassId)
                            }
                        } else {
                            safeStore = false
                        }
                    }
                    val elemVal = if (!ins.isObject && rawElemVal.intVal != null) {
                        val masked = when (arrDesc) {
                            "[Z" -> rawElemVal.intVal and 1L
                            "[B" -> rawElemVal.intVal.toInt().toByte().toLong()
                            "[C" -> rawElemVal.intVal and 0xFFFFL
                            "[S" -> rawElemVal.intVal.toInt().toShort().toLong()
                            else -> rawElemVal.intVal
                        }
                        if (masked != rawElemVal.intVal) SymVal.intConst(masked, rawElemVal.taint, rawElemVal.sourceTags) else rawElemVal
                    } else {
                        rawElemVal
                    }
                    val elemTaint = DomainOps.combinedTaint(elemVal, path.heap)
                    val elemOrigin = if (elemVal.intVal != null) TaintBits.BYTE_CONSTANT else TaintBits.byteOriginOf(elemTaint)
                    val elemTags = DomainOps.combinedSourceTags(elemVal, path.heap)
                    val isPrimByteArr = arrDesc == "[B" || arrDesc == "[C"
                    val nextElems = if (exactIdx != null) obj.arrayElems.put(exactIdx, elemVal) else obj.arrayElems
                    val nextUnknown = if (exactIdx == null) elemVal else obj.arrayUnknown
                    val smearOntoArray = exactIdx == null || isPrimByteArr
                    val nextTaint = if (smearOntoArray) {
                        (obj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or elemTaint or elemOrigin
                    } else {
                        obj.taint
                    }
                    val nextTags = if (smearOntoArray) (obj.sourceTags + elemTags) else obj.sourceTags
                    nextHeap = path.heap.put(
                        arrVal.objId,
                        obj.copy(
                            arrayElems = nextElems,
                            arrayUnknown = nextUnknown,
                            taint = nextTaint,
                            sourceTags = nextTags
                        )
                    )
                }
            }
            return fallthroughStep(ep, pc, path, heap = nextHeap, mayThrow = ins.canThrow && !safeStore, allowArrayOob = !safeBounds)
        }
    }

    private fun executeInstanceFieldInstruction(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        ins: IrInstr,
        callerMeta: IrMethodMeta
    ): StepResult {
        val callerClassId = callerMeta.definingClassId
        val nextPc = pc + 1
        if (ins.op == IrOp.IGET) {
            val objVal = path.regs.getOrUnknown(ins.regB)
            val fid = source.resolveField(ins.refId)
            val fMeta = source.fieldMeta(fid)
            if (!isClassAccessibleFrom(source.fieldMeta(ins.refId).definingClassId, callerClassId) ||
                (fMeta.isDeclared && !isMemberAccessibleFrom(fMeta.definingClassId, fMeta.accessFlags, callerClassId))
            ) {
                return throwBootException(ep, path, pc, illegalAccessErrorClassId)
            }
            if (fMeta.isDeclared && fMeta.isStatic) {
                return throwBootException(ep, path, pc, incompatibleClassChangeErrorClassId)
            }
            if (objVal.isDefNull) {
                return throwBootException(ep, path, pc, npeClassId)
            }
            if (objVal.objId >= 0 && !fMeta.isFinal && hasActiveCacheableSummary(path)) {
                var sf = path.callerStack
                while (sf != null) {
                    val entry = sf.summaryEntry
                    if (entry != null && !entry.uncacheable && entry.thisObjId < 0 && objVal.objId < entry.entryNextAllocId) {
                        invalidateSummaryEntry(entry)
                    }
                    sf = sf.parent
                }
            }
            promoteClassScan(fMeta.definingClassId)
            val obj = if (objVal.objId >= 0) path.heap[objVal.objId] else null
            if (obj != null) promoteClassScan(obj.concreteClassId)
            val localVal = obj?.fields?.get(fMeta.name)
            val isFreshLocal = obj != null &&
                ((obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 ||
                    (objVal.objId == path.entryThisObjId &&
                        (isCurrentlyPreInit(path) || (ep.isFreshComponentOnCreate && ep.preInitRan))))
            val isFinalInitField = fMeta.isFinal && localVal != null &&
                (localVal.objId >= 0 || localVal.strVal != null || localVal.intVal != null ||
                    localVal.classId >= 0 || localVal.isDefNull)
            val isSymbolicLocalVal = localVal != null &&
                localVal.objId < 0 &&
                localVal.strVal == null &&
                localVal.intVal == null &&
                localVal.classId < 0 &&
                !localVal.isDefNull &&
                localVal.taint == 0L
            val needChannelFallback = objVal.objId < 0 ||
                (!isFreshLocal && !isFinalInitField &&
                    (localVal == null || isSymbolicLocalVal || (objVal.objId == path.entryThisObjId && fid !in path.localWrittenThisFields)))

            if (ins.canThrow && !objVal.isDefNonNull) {
                enqueueImplicitExceptionEdges(ep, path, pc, allowArrayOob = false)
            }

            if (!needChannelFallback) {
                val out = localVal ?: if (source.isDefinedInDex(fMeta.definingClassId)) {
                    defaultFieldValue(fMeta.typeDescriptor)
                } else {
                    SymVal.UNKNOWN
                }
                return fallthroughStep(ep, pc, path, regs = path.regs.withReg(ins.regA, out))
            } else {
                val recvCid = obj?.concreteClassId ?: -1
                val ownerScope = resolveFieldOwnerScope(ep, obj, recvCid)
                val localObj = localVal?.let { if (it.objId >= 0) path.heap[it.objId] else null }
                val readerTag = extractFinalIntTag(obj)
                val nextIns = path.ir.instructions.getOrNull(nextPc)
                val expectedCastCid = if (nextIns != null && nextIns.op == IrOp.CHECK_CAST && nextIns.regA == ins.regA) {
                    nextIns.refId
                } else -1
                val hasCatchAtNextPc = expectedCastCid >= 0 &&
                    path.ir.tryBlocks.any { nextPc in it.startIdx until it.endIdxExclusive }
                val cont = ChannelContinuation.RegWrite(
                    ep = ep,
                    basePath = path,
                    destReg = ins.regA,
                    nextPc = nextPc,
                    fieldId = fid,
                    liveTaintMask = path.regs.liveTaintMask(),
                    localObjClassId = localObj?.concreteClassId ?: -1,
                    localObjFlags = localObj?.flags ?: 0,
                    isStatic = false,
                    recvObjId = objVal.objId,
                    fieldName = fMeta.name,
                    ownerTagField = readerTag?.first,
                    ownerTagValue = readerTag?.second ?: 0L,
                    expectedCastCid = expectedCastCid,
                    hasCatchAtNextPc = hasCatchAtNextPc
                )
                val scopedFacts = channels.registerReader(ChannelStore.fieldKey(fid, recvCid, ownerScope), cont)
                val rawFacts = if (ownerScope >= 0) {
                    val globalFacts = channels.registerReader(ChannelStore.fieldKey(fid, recvCid, -1), cont)
                    if (globalFacts.isEmpty()) scopedFacts else (scopedFacts + globalFacts).distinct()
                } else {
                    scopedFacts
                }
                val facts = filterAndOrderFieldFacts(rawFacts, readerTag, expectedCastCid, hasCatchAtNextPc)
                val isPreInitConstructed = obj != null &&
                    ((obj.flags and ObjFlags.PREINIT_CONSTRUCTED) != 0 ||
                        (objVal.objId == path.entryThisObjId && ep.preInitRan))
                val rawBaseOut = localVal ?: if (isPreInitConstructed && source.isDefinedInDex(fMeta.definingClassId)) {
                    defaultFieldValue(fMeta.typeDescriptor)
                } else {
                    SymVal.UNKNOWN
                }
                val directBaseTaint = (objVal.taint or (obj?.taint ?: 0L)) and
                    (TaintBits.ATTACKER_MASK or TaintBits.SENSITIVE_DATA_MASK)
                val baseOut = (if (rawBaseOut.isDefNull && !(resources.hasManifestComponents && isPreInitConstructed && source.isDefinedInDex(fMeta.definingClassId))) {
                    SymVal.UNKNOWN
                } else {
                    rawBaseOut
                }).let { v ->
                    if (localVal == null && directBaseTaint != 0L && !v.isDefNull) {
                        val tags = if (obj != null && obj.sourceTags.isNotEmpty()) {
                            objVal.sourceTags + obj.sourceTags
                        } else {
                            objVal.sourceTags
                        }
                        v.copy(taint = v.taint or directBaseTaint, sourceTags = v.sourceTags + tags)
                    } else {
                        v
                    }
                }
                return if (facts.isEmpty()) {
                    fallthroughStep(ep, pc, path, regs = path.regs.withReg(ins.regA, baseOut))
                } else {
                    deliverNextFromList(cont, facts, 0)
                    markActiveSummariesUncacheable(path)
                    val fallbackSecondary = path.isSecondary ||
                        (obj != null && (localVal == null || isSymbolicLocalVal))
                    enqueuePath(
                        ep,
                        path.copy(
                            id = nextPathId++,
                            pc = nextPc,
                            regs = path.regs.withReg(ins.regA, baseOut),
                            isSecondary = fallbackSecondary,
                            choiceRank = path.choiceRank + 1,
                            channelHops = path.channelHops + 1,
                            lazyNext = null
                        )
                    )
                    StepResult.YieldedOrTerminated
                }
            }
        } else {
            val valReg = path.regs.getOrUnknown(ins.regA)
            val objVal = path.regs.getOrUnknown(ins.regB)
            val fid = source.resolveField(ins.refId)
            val fMeta = source.fieldMeta(fid)
            if (!isClassAccessibleFrom(source.fieldMeta(ins.refId).definingClassId, callerClassId) ||
                (fMeta.isDeclared && !isMemberAccessibleFrom(fMeta.definingClassId, fMeta.accessFlags, callerClassId))
            ) {
                return throwBootException(ep, path, pc, illegalAccessErrorClassId)
            }
            if (fMeta.isDeclared && fMeta.isStatic) {
                return throwBootException(ep, path, pc, incompatibleClassChangeErrorClassId)
            }
            if (fMeta.isDeclared && fMeta.isFinal && callerClassId != fMeta.definingClassId) {
                return throwBootException(ep, path, pc, illegalAccessErrorClassId)
            }
            if (objVal.isDefNull) {
                return throwBootException(ep, path, pc, npeClassId)
            }
            promoteClassScan(fMeta.definingClassId)
            var nextHeap = path.heap
            var nextWrittenThis = path.localWrittenThisFields
            var recvCid = -1
            var targetObj: HeapObj? = null
            if (objVal.objId >= 0) {
                checkSummaryExternalMutation(path, objVal.objId)
                val obj = path.heap[objVal.objId]
                if (obj != null) {
                    recvCid = obj.concreteClassId
                    promoteClassScan(recvCid)
                    targetObj = obj.copy(fields = obj.fields + (fMeta.name to valReg))
                    nextHeap = path.heap.put(objVal.objId, targetObj)
                }
                if (objVal.objId == path.entryThisObjId && !isCurrentlyPreInit(path)) {
                    nextWrittenThis = nextWrittenThis + fid
                }
            }
            if (!isCurrentlyPreInit(path) && !isCurrentlyClinit(path) && !callerMeta.isClinit) {
                val targetIsGlobal = (targetObj != null && (targetObj.flags and ObjFlags.STATIC_ESCAPED) != 0) ||
                    (recvCid >= 0 && (source.isSubclassOf(recvCid, "Landroid/app/Application;") ||
                        source.isSubclassOf(recvCid, "Landroid/os/IBinder;")))
                if (targetIsGlobal && valReg.objId >= 0) {
                    nextHeap = markStaticEscapedAndPublish(valReg.objId, nextHeap, path.channelHops)
                }
                val ownerScope = resolveFieldOwnerScope(ep, targetObj, recvCid)
                val writerTag = extractFinalIntTag(targetObj)
                publishFieldChannel(
                    fid, recvCid, valReg, nextHeap, path.channelHops, ownerScope,
                    ownerTagField = writerTag?.first,
                    ownerTagValue = writerTag?.second ?: 0L
                )
            }
            val nextCrypto = if (valReg.objId >= 0) path.cryptoState.markSslSocketEscaped(valReg.objId) else path.cryptoState
            return fallthroughStep(
                ep, pc, path,
                heap = nextHeap,
                cryptoState = nextCrypto,
                writtenThis = nextWrittenThis,
                mayThrow = ins.canThrow && !objVal.isDefNonNull,
                allowArrayOob = false
            )
        }
    }

    private fun executeStaticFieldInstruction(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        ins: IrInstr,
        callerMeta: IrMethodMeta
    ): StepResult {
        val callerClassId = callerMeta.definingClassId
        val nextPc = pc + 1
        if (ins.op == IrOp.SGET) {
            val fid = source.resolveField(ins.refId)
            val fMeta = source.fieldMeta(fid)
            if (!isClassAccessibleFrom(source.fieldMeta(ins.refId).definingClassId, callerClassId) ||
                (fMeta.isDeclared && !isMemberAccessibleFrom(fMeta.definingClassId, fMeta.accessFlags, callerClassId))
            ) {
                return throwBootException(ep, path, pc, illegalAccessErrorClassId)
            }
            if (fMeta.isDeclared && !fMeta.isStatic) {
                return throwBootException(ep, path, pc, incompatibleClassChangeErrorClassId)
            }
            promoteClassScan(fMeta.definingClassId)
            val p0 = maybePushClinit(ep, path, pc, fMeta.definingClassId) ?: return StepResult.YieldedOrTerminated
            if (hasActiveCacheableSummary(p0) && source.isDefinedInDex(fMeta.definingClassId) && !fMeta.isFinal) {
                markActiveSummariesUncacheable(p0)
            }

            var baseOut = p0.statics[fid]
            if (baseOut == null) {
                if (source.isDefinedInDex(fMeta.definingClassId)) {
                    val enc = source.classMeta(fMeta.definingClassId).staticInitialValues[fid]
                    baseOut = if (enc != null) {
                        encodedToSymVal(enc)
                    } else if (fMeta.definingClassId in p0.initClasses || source.getClinitMethodId(fMeta.definingClassId) < 0) {
                        defaultFieldValue(fMeta.typeDescriptor)
                    } else {
                        null
                    }
                } else {
                    val ownerDesc = source.classDescriptor(fMeta.definingClassId)
                    if (ownerDesc == "Ljava/lang/System;" && (fMeta.name == "out" || fMeta.name == "err")) {
                        val psOid = p0.nextAllocId
                        val flagKey = if (fMeta.name == "out") "\$isStdout" else "\$isStderr"
                        val psObj = HeapObj(
                            concreteClassId = source.internClassId("Ljava/io/PrintStream;"),
                            fields = mapOf(flagKey to SymVal.intConst(1L), "\$stdout" to SymVal.strConst(""))
                        )
                        val psVal = SymVal.obj(psOid)
                        return fallthroughStep(
                            ep, pc, p0,
                            regs = p0.regs.withReg(ins.regA, psVal),
                            heap = p0.heap.put(psOid, psObj),
                            statics = p0.statics.put(fid, psVal),
                            nextAllocId = psOid + 1
                        )
                    }
                    if (ownerDesc == "Ljava/net/Proxy;" && fMeta.name == "NO_PROXY") {
                        var curHeap = p0.heap
                        var curStatics = p0.statics
                        var curAlloc = p0.nextAllocId
                        val existingNoProxy = curStatics[RuntimeModels.SYNTH_PROXY_NO_PROXY_FID]
                        val proxyVal = if (existingNoProxy != null && existingNoProxy.objId >= 0 && existingNoProxy.objId in curHeap) {
                            existingNoProxy
                        } else {
                            val existingDirect = curStatics[RuntimeModels.SYNTH_PROXY_TYPE_DIRECT_FID]
                            val directVal = if (existingDirect != null && existingDirect.objId >= 0 && existingDirect.objId in curHeap) {
                                existingDirect
                            } else {
                                val typeOid = curAlloc++
                                curHeap = curHeap.put(
                                    typeOid,
                                    HeapObj(
                                        concreteClassId = source.internClassId("Ljava/net/Proxy\$Type;"),
                                        fields = mapOf("\$enumName" to SymVal.strConst("DIRECT"), "\$enumOrdinal" to SymVal.intConst(0L)),
                                        stringContent = "DIRECT"
                                    )
                                )
                                SymVal.obj(typeOid).also { curStatics = curStatics.put(RuntimeModels.SYNTH_PROXY_TYPE_DIRECT_FID, it) }
                            }
                            val proxyOid = curAlloc++
                            curHeap = curHeap.put(
                                proxyOid,
                                HeapObj(
                                    concreteClassId = source.internClassId("Ljava/net/Proxy;"),
                                    fields = mapOf("\$proxyType" to directVal)
                                )
                            )
                            SymVal.obj(proxyOid).also { curStatics = curStatics.put(RuntimeModels.SYNTH_PROXY_NO_PROXY_FID, it) }
                        }
                        return fallthroughStep(
                            ep, pc, p0,
                            regs = p0.regs.withReg(ins.regA, proxyVal),
                            heap = curHeap,
                            statics = curStatics.put(fid, proxyVal),
                            nextAllocId = curAlloc
                        )
                    }
                    if (ownerDesc == "Ljava/util/Collections;" &&
                        (fMeta.name == "EMPTY_LIST" || fMeta.name == "EMPTY_SET" || fMeta.name == "EMPTY_MAP")
                    ) {
                        val cDesc = when (fMeta.name) {
                            "EMPTY_SET" -> "Ljava/util/Set;"
                            "EMPTY_MAP" -> "Ljava/util/Map;"
                            else -> "Ljava/util/List;"
                        }
                        val emptyOid = p0.nextAllocId
                        val emptyObj = HeapObj(concreteClassId = source.internClassId(cDesc), flags = ObjFlags.FRESH_LOCAL_NEW)
                        val emptyVal = SymVal.obj(emptyOid)
                        return fallthroughStep(
                            ep, pc, p0,
                            regs = p0.regs.withReg(ins.regA, emptyVal),
                            heap = p0.heap.put(emptyOid, emptyObj),
                            statics = p0.statics.put(fid, emptyVal),
                            nextAllocId = emptyOid + 1
                        )
                    }
                    RuntimeModels.resolveBootEnumConstants(ownerDesc)?.let { bootConsts ->
                        val hit = bootConsts.firstOrNull { it.first == fMeta.name }
                        if (hit != null) {
                            val synthCacheFid = when {
                                ownerDesc == "Ljava/net/Proxy\$Type;" && hit.first == "DIRECT" ->
                                    RuntimeModels.SYNTH_PROXY_TYPE_DIRECT_FID
                                ownerDesc == "Landroid/util/JsonToken;" ->
                                    RuntimeModels.SYNTH_JSON_TOKEN_BASE_FID - hit.second
                                else -> 0
                            }
                            if (synthCacheFid != 0) {
                                val existingSynth = p0.statics[synthCacheFid]
                                if (existingSynth != null && existingSynth.objId >= 0 && existingSynth.objId in p0.heap) {
                                    return fallthroughStep(
                                        ep, pc, p0,
                                        regs = p0.regs.withReg(ins.regA, existingSynth),
                                        statics = p0.statics.put(fid, existingSynth)
                                    )
                                }
                            }
                            val eOid = p0.nextAllocId
                            val eObj = HeapObj(
                                concreteClassId = source.internClassId(ownerDesc),
                                fields = mapOf(
                                    "\$enumName" to SymVal.strConst(hit.first),
                                    "\$enumOrdinal" to SymVal.intConst(hit.second.toLong())
                                ),
                                stringContent = hit.first
                            )
                            val eVal = SymVal.obj(eOid)
                            val nextStatics = if (synthCacheFid != 0) {
                                p0.statics.put(fid, eVal).put(synthCacheFid, eVal)
                            } else {
                                p0.statics.put(fid, eVal)
                            }
                            return fallthroughStep(
                                ep, pc, p0,
                                regs = p0.regs.withReg(ins.regA, eVal),
                                heap = p0.heap.put(eOid, eObj),
                                statics = nextStatics,
                                nextAllocId = eOid + 1
                            )
                        }
                    }
                    if (ownerDesc == "Ljava/util/Locale;") {
                        val locOid = p0.nextAllocId
                        val locObj = HeapObj(
                            concreteClassId = source.internClassId("Ljava/util/Locale;"),
                            stringContent = fMeta.name
                        )
                        val locVal = SymVal.obj(locOid)
                        return fallthroughStep(
                            ep, pc, p0,
                            regs = p0.regs.withReg(ins.regA, locVal),
                            heap = p0.heap.put(locOid, locObj),
                            statics = p0.statics.put(fid, locVal),
                            nextAllocId = locOid + 1
                        )
                    }
                    if (ownerDesc == "Ljava/nio/charset/StandardCharsets;") {
                        val csName = when (fMeta.name) {
                            "UTF_8" -> "UTF-8"
                            "US_ASCII" -> "US-ASCII"
                            "ISO_8859_1" -> "ISO-8859-1"
                            "UTF_16" -> "UTF-16"
                            "UTF_16BE" -> "UTF-16BE"
                            "UTF_16LE" -> "UTF-16LE"
                            else -> null
                        }
                        if (csName != null) {
                            val csOid = p0.nextAllocId
                            val csObj = HeapObj(
                                concreteClassId = source.internClassId("Ljava/nio/charset/Charset;"),
                                stringContent = csName
                            )
                            val csVal = SymVal.obj(csOid)
                            return fallthroughStep(
                                ep, pc, p0,
                                regs = p0.regs.withReg(ins.regA, csVal),
                                heap = p0.heap.put(csOid, csObj),
                                statics = p0.statics.put(fid, csVal),
                                nextAllocId = csOid + 1
                            )
                        }
                    }
                    if ((ownerDesc == "Ljava/lang/String;" && fMeta.name == "CASE_INSENSITIVE_ORDER") ||
                        (ownerDesc == "Ljava/lang/Boolean;" && (fMeta.name == "TRUE" || fMeta.name == "FALSE")) ||
                        (ownerDesc == "Lorg/json/JSONObject;" && fMeta.name == "NULL") ||
                        (ownerDesc == "Landroid/net/Uri;" && fMeta.name == "EMPTY") ||
                        (ownerDesc == "Landroid/os/Bundle;" && fMeta.name == "EMPTY")
                    ) {
                        val isJsonNull = ownerDesc == "Lorg/json/JSONObject;" && fMeta.name == "NULL"
                        if (isJsonNull) {
                            val existingNull = p0.statics[RuntimeModels.SYNTH_JSON_NULL_FID]
                            if (existingNull != null && existingNull.objId >= 0 && existingNull.objId in p0.heap) {
                                return fallthroughStep(
                                    ep, pc, p0,
                                    regs = p0.regs.withReg(ins.regA, existingNull),
                                    statics = p0.statics.put(fid, existingNull)
                                )
                            }
                        }
                        val sOid = p0.nextAllocId
                        val sObj = when (ownerDesc) {
                            "Ljava/lang/String;" -> HeapObj(
                                concreteClassId = source.internClassId("Ljava/util/Comparator;"),
                                fields = mapOf("\$caseInsensitiveOrder" to SymVal.intConst(1L))
                            )
                            "Ljava/lang/Boolean;" -> {
                                val bVal = if (fMeta.name == "TRUE") 1L else 0L
                                HeapObj(
                                    concreteClassId = booleanBoxClassId,
                                    fields = mapOf("\$val" to SymVal.intConst(bVal))
                                )
                            }
                            "Lorg/json/JSONObject;" -> HeapObj(
                                concreteClassId = source.internClassId("Lorg/json/JSONObject\$1;"),
                                fields = mapOf("\$jsonNull" to SymVal.intConst(1L)),
                                stringContent = "null"
                            )
                            "Landroid/net/Uri;" -> HeapObj(
                                concreteClassId = source.internClassId("Landroid/net/Uri;"),
                                stringContent = ""
                            )
                            else -> HeapObj(
                                concreteClassId = source.internClassId("Landroid/os/Bundle;"),
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        }
                        val sVal = SymVal.obj(sOid)
                        val nextStatics = if (isJsonNull) {
                            p0.statics.put(fid, sVal).put(RuntimeModels.SYNTH_JSON_NULL_FID, sVal)
                        } else {
                            p0.statics.put(fid, sVal)
                        }
                        return fallthroughStep(
                            ep, pc, p0,
                            regs = p0.regs.withReg(ins.regA, sVal),
                            heap = p0.heap.put(sOid, sObj),
                            statics = nextStatics,
                            nextAllocId = sOid + 1
                        )
                    }
                    baseOut = resolveBootclasspathStaticField(fMeta.definingClassId, fMeta.name)
                }
            }

            val isKnownFinalStatic = baseOut != null &&
                (!source.isDefinedInDex(fMeta.definingClassId) ||
                    (fMeta.isFinal && (fMeta.definingClassId in p0.initClasses ||
                        fid in source.classMeta(fMeta.definingClassId).staticInitialValues)))
            return if (fid in p0.localWrittenStatics || isKnownFinalStatic) {
                fallthroughStep(ep, pc, p0, regs = p0.regs.withReg(ins.regA, baseOut ?: SymVal.UNKNOWN))
            } else {
                val baseObj = baseOut?.let { if (it.objId >= 0) p0.heap[it.objId] else null }
                val nextIns = p0.ir.instructions.getOrNull(nextPc)
                val expectedCastCid = if (nextIns != null && nextIns.op == IrOp.CHECK_CAST && nextIns.regA == ins.regA) {
                    nextIns.refId
                } else -1
                val hasCatchAtNextPc = expectedCastCid >= 0 &&
                    p0.ir.tryBlocks.any { nextPc in it.startIdx until it.endIdxExclusive }
                val cont = ChannelContinuation.RegWrite(
                    ep = ep,
                    basePath = p0,
                    destReg = ins.regA,
                    nextPc = nextPc,
                    fieldId = fid,
                    liveTaintMask = p0.regs.liveTaintMask(),
                    localObjClassId = baseObj?.concreteClassId ?: -1,
                    localObjFlags = baseObj?.flags ?: 0,
                    isStatic = true,
                    expectedCastCid = expectedCastCid,
                    hasCatchAtNextPc = hasCatchAtNextPc
                )
                val rawFacts = channels.registerReader(ChannelStore.fieldKey(fid, -1, -1), cont)
                val facts = filterAndOrderFieldFacts(rawFacts, null, expectedCastCid, hasCatchAtNextPc)
                if (facts.isEmpty()) {
                    fallthroughStep(ep, pc, p0, regs = p0.regs.withReg(ins.regA, baseOut ?: SymVal.UNKNOWN))
                } else {
                    markActiveSummariesUncacheable(p0)
                    deliverNextFromList(cont, facts, 0)
                    enqueuePath(ep, p0.copy(id = nextPathId++, pc = nextPc, regs = p0.regs.withReg(ins.regA, baseOut ?: SymVal.UNKNOWN), lazyNext = null))
                    StepResult.YieldedOrTerminated
                }
            }
        } else {
            val fid = source.resolveField(ins.refId)
            val fMeta = source.fieldMeta(fid)
            if (!isClassAccessibleFrom(source.fieldMeta(ins.refId).definingClassId, callerClassId) ||
                (fMeta.isDeclared && !isMemberAccessibleFrom(fMeta.definingClassId, fMeta.accessFlags, callerClassId))
            ) {
                return throwBootException(ep, path, pc, illegalAccessErrorClassId)
            }
            if (fMeta.isDeclared && !fMeta.isStatic) {
                return throwBootException(ep, path, pc, incompatibleClassChangeErrorClassId)
            }
            if (fMeta.isDeclared && fMeta.isFinal && callerClassId != fMeta.definingClassId) {
                return throwBootException(ep, path, pc, illegalAccessErrorClassId)
            }
            promoteClassScan(fMeta.definingClassId)
            val p0 = if (!(callerMeta.isClinit && callerClassId == fMeta.definingClassId)) {
                maybePushClinit(ep, path, pc, fMeta.definingClassId) ?: return StepResult.YieldedOrTerminated
            } else {
                path
            }
            val valReg = p0.regs.getOrUnknown(ins.regA)
            val nextHeap = if (valReg.objId >= 0) {
                markStaticEscapedAndPublish(valReg.objId, p0.heap, p0.channelHops)
            } else {
                p0.heap
            }
            val nextStatics = p0.statics.put(fid, valReg)
            val inClinit = callerMeta.isClinit || isCurrentlyClinit(p0)
            val nextWrittenStatics = if (!inClinit) p0.localWrittenStatics + fid else p0.localWrittenStatics
            recordStaticWriteOnFrames(p0, fid, valReg)
            if (!inClinit) {
                publishFieldChannel(fid, -1, valReg, nextHeap, p0.channelHops, ownerScopeId = -1)
            }
            val nextCrypto = if (valReg.objId >= 0) p0.cryptoState.markSslSocketEscaped(valReg.objId) else p0.cryptoState
            return fallthroughStep(ep, pc, p0, heap = nextHeap, statics = nextStatics, cryptoState = nextCrypto, writtenStatics = nextWrittenStatics)
        }
    }

    // ==================== Invoke & Call-Frame Handling ====================

    private fun parseProtoDescriptor(proto: String): Pair<List<String>, String> {
        val close = proto.indexOf(')')
        if (!proto.startsWith("(") || close < 0) return emptyList<String>() to "V"
        val params = ArrayList<String>(4)
        var i = 1
        while (i < close) {
            val start = i
            while (i < close && proto[i] == '[') i++
            if (i < close && proto[i] == 'L') {
                val semi = proto.indexOf(';', i)
                i = if (semi in (i + 1)..close) semi + 1 else close
            } else if (i < close) {
                i++
            }
            params.add(proto.substring(start, i))
        }
        val ret = if (close + 1 < proto.length) proto.substring(close + 1) else "V"
        return params to ret
    }

    private fun boxDescriptorForPrimitive(p: String): String? = when (p) {
        "Z" -> "Ljava/lang/Boolean;"
        "B" -> "Ljava/lang/Byte;"
        "C" -> "Ljava/lang/Character;"
        "S" -> "Ljava/lang/Short;"
        "I" -> "Ljava/lang/Integer;"
        "J" -> "Ljava/lang/Long;"
        "F" -> "Ljava/lang/Float;"
        "D" -> "Ljava/lang/Double;"
        else -> null
    }

    private fun primitiveDescriptorForBox(desc: String): String? = when (desc) {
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

    private fun widenPrimitiveVal(v: SymVal, fromP: String, toP: String): SymVal {
        if (fromP == toP) return v
        val bits = v.intVal ?: return SymVal.INT_UNKNOWN.withTaint(v.taint, v.sourceTags)
        val outBits = when (fromP) {
            "B", "S", "C", "I" -> {
                val iv = when (fromP) {
                    "B" -> bits.toInt().toByte().toInt()
                    "S" -> bits.toInt().toShort().toInt()
                    "C" -> bits.toInt().toChar().code
                    else -> bits.toInt()
                }
                when (toP) {
                    "S" -> iv.toShort().toLong()
                    "I" -> iv.toLong()
                    "J" -> iv.toLong()
                    "F" -> java.lang.Float.floatToRawIntBits(iv.toFloat()).toLong()
                    "D" -> java.lang.Double.doubleToRawLongBits(iv.toDouble())
                    else -> bits
                }
            }
            "J" -> when (toP) {
                "F" -> java.lang.Float.floatToRawIntBits(bits.toFloat()).toLong()
                "D" -> java.lang.Double.doubleToRawLongBits(bits.toDouble())
                else -> bits
            }
            "F" -> when (toP) {
                "D" -> java.lang.Double.doubleToRawLongBits(java.lang.Float.intBitsToFloat(bits.toInt()).toDouble())
                else -> bits
            }
            else -> bits
        }
        return SymVal.intConst(outBits, v.taint, v.sourceTags)
    }

    private fun canWidenPrimitive(fromP: String, toP: String): Boolean {
        if (fromP == toP) return true
        return when (fromP) {
            "B" -> toP == "S" || toP == "I" || toP == "J" || toP == "F" || toP == "D"
            "S", "C" -> toP == "I" || toP == "J" || toP == "F" || toP == "D"
            "I" -> toP == "J" || toP == "F" || toP == "D"
            "J" -> toP == "F" || toP == "D"
            "F" -> toP == "D"
            else -> false
        }
    }

    private fun canConvertMhType(fromDesc: String, toDesc: String): Boolean {
        if (fromDesc == toDesc || toDesc == "V" || fromDesc == "V") return true
        val fromPrim = fromDesc.length == 1
        val toPrim = toDesc.length == 1
        if (fromPrim && toPrim) return canWidenPrimitive(fromDesc, toDesc)
        if (fromPrim && !toPrim) {
            val box = boxDescriptorForPrimitive(fromDesc) ?: return false
            return toDesc == box ||
                toDesc == "Ljava/lang/Object;" ||
                toDesc == "Ljava/io/Serializable;" ||
                toDesc == "Ljava/lang/Comparable;" ||
                (toDesc == "Ljava/lang/Number;" && fromDesc != "Z" && fromDesc != "C")
        }
        if (!fromPrim && toPrim) {
            val unbox = primitiveDescriptorForBox(fromDesc)
            if (unbox != null) return canWidenPrimitive(unbox, toDesc)
            return fromDesc == "Ljava/lang/Object;" ||
                fromDesc == "Ljava/io/Serializable;" ||
                fromDesc == "Ljava/lang/Comparable;" ||
                (fromDesc == "Ljava/lang/Number;" && toDesc != "Z" && toDesc != "C")
        }
        return true
    }

    private fun defaultPolymorphicReturn(desc: String): SymVal? = when {
        desc == "V" -> null
        desc.length == 1 -> SymVal.intConst(0L)
        else -> SymVal.NULL
    }

    private fun adaptPolymorphicValChecked(
        v: SymVal,
        fromDesc: String,
        toDesc: String,
        heap: PersistentIntMap<HeapObj>,
        allocFn: () -> Int
    ): Triple<SymVal, PersistentIntMap<HeapObj>, Int> {
        if (toDesc == "V") return Triple(SymVal.UNKNOWN, heap, -1)
        if (fromDesc == "V") {
            return Triple(defaultPolymorphicReturn(toDesc) ?: SymVal.UNKNOWN, heap, -1)
        }
        val fromPrim = fromDesc.length == 1
        val toPrim = toDesc.length == 1
        if (fromDesc == toDesc) {
            if (!fromPrim && !v.isDefNull && toDesc != "Ljava/lang/Object;") {
                val valCid = when {
                    v.objId >= 0 -> heap[v.objId]?.concreteClassId ?: -1
                    v.strVal != null -> stringClassId
                    v.classId >= 0 -> classClassId
                    else -> -1
                }
                if (valCid >= 0 && !source.isSubclassOfId(valCid, source.internClassId(toDesc))) {
                    return Triple(SymVal.UNKNOWN, heap, classCastExClassId)
                }
            }
            return Triple(v, heap, -1)
        }
        if (fromPrim && toPrim) {
            return Triple(widenPrimitiveVal(v, fromDesc, toDesc), heap, -1)
        }
        if (!fromPrim && toPrim) {
            if (v.isDefNull) return Triple(SymVal.UNKNOWN, heap, npeClassId)
            val obj = if (v.objId >= 0) heap[v.objId] else null
            val boxDesc = if (obj != null && obj.concreteClassId >= 0) source.classDescriptor(obj.concreteClassId) else fromDesc
            val unboxedPrim = primitiveDescriptorForBox(boxDesc)
            if (unboxedPrim == null || !canWidenPrimitive(unboxedPrim, toDesc)) {
                return if (obj != null) {
                    Triple(SymVal.UNKNOWN, heap, classCastExClassId)
                } else {
                    Triple(SymVal.INT_UNKNOWN.withTaint(v.taint, v.sourceTags), heap, -1)
                }
            }
            val rawVal = obj?.fields?.get("\$val") ?: v
            return Triple(widenPrimitiveVal(rawVal, unboxedPrim, toDesc), heap, -1)
        }
        if (fromPrim && !toPrim) {
            val boxDesc = boxDescriptorForPrimitive(fromDesc) ?: return Triple(v, heap, -1)
            val oid = allocFn()
            val boxedHeap = heap.put(
                oid,
                HeapObj(
                    concreteClassId = source.internClassId(boxDesc),
                    fields = mapOf("\$val" to v)
                )
            )
            return Triple(SymVal.obj(oid, v.taint), boxedHeap, -1)
        }
        if (!v.isDefNull && toDesc != "Ljava/lang/Object;") {
            val valCid = when {
                v.objId >= 0 -> heap[v.objId]?.concreteClassId ?: -1
                v.strVal != null -> stringClassId
                v.classId >= 0 -> classClassId
                else -> -1
            }
            if (valCid >= 0 && !source.isSubclassOfId(valCid, source.internClassId(toDesc))) {
                return Triple(SymVal.UNKNOWN, heap, classCastExClassId)
            }
        }
        return Triple(v, heap, -1)
    }

    private fun executePolymorphicFieldAccessor(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        mhKind: String,
        ownerCid: Int,
        ownerDesc: String,
        fieldName: String,
        fieldTypeDesc: String,
        resolvedFieldId: Int,
        callSiteParams: List<String>,
        callSiteRet: String,
        logicalArgs: List<SymVal>
    ): StepResult {
        val nextPc = pc + 1
        val isStaticAcc = mhKind == "sget" || mhKind == "sput"
        val isGet = mhKind == "sget" || mhKind == "iget"
        val p0 = if (isStaticAcc) {
            val callerMeta = source.methodMeta(path.methodId)
            if (!(callerMeta.isClinit && callerMeta.definingClassId == ownerCid)) {
                maybePushClinit(ep, path, pc, ownerCid) ?: return StepResult.YieldedOrTerminated
            } else path
        } else path

        var curHeap = p0.heap
        var curStatics = p0.statics
        var curWrittenStatics = p0.localWrittenStatics
        var curWrittenThis = p0.localWrittenThisFields
        var allocCounter = p0.nextAllocId
        val allocFn = { allocCounter++ }

        val fid = if (resolvedFieldId >= 0) {
            source.resolveField(resolvedFieldId)
        } else if (source.isDefinedInDex(ownerCid)) {
            source.classMeta(ownerCid).fieldIds.firstOrNull { source.fieldMeta(it).name == fieldName } ?: -1
        } else -1

        if (isStaticAcc) {
            if (isGet) {
                if (fid >= 0 && hasActiveCacheableSummary(p0) && source.isDefinedInDex(ownerCid) && !source.fieldMeta(fid).isFinal) {
                    markActiveSummariesUncacheable(p0)
                }
                var rawVal = if (fid >= 0) curStatics[fid] else null
                if (rawVal == null && fid >= 0 && source.isDefinedInDex(ownerCid)) {
                    val enc = source.classMeta(ownerCid).staticInitialValues[fid]
                    rawVal = if (enc != null) encodedToSymVal(enc) else defaultFieldValue(fieldTypeDesc)
                }
                val (retVal, h1, errCid) = adaptPolymorphicValChecked(
                    rawVal ?: SymVal.UNKNOWN, fieldTypeDesc, callSiteRet, curHeap, allocFn
                )
                if (errCid >= 0) return throwBootException(ep, p0.copy(heap = h1, nextAllocId = allocCounter), pc, errCid)
                val finalRet = if (callSiteRet == "V") null else clampReturnRange(retVal, callSiteRet)
                return StepResult.Continue(
                    p0.copy(
                        pc = nextPc,
                        regs = p0.regs.withResult(finalRet),
                        heap = h1,
                        nextAllocId = allocCounter,
                        lastCmp = null,
                        lastCharPred = null,
                        pendingCharSafeReg = -1
                    )
                )
            } else {
                val rawArg = logicalArgs.getOrNull(1) ?: SymVal.UNKNOWN
                val fromDesc = callSiteParams.getOrNull(0) ?: fieldTypeDesc
                val (adapted, h1, errCid) = adaptPolymorphicValChecked(rawArg, fromDesc, fieldTypeDesc, curHeap, allocFn)
                if (errCid >= 0) return throwBootException(ep, p0.copy(heap = h1, nextAllocId = allocCounter), pc, errCid)
                curHeap = if (adapted.objId >= 0) markStaticEscapedAndPublish(adapted.objId, h1, p0.channelHops) else h1
                if (fid >= 0) {
                    curStatics = curStatics.put(fid, adapted)
                    curWrittenStatics = curWrittenStatics + fid
                    recordStaticWriteOnFrames(p0, fid, adapted)
                }
                val finalRet = defaultPolymorphicReturn(callSiteRet)
                return StepResult.Continue(
                    p0.copy(
                        pc = nextPc,
                        regs = p0.regs.withResult(finalRet),
                        heap = curHeap,
                        statics = curStatics,
                        localWrittenStatics = curWrittenStatics,
                        nextAllocId = allocCounter,
                        lastCmp = null,
                        lastCharPred = null,
                        pendingCharSafeReg = -1
                    )
                )
            }
        } else {
            val recv = logicalArgs.getOrNull(1) ?: SymVal.UNKNOWN
            if (recv.isDefNull) return throwBootException(ep, p0, pc, npeClassId)
            val recvFromDesc = callSiteParams.getOrNull(0) ?: ownerDesc
            val (aRecv, hRecv, recvErr) = adaptPolymorphicValChecked(recv, recvFromDesc, ownerDesc, curHeap, allocFn)
            if (recvErr >= 0) return throwBootException(ep, p0.copy(heap = hRecv, nextAllocId = allocCounter), pc, recvErr)
            curHeap = hRecv
            if (isGet) {
                val obj = if (aRecv.objId >= 0) curHeap[aRecv.objId] else null
                val rawVal = obj?.fields?.get(fieldName) ?: defaultFieldValue(fieldTypeDesc)
                val (retVal, h1, errCid) = adaptPolymorphicValChecked(rawVal, fieldTypeDesc, callSiteRet, curHeap, allocFn)
                if (errCid >= 0) return throwBootException(ep, p0.copy(heap = h1, nextAllocId = allocCounter), pc, errCid)
                val finalRet = if (callSiteRet == "V") null else clampReturnRange(retVal, callSiteRet)
                return StepResult.Continue(
                    p0.copy(
                        pc = nextPc,
                        regs = p0.regs.withResult(finalRet),
                        heap = h1,
                        nextAllocId = allocCounter,
                        lastCmp = null,
                        lastCharPred = null,
                        pendingCharSafeReg = -1
                    )
                )
            } else {
                val rawArg = logicalArgs.getOrNull(2) ?: SymVal.UNKNOWN
                val fromDesc = callSiteParams.getOrNull(1) ?: fieldTypeDesc
                val (adapted, h1, errCid) = adaptPolymorphicValChecked(rawArg, fromDesc, fieldTypeDesc, curHeap, allocFn)
                if (errCid >= 0) return throwBootException(ep, p0.copy(heap = h1, nextAllocId = allocCounter), pc, errCid)
                curHeap = h1
                if (aRecv.objId >= 0) {
                    checkSummaryExternalMutation(p0, aRecv.objId)
                    curHeap[aRecv.objId]?.let { obj ->
                        curHeap = curHeap.put(aRecv.objId, obj.copy(fields = obj.fields + (fieldName to adapted)))
                    }
                    if (fid >= 0 && aRecv.objId == p0.entryThisObjId && !isCurrentlyPreInit(p0)) {
                        curWrittenThis = curWrittenThis + fid
                    }
                }
                val finalRet = defaultPolymorphicReturn(callSiteRet)
                return StepResult.Continue(
                    p0.copy(
                        pc = nextPc,
                        regs = p0.regs.withResult(finalRet),
                        heap = curHeap,
                        localWrittenThisFields = curWrittenThis,
                        nextAllocId = allocCounter,
                        lastCmp = null,
                        lastCharPred = null,
                        pendingCharSafeReg = -1
                    )
                )
            }
        }
    }

    private fun executeInvokePolymorphic(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        ins: IrInstr
    ): StepResult {
        val nextPc = pc + 1
        val protoStr = if (ins.targetIdx >= 0) source.stringValue(ins.targetIdx) else "()Ljava/lang/Object;"
        val (callSiteParams, callSiteRet) = parseProtoDescriptor(protoStr)
        val logicalArgs = extractLogicalArgs(ins.args ?: EMPTY_INTS, isStatic = false, callSiteParams.toTypedArray(), path.regs)
        val mhVal = logicalArgs.firstOrNull()
        if (mhVal == null || mhVal.isDefNull) {
            return throwBootException(ep, path, pc, npeClassId)
        }
        val mhObj = if (mhVal.objId >= 0) path.heap[mhVal.objId] else null
        val mhKind = mhObj?.fields?.get("\$mhKind")?.strVal
        val ownerCid = mhObj?.fields?.get("\$mhOwner")?.classId ?: -1
        val targetName = mhObj?.fields?.get("\$mhName")?.strVal
        val mtObj = mhObj?.fields?.get("\$mhType")?.objId?.takeIf { it >= 0 }?.let { path.heap[it] }
        if (mhKind == null || ownerCid < 0 || targetName == null || mtObj == null) {
            val ret = if (callSiteRet == "V") null else SymVal.UNKNOWN
            return StepResult.Continue(path.copy(pc = nextPc, regs = path.regs.withResult(ret), lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
        }

        val targetOwnerDesc = source.classDescriptor(ownerCid)
        val targetRetCid = mtObj.fields["\$retType"]?.classId ?: -1
        val targetRetDesc = if (targetRetCid >= 0) source.classDescriptor(targetRetCid) else "V"
        val targetParamDescs = mtObj.listEntries.map { sv ->
            if (sv.classId >= 0) source.classDescriptor(sv.classId) else "Ljava/lang/Object;"
        }

        val isExactInvoke = source.methodMeta(ins.refId).name == "invokeExact"
        val isFieldAcc = mhKind == "iget" || mhKind == "iput" || mhKind == "sget" || mhKind == "sput"
        val isTargetStatic = mhKind == "static"
        val isTargetCtor = mhKind == "constructor"

        // Compute the handle's exact MethodType (params -> ret) for invokeExact/invoke checks
        val handleParams: List<String>
        val handleRet: String
        when {
            isFieldAcc -> {
                handleParams = targetParamDescs
                handleRet = targetRetDesc
            }
            isTargetStatic -> {
                handleParams = targetParamDescs
                handleRet = targetRetDesc
            }
            isTargetCtor -> {
                handleParams = targetParamDescs
                handleRet = targetOwnerDesc
            }
            else -> {
                handleParams = ArrayList<String>(targetParamDescs.size + 1).apply {
                    add(targetOwnerDesc)
                    addAll(targetParamDescs)
                }
                handleRet = targetRetDesc
            }
        }

        if (isExactInvoke) {
            if (callSiteParams.size != handleParams.size || callSiteRet != handleRet ||
                callSiteParams.indices.any { callSiteParams[it] != handleParams[it] }
            ) {
                return throwBootException(ep, path, pc, wrongMethodTypeExClassId)
            }
        } else {
            if (callSiteParams.size != handleParams.size ||
                !canConvertMhType(handleRet, callSiteRet) ||
                callSiteParams.indices.any { !canConvertMhType(callSiteParams[it], handleParams[it]) }
            ) {
                return throwBootException(ep, path, pc, wrongMethodTypeExClassId)
            }
        }

        if (isFieldAcc) {
            val fieldTypeCid = mhObj.fields["\$mhFieldType"]?.classId ?: -1
            val fieldTypeDesc = if (fieldTypeCid >= 0) source.classDescriptor(fieldTypeCid) else {
                if (mhKind == "sget" || mhKind == "iget") targetRetDesc else targetParamDescs.lastOrNull() ?: "Ljava/lang/Object;"
            }
            return executePolymorphicFieldAccessor(
                ep = ep,
                path = path,
                pc = pc,
                mhKind = mhKind,
                ownerCid = ownerCid,
                ownerDesc = targetOwnerDesc,
                fieldName = targetName,
                fieldTypeDesc = fieldTypeDesc,
                resolvedFieldId = mhObj.fields["\$mhFieldId"]?.intVal?.toInt() ?: -1,
                callSiteParams = callSiteParams,
                callSiteRet = callSiteRet,
                logicalArgs = logicalArgs
            )
        }

        var curHeap = path.heap
        var allocCounter = path.nextAllocId
        val allocFn = { allocCounter++ }

        val adaptedArgs = ArrayList<SymVal>(targetParamDescs.size + 1)
        var overrideRet: SymVal? = null
        val argOffset: Int
        when {
            isTargetStatic -> argOffset = 1
            isTargetCtor -> {
                val newOid = allocFn()
                curHeap = curHeap.put(newOid, HeapObj(concreteClassId = ownerCid, flags = ObjFlags.FRESH_LOCAL_NEW))
                val newObjVal = SymVal.obj(newOid)
                adaptedArgs.add(newObjVal)
                overrideRet = newObjVal
                argOffset = 1
            }
            else -> {
                val recv = logicalArgs.getOrNull(1) ?: SymVal.UNKNOWN
                if (recv.isDefNull) return throwBootException(ep, path, pc, npeClassId)
                val recvFromDesc = callSiteParams.getOrNull(0) ?: targetOwnerDesc
                val (aRecv, h1, errCid) = adaptPolymorphicValChecked(recv, recvFromDesc, targetOwnerDesc, curHeap, allocFn)
                if (errCid >= 0) return throwBootException(ep, path.copy(heap = h1, nextAllocId = allocCounter), pc, errCid)
                curHeap = h1
                adaptedArgs.add(aRecv)
                argOffset = 2
            }
        }

        for (k in targetParamDescs.indices) {
            val raw = logicalArgs.getOrNull(argOffset + k) ?: SymVal.UNKNOWN
            val fromDesc = callSiteParams.getOrNull(argOffset - 1 + k) ?: targetParamDescs[k]
            val (aVal, hNext, errCid) = adaptPolymorphicValChecked(raw, fromDesc, targetParamDescs[k], curHeap, allocFn)
            if (errCid >= 0) return throwBootException(ep, path.copy(heap = hNext, nextAllocId = allocCounter), pc, errCid)
            curHeap = hNext
            adaptedArgs.add(aVal)
        }

        val targetMid = source.internMethodDescriptor(targetOwnerDesc, targetName, targetParamDescs, targetRetDesc)
        val targetInvokeKind = when (mhKind) {
            "static" -> InvokeKind.STATIC
            "constructor", "special" -> InvokeKind.DIRECT
            else -> InvokeKind.VIRTUAL
        }
        val callerMeta = source.methodMeta(path.methodId)
        val callerClassId = callerMeta.definingClassId

        val outcome = runtimeModels.tryModelInvoke(
            callerMethodId = path.methodId,
            callerClassId = callerClassId,
            rootMethodId = ep.rootMethodId,
            rootClassId = ep.effectiveRootClassId,
            instrIdx = pc,
            calleeMethodId = targetMid,
            invokeKind = targetInvokeKind,
            args = adaptedArgs,
            heap = curHeap,
            statics = path.statics,
            cryptoState = path.cryptoState,
            emitSinks = path.emitSinks,
            allocSiteId = allocFn,
            stackMethodIds = { buildPathStackMethodIds(path) }
        )
        when (outcome) {
            is ModelOutcome.Handled -> {
                var outHeap = outcome.heap
                val rawRet = overrideRet ?: outcome.returnVals.firstOrNull() ?: SymVal.UNKNOWN
                val finalRet = if (callSiteRet == "V") {
                    null
                } else {
                    val (adaptedRet, h2, errCid) = adaptPolymorphicValChecked(rawRet, handleRet, callSiteRet, outHeap, allocFn)
                    if (errCid >= 0) return throwBootException(ep, path.copy(heap = h2, nextAllocId = allocCounter), pc, errCid)
                    outHeap = h2
                    clampReturnRange(adaptedRet, callSiteRet)
                }
                return StepResult.Continue(
                    path.copy(
                        pc = nextPc,
                        regs = path.regs.withResult(finalRet),
                        heap = outHeap,
                        statics = outcome.statics,
                        cryptoState = outcome.cryptoState,
                        nextAllocId = allocCounter,
                        lastCmp = null,
                        lastCharPred = null,
                        pendingCharSafeReg = -1
                    )
                )
            }
            is ModelOutcome.Throws -> {
                val exOid = allocFn()
                val exHeap = outcome.heap.put(exOid, HeapObj(concreteClassId = outcome.exceptionClassId))
                unwindException(ep, path.copy(heap = exHeap, statics = outcome.statics, cryptoState = outcome.cryptoState, nextAllocId = allocCounter), pc, SymVal.obj(exOid))
                return StepResult.YieldedOrTerminated
            }
            is ModelOutcome.DispatchDex -> {
                return dispatchDexTargets(
                    ep = ep,
                    path = path.copy(heap = outcome.heap, statics = outcome.statics, cryptoState = outcome.cryptoState, nextAllocId = allocCounter),
                    pc = pc,
                    targets = outcome.targetMethodIds,
                    callArgs = outcome.callArgs,
                    isVoidReturn = callSiteRet == "V",
                    overrideReturnVal = overrideRet ?: outcome.overrideReturnVal
                )
            }
            ModelOutcome.NotModeled -> {
                val pUpdated = path.copy(heap = curHeap, nextAllocId = allocCounter)
                val (targets, linkageErrCid) = resolveDexTargetsOrError(
                    targetInvokeKind, targetMid, callerClassId, adaptedArgs, curHeap,
                    curMethodId = pUpdated.methodId, callerStack = pUpdated.callerStack,
                    checkAccess = false
                )
                if (linkageErrCid >= 0) return throwBootException(ep, pUpdated, pc, linkageErrCid)
                if (targets.isNotEmpty()) {
                    return dispatchDexTargets(
                        ep = ep,
                        path = pUpdated,
                        pc = pc,
                        targets = targets,
                        callArgs = adaptedArgs,
                        isVoidReturn = callSiteRet == "V",
                        overrideReturnVal = overrideRet,
                        boxReturnPrimitive = handleRet.length == 1 && handleRet != "V" && callSiteRet.length > 1
                    )
                }
                val ret = if (callSiteRet == "V") null else SymVal.UNKNOWN
                return StepResult.Continue(pUpdated.copy(pc = nextPc, regs = pUpdated.regs.withResult(ret), lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
            }
        }
    }

    private fun handleModeledOutcome(
        ep: EntrypointQueue,
        p0: ExecPath,
        pc: Int,
        ins: IrInstr,
        mMeta: IrMethodMeta,
        ownerDesc: String,
        logicalArgs: List<SymVal>,
        outcome: ModelOutcome.Handled,
        initialAllocCounter: Int
    ): StepResult {
        val nextPc = pc + 1
        val pAfterInit = if (outcome.initClassId >= 0) {
            maybePushClinit(ep, p0, pc, outcome.initClassId) ?: return StepResult.YieldedOrTerminated
        } else {
            p0
        }
        if (pAfterInit !== p0) {
            return StepResult.Continue(pAfterInit, checkCoverage = false, skipCoverage = true)
        }
        val effHeap = outcome.heap
        val effStatics = outcome.statics
        var allocCounter = initialAllocCounter
        if (pAfterInit.callerStack != null) {
            checkSummaryBootCall(pAfterInit, ownerDesc, mMeta.name, logicalArgs, outcome)
        }
        if (outcome.publishedChannels.isNotEmpty()) {
            for ((chKey, chVal) in outcome.publishedChannels) {
                publishChannel(chKey, chVal, effHeap, pAfterInit.channelHops)
            }
        }
        if (outcome.channelBridges.isNotEmpty()) {
            for ((fromKey, toKey) in outcome.channelBridges) {
                bridgeChannel(fromKey, toKey, pAfterInit.channelHops)
            }
        }
        if (outcome.registeredDynamicReceiverClassId >= 0 ||
            outcome.wakeupPrefListeners.isNotEmpty() ||
            outcome.registeredJsBridgeClassId >= 0 ||
            outcome.registeredLifecycleCallbackClassId >= 0 ||
            outcome.attachedFragments.isNotEmpty() ||
            outcome.registeredCallbacks.isNotEmpty() ||
            outcome.registeredProxies.isNotEmpty()
        ) {
            allocCounter = processHandledRegistrations(ep, p0, outcome, allocCounter)
        }
        val effAllocCounter = maxOf(allocCounter, pAfterInit.nextAllocId)

        if (ins.canThrow && outcome.mayThrow) {
            enqueueImplicitExceptionEdges(ep, p0, pc, allowArrayOob = outcome.mayThrowArrayOob)
        }

        val retDesc = mMeta.returnDescriptor
        val isVoid = retDesc == "V"
        val charSafeReg = if (ownerDesc == "Ljava/lang/Character;" &&
            (mMeta.name == "isLetter" || mMeta.name == "isDigit" || mMeta.name == "isLetterOrDigit" || mMeta.name == "isAlphabetic") &&
            ins.args?.isNotEmpty() == true &&
            outcome.returnVals.size == 1 &&
            outcome.returnVals[0].intVal == null
        ) ins.args[0] else -1

        if (outcome.readChannelKeys.isEmpty()) {
            if (!isVoid && outcome.returnVals.size == 1) {
                val rv = clampReturnRange(outcome.returnVals[0], retDesc)
                return StepResult.Continue(
                    pAfterInit.copy(
                        pc = nextPc,
                        regs = pAfterInit.regs.withResult(rv),
                        heap = effHeap,
                        statics = effStatics,
                        cryptoState = outcome.cryptoState,
                        nextAllocId = effAllocCounter,
                        lazyNext = null,
                        lastCmp = null,
                        lastCharPred = null,
                        pendingCharSafeReg = charSafeReg
                    )
                )
            }
            if (isVoid && ownerDesc != "Ljava/util/concurrent/locks/LockSupport;") {
                return StepResult.Continue(
                    pAfterInit.copy(
                        pc = nextPc,
                        regs = pAfterInit.regs.withResult(null),
                        heap = effHeap,
                        statics = effStatics,
                        cryptoState = outcome.cryptoState,
                        nextAllocId = effAllocCounter,
                        lazyNext = null,
                        lastCmp = null,
                        lastCharPred = null,
                        pendingCharSafeReg = charSafeReg
                    )
                )
            }
        }

        val baseAfter = pAfterInit.copy(
            pc = nextPc,
            heap = effHeap,
            statics = effStatics,
            cryptoState = outcome.cryptoState,
            nextAllocId = effAllocCounter,
            lazyNext = null,
            lastCmp = null,
            lastCharPred = null,
            pendingCharSafeReg = charSafeReg
        )

        if (outcome.readChannelKeys.isNotEmpty() && !isVoid) {
            val cont = ChannelContinuation.InvokeResult(
                ep = ep,
                baseAfterPath = baseAfter,
                baseTaint = outcome.readBaseTaint,
                baseTag = outcome.readBaseTag,
                extraKey = outcome.readExtraKey,
                ownerClassId = outcome.readOwnerClassId,
                asIncomingParcelable = outcome.readAsIncomingParcelable,
                liveTaintMask = baseAfter.regs.liveTaintMask()
            )
            val existingFacts = LinkedHashSet<ChannelStore.ChannelFact>()
            for (ck in outcome.readChannelKeys) {
                existingFacts.addAll(channels.registerReader(ck, cont))
            }
            if (existingFacts.isEmpty() && outcome.returnVals.size == 1) {
                return StepResult.Continue(baseAfter.copy(regs = baseAfter.regs.withResult(clampReturnRange(outcome.returnVals[0], retDesc))))
            }
            if (existingFacts.isNotEmpty()) {
                deliverNextFromList(cont, existingFacts.toList(), 0)
            }
            val orderedRvs = outcome.returnVals.map { clampReturnRange(it, retDesc) }.let { list ->
                if (list.size > 1) list.sortedByDescending { TaintBits.hasSecurityTaint(DomainOps.combinedTaint(it, baseAfter.heap)) } else list
            }
            deliverNextSymValChoice(ep, baseAfter, destReg = -1, nextPc = nextPc, choices = orderedRvs, startIdx = 0)
            return StepResult.YieldedOrTerminated
        }

        if (isVoid) {
            if (ownerDesc == "Ljava/util/concurrent/locks/LockSupport;" &&
                (mMeta.name == "park" || mMeta.name == "parkNanos" || mMeta.name == "parkUntil")
            ) {
                var sf = baseAfter.callerStack
                var popped = 1
                while (sf != null && !sf.isThreadStartFrame) {
                    sf = sf.parent
                    popped++
                }
                if (sf != null) {
                    val resumed = baseAfter.copy(
                        id = nextPathId++,
                        methodId = sf.callerMethodId,
                        ir = sf.callerIr,
                        pc = sf.returnPc,
                        regs = if (sf.isVoidReturn) sf.regs.withResult(null) else sf.regs.withResult(sf.overrideReturnVal ?: SymVal.UNKNOWN),
                        heldMonitors = sf.savedMonitors ?: baseAfter.heldMonitors,
                        syncLockOid = sf.callerSyncLockOid,
                        callerStack = sf.parent,
                        callDepth = (baseAfter.callDepth - popped).coerceAtLeast(0),
                        emitSinks = sf.emitSinks,
                        localWrittenThisFields = sf.localWrittenThisFields,
                        localWrittenStatics = sf.localWrittenStatics,
                        entryFpHi = sf.callerEntryFpHi,
                        entryFpLo = sf.callerEntryFpLo,
                        isSecondary = false,
                        revisitCount = 0,
                        choiceRank = 0,
                        lazyNext = null,
                        lastCmp = null,
                        lastCharPred = null,
                        pendingCharSafeReg = -1
                    )
                    enqueuePath(ep, resumed, checkCoverage = true)
                    return StepResult.YieldedOrTerminated
                }
                if (baseAfter.callerStack == null && source.methodMeta(baseAfter.methodId).name == "run") {
                    return StepResult.YieldedOrTerminated
                }
            }
            return StepResult.Continue(baseAfter.copy(regs = baseAfter.regs.withResult(null)))
        }
        if (outcome.returnVals.size == 1) {
            return StepResult.Continue(baseAfter.copy(regs = baseAfter.regs.withResult(clampReturnRange(outcome.returnVals[0], retDesc))))
        }
        val orderedRvs = outcome.returnVals.map { clampReturnRange(it, retDesc) }
            .sortedByDescending { TaintBits.hasSecurityTaint(DomainOps.combinedTaint(it, baseAfter.heap)) }
        deliverNextSymValChoice(ep, baseAfter, destReg = -1, nextPc = nextPc, choices = orderedRvs, startIdx = 0)
        return StepResult.YieldedOrTerminated
    }

    private fun processHandledRegistrations(
        ep: EntrypointQueue,
        p0: ExecPath,
        outcome: ModelOutcome.Handled,
        initialAllocCounter: Int
    ): Int {
        var allocCounter = initialAllocCounter
        if (outcome.registeredDynamicReceiverClassId >= 0) {
            val recCid = outcome.registeredDynamicReceiverClassId
            channels.recordDynamicReceiver(recCid)
            promoteClassScan(recCid)
            if (source.isDefinedInDex(recCid)) {
                for (mid in source.classMeta(recCid).methodIds) {
                    if (source.methodMeta(mid).name == "onReceive") {
                        enqueueEntrypoint(mid, SchedGroup.PRIMARY, emitSinks = true, receiverClassId = recCid)
                    }
                }
            }
        }
        if (outcome.wakeupPrefListeners.isNotEmpty()) {
            for (lcid in outcome.wakeupPrefListeners) {
                promoteClassScan(lcid)
                if (source.isDefinedInDex(lcid)) {
                    for (mid in source.classMeta(lcid).methodIds) {
                        if (source.methodMeta(mid).name == "onSharedPreferenceChanged") {
                            enqueueEntrypoint(mid, SchedGroup.CALLBACK, emitSinks = true, receiverClassId = lcid)
                        }
                    }
                }
            }
        }

        if (outcome.registeredJsBridgeClassId >= 0) {
            val bridgeCid = outcome.registeredJsBridgeClassId
            channels.recordJsBridge(bridgeCid)
            promoteClassScan(bridgeCid)
            if (source.isDefinedInDex(bridgeCid)) {
                val legacyAllPublic = resources.manifest.targetSdkVersion in 1..16
                val bridgeObjId = outcome.registeredJsBridgeObjId
                val snap = if (bridgeObjId >= 0) {
                    ReceiverSnapshot(bridgeObjId, outcome.heap, outcome.statics, p0.initClasses, allocCounter)
                } else null
                for (mid in source.classMeta(bridgeCid).methodIds) {
                    val pm = source.methodMeta(mid)
                    if (pm.isStatic || pm.isConstructor || pm.isClinit || !pm.hasImplementation) continue
                    val isJsCallable = pm.annotations.any { it.typeDescriptor == "Landroid/webkit/JavascriptInterface;" } ||
                        (legacyAllPublic && pm.isPublic)
                    if (isJsCallable) {
                        if (snap != null) {
                            val snapKey = (mid.toLong() shl 32) or (snap.hashCode().toLong() and 0xFFFFFFFFL)
                            if (scheduledStandaloneSnaps.add(snapKey)) {
                                enqueueEntrypoint(mid, SchedGroup.PRIMARY, emitSinks = true, receiverClassId = bridgeCid, snapshot = snap)
                            }
                        } else {
                            enqueueEntrypoint(mid, SchedGroup.PRIMARY, emitSinks = true, receiverClassId = bridgeCid)
                        }
                    }
                }
            }
        }

        if (outcome.registeredLifecycleCallbackClassId >= 0) {
            val cbCid = outcome.registeredLifecycleCallbackClassId
            promoteClassScan(cbCid)
            if (source.isDefinedInDex(cbCid)) {
                val cbObjId = outcome.registeredLifecycleCallbackObjId
                val snap = if (cbObjId >= 0) {
                    ReceiverSnapshot(cbObjId, outcome.heap, outcome.statics, p0.initClasses, allocCounter)
                } else null
                for (mid in source.classMeta(cbCid).methodIds) {
                    val pm = source.methodMeta(mid)
                    if (!pm.isStatic && pm.hasImplementation && pm.name in ACTIVITY_LIFECYCLE_CALLBACK_NAMES) {
                        if (snap != null) {
                            val snapKey = (mid.toLong() shl 32) or (snap.hashCode().toLong() and 0xFFFFFFFFL)
                            if (scheduledStandaloneSnaps.add(snapKey)) {
                                enqueueEntrypoint(mid, SchedGroup.CALLBACK, emitSinks = true, receiverClassId = cbCid, snapshot = snap)
                            }
                        } else {
                            enqueueEntrypoint(mid, SchedGroup.CALLBACK, emitSinks = true, receiverClassId = cbCid)
                        }
                    }
                }
            }
        }

        if (outcome.attachedFragments.isNotEmpty()) {
            for (af in outcome.attachedFragments) {
                val fragCid = af.classId
                val hostActVal = af.hostActivityVal
                if (!source.isDefinedInDex(fragCid)) continue
                promoteClassScan(fragCid)
                val hostCid = if (hostActVal.objId >= 0) outcome.heap[hostActVal.objId]?.concreteClassId ?: -1 else -1
                val ownerCompCid = if (ep.hostComponentClassId >= 0) ep.hostComponentClassId else if (hostCid >= 0) hostCid else ep.rootClassId
                val pairKey = (ownerCompCid.toLong() shl 32) or (fragCid.toLong() and 0xFFFFFFFFL)
                if (!scheduledInflatedFragments.add(pairKey)) continue
                val existingObj = if (af.existingObjId >= 0) outcome.heap[af.existingObjId] else null
                val fragOid: Int
                val fragHeap: PersistentIntMap<HeapObj>
                val needPreInit: Boolean
                if (existingObj != null) {
                    fragOid = af.existingObjId
                    fragHeap = outcome.heap.put(
                        fragOid,
                        existingObj.copy(
                            fields = existingObj.fields + ("\$activity" to hostActVal) + ("mActivity" to hostActVal)
                        )
                    )
                    needPreInit = false
                } else {
                    fragOid = allocCounter++
                    fragHeap = outcome.heap.put(
                        fragOid,
                        HeapObj(
                            concreteClassId = fragCid,
                            fields = mapOf("\$activity" to hostActVal, "mActivity" to hostActVal)
                        )
                    )
                    needPreInit = true
                }
                val snap = ReceiverSnapshot(
                    thisObjId = fragOid,
                    heap = fragHeap,
                    statics = outcome.statics,
                    initClasses = p0.initClasses,
                    nextAllocId = allocCounter,
                    hostActivityVal = hostActVal,
                    runPreInit = needPreInit
                )
                val fragEntries = ArrayList<Pair<Int, Int>>()
                for (mid in source.classMeta(fragCid).methodIds) {
                    val pm = source.methodMeta(mid)
                    if (!pm.isStatic && pm.hasImplementation &&
                        (pm.name in FRAGMENT_LIFECYCLE_METHODS || isEntrypointMethod(pm))
                    ) {
                        val order = FRAGMENT_LIFECYCLE_ORDER[pm.name] ?: 99
                        fragEntries.add(mid to order)
                    }
                }
                fragEntries.sortBy { it.second }
                for ((mid, _) in fragEntries) {
                    enqueueEntrypoint(
                        methodId = mid,
                        group = SchedGroup.PRIMARY,
                        emitSinks = true,
                        receiverClassId = fragCid,
                        snapshot = snap,
                        hostComponentClassId = ownerCompCid
                    )
                }
            }
        }

        if (outcome.registeredCallbacks.isNotEmpty()) {
            val ownerCompCid = ep.effectiveRootClassId
            for (cb in outcome.registeredCallbacks) {
                val lcid = cb.classId
                val loid = cb.objId
                if (lcid < 0 || loid < 0 || !source.isDefinedInDex(lcid)) continue
                promoteClassScan(lcid)
                val lObj = outcome.heap[loid]
                var fieldHash = 17
                if (lObj != null) {
                    for ((k, fv) in lObj.fields) {
                        fieldHash = 31 * fieldHash + k.hashCode()
                        fieldHash = 31 * fieldHash + (DomainOps.stringOf(fv, outcome.heap)?.hashCode() ?: 0)
                        fieldHash = 31 * fieldHash + (fv.intVal?.hashCode() ?: 0)
                        fieldHash = 31 * fieldHash + fv.classId
                        fieldHash = 31 * fieldHash + DomainOps.combinedTaint(fv, outcome.heap).hashCode()
                        if (fv.objId >= 0) {
                            fieldHash = 31 * fieldHash + (outcome.heap[fv.objId]?.concreteClassId ?: -1)
                        }
                    }
                }
                val snap = ReceiverSnapshot(loid, outcome.heap, outcome.statics, p0.initClasses, allocCounter)
                for (mid in source.classMeta(lcid).methodIds) {
                    val pm = source.methodMeta(mid)
                    if (!pm.isStatic && pm.hasImplementation && pm.name == cb.methodName) {
                        val dedupKey = (mid.toLong() shl 32) or (((ownerCompCid * 31) xor fieldHash).toLong() and 0xFFFFFFFFL)
                        if (scheduledClickListeners.add(dedupKey)) {
                            enqueueEntrypoint(
                                methodId = mid,
                                group = SchedGroup.PRIMARY,
                                emitSinks = true,
                                receiverClassId = lcid,
                                snapshot = snap,
                                hostComponentClassId = ownerCompCid
                            )
                        }
                    }
                }
            }
        }

        if (outcome.registeredProxies.isNotEmpty()) {
            val invokeSigId = source.internSignature(
                "invoke",
                listOf("Ljava/lang/Object;", "Ljava/lang/reflect/Method;", "[Ljava/lang/Object;"),
                "Ljava/lang/Object;"
            )
            val methodClsId = source.internClassId("Ljava/lang/reflect/Method;")
            val objArrClsId = source.internClassId("[Ljava/lang/Object;")
            for (rp in outcome.registeredProxies) {
                val fMid = rp.factoryMethodId
                if (fMid >= 0 && scheduledProxyCallerMids.add(fMid)) {
                    val fm = source.methodMeta(fMid)
                    val isClassParamFactory = fm.paramDescriptors.any {
                        it == "Ljava/lang/Class;" || it == "[Ljava/lang/Class;"
                    }
                    if (isClassParamFactory) {
                        for (callerMid in source.findProxyFactoryCallers(fMid)) {
                            if (callerMid == fMid) continue
                            val cm = source.methodMeta(callerMid)
                            enqueueEntrypoint(
                                methodId = callerMid,
                                group = SchedGroup.NETWORK,
                                emitSinks = false,
                                receiverClassId = cm.definingClassId
                            )
                        }
                        if (!fm.isStatic) {
                            for (builderMid in source.findMethodsReturningClass(fm.definingClassId)) {
                                if (builderMid == fMid) continue
                                val bm = source.methodMeta(builderMid)
                                enqueueEntrypoint(
                                    methodId = builderMid,
                                    group = SchedGroup.NETWORK,
                                    emitSinks = false,
                                    receiverClassId = bm.definingClassId
                                )
                            }
                        }
                    }
                }
                val icid = rp.ifaceClassId
                if (icid < 0) {
                    if (fMid >= 0 && fMid == p0.methodId) {
                        val fm = source.methodMeta(fMid)
                        if (fm.paramDescriptors.any { it == "Ljava/lang/Class;" }) {
                            val discoveredIfaces = source.findProxyFactoryInterfaces(fMid)
                            val recvOid = if (!fm.isStatic && p0.ir.paramRegs.isNotEmpty()) {
                                p0.regs.getOrUnknown(p0.ir.paramRegs[0]).objId
                            } else -1
                            for (dIcid in discoveredIfaces) {
                                val fKey = (fMid.toLong() shl 32) or (dIcid.toLong() and 0xFFFFFFFFL)
                                if (!scheduledProxyFactories.add(fKey)) continue
                                var pAlloc = allocCounter
                                var pHeap = outcome.heap
                                val thisOid = if (fm.isStatic) {
                                    -1
                                } else if (recvOid >= 0 && pHeap[recvOid] != null) {
                                    recvOid
                                } else {
                                    val nid = pAlloc++
                                    pHeap = pHeap.put(nid, HeapObj(concreteClassId = fm.definingClassId))
                                    nid
                                }
                                val overrideArgs = fm.paramDescriptors.map { pd ->
                                    if (pd == "Ljava/lang/Class;") SymVal.classConst(dIcid) else SymVal.UNKNOWN
                                }
                                val snap = ReceiverSnapshot(
                                    thisObjId = thisOid,
                                    heap = pHeap,
                                    statics = outcome.statics,
                                    initClasses = p0.initClasses,
                                    nextAllocId = pAlloc,
                                    runPreInit = !fm.isStatic && recvOid < 0,
                                    overrideArgs = overrideArgs
                                )
                                enqueueEntrypoint(
                                    methodId = fMid,
                                    group = SchedGroup.NETWORK,
                                    emitSinks = false,
                                    receiverClassId = fm.definingClassId,
                                    snapshot = snap,
                                    vruntimeOffset = QUANTUM_STEPS * 8L
                                )
                            }
                        }
                    }
                    continue
                }
                val hObj = outcome.heap[rp.handlerObjId] ?: continue
                val hCid = hObj.concreteClassId
                if (hCid < 0 || !source.isDefinedInDex(hCid) || !source.isDefinedInDex(icid)) continue
                val handlerMid = source.resolveConcreteMethod(hCid, invokeSigId)
                if (handlerMid < 0) continue
                var hHash = hCid * 31 + icid
                for ((k, fv) in hObj.fields) {
                    hHash = 31 * hHash + k.hashCode()
                    hHash = 31 * hHash + (DomainOps.stringOf(fv, outcome.heap)?.hashCode() ?: fv.classId)
                }
                val handlerOffset = if (ep.isStandaloneSnap) QUANTUM_STEPS * 8L else 0L
                for (imId in source.classMeta(icid).methodIds) {
                    val im = source.methodMeta(imId)
                    if (im.isStatic || im.isConstructor || im.isClinit || !im.isAbstract) continue
                    val dedupKey = (imId.toLong() shl 32) or (hHash.toLong() and 0xFFFFFFFFL)
                    if (!scheduledProxies.add(dedupKey)) continue
                    var pAlloc = allocCounter
                    val mObjId = pAlloc++
                    val mFields = HashMap<String, SymVal>(4)
                    mFields["\$cls"] = SymVal.classConst(icid)
                    mFields["\$name"] = SymVal.strConst(im.name)
                    mFields["\$paramCount"] = SymVal.intConst(im.paramDescriptors.size.toLong())
                    mFields["\$methodId"] = SymVal.intConst(imId.toLong())
                    var pHeap = outcome.heap.put(mObjId, HeapObj(methodClsId, fields = mFields))
                    val argsArrSym = if (im.paramDescriptors.isEmpty()) {
                        SymVal.NULL
                    } else {
                        val arrId = pAlloc++
                        var elems = PersistentIntMap.empty<SymVal>()
                        for (k in im.paramDescriptors.indices) {
                            val pd = im.paramDescriptors[k]
                            val boxedDesc = when (pd) {
                                "Z" -> "Ljava/lang/Boolean;"
                                "B" -> "Ljava/lang/Byte;"
                                "C" -> "Ljava/lang/Character;"
                                "S" -> "Ljava/lang/Short;"
                                "I" -> "Ljava/lang/Integer;"
                                "J" -> "Ljava/lang/Long;"
                                "F" -> "Ljava/lang/Float;"
                                "D" -> "Ljava/lang/Double;"
                                else -> null
                            }
                            val elemVal = when {
                                boxedDesc != null -> {
                                    val bid = pAlloc++
                                    pHeap = pHeap.put(
                                        bid,
                                        HeapObj(
                                            concreteClassId = source.internClassId(boxedDesc),
                                            fields = mapOf("\$val" to if (pd == "Z") SymVal.BOOL_UNKNOWN else SymVal.INT_UNKNOWN)
                                        )
                                    )
                                    SymVal.obj(bid)
                                }
                                pd == "Ljava/lang/String;" -> SymVal(nullness = Nullness.NON_NULL, exactClassId = stringClassId)
                                pd.startsWith("L") && pd.endsWith(";") -> {
                                    val pCid = source.classIdOf(pd)
                                    if (pCid >= 0 && source.isDefinedInDex(pCid) && (source.classMeta(pCid).accessFlags and 0x0600) == 0) {
                                        val oid = pAlloc++
                                        pHeap = pHeap.put(oid, HeapObj(concreteClassId = pCid))
                                        SymVal.obj(oid)
                                    } else {
                                        SymVal(nullness = Nullness.NON_NULL, exactClassId = if (pCid >= 0) pCid else -1)
                                    }
                                }
                                else -> SymVal.NON_NULL_UNKNOWN
                            }
                            elems = elems.put(k, elemVal)
                        }
                        pHeap = pHeap.put(
                            arrId,
                            HeapObj(
                                concreteClassId = objArrClsId,
                                arrayElems = elems,
                                arrayLength = im.paramDescriptors.size,
                                flags = ObjFlags.FRESH_LOCAL_NEW
                            )
                        )
                        SymVal.obj(arrId)
                    }
                    val snap = ReceiverSnapshot(
                        thisObjId = rp.handlerObjId,
                        heap = pHeap,
                        statics = outcome.statics,
                        initClasses = p0.initClasses,
                        nextAllocId = pAlloc,
                        overrideArgs = listOf(SymVal.obj(rp.proxyObjId), SymVal.obj(mObjId), argsArrSym)
                    )
                    enqueueEntrypoint(
                        methodId = handlerMid,
                        group = SchedGroup.NETWORK,
                        emitSinks = false,
                        receiverClassId = hCid,
                        snapshot = snap,
                        vruntimeOffset = handlerOffset
                    )
                }
            }
        }
        return allocCounter
    }

    private fun executeInvoke(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        ins: IrInstr
    ): StepResult {
        val kind = ins.invokeKind!!
        if (kind == InvokeKind.POLYMORPHIC) {
            return executeInvokePolymorphic(ep, path, pc, ins)
        }
        val mMeta = source.methodMeta(ins.refId)
        promoteClassScan(mMeta.definingClassId)
        val isStatic = kind == InvokeKind.STATIC
        val callerMeta = source.methodMeta(path.methodId)
        val callerClassId = callerMeta.definingClassId
        val nextPc = pc + 1
        if (!isClassAccessibleFrom(mMeta.definingClassId, callerClassId)) {
            return throwBootException(ep, path, pc, illegalAccessErrorClassId)
        }

        val p0 = if (isStatic && !(callerMeta.isClinit && callerClassId == mMeta.definingClassId)) {
            maybePushClinit(ep, path, pc, mMeta.definingClassId) ?: return StepResult.YieldedOrTerminated
        } else {
            path
        }

        val logicalArgs = extractLogicalArgs(ins.args ?: EMPTY_INTS, isStatic, mMeta.paramDescriptors, p0.regs)
        if (!isStatic && logicalArgs.firstOrNull()?.isDefNull == true) {
            return throwBootException(ep, p0, pc, npeClassId)
        }

        // Fast path for declared concrete non-bootclasspath DEX STATIC/DIRECT invokes
        if ((kind == InvokeKind.STATIC || kind == InvokeKind.DIRECT) &&
            mMeta.isDeclared && mMeta.hasImplementation && mMeta.isStatic == isStatic &&
            source.isDefinedInDex(mMeta.definingClassId) &&
            !runtimeModels.isBootClassLoaderClass(mMeta.definingClassId)
        ) {
            if (!isMemberAccessibleFrom(mMeta.definingClassId, mMeta.accessFlags, callerClassId)) {
                return throwBootException(ep, p0, pc, illegalAccessErrorClassId)
            }
            val ownerDesc = source.classDescriptor(mMeta.definingClassId)
            if (hasActiveCacheableSummary(p0) && isRootSensitiveSinkOrApi(ownerDesc, mMeta.name, logicalArgs, p0.heap)) {
                markActiveSummariesUncacheable(p0)
            }
            if (hasInternalDexInvokeObserver) {
                emitEvent(
                    ObserverEvent.InvokeEvent(
                        callerMethodId = p0.methodId,
                        callerClassId = callerClassId,
                        rootMethodId = ep.rootMethodId,
                        rootClassId = ep.effectiveRootClassId,
                        instrIdx = pc,
                        calleeOwner = ownerDesc,
                        calleeName = mMeta.name,
                        paramDescriptors = mMeta.paramDescriptors,
                        returnDescriptor = mMeta.returnDescriptor,
                        args = logicalArgs,
                        heap = p0.heap,
                        returnVal = SymVal.UNKNOWN,
                        emitSinks = p0.emitSinks,
                        cryptoState = p0.cryptoState
                    )
                )
            }
            return dispatchDexTargets(
                ep = ep,
                path = p0,
                pc = pc,
                targets = intArrayOf(ins.refId),
                callArgs = logicalArgs,
                isVoidReturn = mMeta.returnDescriptor == "V",
                overrideReturnVal = null
            )
        }

        var allocCounter = p0.nextAllocId
        val allocFn = { allocCounter++ }

        val outcome = runtimeModels.tryModelInvoke(
            callerMethodId = p0.methodId,
            callerClassId = callerClassId,
            rootMethodId = ep.rootMethodId,
            rootClassId = ep.effectiveRootClassId,
            instrIdx = pc,
            calleeMethodId = ins.refId,
            invokeKind = kind,
            args = logicalArgs,
            heap = p0.heap,
            statics = p0.statics,
            cryptoState = p0.cryptoState,
            emitSinks = p0.emitSinks,
            allocSiteId = allocFn,
            stackMethodIds = { buildPathStackMethodIds(p0) }
        )

        val ownerDesc = source.classDescriptor(mMeta.definingClassId)
        when (outcome) {
            is ModelOutcome.Handled -> return handleModeledOutcome(
                ep = ep,
                p0 = p0,
                pc = pc,
                ins = ins,
                mMeta = mMeta,
                ownerDesc = ownerDesc,
                logicalArgs = logicalArgs,
                outcome = outcome,
                initialAllocCounter = allocCounter
            )

            is ModelOutcome.DispatchDex -> {
                if (outcome.targetMethodIds.size == 1 && !outcome.isThreadStart) {
                    val tMeta = source.methodMeta(outcome.targetMethodIds[0])
                    if ((tMeta.isStatic || tMeta.isConstructor) && source.isDefinedInDex(tMeta.definingClassId)) {
                        val pInit = maybePushClinit(ep, p0, pc, tMeta.definingClassId)
                            ?: return StepResult.YieldedOrTerminated
                        if (pInit !== p0) {
                            return StepResult.Continue(pInit, checkCoverage = false, skipCoverage = true)
                        }
                    }
                }
                if (p0.callerStack != null) markActiveSummariesUncacheable(p0)
                for ((chKey, chVal) in outcome.publishedChannels) {
                    publishChannel(chKey, chVal, outcome.heap, p0.channelHops)
                }
                val basePath = p0.copy(
                    heap = outcome.heap,
                    statics = outcome.statics,
                    cryptoState = outcome.cryptoState,
                    nextAllocId = allocCounter
                )
                return dispatchDexTargets(
                    ep = ep,
                    path = basePath,
                    pc = pc,
                    targets = outcome.targetMethodIds,
                    callArgs = outcome.callArgs,
                    isVoidReturn = mMeta.returnDescriptor == "V",
                    overrideReturnVal = outcome.overrideReturnVal,
                    preInitMethodId = outcome.preInitMethodId,
                    isThreadStart = outcome.isThreadStart,
                    postReturn = outcome.postReturn,
                    wrapInInvocationTargetException = outcome.wrapInInvocationTargetException,
                    boxReturnPrimitive = outcome.boxReturnPrimitive
                )
            }

            is ModelOutcome.Throws -> {
                val exOid = allocCounter++
                val exFields = if (outcome.message != null) mapOf("\$msg" to SymVal.strConst(outcome.message)) else emptyMap()
                val exHeap = outcome.heap.put(exOid, HeapObj(concreteClassId = outcome.exceptionClassId, fields = exFields))
                val exPath = p0.copy(
                    heap = exHeap,
                    statics = outcome.statics,
                    cryptoState = outcome.cryptoState,
                    nextAllocId = allocCounter
                )
                unwindException(ep, exPath, pc, SymVal.obj(exOid))
                return StepResult.YieldedOrTerminated
            }

            ModelOutcome.NotModeled -> Unit
        }

        if (hasActiveCacheableSummary(p0) && isRootSensitiveSinkOrApi(ownerDesc, mMeta.name, logicalArgs, p0.heap)) {
            markActiveSummariesUncacheable(p0)
        }
        emitEvent(
            ObserverEvent.InvokeEvent(
                callerMethodId = p0.methodId,
                callerClassId = callerClassId,
                rootMethodId = ep.rootMethodId,
                rootClassId = ep.effectiveRootClassId,
                instrIdx = pc,
                calleeOwner = ownerDesc,
                calleeName = mMeta.name,
                paramDescriptors = mMeta.paramDescriptors,
                returnDescriptor = mMeta.returnDescriptor,
                args = logicalArgs,
                heap = p0.heap,
                returnVal = SymVal.UNKNOWN,
                emitSinks = p0.emitSinks,
                cryptoState = p0.cryptoState
            )
        )

        var pInvoke = p0
        if (!p0.cryptoState.sslSockets.isEmpty() && mMeta.name == "verify" &&
            mMeta.paramDescriptors.size == 2 &&
            mMeta.paramDescriptors[0] == "Ljava/lang/String;" &&
            mMeta.paramDescriptors[1] == "Ljavax/net/ssl/SSLSession;"
        ) {
            val sessionObj = logicalArgs.getOrNull(2)?.let { if (it.objId >= 0) p0.heap[it.objId] else null }
            val sockId = sessionObj?.fields?.get("\$sslSocketId")?.intVal?.toInt()
            val updatedCrypto = if (sockId != null) {
                p0.cryptoState.markSslSocketVerified(sockId)
            } else {
                p0.cryptoState.markAllSslSocketsVerified()
            }
            if (updatedCrypto !== p0.cryptoState) pInvoke = p0.copy(cryptoState = updatedCrypto)
        }
        if (kind == InvokeKind.INTERFACE || kind == InvokeKind.VIRTUAL) {
            val recvVal = logicalArgs.firstOrNull()
            val recvObj = if (recvVal != null && recvVal.objId >= 0) pInvoke.heap[recvVal.objId] else null
            if (recvObj != null) {
                val annoVal = recvObj.fields["\$anno:${mMeta.name}"]
                if (annoVal != null && mMeta.paramDescriptors.isEmpty()) {
                    return StepResult.Continue(
                        pInvoke.copy(
                            pc = nextPc,
                            regs = pInvoke.regs.withResult(annoVal),
                            lastCmp = null,
                            lastCharPred = null,
                            pendingCharSafeReg = -1
                        )
                    )
                }
                if (mMeta.name == "annotationType" && mMeta.paramDescriptors.isEmpty() && recvObj.fields.containsKey("\$isAnnotation")) {
                    return StepResult.Continue(
                        pInvoke.copy(
                            pc = nextPc,
                            regs = pInvoke.regs.withResult(SymVal.classConst(recvObj.concreteClassId)),
                            lastCmp = null,
                            lastCharPred = null,
                            pendingCharSafeReg = -1
                        )
                    )
                }
                val proxyHandler = recvObj.fields["\$proxyHandler"]
                if (proxyHandler != null && proxyHandler.objId >= 0) {
                    val hObj = pInvoke.heap[proxyHandler.objId]
                    val hCid = hObj?.concreteClassId ?: -1
                    if (hCid >= 0 && source.isDefinedInDex(hCid)) {
                        val invokeSigId = source.internSignature(
                            "invoke",
                            listOf("Ljava/lang/Object;", "Ljava/lang/reflect/Method;", "[Ljava/lang/Object;"),
                            "Ljava/lang/Object;"
                        )
                        val handlerMid = source.resolveConcreteMethod(hCid, invokeSigId)
                        if (handlerMid >= 0) {
                            var allocCtr = pInvoke.nextAllocId
                            val mObjId = allocCtr++
                            val mFields = HashMap<String, SymVal>(4)
                            mFields["\$cls"] = SymVal.classConst(mMeta.definingClassId)
                            mFields["\$name"] = SymVal.strConst(mMeta.name)
                            mFields["\$paramCount"] = SymVal.intConst(mMeta.paramDescriptors.size.toLong())
                            mFields["\$methodId"] = SymVal.intConst(ins.refId.toLong())
                            var hHeap = pInvoke.heap.put(mObjId, HeapObj(source.classIdOf("Ljava/lang/reflect/Method;"), fields = mFields))
                            val callArgCount = (logicalArgs.size - 1).coerceAtLeast(0)
                            val argsArrSym = if (callArgCount == 0) {
                                SymVal.NULL
                            } else {
                                val arrId = allocCtr++
                                var elems = PersistentIntMap.empty<SymVal>()
                                for (k in 0 until callArgCount) {
                                    val rawArg = logicalArgs[k + 1]
                                    val pDesc = mMeta.paramDescriptors.getOrNull(k)
                                    val boxDesc = if (pDesc != null && pDesc.length == 1) boxDescriptorForPrimitive(pDesc) else null
                                    val boxedArg = if (boxDesc != null) {
                                        val bid = allocCtr++
                                        val inner = if (rawArg.nullness == Nullness.NON_NULL) rawArg else rawArg.copy(nullness = Nullness.NON_NULL)
                                        hHeap = hHeap.put(
                                            bid,
                                            HeapObj(
                                                concreteClassId = source.internClassId(boxDesc),
                                                fields = mapOf("\$val" to inner),
                                                flags = ObjFlags.FRESH_LOCAL_NEW
                                            )
                                        )
                                        SymVal.obj(bid, rawArg.taint)
                                    } else rawArg
                                    elems = elems.put(k, boxedArg)
                                }
                                hHeap = hHeap.put(
                                    arrId,
                                    HeapObj(
                                        concreteClassId = source.classIdOf("[Ljava/lang/Object;"),
                                        arrayElems = elems,
                                        arrayLength = callArgCount,
                                        flags = ObjFlags.FRESH_LOCAL_NEW
                                    )
                                )
                                SymVal.obj(arrId)
                            }
                            val pProxy = pInvoke.copy(heap = hHeap, nextAllocId = allocCtr)
                            val retDesc = mMeta.returnDescriptor
                            return dispatchDexTargets(
                                ep = ep,
                                path = pProxy,
                                pc = pc,
                                targets = intArrayOf(handlerMid),
                                callArgs = listOf(proxyHandler, recvVal!!, SymVal.obj(mObjId), argsArrSym),
                                isVoidReturn = retDesc == "V",
                                overrideReturnVal = null,
                                proxyUnboxReturnDesc = if (retDesc.length == 1 && retDesc != "V") retDesc else null
                            )
                        }
                    }
                }
            }
        }
        val expectedCastCid = if (kind == InvokeKind.VIRTUAL || kind == InvokeKind.INTERFACE) {
            val instrs = pInvoke.ir.instructions
            val mr = instrs.getOrNull(pc + 1)
            val cc = instrs.getOrNull(pc + 2)
            if (mr != null && mr.op == IrOp.MOVE_RESULT && cc != null && cc.op == IrOp.CHECK_CAST && cc.regA == mr.regA) {
                cc.refId
            } else -1
        } else -1
        val (targets, linkageErrCid) = resolveDexTargetsOrError(
            kind, ins.refId, callerClassId, logicalArgs, pInvoke.heap, expectedCastCid,
            curMethodId = pInvoke.methodId, callerStack = pInvoke.callerStack
        )
        if (linkageErrCid >= 0) {
            return throwBootException(ep, pInvoke, pc, linkageErrCid)
        }
        if ((kind == InvokeKind.VIRTUAL || kind == InvokeKind.INTERFACE) && pInvoke.callerStack != null) {
            val recvOid = logicalArgs.firstOrNull()?.objId ?: -1
            if (recvOid >= 0) {
                recordSummaryVirtualIfThis(pInvoke, recvOid, source.methodSigId(ins.refId), targets)
            }
        }
        if (targets.isEmpty()) {
            var unionTaint = TaintBits.NONE
            val unionTags = LinkedHashSet<String>()
            var curCrypto = pInvoke.cryptoState
            for ((idx, a) in logicalArgs.withIndex()) {
                unionTaint = unionTaint or DomainOps.combinedTaint(a, pInvoke.heap)
                unionTags.addAll(DomainOps.combinedSourceTags(a, pInvoke.heap))
                if (a.objId >= 0 && (idx > 0 || (ownerDesc != "Ljavax/net/ssl/SSLSocket;" && ownerDesc != "Ljava/net/Socket;"))) {
                    curCrypto = curCrypto.markSslSocketEscaped(a.objId)
                }
            }
            val retDesc = mMeta.returnDescriptor
            val ret = if (retDesc == "V") null else clampReturnRange(
                SymVal(
                    nullness = if (retDesc.length == 1) Nullness.NON_NULL else Nullness.MAYBE_NULL,
                    taint = unionTaint and (TaintBits.ATTACKER_MASK or TaintBits.SENSITIVE_DATA_MASK or TaintBits.SENSITIVE_KEY_LITERAL),
                    sourceTags = unionTags
                ),
                retDesc
            )
            if (ins.canThrow) enqueueImplicitExceptionEdges(ep, pInvoke, pc, allowArrayOob = false)
            return StepResult.Continue(pInvoke.copy(pc = nextPc, regs = pInvoke.regs.withResult(ret), cryptoState = curCrypto, lastCmp = null, lastCharPred = null, pendingCharSafeReg = -1))
        }

        var dispatchPath = pInvoke
        var dispatchArgs = logicalArgs
        if (!isStatic && targets.size == 1 && !mMeta.isConstructor) {
            val recvVal = logicalArgs.firstOrNull()
            if (recvVal != null && recvVal.objId < 0 && !recvVal.isDefNull) {
                val targetCid = source.methodMeta(targets[0]).definingClassId
                if (source.isDefinedInDex(targetCid) && (source.classMeta(targetCid).accessFlags and 0x0600) == 0) {
                    if (!recvVal.isDefNonNull && ins.canThrow) {
                        enqueueImplicitExceptionEdges(ep, pInvoke, pc, allowArrayOob = false)
                    }
                    val matOid = pInvoke.nextAllocId
                    val matObj = HeapObj(
                        concreteClassId = targetCid,
                        taint = recvVal.taint,
                        sourceTags = recvVal.sourceTags
                    )
                    val matVal = SymVal.obj(matOid, taint = recvVal.taint).let {
                        if (recvVal.sourceTags.isNotEmpty()) it.copy(sourceTags = recvVal.sourceTags) else it
                    }
                    val recvReg = ins.args?.firstOrNull() ?: -1
                    val matRegs = if (recvReg >= 0) pInvoke.regs.withReg(recvReg, matVal) else pInvoke.regs
                    dispatchPath = pInvoke.copy(
                        regs = matRegs,
                        heap = pInvoke.heap.put(matOid, matObj),
                        nextAllocId = matOid + 1
                    )
                    dispatchArgs = ArrayList<SymVal>(logicalArgs.size).apply {
                        add(matVal)
                        for (i in 1 until logicalArgs.size) add(logicalArgs[i])
                    }
                }
            }
        }

        return dispatchDexTargets(
            ep = ep,
            path = dispatchPath,
            pc = pc,
            targets = targets,
            callArgs = dispatchArgs,
            isVoidReturn = mMeta.returnDescriptor == "V",
            overrideReturnVal = null
        )
    }

    private fun linkageErrorFor(res: DexBytecodeSource.MethodResolution): Int = when (res) {
        DexBytecodeSource.MethodResolution.Native -> unsatisfiedLinkErrorClassId
        DexBytecodeSource.MethodResolution.Abstract -> abstractMethodErrorClassId
        DexBytecodeSource.MethodResolution.ConflictingDefaults,
        DexBytecodeSource.MethodResolution.IncompatibleStatic -> incompatibleClassChangeErrorClassId
        else -> -1
    }

    private fun resolveDexTargetsOrError(
        kind: InvokeKind,
        calleeMethodId: Int,
        callerClassId: Int,
        args: List<SymVal>,
        heap: PersistentIntMap<HeapObj>,
        expectedCastCid: Int = -1,
        curMethodId: Int = -1,
        callerStack: SavedFrame? = null,
        checkAccess: Boolean = true
    ): Pair<IntArray, Int> {
        val mMeta = source.methodMeta(calleeMethodId)
        val sigId = source.methodSigId(calleeMethodId)
        fun checkedTarget(mid: Int): Pair<IntArray, Int> {
            if (checkAccess) {
                val tm = source.methodMeta(mid)
                if (!isMemberAccessibleFrom(tm.definingClassId, tm.accessFlags, callerClassId)) {
                    return EMPTY_INTS to illegalAccessErrorClassId
                }
            }
            return intArrayOf(mid) to -1
        }
        return when (kind) {
            InvokeKind.STATIC -> {
                if (source.isDefinedInDex(mMeta.definingClassId)) {
                    val isIface = (source.classMeta(mMeta.definingClassId).accessFlags and 0x0200) != 0
                    val res = source.resolveMethodDetailed(mMeta.definingClassId, sigId, isInterfaceStart = isIface, wantStatic = true)
                    when (res) {
                        is DexBytecodeSource.MethodResolution.Concrete -> checkedTarget(res.methodId)
                        DexBytecodeSource.MethodResolution.NotFound -> EMPTY_INTS to -1
                        else -> EMPTY_INTS to linkageErrorFor(res)
                    }
                } else {
                    EMPTY_INTS to -1
                }
            }
            InvokeKind.DIRECT -> {
                if (source.isDefinedInDex(mMeta.definingClassId)) {
                    val isIface = (source.classMeta(mMeta.definingClassId).accessFlags and 0x0200) != 0
                    val res = source.resolveMethodDetailed(mMeta.definingClassId, sigId, isInterfaceStart = isIface, wantStatic = false)
                    when (res) {
                        is DexBytecodeSource.MethodResolution.Concrete -> checkedTarget(res.methodId)
                        DexBytecodeSource.MethodResolution.NotFound -> EMPTY_INTS to -1
                        else -> EMPTY_INTS to linkageErrorFor(res)
                    }
                } else {
                    EMPTY_INTS to -1
                }
            }
            InvokeKind.SUPER -> {
                val targetIsIface = source.isDefinedInDex(mMeta.definingClassId) &&
                    (source.classMeta(mMeta.definingClassId).accessFlags and 0x0200) != 0
                val startCid = if (targetIsIface) mMeta.definingClassId else source.classMeta(callerClassId).superClassId
                if (startCid >= 0 && source.isDefinedInDex(startCid)) {
                    val res = source.resolveMethodDetailed(startCid, sigId, isInterfaceStart = targetIsIface, wantStatic = false)
                    when (res) {
                        is DexBytecodeSource.MethodResolution.Concrete -> checkedTarget(res.methodId)
                        DexBytecodeSource.MethodResolution.NotFound -> EMPTY_INTS to -1
                        else -> EMPTY_INTS to linkageErrorFor(res)
                    }
                } else {
                    EMPTY_INTS to -1
                }
            }
            InvokeKind.VIRTUAL, InvokeKind.INTERFACE -> {
                if (kind == InvokeKind.INTERFACE && source.isDefinedInDex(mMeta.definingClassId) &&
                    (source.classMeta(mMeta.definingClassId).accessFlags and 0x0200) == 0
                ) {
                    return EMPTY_INTS to incompatibleClassChangeErrorClassId
                }
                if (kind == InvokeKind.VIRTUAL && source.isDefinedInDex(mMeta.definingClassId) &&
                    (source.classMeta(mMeta.definingClassId).accessFlags and 0x0200) != 0
                ) {
                    return EMPTY_INTS to incompatibleClassChangeErrorClassId
                }
                val recv = args.firstOrNull()
                var recvCid = -1
                if (recv != null && recv.objId >= 0) {
                    val recvObj = heap[recv.objId]
                    val cid = recvObj?.concreteClassId ?: -1
                    if (cid >= 0 && source.isDefinedInDex(cid)) {
                        recvCid = cid
                        val isConcreteClass = (source.classMeta(cid).accessFlags and 0x0600) == 0
                        if (kind == InvokeKind.INTERFACE && isConcreteClass && !source.isSubclassOfId(cid, mMeta.definingClassId)) {
                            return EMPTY_INTS to incompatibleClassChangeErrorClassId
                        }
                        if (isConcreteClass) {
                            val res = source.resolveMethodDetailed(cid, sigId, isInterfaceStart = false, wantStatic = false)
                            when (res) {
                                is DexBytecodeSource.MethodResolution.Concrete -> return checkedTarget(res.methodId)
                                DexBytecodeSource.MethodResolution.Native,
                                DexBytecodeSource.MethodResolution.Abstract,
                                DexBytecodeSource.MethodResolution.ConflictingDefaults,
                                DexBytecodeSource.MethodResolution.IncompatibleStatic -> return EMPTY_INTS to linkageErrorFor(res)
                                DexBytecodeSource.MethodResolution.NotFound -> {
                                    if (!source.hasDexSubtypes(cid)) return EMPTY_INTS to -1
                                }
                            }
                        } else {
                            val r = source.resolveConcreteMethod(cid, sigId)
                            if (r >= 0) return checkedTarget(r)
                        }
                    }
                }
                // Zero MAX_POLY_TARGETS cap: return ALL concrete implementations, prioritized soundly by
                // non-throwing, non-active-stack, post-invoke CHECK_CAST type affinity, non-delegating leaves
                // before recursive delegating wrappers, class instantiation, and bounded method size!
                val searchBaseCid = if (recvCid >= 0 && source.isSubclassOfId(recvCid, mMeta.definingClassId)) {
                    recvCid
                } else {
                    mMeta.definingClassId
                }
                val all = source.resolveAllConcreteImplementations(searchBaseCid, sigId)
                if (all.size <= 1) return all to -1
                var activeMids: HashSet<Int>? = null
                if (curMethodId >= 0) {
                    val set = HashSet<Int>(8)
                    set.add(curMethodId)
                    var sf = callerStack
                    while (sf != null) {
                        set.add(sf.callerMethodId)
                        sf = sf.parent
                    }
                    activeMids = set
                }
                all.sortedWith(
                    compareBy<Int>(
                        { mid -> if (source.methodAlwaysThrows(mid)) 1 else 0 },
                        { mid -> if (activeMids != null && mid in activeMids) 1 else 0 },
                        { mid ->
                            if (expectedCastCid >= 0) {
                                val mm = source.methodMeta(mid)
                                val retCid = if (mm.returnDescriptor != "Ljava/lang/Object;") source.classIdOf(mm.returnDescriptor) else -1
                                when {
                                    retCid >= 0 && source.isSubclassOfId(retCid, expectedCastCid) -> 0
                                    source.classReferencesType(mm.definingClassId, expectedCastCid) -> 1
                                    else -> 2
                                }
                            } else 0
                        },
                        { mid -> if (source.methodDelegatesSameSig(mid)) 1 else 0 },
                        { mid ->
                            val cid = source.methodMeta(mid).definingClassId
                            when {
                                cid == mMeta.definingClassId -> 0
                                channels.isInstantiated(cid) -> 1
                                else -> 2
                            }
                        },
                        { mid -> source.methodApproxInstructionCount(mid) }
                    )
                ).toIntArray() to -1
            }
            InvokeKind.POLYMORPHIC -> EMPTY_INTS to -1
        }
    }

    private fun enqueueAsyncThreadPath(parentEp: EntrypointQueue, child: ExecPath) {
        val targetGroup = when (parentEp.group) {
            SchedGroup.BACKGROUND -> SchedGroup.BACKGROUND
            SchedGroup.NETWORK -> SchedGroup.NETWORK
            else -> SchedGroup.CALLBACK
        }
        val bucket = schedGroups[targetGroup.ordinal]
        val key = (targetGroup.ordinal.toLong() shl 32) or (child.methodId.toLong() and 0xFFFFFFFFL)
        val childClassId = source.methodMeta(child.methodId).definingClassId
        val asyncEp = asyncEpByTarget.getOrPut(key) {
            EntrypointQueue(
                id = nextOuterId++,
                group = targetGroup,
                rootMethodId = child.methodId,
                rootClassId = childClassId,
                emitSinks = parentEp.emitSinks,
                isStandaloneSnap = true,
                hostComponentClassId = parentEp.hostComponentClassId,
                vruntime = bucket.minEpVruntime
            ).also { it.seeded = true }
        }
        if (enqueuePath(asyncEp, child, checkCoverage = true) && !asyncEp.queuedInOuter && currentExecutingEp !== asyncEp) {
            if (bucket.queue.isEmpty() && currentExecutingEp?.group != bucket.group) {
                bucket.groupVruntime = maxOf(bucket.groupVruntime, minActiveGroupVruntime)
            }
            asyncEp.vruntime = maxOf(asyncEp.vruntime, bucket.minEpVruntime)
            asyncEp.queuedInOuter = true
            bucket.queue.add(asyncEp)
        }
    }

    private fun dispatchDexTargets(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        targets: IntArray,
        callArgs: List<SymVal>,
        isVoidReturn: Boolean,
        overrideReturnVal: SymVal?,
        skipSummary: Boolean = false,
        preInitMethodId: Int = -1,
        isThreadStart: Boolean = false,
        postReturn: ModelOutcome.PostReturnAction? = null,
        wrapInInvocationTargetException: Boolean = false,
        boxReturnPrimitive: Boolean = false,
        proxyUnboxReturnDesc: String? = null
    ): StepResult {
        if (!isThreadStart && path.callDepth >= JVM_STACK_FRAME_LIMIT) {
            return throwBootException(ep, path, pc, stackOverflowErrorClassId)
        }
        var newSummaryEntry: SummaryMemoizer.SummaryEntry? = null
        if (!skipSummary && !isThreadStart && preInitMethodId < 0 && targets.size == 1 &&
            overrideReturnVal == null && postReturn == null &&
            !wrapInInvocationTargetException && !boxReturnPrimitive && proxyUnboxReturnDesc == null
        ) {
            val targetMid = targets[0]
            when (val smRes = tryConsultSummary(ep, path, pc, targetMid, callArgs, isVoidReturn)) {
                is SummaryConsultResult.Handled -> return smRes.stepResult
                is SummaryConsultResult.TrackNew -> newSummaryEntry = smRes.entry
                SummaryConsultResult.ExecuteDirect -> Unit
            }
        }

        if (isThreadStart && preInitMethodId < 0) {
            val ret = overrideReturnVal ?: if (isVoidReturn) null else SymVal.UNKNOWN
            val immediate = path.copy(
                id = nextPathId++,
                pc = pc + 1,
                regs = path.regs.withResult(ret),
                lastCmp = null,
                lastCharPred = null,
                pendingCharSafeReg = -1
            )
            for (tMid in targets) {
                val child = buildCalleeChildPath(ep, path, saved = null, tMid, callArgs, choiceRankAdd = 0, lazyNext = null)
                if (child != null) enqueueAsyncThreadPath(ep, child)
            }
            return StepResult.Continue(immediate)
        }

        val saved = SavedFrame(
            callerMethodId = path.methodId,
            callerIr = path.ir,
            returnPc = pc + 1,
            callPc = pc,
            regs = path.regs,
            emitSinks = path.emitSinks,
            isVoidReturn = isVoidReturn,
            overrideReturnVal = overrideReturnVal,
            isPreInit = false,
            isClinit = false,
            clinitClassId = -1,
            localWrittenThisFields = path.localWrittenThisFields,
            localWrittenStatics = path.localWrittenStatics,
            callerEntryFpHi = path.entryFpHi,
            callerEntryFpLo = path.entryFpLo,
            parent = path.callerStack,
            summaryEntry = newSummaryEntry,
            isThreadStartFrame = isThreadStart,
            callerSyncLockOid = path.syncLockOid,
            savedMonitors = if (isThreadStart) path.heldMonitors else null,
            postReturn = postReturn,
            wrapInInvocationTargetException = wrapInInvocationTargetException,
            boxReturnPrimitive = boxReturnPrimitive,
            proxyUnboxReturnDesc = proxyUnboxReturnDesc
        )

        if (targets.size == 1) {
            val targetMid = targets[0]
            val child = buildCalleeChildPath(ep, path, saved, targetMid, callArgs, choiceRankAdd = 0, lazyNext = null)
            if (child != null) {
                if (preInitMethodId >= 0 && preInitMethodId != targetMid) {
                    val recvVal = callArgs.firstOrNull()
                    val initIr = if (recvVal != null && recvVal.objId >= 0) source.decodeMethod(preInitMethodId) else null
                    if (recvVal != null && initIr != null) {
                        val initSlots = arrayOfNulls<SymVal?>(initIr.registerCount + 2)
                        if (initIr.paramRegs.isNotEmpty()) {
                            val r0 = initIr.paramRegs[0]
                            if (r0 in 0 until initIr.registerCount) initSlots[r0] = recvVal
                        }
                        val initRegs = RegFile(initSlots)
                        val savedTarget = SavedFrame(
                            callerMethodId = child.methodId,
                            callerIr = child.ir,
                            returnPc = 0,
                            callPc = 0,
                            regs = child.regs,
                            emitSinks = child.emitSinks,
                            isVoidReturn = true,
                            overrideReturnVal = null,
                            isPreInit = true,
                            isClinit = false,
                            clinitClassId = -1,
                            localWrittenThisFields = emptySet(),
                            localWrittenStatics = emptySet(),
                            callerEntryFpHi = child.entryFpHi,
                            callerEntryFpLo = child.entryFpLo,
                            parent = child.callerStack
                        )
                        val preInitChild = child.copy(
                            methodId = preInitMethodId,
                            ir = initIr,
                            pc = 0,
                            regs = initRegs,
                            callerStack = savedTarget,
                            callDepth = child.callDepth + 1,
                            emitSinks = false,
                            entryFpHi = stateEntryFpHi(initRegs, child.heap, child.statics),
                            entryFpLo = stateEntryFpLo(initRegs, child.heap, child.statics)
                        )
                        return StepResult.Continue(preInitChild, checkCoverage = true)
                    }
                }
                var isRecursive = (path.methodId == targetMid)
                if (!isRecursive) {
                    var sf = path.callerStack
                    while (sf != null) {
                        if (sf.callerMethodId == targetMid) {
                            isRecursive = true
                            break
                        }
                        sf = sf.parent
                    }
                }
                return StepResult.Continue(child, checkCoverage = isRecursive)
            }
            if (newSummaryEntry != null) {
                invalidateSummaryEntry(newSummaryEntry)
            }
            val ret = overrideReturnVal ?: if (isVoidReturn) null else SymVal.UNKNOWN
            return StepResult.Continue(path.copy(pc = pc + 1, regs = path.regs.withResult(ret)))
        }

        val ctx = PolyDispatchContext(ep, path, saved, targets, callArgs)
        val dispatched = deliverNextPolyTarget(ctx, startIdx = 0)
        if (!dispatched) {
            val ret = overrideReturnVal ?: if (isVoidReturn) null else SymVal.UNKNOWN
            return StepResult.Continue(path.copy(pc = pc + 1, regs = path.regs.withResult(ret)))
        }
        return StepResult.YieldedOrTerminated
    }

    private sealed interface SummaryConsultResult {
        class Handled(val stepResult: StepResult) : SummaryConsultResult
        class TrackNew(val entry: SummaryMemoizer.SummaryEntry) : SummaryConsultResult
        data object ExecuteDirect : SummaryConsultResult
    }

    private fun tryConsultSummary(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        targetMid: Int,
        callArgs: List<SymVal>,
        isVoidReturn: Boolean
    ): SummaryConsultResult {
        val targetMeta = source.methodMeta(targetMid)
        if (!targetMeta.hasImplementation || targetMeta.isClinit) return SummaryConsultResult.ExecuteDirect
        // Avoid memoizing cold tiny methods (<= 8 instrs) unless called repeatedly (>= 2 times)
        val targetIr = source.decodeMethod(targetMid) ?: return SummaryConsultResult.ExecuteDirect
        val isHotSmallStatic = targetMeta.isStatic && !targetMeta.isConstructor &&
            targetIr.instructions.size >= 4 && (methodCallCounts[targetMid] ?: 0) >= 2
        if (targetIr.instructions.size <= 8 && !isHotSmallStatic) return SummaryConsultResult.ExecuteDirect
        // Avoid self-recursion deadlock on summary table
        if (path.methodId == targetMid) return SummaryConsultResult.ExecuteDirect
        var sf = path.callerStack
        while (sf != null) {
            if (sf.callerMethodId == targetMid) return SummaryConsultResult.ExecuteDirect
            sf = sf.parent
        }

        val isStatic = targetMeta.isStatic
        val nonRecvStart = if (isStatic) 0 else 1
        var aHi = Hash128.SEED_HI
        var aLo = Hash128.SEED_LO
        for (k in nonRecvStart until callArgs.size) {
            val a = callArgs[k]
            if (a.objId >= 0) return SummaryConsultResult.ExecuteDirect
            if ((a.taint and SummaryMemoizer.FORBIDDEN_SUMMARY_TAINT) != 0L) return SummaryConsultResult.ExecuteDirect
            aHi = Hash128.combineHi(aHi, a.fpHi)
            aLo = Hash128.combineLo(aLo, a.fpLo)
        }

        val recvObjId: Int
        val recvCid: Int
        val recvFpHi: Long
        val recvFpLo: Long
        if (!isStatic) {
            val recv = callArgs.firstOrNull() ?: return SummaryConsultResult.ExecuteDirect
            if (recv.objId < 0) return SummaryConsultResult.ExecuteDirect
            if ((recv.taint and SummaryMemoizer.FORBIDDEN_SUMMARY_TAINT) != 0L) return SummaryConsultResult.ExecuteDirect
            val rObj = path.heap[recv.objId] ?: return SummaryConsultResult.ExecuteDirect
            val allowedFields = methodAllowedFieldsFor(targetMid, targetMeta.definingClassId)
            val rFp = SummaryMemoizer.computeReceiverSubgraphFp(allowedFields, recv.objId, path.heap)
                ?: return SummaryConsultResult.ExecuteDirect
            recvObjId = recv.objId
            recvCid = rObj.concreteClassId
            recvFpHi = rFp.first
            recvFpLo = rFp.second
        } else {
            recvObjId = -1
            recvCid = -1
            recvFpHi = 0L
            recvFpLo = 0L
        }

        val key = SummaryMemoizer.SummaryKey(targetMid, aHi, aLo, recvFpHi, recvFpLo)
        val existing = methodSummaries[key]
        if (existing != null) {
            if (existing.uncacheable) return SummaryConsultResult.ExecuteDirect
            val matching = ArrayList<SummaryMemoizer.MethodReturnSummary>(existing.returns.size)
            var guardFailed = false
            for (retSum in existing.returns) {
                if (retSum.matchesCaller(source, recvCid, path.statics, path.heap)) {
                    matching.add(retSum)
                } else {
                    guardFailed = true
                    break
                }
            }
            if (guardFailed) return SummaryConsultResult.ExecuteDirect

            if (matching.isNotEmpty()) {
                val waiter = SummaryWaiter(ep, path, pc, targetMid, callArgs, isVoidReturn, null, recvCid, recvObjId)
                existing.waiters.add(waiter)
                val firstResumed = applyReturnSummaryToWaiter(waiter, matching[0], lazyNext = if (matching.size > 1) LazyNext.SummaryReturns(waiter, matching, 1) else null)
                return SummaryConsultResult.Handled(StepResult.Continue(firstResumed, checkCoverage = true))
            }
            // In-progress summary: yield ONCE so the owner finishes and publishes its return
            // summary instead of redundant sibling paths executing the callee in lockstep.
            if (existing.ownerEpId == ep.id && existing.yieldedPathIds.add(path.id)) {
                ep.ensurePaths().add(path.copy(steps = path.steps + QUANTUM_STEPS * 8))
                return SummaryConsultResult.Handled(StepResult.YieldedOrTerminated)
            }
            val ownerEp = activeEpById[existing.ownerEpId]
            if (existing.ownerEpId < ep.id &&
                existing.ownerGroupOrdinal <= ep.group.ordinal &&
                ownerEp != null &&
                (ownerEp.paths?.size ?: Int.MAX_VALUE) <= 64 &&
                ep.markWaitedSummary(key)
            ) {
                ep.vruntime = if (ownerEp.group == ep.group) {
                    maxOf(ep.vruntime, ownerEp.vruntime + QUANTUM_STEPS * 4L)
                } else {
                    ep.vruntime + QUANTUM_STEPS * 4L
                }
                ep.ensurePaths().add(path)
                return SummaryConsultResult.Handled(StepResult.YieldedOrTerminated)
            }
            return SummaryConsultResult.ExecuteDirect
        }

        val initialThisFields = if (recvObjId >= 0) path.heap[recvObjId]?.fields.orEmpty() else emptyMap()
        val entry = SummaryMemoizer.SummaryEntry(
            key = key,
            ownerEpId = ep.id,
            ownerGroupOrdinal = ep.group.ordinal,
            thisObjId = recvObjId,
            entryNextAllocId = path.nextAllocId,
            entryChannelHops = path.channelHops,
            initialThisFields = initialThisFields,
            entryInitClasses = path.initClasses,
            entryCryptoState = path.cryptoState
        )
        methodSummaries[key] = entry
        return SummaryConsultResult.TrackNew(entry)
    }

    private fun applyReturnSummaryToWaiter(
        waiter: SummaryWaiter,
        retSum: SummaryMemoizer.MethodReturnSummary,
        lazyNext: LazyNext?
    ): ExecPath {
        val basePath = waiter.path
        val inst = SummaryMemoizer.instantiateTemplate(
            baseHeap = basePath.heap,
            baseStatics = basePath.statics,
            baseNextAllocId = basePath.nextAllocId,
            callerThisObjId = waiter.receiverObjId,
            returnVal = retSum.returnVal,
            thisFieldsWritten = retSum.thisFieldsWritten,
            writtenStatics = retSum.writtenStatics,
            templateObjs = retSum.templateObjs,
            staticRefFids = retSum.staticRefFids
        )
        val effectiveRet = waiter.overrideReturnVal ?: if (waiter.isVoidReturn) null else inst.returnVal
        val nextInitClasses = if (retSum.initClasses.isEmpty()) {
            basePath.initClasses
        } else {
            var s = basePath.initClasses
            for (c in retSum.initClasses) s = s.put(c, Unit)
            s
        }
        val nextWrittenStatics = if (retSum.writtenStatics.isEmpty()) {
            basePath.localWrittenStatics
        } else {
            val s = HashSet<Int>(basePath.localWrittenStatics.size + retSum.writtenStatics.size)
            s.addAll(basePath.localWrittenStatics)
            for ((fid, _) in retSum.writtenStatics) s.add(fid)
            s
        }
        return basePath.copy(
            id = nextPathId++,
            pc = waiter.pc + 1,
            regs = basePath.regs.withResult(effectiveRet),
            heap = inst.heap,
            statics = inst.statics,
            initClasses = nextInitClasses,
            nextAllocId = inst.nextAllocId,
            localWrittenStatics = nextWrittenStatics,
            lazyNext = lazyNext
        )
    }

    private fun invalidateSummaryEntry(entry: SummaryMemoizer.SummaryEntry) {
        if (entry.uncacheable) return
        entry.uncacheable = true
        if (entry.waiters.isEmpty()) return
        val snapshot = entry.waiters.toList()
        entry.waiters.clear()
        for (raw in snapshot) {
            val w = raw as? SummaryWaiter ?: continue
            if (w.fellBackToExecute) continue
            w.fellBackToExecute = true
            dispatchWaiterDirectly(w)
        }
    }

    private fun dispatchWaiterDirectly(w: SummaryWaiter) {
        val saved = SavedFrame(
            callerMethodId = w.path.methodId,
            callerIr = w.path.ir,
            returnPc = w.pc + 1,
            callPc = w.pc,
            regs = w.path.regs,
            emitSinks = w.path.emitSinks,
            isVoidReturn = w.isVoidReturn,
            overrideReturnVal = w.overrideReturnVal,
            isPreInit = false,
            isClinit = false,
            clinitClassId = -1,
            localWrittenThisFields = w.path.localWrittenThisFields,
            localWrittenStatics = w.path.localWrittenStatics,
            callerEntryFpHi = w.path.entryFpHi,
            callerEntryFpLo = w.path.entryFpLo,
            parent = w.path.callerStack
        )
        val child = buildCalleeChildPath(w.ep, w.path, saved, w.targetMid, w.callArgs, choiceRankAdd = 0, lazyNext = null)
        if (child != null) {
            if (enqueuePath(w.ep, child, checkCoverage = true)) {
                wakeEntrypoint(w.ep)
            }
        } else {
            val ret = w.overrideReturnVal ?: if (w.isVoidReturn) null else SymVal.UNKNOWN
            if (enqueuePath(w.ep, w.path.copy(id = nextPathId++, pc = w.pc + 1, regs = w.path.regs.withResult(ret)), checkCoverage = true)) {
                wakeEntrypoint(w.ep)
            }
        }
    }

    private fun hasActiveCacheableSummary(path: ExecPath): Boolean {
        var sf = path.callerStack
        while (sf != null) {
            val e = sf.summaryEntry
            if (e != null && !e.uncacheable) return true
            sf = sf.parent
        }
        return false
    }

    private fun markActiveSummariesUncacheable(path: ExecPath) {
        var sf = path.callerStack
        while (sf != null) {
            sf.summaryEntry?.let { invalidateSummaryEntry(it) }
            sf = sf.parent
        }
    }

    private fun checkSummaryExternalMutation(path: ExecPath, mutatedObjId: Int) {
        var sf = path.callerStack
        while (sf != null) {
            val entry = sf.summaryEntry
            if (entry != null && !entry.uncacheable) {
                if (mutatedObjId < entry.entryNextAllocId && mutatedObjId != entry.thisObjId) {
                    invalidateSummaryEntry(entry)
                }
            }
            sf = sf.parent
        }
    }

    private fun recordSummaryInstanceOfIfThis(path: ExecPath, objId: Int, targetClassId: Int, expectedResult: Boolean) {
        var sf = path.callerStack
        while (sf != null) {
            val entry = sf.summaryEntry
            if (entry != null && !entry.uncacheable && entry.thisObjId == objId) {
                entry.recordInstanceOfOnThis(targetClassId, expectedResult)
                if (entry.uncacheable) {
                    entry.uncacheable = false
                    invalidateSummaryEntry(entry)
                }
            }
            sf = sf.parent
        }
    }

    private fun recordSummaryVirtualIfThis(path: ExecPath, recvObjId: Int, sigId: Int, targets: IntArray) {
        var sf = path.callerStack
        while (sf != null) {
            val entry = sf.summaryEntry
            if (entry != null && !entry.uncacheable && entry.thisObjId == recvObjId) {
                if (targets.size != 1) {
                    invalidateSummaryEntry(entry)
                } else {
                    entry.recordVirtualOnThis(sigId, targets[0])
                    if (entry.uncacheable) {
                        entry.uncacheable = false
                        invalidateSummaryEntry(entry)
                    }
                }
            }
            sf = sf.parent
        }
    }

    private fun recordStaticWriteOnFrames(path: ExecPath, fid: Int, value: SymVal) {
        var sf = path.callerStack
        val forbiddenTaint = (DomainOps.combinedTaint(value, path.heap) and SummaryMemoizer.FORBIDDEN_SUMMARY_TAINT) != 0L
        while (sf != null) {
            sf.clinitWrittenFids?.add(fid)
            val entry = sf.summaryEntry
            if (entry != null && !entry.uncacheable) {
                if (forbiddenTaint || (value.objId >= 0 && value.objId == entry.thisObjId)) {
                    invalidateSummaryEntry(entry)
                } else {
                    entry.writtenStaticFids.add(fid)
                }
            }
            sf = sf.parent
        }
    }

    private fun isRootSensitiveSinkOrApi(
        ownerDesc: String,
        methodName: String,
        args: List<SymVal>,
        heap: PersistentIntMap<HeapObj>
    ): Boolean {
        if (methodName == "getIntent" ||
            methodName == "findViewById" ||
            methodName == "getResultData" ||
            methodName == "setResultData" ||
            methodName == "checkCallingOrSelfPermission" ||
            methodName == "enforceCallingOrSelfPermission" ||
            methodName == "checkPermission" ||
            methodName == "enforcePermission" ||
            methodName == "sendStickyBroadcast" ||
            methodName == "sendStickyOrderedBroadcast" ||
            methodName == "sendStickyBroadcastAsUser" ||
            methodName == "startService" ||
            methodName == "startForegroundService" ||
            methodName == "bindService" ||
            ownerDesc == "Landroid/webkit/WebView;" ||
            ownerDesc == "Landroid/webkit/WebSettings;" ||
            ownerDesc == "Landroid/webkit/SslErrorHandler;" ||
            ownerDesc == "Landroid/app/PendingIntent;" ||
            ownerDesc.startsWith("Ljavax/crypto/") ||
            ownerDesc == "Ljava/security/MessageDigest;" ||
            ownerDesc == "Ljava/security/KeyPairGenerator;" ||
            ownerDesc == "Ljavax/crypto/KeyGenerator;" ||
            ownerDesc == "Ljava/security/SecureRandom;" ||
            ownerDesc == "Ljava/security/KeyStore;" ||
            ownerDesc == "Ljavax/net/ssl/SSLContext;" ||
            ownerDesc == "Ljavax/net/ssl/SSLSocketFactory;" ||
            ownerDesc == "Ljavax/net/ssl/SSLSocket;" ||
            ownerDesc == "Ljavax/net/ssl/HostnameVerifier;" ||
            ownerDesc == "Ljavax/net/ssl/SSLParameters;" ||
            ownerDesc == "Ljava/net/URI;" ||
            ownerDesc == "Ljava/net/Socket;" ||
            ownerDesc == "Ljava/io/PrintStream;"
        ) {
            return true
        }
        for (a in args) {
            if ((DomainOps.combinedTaint(a, heap) and SummaryMemoizer.FORBIDDEN_SUMMARY_TAINT) != 0L) {
                return true
            }
        }
        return false
    }

    private fun checkSummaryBootCall(
        path: ExecPath,
        ownerDesc: String,
        methodName: String,
        args: List<SymVal>,
        outcome: ModelOutcome.Handled
    ) {
        if (!hasActiveCacheableSummary(path)) return
        val isRootSensitive = outcome.readChannelKeys.isNotEmpty() ||
            outcome.publishedChannels.isNotEmpty() ||
            outcome.registeredDynamicReceiverClassId >= 0 ||
            outcome.registeredJsBridgeClassId >= 0 ||
            outcome.registeredLifecycleCallbackClassId >= 0 ||
            outcome.registeredCallbacks.isNotEmpty() ||
            outcome.attachedFragments.isNotEmpty() ||
            outcome.wakeupPrefListeners.isNotEmpty() ||
            outcome.cryptoState != path.cryptoState ||
            isRootSensitiveSinkOrApi(ownerDesc, methodName, args, outcome.heap) ||
            outcome.returnVals.any { (DomainOps.combinedTaint(it, outcome.heap) and SummaryMemoizer.FORBIDDEN_SUMMARY_TAINT) != 0L }

        if (isRootSensitive) {
            markActiveSummariesUncacheable(path)
            return
        }
        val recvOid = args.firstOrNull()?.objId ?: -1
        if (ownerDesc == "Ljava/lang/Object;" && methodName == "getClass" && recvOid >= 0) {
            var sf = path.callerStack
            while (sf != null) {
                val entry = sf.summaryEntry
                if (entry != null && !entry.uncacheable && entry.thisObjId == recvOid) {
                    invalidateSummaryEntry(entry)
                }
                sf = sf.parent
            }
        }
        if (outcome.heap !== path.heap) {
            outcome.heap.forEachUpdatedSince(path.heap) { mutatedOid, before, after ->
                var sf = path.callerStack
                while (sf != null) {
                    val entry = sf.summaryEntry
                    if (entry != null && !entry.uncacheable && mutatedOid < entry.entryNextAllocId) {
                        val invalid = if (mutatedOid != entry.thisObjId) {
                            true
                        } else {
                            before.flags != after.flags ||
                                before.taint != after.taint ||
                                before.stringContent != after.stringContent ||
                                before.arrayElems !== after.arrayElems ||
                                before.arrayUnknown != after.arrayUnknown ||
                                before.mapEntries !== after.mapEntries ||
                                before.mapUnknown != after.mapUnknown ||
                                before.listEntries !== after.listEntries ||
                                before.listUnknown != after.listUnknown
                        }
                        if (invalid) invalidateSummaryEntry(entry)
                    }
                    sf = sf.parent
                }
            }
        }
    }

    private fun buildCalleeChildPath(
        ep: EntrypointQueue,
        path: ExecPath,
        saved: SavedFrame?,
        targetMid: Int,
        callArgs: List<SymVal>,
        choiceRankAdd: Int,
        lazyNext: LazyNext?
    ): ExecPath? {
        val ir = source.decodeMethod(targetMid) ?: return null
        val targetMeta = source.methodMeta(targetMid)
        executedAsCallee.add(targetMid)

        promoteClassScan(targetMeta.definingClassId)

        val calleeSlots = arrayOfNulls<SymVal?>(ir.registerCount + 2)
        var wordIdx = 0
        var argIdx = 0
        if (!targetMeta.isStatic && wordIdx < ir.paramRegs.size && argIdx < callArgs.size) {
            val reg = ir.paramRegs[wordIdx]
            if (reg in 0 until ir.registerCount) calleeSlots[reg] = callArgs[argIdx]
            wordIdx++
            argIdx++
        }
        for (pDesc in targetMeta.paramDescriptors) {
            if (wordIdx >= ir.paramRegs.size || argIdx >= callArgs.size) break
            val reg = ir.paramRegs[wordIdx]
            if (reg in 0 until ir.registerCount) calleeSlots[reg] = callArgs[argIdx]
            wordIdx += if (pDesc == "J" || pDesc == "D") 2 else 1
            argIdx++
        }
        val calleeRegs = RegFile(calleeSlots)
        var calleeHeap = path.heap
        if (!targetMeta.isStatic && !targetMeta.isConstructor) {
            val recv = callArgs.firstOrNull()
            if (recv != null && recv.objId >= 0) {
                val rObj = calleeHeap[recv.objId]
                val targetCid = targetMeta.definingClassId
                if (rObj != null && (rObj.flags and ObjFlags.FRESH_LOCAL_NEW) == 0 &&
                    targetCid >= 0 && rObj.concreteClassId != targetCid &&
                    (rObj.concreteClassId < 0 || source.isSubclassOfId(targetCid, rObj.concreteClassId))
                ) {
                    markActiveSummariesUncacheable(path)
                    calleeHeap = calleeHeap.put(recv.objId, rObj.copy(concreteClassId = targetCid))
                }
            }
        }
        val calleeFpHi: Long
        val calleeFpLo: Long
        if (ir.isLeafMethod) {
            calleeFpHi = 0L
            calleeFpLo = 0L
        } else {
            calleeFpHi = stateEntryFpHi(calleeRegs, calleeHeap, path.statics)
            calleeFpLo = stateEntryFpLo(calleeRegs, calleeHeap, path.statics)
            // Exact same-state cycle guard on recursive calls (O(1) 128-bit comparison, zero depth cap)
            if (saved != null && isExactRecursiveCycle(path, targetMid, calleeFpHi, calleeFpLo)) {
                return null
            }
        }

        val baseMonitors = if (saved == null || saved.isThreadStartFrame) emptyMap() else path.heldMonitors
        val calleeSyncLock = if (targetMeta.isSynchronized) {
            if (targetMeta.isStatic) {
                -(targetMeta.definingClassId + 100)
            } else {
                callArgs.firstOrNull()?.let { lockIdOf(it) } ?: Int.MIN_VALUE
            }
        } else {
            Int.MIN_VALUE
        }
        val calleeMonitors = if (calleeSyncLock != Int.MIN_VALUE) {
            baseMonitors + (calleeSyncLock to ((baseMonitors[calleeSyncLock] ?: 0) + 1))
        } else {
            baseMonitors
        }

        return path.copy(
            id = nextPathId++,
            methodId = targetMid,
            ir = ir,
            pc = 0,
            regs = calleeRegs,
            heap = calleeHeap,
            heldMonitors = calleeMonitors,
            syncLockOid = calleeSyncLock,
            callerStack = saved,
            callDepth = if (saved == null) 0 else path.callDepth + 1,
            choiceRank = path.choiceRank + choiceRankAdd,
            entryFpHi = calleeFpHi,
            entryFpLo = calleeFpLo,
            lazyNext = lazyNext
        )
    }

    private fun deliverNextPolyTarget(ctx: PolyDispatchContext, startIdx: Int): Boolean {
        val ep = ctx.ep
        val path = ctx.basePath
        val targets = ctx.targets
        val callArgs = ctx.callArgs
        val widePoly = targets.size > 4
        var i = startIdx
        while (i < targets.size) {
            val targetMid = targets[i]
            val nextLazy = if (i + 1 < targets.size) LazyNext.PolyTargets(ctx, i + 1) else null
            val rawChild = buildCalleeChildPath(
                ep = ep,
                path = path,
                saved = ctx.savedFrame,
                targetMid = targetMid,
                callArgs = callArgs,
                choiceRankAdd = i,
                lazyNext = nextLazy
            )
            val childPath = if (rawChild != null && i >= 1 && !rawChild.isSecondary &&
                (widePoly || source.methodDelegatesSameSig(targetMid))
            ) {
                rawChild.copy(isSecondary = true)
            } else {
                rawChild
            }
            if (childPath != null && enqueuePath(ep, childPath, checkCoverage = true)) {
                return true
            }
            i++
        }
        return false
    }

    private fun isExactRecursiveCycle(
        curPath: ExecPath,
        targetMid: Int,
        calleeFpHi: Long,
        calleeFpLo: Long
    ): Boolean {
        if (curPath.methodId == targetMid &&
            curPath.entryFpHi == calleeFpHi &&
            curPath.entryFpLo == calleeFpLo
        ) {
            return true
        }
        var f = curPath.callerStack
        while (f != null) {
            if (f.callerMethodId == targetMid &&
                f.callerEntryFpHi == calleeFpHi &&
                f.callerEntryFpLo == calleeFpLo
            ) {
                return true
            }
            f = f.parent
        }
        return false
    }

    private fun replayCachedClinit(
        path: ExecPath,
        classId: Int,
        cached: SummaryMemoizer.ClinitSummary
    ): ExecPath {
        val inst = SummaryMemoizer.instantiateTemplate(
            baseHeap = path.heap,
            baseStatics = path.statics,
            baseNextAllocId = path.nextAllocId,
            callerThisObjId = -1,
            returnVal = SymVal.UNKNOWN,
            thisFieldsWritten = emptyMap(),
            writtenStatics = cached.staticEntries,
            templateObjs = cached.templateObjs
        )
        var nextInits = path.initClasses.put(classId, Unit)
        for (c in cached.initClasses) nextInits = nextInits.put(c, Unit)
        var sf = path.callerStack
        while (sf != null) {
            for ((fid, _) in cached.staticEntries) {
                sf.clinitWrittenFids?.add(fid)
                sf.summaryEntry?.writtenStaticFids?.add(fid)
            }
            sf = sf.parent
        }
        return path.copy(
            heap = inst.heap,
            statics = inst.statics,
            initClasses = nextInits,
            nextAllocId = inst.nextAllocId
        )
    }

    private fun releaseClinitsOwnedBy(epId: Long) {
        if (clinitInProgress.isEmpty()) return
        val it = clinitInProgress.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value.ownerEpId == epId) it.remove()
        }
    }

    /**
     * Ensures `<clinit>` for [classId] has run on [path].
     * Returns updated [ExecPath] immediately if already initialized or replayed from [clinitCache];
     * returns `null` if a `<clinit>` call frame was pushed onto `ep.paths` or the entrypoint
     * yielded once via a bounded CFS vruntime head-start for an active lower-ID owner.
     */
    private fun maybePushClinit(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        classId: Int
    ): ExecPath? {
        if (classId < 0) return path
        if (path.failedInitClasses.isNotEmpty() && classId in path.failedInitClasses) {
            throwBootException(ep, path, pc, noClassDefFoundErrorClassId)
            return null
        }
        if (classId in path.initClasses) return path
        val cached = clinitCache[classId]
        if (cached != null) {
            return replayCachedClinit(path, classId, cached)
        }

        val clinitMid = source.getClinitMethodId(classId)
        if (clinitMid < 0) return path
        if (path.methodId == clinitMid) return path
        var f = path.callerStack
        while (f != null) {
            if (f.callerMethodId == clinitMid) return path
            f = f.parent
        }
        val clinitIr = source.decodeMethod(clinitMid) ?: return path

        // Deduplicate concurrent <clinit> runs across entrypoints via one-shot CFS vruntime yield
        // (matching SummaryMemoizer's non-suspending design so waiters can never starve).
        val inProg = clinitInProgress[classId]
        if (inProg != null) {
            if (inProg.ownerEpId == ep.id && inProg.yieldedPathIds.add(path.id)) {
                ep.ensurePaths().add(path.copy(steps = path.steps + QUANTUM_STEPS * 32))
                return null
            }
            val ownerEp = activeEpById[inProg.ownerEpId]
            if (inProg.ownerEpId < ep.id &&
                inProg.ownerGroupOrdinal <= ep.group.ordinal &&
                ownerEp != null &&
                (ownerEp.paths?.size ?: Int.MAX_VALUE) <= 64 &&
                ep.markWaitedClinit(classId)
            ) {
                ep.vruntime = if (ownerEp.group == ep.group) {
                    maxOf(ep.vruntime, ownerEp.vruntime + QUANTUM_STEPS * 4L)
                } else {
                    ep.vruntime + QUANTUM_STEPS * 4L
                }
                ep.ensurePaths().add(path)
                return null
            }
        } else {
            clinitInProgress[classId] = ClinitInProgress(ep.id, ep.group.ordinal)
        }

        var seededStatics = path.statics
        val writtenFids = HashSet<Int>(8)
        for ((fid, enc) in source.classMeta(classId).staticInitialValues) {
            if (fid !in seededStatics) {
                seededStatics = seededStatics.put(fid, encodedToSymVal(enc))
                writtenFids.add(fid)
                var sf = path.callerStack
                while (sf != null) {
                    sf.clinitWrittenFids?.add(fid)
                    sf.summaryEntry?.writtenStaticFids?.add(fid)
                    sf = sf.parent
                }
            }
        }
        val entryInitClasses = path.initClasses
        val nextInits = path.initClasses.put(classId, Unit)
        val clinitRegs = RegFile.empty(clinitIr.registerCount)
        val saved = SavedFrame(
            callerMethodId = path.methodId,
            callerIr = path.ir,
            returnPc = pc, // re-execute triggering instruction after <clinit>
            callPc = pc,
            regs = path.regs,
            emitSinks = path.emitSinks,
            isVoidReturn = true,
            overrideReturnVal = null,
            isPreInit = false,
            isClinit = true,
            clinitClassId = classId,
            localWrittenThisFields = path.localWrittenThisFields,
            localWrittenStatics = path.localWrittenStatics,
            callerEntryFpHi = path.entryFpHi,
            callerEntryFpLo = path.entryFpLo,
            parent = path.callerStack,
            clinitWrittenFids = writtenFids,
            clinitEntryInitClasses = entryInitClasses,
            callerSyncLockOid = path.syncLockOid,
            clinitEntryCryptoState = path.cryptoState
        )
        val clinitPath = path.copy(
            id = nextPathId++,
            methodId = clinitMid,
            ir = clinitIr,
            pc = 0,
            regs = clinitRegs,
            statics = seededStatics,
            initClasses = nextInits,
            syncLockOid = Int.MIN_VALUE,
            callerStack = saved,
            callDepth = path.callDepth + 1,
            entryFpHi = stateEntryFpHi(clinitRegs, path.heap, seededStatics),
            entryFpLo = stateEntryFpLo(clinitRegs, path.heap, seededStatics)
        )
        enqueuePath(ep, clinitPath)
        return null
    }

    private fun finishFrameReturn(
        ep: EntrypointQueue,
        path: ExecPath,
        returnVal: SymVal,
        isNormalReturn: Boolean,
        returnPc: Int = path.pc
    ): StepResult {
        val meta = source.methodMeta(path.methodId)
        val parent = path.callerStack

        var afterMonitors = path.heldMonitors
        if (isNormalReturn && path.syncLockOid != Int.MIN_VALUE) {
            val cnt = afterMonitors[path.syncLockOid] ?: 0
            if (cnt <= 0) {
                return throwBootException(ep, path, returnPc, illegalMonitorStateExClassId)
            }
            afterMonitors = if (cnt == 1) afterMonitors - path.syncLockOid else afterMonitors + (path.syncLockOid to (cnt - 1))
        }

        // In standalone library mode (no manifest components and no main), schedule instance methods
        // using the constructed object's exact heap/statics snapshot!
        if (explicitEntrypoints == null && meta.isConstructor && !isCurrentlyPreInit(path) && !ep.isStandaloneSnap &&
            !resources.hasManifestComponents && !hasMainMethod && isNormalReturn
        ) {
            val r0 = path.ir.paramRegs.firstOrNull() ?: -1
            val thisObjId = if (r0 >= 0) path.regs[r0]?.objId ?: -1 else -1
            val clsId = meta.definingClassId
            if (thisObjId >= 0 && source.isDefinedInDex(clsId)) {
                val snap = ReceiverSnapshot(thisObjId, path.heap, path.statics, path.initClasses, path.nextAllocId)
                for (pubMid in source.classMeta(clsId).methodIds) {
                    val pm = source.methodMeta(pubMid)
                    if (!pm.isStatic && !pm.isConstructor && !pm.isClinit && pm.hasImplementation) {
                        val snapKey = (pubMid.toLong() shl 32) or (snap.hashCode().toLong() and 0xFFFFFFFFL)
                        if (scheduledStandaloneSnaps.add(snapKey)) {
                            enqueueEntrypoint(pubMid, SchedGroup.CALLBACK, emitSinks = true, receiverClassId = clsId, snapshot = snap)
                        }
                    }
                }
            }
        }

        if (parent == null) {
            completedPathCount++
            // Record click listeners surviving at entrypoint completion
            path.heap.forEach { _, obj ->
                val cl = obj.fields["\$clickListener"]
                if (cl != null && cl.objId >= 0) {
                    val lcid = path.heap[cl.objId]?.concreteClassId ?: -1
                    if (lcid >= 0 && source.isDefinedInDex(lcid)) {
                        channels.markListenerRegistered(lcid)
                    }
                }
            }
            if (isNormalReturn && meta.isClinit) {
                publishEnumConstantsIfEnum(ep.rootClassId, path.statics, path.heap, path.channelHops)
            }
            if (isNormalReturn && returnVal.objId >= 0 && meta.name == "onBind" &&
                source.isSubclassOf(ep.rootClassId, "Landroid/app/Service;")
            ) {
                markStaticEscapedAndPublish(returnVal.objId, path.heap, path.channelHops)
            }
            if (isNormalReturn && !returnVal.isDefNull && meta.name == "onRetainNonConfigurationInstance") {
                publishChannel(
                    ChannelStore.savedStateKey(ep.effectiveRootClassId, "\$nonConfigInstance"),
                    returnVal,
                    path.heap,
                    path.channelHops + 1
                )
            }
            val finalCrypto = if (isNormalReturn && returnVal.objId >= 0) {
                path.cryptoState
                    .markCipherEscaped(returnVal.objId)
                    .markDigestEscaped(returnVal.objId)
                    .markSslSocketEscaped(returnVal.objId)
            } else {
                path.cryptoState
            }
            val allDone = ep.paths?.isEmpty() != false
            if (allDone) ep.emittedAllDone = true
            emitEvent(
                ObserverEvent.PathFinishedEvent(
                    rootMethodId = ep.rootMethodId,
                    rootClassId = ep.effectiveRootClassId,
                    returnVal = returnVal,
                    heap = path.heap,
                    threwException = !isNormalReturn,
                    reachedReturn = isNormalReturn,
                    cryptoState = finalCrypto,
                    emitSinks = ep.emitSinks,
                    allPathsForRootDone = allDone
                )
            )
            return StepResult.YieldedOrTerminated
        }

        // Capture global <clinit> snapshot on first clean return and clear in-progress marker
        if (parent.isClinit) {
            if (isNormalReturn) {
                publishEnumConstantsIfEnum(parent.clinitClassId, path.statics, path.heap, path.channelHops)
            }
            val cryptoUnchanged = parent.clinitEntryCryptoState == null || path.cryptoState == parent.clinitEntryCryptoState
            if (isNormalReturn && parent.clinitClassId !in clinitCache && cryptoUnchanged) {
                val fids = parent.clinitWrittenFids
                val entries = ArrayList<Pair<Int, SymVal>>()
                if (fids != null) {
                    for (fid in fids) {
                        path.statics[fid]?.let { entries.add(fid to it) }
                    }
                }
                val tpl = SummaryMemoizer.extractTemplate(
                    heap = path.heap,
                    pinnedThisObjId = -1,
                    returnVal = SymVal.UNKNOWN,
                    thisFieldsWritten = emptyMap(),
                    writtenStatics = entries
                )
                if (tpl != null) {
                    val preInits = parent.clinitEntryInitClasses
                    val newlyInit = ArrayList<Int>(4)
                    newlyInit.add(parent.clinitClassId)
                    path.initClasses.forEach { c, _ ->
                        if (c != parent.clinitClassId && (preInits == null || c !in preInits)) {
                            newlyInit.add(c)
                        }
                    }
                    clinitCache[parent.clinitClassId] = SummaryMemoizer.ClinitSummary(
                        staticEntries = tpl.writtenStatics,
                        templateObjs = tpl.templateObjs,
                        initClasses = newlyInit.toIntArray()
                    )
                    clinitInProgress.remove(parent.clinitClassId)
                } else if (clinitInProgress[parent.clinitClassId]?.ownerEpId == ep.id) {
                    clinitInProgress.remove(parent.clinitClassId)
                }
            } else if (parent.clinitClassId in clinitCache || clinitInProgress[parent.clinitClassId]?.ownerEpId == ep.id) {
                clinitInProgress.remove(parent.clinitClassId)
            }
        }

        // Publish guarded multi-path return summary & wake suspended waiters
        val sumEntry = parent.summaryEntry
        if (sumEntry != null && !sumEntry.uncacheable && isNormalReturn) {
            if (path.cryptoState != sumEntry.entryCryptoState || path.channelHops != sumEntry.entryChannelHops ||
                (DomainOps.combinedTaint(returnVal, path.heap) and SummaryMemoizer.FORBIDDEN_SUMMARY_TAINT) != 0L
            ) {
                invalidateSummaryEntry(sumEntry)
            } else {
                val retSum = SummaryMemoizer.buildMethodReturnSummary(
                    entry = sumEntry,
                    returnVal = returnVal,
                    heap = path.heap,
                    statics = path.statics,
                    initClasses = path.initClasses
                )
                if (retSum == null) {
                    invalidateSummaryEntry(sumEntry)
                } else {
                    val isNew = sumEntry.addReturnIfNew(retSum)
                    if (!sumEntry.forkedOrPending && !sumEntry.uncacheable &&
                        sumEntry.thisObjId < 0 && sumEntry.returns.size == 1 &&
                        retSum.returnVal.objId < 0 &&
                        retSum.templateObjs.isEmpty() && retSum.writtenStatics.isEmpty() &&
                        retSum.thisFieldsWritten.isEmpty() && retSum.staticRefFids.isEmpty() &&
                        retSum.dispatchedSigs.isEmpty() && retSum.instanceOfClassIds.isEmpty()
                    ) {
                        sumEntry.isCompleteSinglePure = true
                        pureSingleSummaryMethods.add(sumEntry.key.methodId)
                    }
                    if (isNew && sumEntry.waiters.isNotEmpty()) {
                        val waiterSnap = sumEntry.waiters.toList()
                        for (raw in waiterSnap) {
                            val w = raw as? SummaryWaiter ?: continue
                            if (w.fellBackToExecute) continue
                            if (retSum.matchesCaller(source, w.receiverClassId, w.path.statics, w.path.heap)) {
                                val resumed = applyReturnSummaryToWaiter(w, retSum, lazyNext = null)
                                if (enqueuePath(w.ep, resumed, checkCoverage = true)) {
                                    wakeEntrypoint(w.ep)
                                }
                            } else {
                                w.fellBackToExecute = true
                                dispatchWaiterDirectly(w)
                            }
                        }
                    }
                }
            }
        }

        val restoredMonitors = parent.savedMonitors ?: afterMonitors
        val resumedPath = when {
            parent.isPreInit -> {
                val postInitHeap = if (ep.isFreshComponentOnCreate || parent.parent != null) {
                    path.heap
                } else {
                    var h = path.heap
                    val initThisOid = path.ir.paramRegs.firstOrNull()?.let { path.regs[it]?.objId } ?: -1
                    path.heap.forEach { oid, obj ->
                        if ((obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 ||
                            oid == path.entryThisObjId ||
                            oid == initThisOid
                        ) {
                            h = h.put(
                                oid,
                                obj.copy(flags = (obj.flags and ObjFlags.FRESH_LOCAL_NEW.inv()) or ObjFlags.PREINIT_CONSTRUCTED)
                            )
                        }
                    }
                    h
                }
                path.copy(
                    id = nextPathId++,
                    methodId = parent.callerMethodId,
                    ir = parent.callerIr,
                    pc = parent.returnPc,
                    regs = parent.regs,
                    heap = postInitHeap,
                    heldMonitors = restoredMonitors,
                    syncLockOid = parent.callerSyncLockOid,
                    callerStack = parent.parent,
                    callDepth = maxOf(path.callDepth - 1, 0),
                    emitSinks = parent.emitSinks,
                    localWrittenThisFields = emptySet(),
                    localWrittenStatics = path.localWrittenStatics,
                    entryFpHi = stateEntryFpHi(parent.regs, postInitHeap, path.statics),
                    entryFpLo = stateEntryFpLo(parent.regs, postInitHeap, path.statics),
                    lastCmp = null
                )
            }
            parent.isClinit -> path.copy(
                id = nextPathId++,
                methodId = parent.callerMethodId,
                ir = parent.callerIr,
                pc = parent.returnPc,
                regs = parent.regs,
                initClasses = path.initClasses.put(parent.clinitClassId, Unit),
                heldMonitors = restoredMonitors,
                syncLockOid = parent.callerSyncLockOid,
                callerStack = parent.parent,
                callDepth = maxOf(path.callDepth - 1, 0),
                emitSinks = parent.emitSinks,
                localWrittenThisFields = parent.localWrittenThisFields,
                localWrittenStatics = parent.localWrittenStatics,
                entryFpHi = parent.callerEntryFpHi,
                entryFpLo = parent.callerEntryFpLo
            )
            parent.postReturn != null -> {
                return handlePostReturnAction(ep, path, parent, returnVal, restoredMonitors)
            }
            else -> {
                var retHeap = path.heap
                var retAllocId = path.nextAllocId
                val effectiveRet = when {
                    parent.overrideReturnVal != null -> parent.overrideReturnVal
                    parent.isVoidReturn -> null
                    parent.boxReturnPrimitive -> {
                        val retDesc = source.methodMeta(path.methodId).returnDescriptor
                        val boxDesc = boxDescriptorForPrimitive(retDesc)
                        if (boxDesc != null) {
                            val oid = retAllocId++
                            retHeap = retHeap.put(
                                oid,
                                HeapObj(
                                    concreteClassId = source.internClassId(boxDesc),
                                    fields = mapOf("\$val" to returnVal)
                                )
                            )
                            SymVal.obj(oid, returnVal.taint)
                        } else returnVal
                    }
                    parent.proxyUnboxReturnDesc != null -> {
                        val wantPrim = parent.proxyUnboxReturnDesc
                        val callerFramePath = path.copy(
                            id = nextPathId++,
                            methodId = parent.callerMethodId,
                            ir = parent.callerIr,
                            pc = parent.callPc,
                            regs = parent.regs,
                            heap = retHeap,
                            nextAllocId = retAllocId,
                            heldMonitors = restoredMonitors,
                            syncLockOid = parent.callerSyncLockOid,
                            callerStack = parent.parent,
                            callDepth = maxOf(path.callDepth - 1, 0),
                            emitSinks = parent.emitSinks,
                            entryFpHi = parent.callerEntryFpHi,
                            entryFpLo = parent.callerEntryFpLo
                        )
                        if (returnVal.isDefNull) {
                            return throwBootException(ep, callerFramePath, parent.callPc, npeClassId)
                        }
                        if (returnVal.objId >= 0) {
                            val rObj = retHeap[returnVal.objId]
                            val rDesc = rObj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
                            val srcPrim = rDesc?.let { primitiveDescriptorForBox(it) }
                            if (rDesc != null && srcPrim != wantPrim) {
                                return throwBootException(ep, callerFramePath, parent.callPc, classCastExClassId)
                            }
                            val unboxed = rObj?.fields?.get("\$val") ?: SymVal.INT_UNKNOWN
                            clampReturnRange(unboxed, wantPrim)
                        } else if (returnVal.strVal != null || returnVal.classId >= 0) {
                            return throwBootException(ep, callerFramePath, parent.callPc, classCastExClassId)
                        } else {
                            clampReturnRange(returnVal, wantPrim)
                        }
                    }
                    else -> returnVal
                }
                path.copy(
                    id = nextPathId++,
                    methodId = parent.callerMethodId,
                    ir = parent.callerIr,
                    pc = parent.returnPc,
                    regs = parent.regs.withResult(effectiveRet),
                    heap = retHeap,
                    nextAllocId = retAllocId,
                    heldMonitors = restoredMonitors,
                    syncLockOid = parent.callerSyncLockOid,
                    callerStack = parent.parent,
                    callDepth = maxOf(path.callDepth - 1, 0),
                    emitSinks = parent.emitSinks,
                    localWrittenThisFields = path.localWrittenThisFields,
                    localWrittenStatics = path.localWrittenStatics,
                    entryFpHi = parent.callerEntryFpHi,
                    entryFpLo = parent.callerEntryFpLo
                )
            }
        }
        return StepResult.Continue(
            nextPath = resumedPath,
            checkCoverage = parent.isPreInit,
            skipCoverage = parent.isClinit
        )
    }

    private fun handlePostReturnAction(
        ep: EntrypointQueue,
        path: ExecPath,
        parent: SavedFrame,
        returnVal: SymVal?,
        restoredMonitors: Map<Int, Int>
    ): StepResult {
        fun resumeCaller(heap: PersistentIntMap<HeapObj>, ret: SymVal?): StepResult {
            val resumed = path.copy(
                id = nextPathId++,
                methodId = parent.callerMethodId,
                ir = parent.callerIr,
                pc = parent.returnPc,
                regs = parent.regs.withResult(ret),
                heap = heap,
                heldMonitors = restoredMonitors,
                syncLockOid = parent.callerSyncLockOid,
                callerStack = parent.parent,
                callDepth = maxOf(path.callDepth - 1, 0),
                emitSinks = parent.emitSinks,
                localWrittenThisFields = parent.localWrittenThisFields,
                localWrittenStatics = parent.localWrittenStatics,
                entryFpHi = parent.callerEntryFpHi,
                entryFpLo = parent.callerEntryFpLo
            )
            return StepResult.Continue(resumed, checkCoverage = true)
        }

        fun dispatchNextStep(
            heap: PersistentIntMap<HeapObj>,
            targetMid: Int,
            callArgs: List<SymVal>,
            nextAction: ModelOutcome.PostReturnAction
        ): StepResult? {
            val nextSaved = SavedFrame(
                callerMethodId = parent.callerMethodId,
                callerIr = parent.callerIr,
                returnPc = parent.returnPc,
                callPc = parent.callPc,
                regs = parent.regs,
                emitSinks = parent.emitSinks,
                isVoidReturn = parent.isVoidReturn,
                overrideReturnVal = parent.overrideReturnVal,
                isPreInit = false,
                isClinit = false,
                clinitClassId = -1,
                localWrittenThisFields = parent.localWrittenThisFields,
                localWrittenStatics = parent.localWrittenStatics,
                callerEntryFpHi = parent.callerEntryFpHi,
                callerEntryFpLo = parent.callerEntryFpLo,
                parent = parent.parent,
                isThreadStartFrame = parent.isThreadStartFrame,
                callerSyncLockOid = parent.callerSyncLockOid,
                savedMonitors = parent.savedMonitors,
                postReturn = nextAction
            )
            val baseForChild = path.copy(
                heap = heap,
                heldMonitors = restoredMonitors,
                syncLockOid = parent.callerSyncLockOid,
                callerStack = parent.parent,
                callDepth = maxOf(path.callDepth - 1, 0)
            )
            val child = buildCalleeChildPath(ep, baseForChild, nextSaved, targetMid, callArgs, choiceRankAdd = 0, lazyNext = null)
                ?: return null
            return StepResult.Continue(child, checkCoverage = false, skipCoverage = true)
        }

        when (val action = parent.postReturn!!) {
            is ModelOutcome.PostReturnAction.PopulateCollectionFromArray -> {
                var nextHeap = path.heap
                val arrObj = returnVal?.objId?.takeIf { it >= 0 }?.let { path.heap[it] }
                val targetObj = if (action.targetObjId >= 0) path.heap[action.targetObjId] else null
                if (targetObj != null && arrObj != null) {
                    val extracted = ArrayList<SymVal>()
                    val n = arrObj.arrayLength
                    if (n != null && n >= 0) {
                        for (k in 0 until minOf(n, 512)) {
                            extracted.add(arrObj.arrayElems[k] ?: arrObj.arrayUnknown ?: SymVal.NULL)
                        }
                    } else {
                        arrObj.arrayElems.forEach { _, ev -> extracted.add(ev) }
                    }
                    val baseList = if (action.append) ArrayList(targetObj.listEntries) else ArrayList<SymVal>(extracted.size)
                    if (action.append && action.insertIdx in 0..baseList.size) {
                        baseList.addAll(action.insertIdx, extracted)
                    } else {
                        for (ev in extracted) {
                            if (!action.isSet || baseList.none { it == ev }) {
                                baseList.add(ev)
                            }
                        }
                    }
                    val nextUnknown = if (n == null) {
                        arrObj.arrayUnknown ?: targetObj.listUnknown ?: SymVal(taint = arrObj.taint, sourceTags = arrObj.sourceTags)
                    } else if (action.append) {
                        targetObj.listUnknown
                    } else {
                        null
                    }
                    nextHeap = nextHeap.put(
                        action.targetObjId,
                        targetObj.copy(
                            listEntries = baseList,
                            listUnknown = nextUnknown,
                            taint = targetObj.taint or arrObj.taint,
                            sourceTags = targetObj.sourceTags + arrObj.sourceTags
                        )
                    )
                } else if (targetObj != null && !action.append) {
                    nextHeap = nextHeap.put(action.targetObjId, targetObj.copy(listUnknown = SymVal.UNKNOWN))
                }
                val effRet = parent.overrideReturnVal ?: if (parent.isVoidReturn) null else SymVal.UNKNOWN
                return resumeCaller(nextHeap, effRet)
            }

            is ModelOutcome.PostReturnAction.SortListStep -> {
                val obj = path.heap[action.listObjId]
                val cmp = returnVal?.intVal
                if (obj == null || cmp == null || action.j <= 0 || action.j >= obj.listEntries.size || action.i >= obj.listEntries.size) {
                    return resumeCaller(path.heap, null)
                }
                val entries = ArrayList(obj.listEntries)
                val n = entries.size
                var curI = action.i
                var curJ = action.j
                if (cmp > 0L) {
                    val tmp = entries[curJ - 1]
                    entries[curJ - 1] = entries[curJ]
                    entries[curJ] = tmp
                    curJ--
                } else {
                    curI++
                    curJ = curI
                }
                while (curI < n) {
                    if (curJ <= 0) {
                        curI++
                        curJ = curI
                        continue
                    }
                    if (action.comparatorVal == null) {
                        val inline = runtimeModels.tryInlineCompare(entries[curJ - 1], entries[curJ], path.heap)
                        if (inline != null) {
                            if (inline > 0) {
                                val tmp = entries[curJ - 1]
                                entries[curJ - 1] = entries[curJ]
                                entries[curJ] = tmp
                                curJ--
                            } else {
                                curI++
                                curJ = curI
                            }
                            continue
                        }
                    }
                    val nextHeap = path.heap.put(action.listObjId, obj.copy(listEntries = entries))
                    val dispatch = runtimeModels.resolveCompareDispatch(entries[curJ - 1], entries[curJ], action.comparatorVal, nextHeap)
                    if (dispatch != null) {
                        dispatchNextStep(
                            nextHeap,
                            dispatch.first,
                            dispatch.second,
                            ModelOutcome.PostReturnAction.SortListStep(action.listObjId, curI, curJ, action.comparatorVal)
                        )?.let { return it }
                    }
                    return resumeCaller(nextHeap, null)
                }
                val finalHeap = path.heap.put(action.listObjId, obj.copy(listEntries = entries))
                return resumeCaller(finalHeap, null)
            }

            is ModelOutcome.PostReturnAction.BinarySearchStep -> {
                val obj = path.heap[action.listObjId]
                val cmp = returnVal?.intVal
                if (obj == null || cmp == null) {
                    return resumeCaller(path.heap, SymVal.INT_UNKNOWN)
                }
                if (cmp == 0L) {
                    return resumeCaller(path.heap, SymVal.intConst(action.mid.toLong()))
                }
                val entries = obj.listEntries
                var curLo = if (cmp < 0L) action.mid + 1 else action.lo
                var curHi = if (cmp > 0L) action.mid - 1 else action.hi
                while (curLo <= curHi) {
                    val nextMid = (curLo + curHi) ushr 1
                    if (nextMid !in entries.indices) break
                    if (action.comparatorVal == null) {
                        val inline = runtimeModels.tryInlineCompare(entries[nextMid], action.keyVal, path.heap)
                        if (inline != null) {
                            when {
                                inline == 0 -> return resumeCaller(path.heap, SymVal.intConst(nextMid.toLong()))
                                inline < 0 -> curLo = nextMid + 1
                                else -> curHi = nextMid - 1
                            }
                            continue
                        }
                    }
                    val dispatch = runtimeModels.resolveCompareDispatch(entries[nextMid], action.keyVal, action.comparatorVal, path.heap)
                    if (dispatch != null) {
                        dispatchNextStep(
                            path.heap,
                            dispatch.first,
                            dispatch.second,
                            ModelOutcome.PostReturnAction.BinarySearchStep(action.listObjId, action.keyVal, curLo, curHi, nextMid, action.comparatorVal)
                        )?.let { return it }
                    }
                    return resumeCaller(path.heap, SymVal.INT_UNKNOWN)
                }
                return resumeCaller(path.heap, SymVal.intConst((-(curLo + 1)).toLong()))
            }

            is ModelOutcome.PostReturnAction.ForEachStep -> {
                val obj = path.heap[action.listObjId]
                val nextIdx = action.idx + 1
                if (obj == null || nextIdx >= obj.listEntries.size) {
                    return resumeCaller(path.heap, null)
                }
                dispatchNextStep(
                    path.heap,
                    action.consumerMid,
                    listOf(action.consumerVal, obj.listEntries[nextIdx]),
                    ModelOutcome.PostReturnAction.ForEachStep(action.listObjId, nextIdx, action.consumerVal, action.consumerMid)
                )?.let { return it }
                return resumeCaller(path.heap, null)
            }

            is ModelOutcome.PostReturnAction.ReplaceAllStep -> {
                val obj = path.heap[action.listObjId]
                if (obj == null || action.idx !in obj.listEntries.indices) {
                    return resumeCaller(path.heap, null)
                }
                val entries = ArrayList(obj.listEntries)
                entries[action.idx] = returnVal ?: SymVal.NULL
                val nextHeap = path.heap.put(action.listObjId, obj.copy(listEntries = entries))
                val nextIdx = action.idx + 1
                if (nextIdx >= entries.size) {
                    return resumeCaller(nextHeap, null)
                }
                dispatchNextStep(
                    nextHeap,
                    action.opMid,
                    listOf(action.opVal, entries[nextIdx]),
                    ModelOutcome.PostReturnAction.ReplaceAllStep(action.listObjId, nextIdx, action.opVal, action.opMid)
                )?.let { return it }
                return resumeCaller(nextHeap, null)
            }

            is ModelOutcome.PostReturnAction.MapForEachStep -> {
                val obj = path.heap[action.mapObjId] ?: return resumeCaller(path.heap, null)
                var curHeap = path.heap
                if (action.isReplaceAll && action.idx in action.keys.indices) {
                    val curKey = action.keys[action.idx]
                    val nextMap = obj.mapEntries + (curKey to (returnVal ?: SymVal.NULL))
                    curHeap = curHeap.put(action.mapObjId, obj.copy(mapEntries = nextMap))
                }
                val nextIdx = action.idx + 1
                val curObj = curHeap[action.mapObjId] ?: return resumeCaller(curHeap, null)
                if (nextIdx >= action.keys.size) {
                    return resumeCaller(curHeap, null)
                }
                val nextKey = action.keys[nextIdx]
                val nextKeySym = curObj.fields["\$mk:$nextKey"] ?: runtimeModels.mapKeyToSymValPublic(nextKey)
                val nextValSym = curObj.mapEntries[nextKey] ?: SymVal.NULL
                dispatchNextStep(
                    curHeap,
                    action.biFuncMid,
                    listOf(action.biFuncVal, nextKeySym, nextValSym),
                    ModelOutcome.PostReturnAction.MapForEachStep(
                        action.mapObjId, action.keys, nextIdx, action.biFuncVal, action.biFuncMid, action.isReplaceAll
                    )
                )?.let { return it }
                return resumeCaller(curHeap, null)
            }

            ModelOutcome.PostReturnAction.ThrowNpeWithReturnedMsg -> {
                val msg = if (returnVal != null && !returnVal.isDefNull) DomainOps.exactStringOf(returnVal, path.heap) else null
                val callerPath = path.copy(
                    id = nextPathId++,
                    methodId = parent.callerMethodId,
                    ir = parent.callerIr,
                    pc = parent.callPc,
                    regs = parent.regs,
                    heldMonitors = restoredMonitors,
                    syncLockOid = parent.callerSyncLockOid,
                    callerStack = parent.parent,
                    callDepth = maxOf(path.callDepth - 1, 0),
                    emitSinks = parent.emitSinks,
                    localWrittenThisFields = parent.localWrittenThisFields,
                    localWrittenStatics = parent.localWrittenStatics,
                    entryFpHi = parent.callerEntryFpHi,
                    entryFpLo = parent.callerEntryFpLo
                )
                return throwBootException(ep, callerPath, parent.callPc, npeClassId, msg)
            }

            ModelOutcome.PostReturnAction.RequireNonNullReturn -> {
                if (returnVal != null && returnVal.isDefNull) {
                    val callerPath = path.copy(
                        id = nextPathId++,
                        methodId = parent.callerMethodId,
                        ir = parent.callerIr,
                        pc = parent.callPc,
                        regs = parent.regs,
                        heldMonitors = restoredMonitors,
                        syncLockOid = parent.callerSyncLockOid,
                        callerStack = parent.parent,
                        callDepth = maxOf(path.callDepth - 1, 0),
                        emitSinks = parent.emitSinks,
                        localWrittenThisFields = parent.localWrittenThisFields,
                        localWrittenStatics = parent.localWrittenStatics,
                        entryFpHi = parent.callerEntryFpHi,
                        entryFpLo = parent.callerEntryFpLo
                    )
                    return throwBootException(ep, callerPath, parent.callPc, npeClassId, "supplier.get()")
                }
                return resumeCaller(path.heap, (returnVal ?: SymVal.UNKNOWN).copy(nullness = Nullness.NON_NULL))
            }
        }
    }

    private fun releaseMonitorIfHeld(monitors: Map<Int, Int>, lockId: Int): Map<Int, Int> {
        if (lockId == Int.MIN_VALUE) return monitors
        val cnt = monitors[lockId] ?: return monitors
        return if (cnt <= 1) monitors - lockId else monitors + (lockId to (cnt - 1))
    }

    private fun unwindException(
        ep: EntrypointQueue,
        path: ExecPath,
        throwPc: Int,
        exVal: SymVal
    ) {
        val exCid = if (exVal.objId >= 0) path.heap[exVal.objId]?.concreteClassId ?: -1 else -1

        // 1. Try current frame's covering handlers
        val localMatch = findMatchingCatchHandler(path.ir.cfg.handlersAt[throwPc], exCid)
        if (localMatch != null) {
            enqueuePath(ep, path.copy(id = nextPathId++, pc = localMatch.handlerIdx, regs = path.regs.withException(exVal)), checkCoverage = true)
            return
        }

        // 2. Unwind callerStack frame-by-frame to first matching handler
        var f = path.callerStack
        var depth = path.callDepth
        var curExVal = exVal
        var curExCid = exCid
        var curHeap = path.heap
        var curNextAlloc = path.nextAllocId
        var curFailedInits = path.failedInitClasses
        var curMonitors = releaseMonitorIfHeld(path.heldMonitors, path.syncLockOid)
        while (f != null) {
            f.summaryEntry?.let { invalidateSummaryEntry(it) }
            depth = maxOf(depth - 1, 0)
            if (f.savedMonitors != null) {
                curMonitors = f.savedMonitors
            }
            if (f.isClinit) {
                if (clinitInProgress[f.clinitClassId]?.ownerEpId == ep.id) {
                    clinitInProgress.remove(f.clinitClassId)
                }
                if (f.clinitClassId >= 0) {
                    curFailedInits = curFailedInits.put(f.clinitClassId, Unit)
                }
                val isError = curExCid >= 0 && (
                    source.isSubclassOfId(curExCid, source.internClassId("Ljava/lang/Error;")) ||
                        isBootExceptionSubtype(curExCid, source.internClassId("Ljava/lang/Error;"))
                    )
                if (!isError) {
                    val eiieOid = curNextAlloc++
                    curHeap = curHeap.put(
                        eiieOid,
                        HeapObj(
                            concreteClassId = exceptionInInitializerErrorClassId,
                            fields = mapOf("\$cause" to curExVal)
                        )
                    )
                    curExVal = SymVal.obj(eiieOid)
                    curExCid = exceptionInInitializerErrorClassId
                }
                val match = findMatchingCatchHandler(f.callerIr.cfg.handlersAt[f.callPc], curExCid)
                if (match != null) {
                    enqueuePath(
                        ep,
                        path.copy(
                            id = nextPathId++,
                            methodId = f.callerMethodId,
                            ir = f.callerIr,
                            pc = match.handlerIdx,
                            regs = f.regs.withException(curExVal),
                            heap = curHeap,
                            failedInitClasses = curFailedInits,
                            heldMonitors = curMonitors,
                            syncLockOid = f.callerSyncLockOid,
                            nextAllocId = curNextAlloc,
                            callerStack = f.parent,
                            callDepth = depth,
                            emitSinks = f.emitSinks,
                            entryFpHi = f.callerEntryFpHi,
                            entryFpLo = f.callerEntryFpLo
                        ),
                        checkCoverage = true
                    )
                    return
                }
            } else if (f.isPreInit) {
                enqueuePath(
                    ep,
                    path.copy(
                        id = nextPathId++,
                        methodId = f.callerMethodId,
                        ir = f.callerIr,
                        pc = f.returnPc,
                        regs = f.regs,
                        heap = curHeap,
                        failedInitClasses = curFailedInits,
                        heldMonitors = f.savedMonitors ?: curMonitors,
                        syncLockOid = f.callerSyncLockOid,
                        nextAllocId = curNextAlloc,
                        callerStack = f.parent,
                        callDepth = depth,
                        emitSinks = f.emitSinks,
                        localWrittenThisFields = emptySet(),
                        entryFpHi = stateEntryFpHi(f.regs, curHeap, path.statics),
                        entryFpLo = stateEntryFpLo(f.regs, curHeap, path.statics),
                        lastCmp = null
                    ),
                    checkCoverage = true
                )
                return
            } else {
                if (f.wrapInInvocationTargetException) {
                    val iteCid = source.internClassId("Ljava/lang/reflect/InvocationTargetException;")
                    val iteOid = curNextAlloc++
                    curHeap = curHeap.put(
                        iteOid,
                        HeapObj(
                            concreteClassId = iteCid,
                            fields = mapOf("\$cause" to curExVal)
                        )
                    )
                    curExVal = SymVal.obj(iteOid)
                    curExCid = iteCid
                }
                val match = findMatchingCatchHandler(f.callerIr.cfg.handlersAt[f.callPc], curExCid)
                if (match != null) {
                    enqueuePath(
                        ep,
                        path.copy(
                            id = nextPathId++,
                            methodId = f.callerMethodId,
                            ir = f.callerIr,
                            pc = match.handlerIdx,
                            regs = f.regs.withException(curExVal),
                            heap = curHeap,
                            failedInitClasses = curFailedInits,
                            heldMonitors = curMonitors,
                            syncLockOid = f.callerSyncLockOid,
                            nextAllocId = curNextAlloc,
                            callerStack = f.parent,
                            callDepth = depth,
                            emitSinks = f.emitSinks,
                            entryFpHi = f.callerEntryFpHi,
                            entryFpLo = f.callerEntryFpLo
                        ),
                        checkCoverage = true
                    )
                    return
                }
            }
            curMonitors = releaseMonitorIfHeld(curMonitors, f.callerSyncLockOid)
            f = f.parent
        }

        // 3. Uncaught exception exits root path
        completedPathCount++
        val allDone = ep.paths?.isEmpty() != false
        if (allDone) ep.emittedAllDone = true
        emitEvent(
            ObserverEvent.PathFinishedEvent(
                rootMethodId = ep.rootMethodId,
                rootClassId = ep.effectiveRootClassId,
                returnVal = SymVal.UNKNOWN,
                heap = curHeap,
                threwException = true,
                reachedReturn = false,
                cryptoState = path.cryptoState,
                emitSinks = ep.emitSinks,
                allPathsForRootDone = allDone
            )
        )
    }

    private fun findMatchingCatchHandler(
        handlers: List<com.droidprobe.app.analysis.ir.IrCatchHandler>,
        exCid: Int
    ): com.droidprobe.app.analysis.ir.IrCatchHandler? {
        if (handlers.isEmpty()) return null
        if (exCid < 0) return handlers.first()
        for (h in handlers) {
            if (h.exceptionClassId < 0 ||
                source.isSubclassOfId(exCid, h.exceptionClassId) ||
                isBootExceptionSubtype(exCid, h.exceptionClassId)
            ) {
                return h
            }
        }
        return null
    }

    private fun throwBootException(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        exClassId: Int,
        message: String? = null
    ): StepResult {
        val exOid = path.nextAllocId
        val exFields = if (message != null) mapOf("\$msg" to SymVal.strConst(message)) else emptyMap()
        val exHeap = path.heap.put(exOid, HeapObj(concreteClassId = exClassId, fields = exFields))
        val exPath = path.copy(heap = exHeap, nextAllocId = exOid + 1)
        unwindException(ep, exPath, pc, SymVal.obj(exOid))
        return StepResult.YieldedOrTerminated
    }

    private fun isBootExceptionSubtype(exCid: Int, handlerCid: Int): Boolean {
        var bootCid = exCid
        val seen = HashSet<Int>(8)
        while (bootCid >= 0 && source.isDefinedInDex(bootCid) && seen.add(bootCid)) {
            bootCid = source.classMeta(bootCid).superClassId
        }
        if (bootCid < 0) return false
        if (bootCid == handlerCid || source.isSubclassOfId(bootCid, handlerCid)) return true
        val hDesc = source.classDescriptor(handlerCid)
        if (hDesc == "Ljava/lang/Throwable;") return true
        val eDesc = source.classDescriptor(bootCid)
        if (hDesc == "Ljava/lang/Exception;") {
            return eDesc.endsWith("Exception;")
        }
        if (hDesc == "Ljava/lang/RuntimeException;") {
            return eDesc == "Ljava/lang/NullPointerException;" ||
                eDesc == "Ljava/lang/ArrayIndexOutOfBoundsException;" ||
                eDesc == "Ljava/lang/StringIndexOutOfBoundsException;" ||
                eDesc == "Ljava/lang/IndexOutOfBoundsException;" ||
                eDesc == "Ljava/lang/ArrayStoreException;" ||
                eDesc == "Ljava/lang/ClassCastException;" ||
                eDesc == "Ljava/lang/IllegalArgumentException;" ||
                eDesc == "Ljava/lang/NumberFormatException;" ||
                eDesc == "Ljava/lang/IllegalStateException;" ||
                eDesc == "Ljava/lang/IllegalMonitorStateException;" ||
                eDesc == "Ljava/lang/ArithmeticException;" ||
                eDesc == "Ljava/lang/SecurityException;" ||
                eDesc == "Ljava/lang/UnsupportedOperationException;" ||
                eDesc == "Ljava/lang/NegativeArraySizeException;" ||
                eDesc == "Ljava/util/NoSuchElementException;" ||
                eDesc == "Ljava/util/ConcurrentModificationException;"
        }
        if (hDesc == "Ljava/lang/IndexOutOfBoundsException;") {
            return eDesc == "Ljava/lang/ArrayIndexOutOfBoundsException;" ||
                eDesc == "Ljava/lang/StringIndexOutOfBoundsException;"
        }
        if (hDesc == "Ljava/lang/Error;") {
            return eDesc.endsWith("Error;")
        }
        if (hDesc == "Ljava/lang/VirtualMachineError;") {
            return eDesc == "Ljava/lang/StackOverflowError;" ||
                eDesc == "Ljava/lang/OutOfMemoryError;" ||
                eDesc == "Ljava/lang/InternalError;" ||
                eDesc == "Ljava/lang/UnknownError;"
        }
        if (hDesc == "Ljava/lang/LinkageError;") {
            return eDesc == "Ljava/lang/NoClassDefFoundError;" ||
                eDesc == "Ljava/lang/ExceptionInInitializerError;" ||
                eDesc == "Ljava/lang/IncompatibleClassChangeError;" ||
                eDesc == "Ljava/lang/NoSuchMethodError;" ||
                eDesc == "Ljava/lang/NoSuchFieldError;" ||
                eDesc == "Ljava/lang/AbstractMethodError;" ||
                eDesc == "Ljava/lang/IllegalAccessError;" ||
                eDesc == "Ljava/lang/InstantiationError;" ||
                eDesc == "Ljava/lang/UnsatisfiedLinkError;" ||
                eDesc == "Ljava/lang/VerifyError;"
        }
        if (hDesc == "Ljava/lang/ReflectiveOperationException;") {
            return eDesc == "Ljava/lang/ClassNotFoundException;" ||
                eDesc == "Ljava/lang/NoSuchMethodException;" ||
                eDesc == "Ljava/lang/NoSuchFieldException;" ||
                eDesc == "Ljava/lang/InstantiationException;" ||
                eDesc == "Ljava/lang/IllegalAccessException;"
        }
        return false
    }

    private fun enqueueImplicitExceptionEdges(
        ep: EntrypointQueue,
        path: ExecPath,
        pc: Int,
        allowArrayOob: Boolean
    ) {
        val handlers = path.ir.cfg.handlersAt[pc]
        if (handlers.isEmpty()) return
        for (h in handlers) {
            if (!allowArrayOob && arrayOobClassId >= 0 && h.exceptionClassId == arrayOobClassId) continue
            if (noSuchFieldErrorClassId >= 0 && h.exceptionClassId == noSuchFieldErrorClassId) continue
            if (noSuchMethodErrorClassId >= 0 && h.exceptionClassId == noSuchMethodErrorClassId) continue
            if (abstractMethodErrorClassId >= 0 && h.exceptionClassId == abstractMethodErrorClassId) continue
            if (h.exceptionClassId < 0 && isMonitorExitRethrowStub(path.ir, h.handlerIdx)) {
                if (h.handlerIdx <= pc || !hasOuterCatchHandler(path.callerStack)) continue
            }
            enqueuePath(
                ep,
                path.copy(
                    id = nextPathId++,
                    pc = h.handlerIdx,
                    regs = path.regs.withException(SymVal.NON_NULL_UNKNOWN),
                    isSecondary = true
                )
            )
        }
    }

    private fun isMonitorExitRethrowStub(ir: IrMethod, handlerIdx: Int): Boolean {
        val instrs = ir.instructions
        var i = handlerIdx
        val limit = minOf(instrs.size, handlerIdx + 6)
        while (i < limit) {
            when (instrs[i].op) {
                IrOp.MOVE_EXCEPTION, IrOp.OTHER_NOOP, IrOp.NOP, IrOp.MOVE -> i++
                IrOp.THROW -> return true
                else -> return false
            }
        }
        return false
    }

    private fun hasOuterCatchHandler(stack: SavedFrame?): Boolean {
        var f = stack
        while (f != null) {
            if (!f.isPreInit && !f.isClinit) {
                for (h in f.callerIr.cfg.handlersAt[f.callPc]) {
                    if (h.exceptionClassId == noSuchFieldErrorClassId ||
                        h.exceptionClassId == noSuchMethodErrorClassId ||
                        h.exceptionClassId == abstractMethodErrorClassId
                    ) continue
                    if (h.exceptionClassId < 0 && isMonitorExitRethrowStub(f.callerIr, h.handlerIdx)) continue
                    return true
                }
            }
            f = f.parent
        }
        return false
    }

    // ==================== Reactive Channel Continuation Delivery ====================

    private fun componentOwnerOf(classId: Int): Int {
        if (classId < 0) return -1
        if (classId in resources.componentNameByClassId) return classId
        var desc = source.classDescriptor(classId)
        while ('$' in desc) {
            desc = desc.substring(0, desc.lastIndexOf('$')) + ";"
            val outerCid = source.classIdOf(desc)
            if (outerCid >= 0 && outerCid in resources.componentNameByClassId) return outerCid
        }
        return -1
    }

    private fun resolveFieldOwnerScope(
        ep: EntrypointQueue,
        obj: HeapObj?,
        receiverClassId: Int
    ): Int {
        if (!resources.hasManifestComponents) return -1
        if (obj != null && (obj.flags and ObjFlags.STATIC_ESCAPED) != 0) return -1
        if (receiverClassId >= 0) {
            if (source.isSubclassOf(receiverClassId, "Landroid/app/Application;")) return -1
            val recvComp = componentOwnerOf(receiverClassId)
            if (recvComp >= 0) return recvComp
            if (source.isSubclassOf(receiverClassId, "Landroid/os/IBinder;")) return -1
        }
        val epComp = componentOwnerOf(ep.effectiveRootClassId)
        if (epComp >= 0) return epComp
        return -1
    }

    private fun markStaticEscapedAndPublish(
        rootObjId: Int,
        heap: PersistentIntMap<HeapObj>,
        sourceHops: Int
    ): PersistentIntMap<HeapObj> {
        var h = heap
        val visited = HashSet<Int>(8)
        val stack = ArrayList<Int>(8)
        if (visited.add(rootObjId)) stack.add(rootObjId)
        while (stack.isNotEmpty()) {
            val oid = stack.removeAt(stack.size - 1)
            val obj = h[oid] ?: continue
            if ((obj.flags and ObjFlags.STATIC_ESCAPED) != 0) continue
            val escaped = obj.copy(flags = obj.flags or ObjFlags.STATIC_ESCAPED)
            h = h.put(oid, escaped)
            val cid = obj.concreteClassId
            if (cid >= 0 && source.isDefinedInDex(cid) && obj.fields.isNotEmpty()) {
                val objTag = extractFinalIntTag(escaped)
                for ((fname, fval) in obj.fields) {
                    if (fname.startsWith("$")) continue
                    val fid = findFieldIdInHierarchy(cid, fname)
                    if (fid >= 0) {
                        publishFieldChannel(
                            fid, cid, fval, h, sourceHops, ownerScopeId = -1,
                            ownerTagField = objTag?.first,
                            ownerTagValue = objTag?.second ?: 0L
                        )
                    }
                    if (fval.objId >= 0 && visited.add(fval.objId)) stack.add(fval.objId)
                }
            }
        }
        return h
    }

    private fun extractFinalIntTag(obj: HeapObj?): Pair<String, Long>? {
        if (obj == null || obj.concreteClassId < 0 || obj.fields.isEmpty()) return null
        val cid = obj.concreteClassId
        val fname = finalIntFieldNameByClass.getOrPut(cid) {
            var cur = cid
            var found: String? = null
            val seen = HashSet<Int>(4)
            while (cur >= 0 && seen.add(cur) && source.isDefinedInDex(cur) && found == null) {
                for (fid in source.classMeta(cur).fieldIds) {
                    val fm = source.fieldMeta(fid)
                    if (!fm.isStatic && fm.isFinal && fm.typeDescriptor == "I") {
                        found = fm.name
                        break
                    }
                }
                cur = source.classMeta(cur).superClassId
            }
            found
        } ?: return null
        val iv = obj.fields[fname]?.intVal ?: return null
        return fname to iv
    }

    private fun isFactCompatibleWithCast(fact: ChannelStore.ChannelFact, expectedCastCid: Int): Boolean {
        if (expectedCastCid < 0) return true
        if (fact.value.isDefNull) return true
        val cid = if (fact.concreteClassId >= 0) fact.concreteClassId else fact.value.exactClassId
        if (cid < 0 || cid == objectClassId || cid == proxyClassId) return true
        if (source.isSubclassOfId(cid, expectedCastCid)) return true
        if (!source.isDefinedInDex(cid) && source.isSubclassOfId(expectedCastCid, cid)) return true
        return false
    }

    private fun filterAndOrderFieldFacts(
        rawFacts: List<ChannelStore.ChannelFact>,
        readerTag: Pair<String, Long>?,
        expectedCastCid: Int,
        hasCatchAtNextPc: Boolean
    ): List<ChannelStore.ChannelFact> {
        if (rawFacts.isEmpty()) return rawFacts
        if (readerTag == null && expectedCastCid < 0) return rawFacts
        val compatible = ArrayList<ChannelStore.ChannelFact>(rawFacts.size)
        var incompatible: ArrayList<ChannelStore.ChannelFact>? = null
        for (f in rawFacts) {
            if (readerTag != null && f.ownerTagField == readerTag.first && f.ownerTagValue != readerTag.second) {
                continue
            }
            if (expectedCastCid >= 0 && !isFactCompatibleWithCast(f, expectedCastCid)) {
                if (hasCatchAtNextPc) {
                    (incompatible ?: ArrayList<ChannelStore.ChannelFact>(2).also { incompatible = it }).add(f)
                }
                continue
            }
            compatible.add(f)
        }
        val inc = incompatible
        if (inc != null) compatible.addAll(inc)
        return compatible
    }

    private fun findFieldIdInHierarchy(classId: Int, fieldName: String): Int {
        var cur = classId
        val visited = HashSet<Int>(8)
        while (cur >= 0 && visited.add(cur) && source.isDefinedInDex(cur)) {
            for (fid in source.classMeta(cur).fieldIds) {
                val fm = source.fieldMeta(fid)
                if (!fm.isStatic && fm.name == fieldName) return fid
            }
            cur = source.classMeta(cur).superClassId
        }
        return -1
    }

    private fun publishFieldChannel(
        fieldId: Int,
        receiverClassId: Int,
        value: SymVal,
        heap: PersistentIntMap<HeapObj>,
        sourceHops: Int,
        ownerScopeId: Int = -1,
        ownerTagField: String? = null,
        ownerTagValue: Long = 0L
    ) {
        publishChannel(
            ChannelStore.fieldKey(fieldId, receiverClassId, ownerScopeId),
            value, heap, sourceHops, ownerTagField, ownerTagValue
        )
        if (receiverClassId >= 0) {
            // Also publish to wildcard (-1) receiver class within the same owner scope
            publishChannel(
                ChannelStore.fieldKey(fieldId, -1, ownerScopeId),
                value, heap, sourceHops, ownerTagField, ownerTagValue
            )
        }
    }

    private fun publishEnumConstantsIfEnum(
        enumCid: Int,
        statics: PersistentIntMap<SymVal>,
        heap: PersistentIntMap<HeapObj>,
        channelHops: Int
    ) {
        if (enumCid < 0 || !source.isDefinedInDex(enumCid)) return
        if (!source.isSubclassOf(enumCid, "Ljava/lang/Enum;")) return
        if (!publishedEnumClasses.add(enumCid)) return
        val meta = source.classMeta(enumCid)
        val enumDesc = meta.descriptor
        val key = ChannelStore.enumConstKey(enumCid)
        for (fid in meta.fieldIds) {
            val fm = source.fieldMeta(fid)
            if (!fm.isStatic || fm.typeDescriptor != enumDesc || fm.name.startsWith("\$")) continue
            val v = statics[fid] ?: continue
            if (v.objId >= 0) {
                publishChannel(key, v, heap, channelHops)
            }
        }
    }

    private fun publishChannel(
        key: ChannelStore.ChannelKey,
        value: SymVal,
        heap: PersistentIntMap<HeapObj>,
        sourceHops: Int,
        ownerTagField: String? = null,
        ownerTagValue: Long = 0L
    ) {
        channels.publish(key, value, heap, ownerTagField, ownerTagValue)?.let { pub ->
            val curEpId = currentExecutingEp?.id ?: -1L
            for (r in pub.readers) {
                if (r is ChannelContinuation) {
                    if (r is ChannelContinuation.RegWrite &&
                        r.ep.id == curEpId &&
                        (explicitEntrypoints != null || hasMainMethod)
                    ) {
                        continue
                    }
                    deliverFactToContinuation(r, pub.fact, factIndex = pub.factIndex, sourceHops = sourceHops, lazyNext = null)
                }
            }
        }
    }

    private fun bridgeChannel(
        fromKey: ChannelStore.ChannelKey,
        toKey: ChannelStore.ChannelKey,
        sourceHops: Int
    ) {
        val existing = channels.readFacts(fromKey)
        if (existing.isEmpty()) return
        for (fact in existing) {
            channels.publishFact(toKey, fact)?.let { pub ->
                for (r in pub.readers) {
                    if (r is ChannelContinuation) {
                        deliverFactToContinuation(r, pub.fact, factIndex = pub.factIndex, sourceHops = sourceHops, lazyNext = null)
                    }
                }
            }
        }
    }

    private fun deliverNextFromList(
        cont: ChannelContinuation,
        facts: List<ChannelStore.ChannelFact>,
        startIdx: Int
    ) {
        var i = startIdx
        while (i < facts.size) {
            val nextLazy = if (i + 1 < facts.size) LazyNext.ChannelFacts(cont, facts, i + 1) else null
            if (deliverFactToContinuation(cont, facts[i], factIndex = i, sourceHops = 0, lazyNext = nextLazy)) {
                return
            }
            i++
        }
    }

    private fun advanceLazyNext(lazy: LazyNext) {
        when (lazy) {
            is LazyNext.ChannelFacts -> deliverNextFromList(lazy.cont, lazy.facts, lazy.nextIndex)
            is LazyNext.PolyTargets -> {
                if (deliverNextPolyTarget(lazy.ctx, lazy.nextIndex)) {
                    requeueEntrypoint(lazy.ctx.ep)
                }
            }
            is LazyNext.SummaryReturns -> {
                val w = lazy.waiter
                if (!w.fellBackToExecute) {
                    var i = lazy.nextIndex
                    while (i < lazy.returns.size) {
                        val nextLazy = if (i + 1 < lazy.returns.size) lazy.copy(nextIndex = i + 1) else null
                        val resumed = applyReturnSummaryToWaiter(w, lazy.returns[i], lazyNext = nextLazy)
                        if (enqueuePath(w.ep, resumed, checkCoverage = true)) {
                            requeueEntrypoint(w.ep)
                            return
                        }
                        i++
                    }
                }
            }
            is LazyNext.SymValChoices -> {
                deliverNextSymValChoice(lazy.ep, lazy.basePath, lazy.destReg, lazy.nextPc, lazy.choices, lazy.nextIndex)
            }
            is LazyNext.SwitchCases -> {
                deliverNextSwitchCase(
                    lazy.ep, lazy.basePath, lazy.switchPc, lazy.keyReg, lazy.keyVal,
                    lazy.tbl, lazy.caseIndices, lazy.nextPc, lazy.nextPos
                )
            }
        }
    }

    private fun deliverNextSymValChoice(
        ep: EntrypointQueue,
        basePath: ExecPath,
        destReg: Int,
        nextPc: Int,
        choices: List<SymVal>,
        startIdx: Int
    ) {
        var i = startIdx
        while (i < choices.size) {
            val ev = choices[i]
            val nextLazy = if (i + 1 < choices.size) {
                LazyNext.SymValChoices(ep, basePath, destReg, nextPc, choices, i + 1)
            } else null
            val isTainted = TaintBits.hasSecurityTaint(DomainOps.combinedTaint(ev, basePath.heap))
            val rankAdd = if (isTainted) 0 else i
            val isSymArrayAlt = ev.objId >= 0 && basePath.heap[ev.objId]?.let { o ->
                o.arrayLength == null && o.arrayElems.isEmpty() &&
                    (o.flags and ObjFlags.FRESH_LOCAL_NEW) == 0 &&
                    o.concreteClassId >= 0 && source.classDescriptor(o.concreteClassId).startsWith("[")
            } == true
            val isSymbolicAlt = i > 0 && !isTainted && (
                isSymArrayAlt ||
                    (ev.intVal == null && ev.strVal == null && ev.objId < 0 && ev.classId < 0 && !ev.isDefNull)
                )
            val nextRegs = if (destReg >= 0) basePath.regs.withReg(destReg, ev) else basePath.regs.withResult(ev)
            val spawned = basePath.copy(
                id = nextPathId++,
                pc = nextPc,
                regs = nextRegs,
                isSecondary = basePath.isSecondary || isSymbolicAlt,
                choiceRank = basePath.choiceRank + rankAdd,
                lazyNext = nextLazy
            )
            if (enqueuePath(ep, spawned, checkCoverage = true)) {
                return
            }
            i++
        }
    }

    private fun deliverNextSwitchCase(
        ep: EntrypointQueue,
        basePath: ExecPath,
        switchPc: Int,
        keyReg: Int,
        keyVal: SymVal,
        tbl: com.droidprobe.app.analysis.ir.IrSwitchTable,
        caseIndices: IntArray,
        nextPc: Int,
        pos: Int
    ) {
        var p = pos
        val total = caseIndices.size + 1 // last slot is default fallthrough
        while (p < total) {
            val nextLazy = if (p + 1 < total) {
                LazyNext.SwitchCases(ep, basePath, switchPc, keyReg, keyVal, tbl, caseIndices, nextPc, p + 1)
            } else null
            val spawned = if (p < caseIndices.size) {
                val k = caseIndices[p]
                val caseKey = tbl.keys[k].toLong()
                val refined = SymVal.intConst(caseKey, keyVal.taint, keyVal.sourceTags)
                    .withExtraProvenance(keyVal.extraKeyTag, keyVal.extraOwnerClassId)
                val caseRegs = basePath.regs.withReg(keyReg, refined)
                val (gcHeap, gcSz) = maybeGcHeapOnBackEdge(tbl.targets[k], switchPc, caseRegs, basePath)
                basePath.copy(
                    id = nextPathId++,
                    pc = tbl.targets[k],
                    regs = caseRegs,
                    heap = gcHeap,
                    lastGcHeapSize = gcSz,
                    choiceRank = basePath.choiceRank + p,
                    lazyNext = nextLazy,
                    lastCmp = null,
                    lastCharPred = null,
                    pendingCharSafeReg = -1
                )
            } else {
                basePath.copy(
                    id = nextPathId++,
                    pc = nextPc,
                    choiceRank = basePath.choiceRank + p,
                    lazyNext = nextLazy
                )
            }
            if (enqueuePath(ep, spawned, checkCoverage = true)) {
                return
            }
            p++
        }
    }

    private fun isEmptyUntaintedHollowShell(fact: ChannelStore.ChannelFact): Boolean {
        val cleanFlags = fact.flags and (ObjFlags.FRESH_LOCAL_NEW or ObjFlags.PREINIT_CONSTRUCTED).inv()
        if (fact.concreteClassId >= 0 && source.classDescriptor(fact.concreteClassId) in EXACT_COLLECTION_CLASSES) {
            return false
        }
        return fact.concreteClassId >= 0 &&
            fact.value.taint == 0L &&
            fact.value.strVal == null &&
            fact.value.intVal == null &&
            fact.value.classId < 0 &&
            !fact.value.isDefNull &&
            fact.stringContent == null &&
            fact.cryptoAlgo == null &&
            fact.mapEntries.isEmpty() &&
            fact.fields.isEmpty() &&
            fact.listEntries.isEmpty() &&
            fact.arrayLength == null &&
            fact.arrayElems.isEmpty() &&
            cleanFlags == 0
    }

    private fun deliverFactToContinuation(
        cont: ChannelContinuation,
        fact: ChannelStore.ChannelFact,
        factIndex: Int,
        sourceHops: Int,
        lazyNext: LazyNext?
    ): Boolean {
        val isHollowShell = fact.value.taint == 0L && isEmptyUntaintedHollowShell(fact)
        val rankAdd = if (TaintBits.hasSecurityTaint(fact.value.taint)) 0 else factIndex
        return when (cont) {
            is ChannelContinuation.RegWrite -> {
                if (cont.ownerTagField != null &&
                    fact.ownerTagField == cont.ownerTagField &&
                    fact.ownerTagValue != cont.ownerTagValue
                ) {
                    return false
                }
                if (cont.expectedCastCid >= 0 && !cont.hasCatchAtNextPc &&
                    !isFactCompatibleWithCast(fact, cont.expectedCastCid)
                ) {
                    return false
                }
                if (cont.localObjClassId >= 0 &&
                    fact.concreteClassId == cont.localObjClassId &&
                    fact.value.taint == 0L &&
                    fact.value.strVal == null &&
                    fact.value.intVal == null &&
                    fact.stringContent == null &&
                    fact.cryptoAlgo == null &&
                    fact.mapEntries.isEmpty() &&
                    fact.fields.isEmpty() &&
                    fact.listEntries.isEmpty() &&
                    fact.arrayLength == null &&
                    fact.arrayElems.isEmpty() &&
                    ((fact.flags and ObjFlags.FRESH_LOCAL_NEW.inv()) and cont.localObjFlags.inv()) == 0
                ) {
                    return false
                }
                val (v, matHeap, nextAlloc) = materializeFact(
                    fact = fact,
                    baseHeap = cont.basePath.heap,
                    nextAllocId = cont.basePath.nextAllocId,
                    baseTaint = 0L,
                    baseTag = null,
                    extraKey = null,
                    ownerClassId = -1,
                    forceIncomingParcelable = false,
                    forceStaticEscaped = cont.isStatic
                )
                var nextHeap = matHeap
                var nextStatics = cont.basePath.statics
                var nextWrittenStatics = cont.basePath.localWrittenStatics
                var nextWrittenThis = cont.basePath.localWrittenThisFields
                if (cont.isStatic) {
                    nextStatics = nextStatics.put(cont.fieldId, v)
                    nextWrittenStatics = nextWrittenStatics + cont.fieldId
                } else if (cont.recvObjId >= 0 && cont.fieldName.isNotEmpty()) {
                    nextHeap[cont.recvObjId]?.let { recvObj ->
                        nextHeap = nextHeap.put(cont.recvObjId, recvObj.copy(fields = recvObj.fields + (cont.fieldName to v)))
                    }
                    if (cont.recvObjId == cont.basePath.entryThisObjId) {
                        nextWrittenThis = nextWrittenThis + cont.fieldId
                    }
                }
                val nextHops = maxOf(cont.basePath.channelHops, sourceHops) + 1
                val regWriteHollow = isHollowShell && (cont.recvObjId < 0 || cont.localObjClassId >= 0)
                val spawned = cont.basePath.copy(
                    id = nextPathId++,
                    pc = cont.nextPc,
                    regs = cont.basePath.regs.withReg(cont.destReg, v),
                    heap = nextHeap,
                    statics = nextStatics,
                    nextAllocId = nextAlloc,
                    localWrittenThisFields = nextWrittenThis,
                    localWrittenStatics = nextWrittenStatics,
                    isSecondary = cont.basePath.isSecondary || regWriteHollow,
                    choiceRank = cont.basePath.choiceRank + rankAdd,
                    channelHops = nextHops,
                    lazyNext = lazyNext
                )
                val added = enqueuePath(cont.ep, spawned, checkCoverage = true)
                if (added) wakeEntrypoint(cont.ep)
                added
            }
            is ChannelContinuation.InvokeResult -> {
                val (v, nextHeap, nextAlloc) = materializeFact(
                    fact = fact,
                    baseHeap = cont.baseAfterPath.heap,
                    nextAllocId = cont.baseAfterPath.nextAllocId,
                    baseTaint = cont.baseTaint,
                    baseTag = cont.baseTag,
                    extraKey = cont.extraKey,
                    ownerClassId = cont.ownerClassId,
                    forceIncomingParcelable = cont.asIncomingParcelable
                )
                val nextHops = maxOf(cont.baseAfterPath.channelHops, sourceHops) + 1
                val spawned = cont.baseAfterPath.copy(
                    id = nextPathId++,
                    regs = cont.baseAfterPath.regs.withResult(v),
                    heap = nextHeap,
                    nextAllocId = nextAlloc,
                    isSecondary = cont.baseAfterPath.isSecondary || isHollowShell,
                    choiceRank = cont.baseAfterPath.choiceRank + rankAdd,
                    channelHops = nextHops,
                    lazyNext = lazyNext
                )
                val added = enqueuePath(cont.ep, spawned, checkCoverage = true)
                if (added) wakeEntrypoint(cont.ep)
                added
            }
            is ChannelContinuation.EntryParam -> {
                val (v, nextHeap, nextAlloc) = materializeFact(
                    fact = fact,
                    baseHeap = cont.baseHeap,
                    nextAllocId = cont.nextAllocId,
                    baseTaint = 0L,
                    baseTag = null,
                    extraKey = null,
                    ownerClassId = -1,
                    forceIncomingParcelable = false
                )
                val nextHops = sourceHops + 1
                val baseSpawned = buildStartPath(
                    ep = cont.ep,
                    ir = cont.ir,
                    regs = cont.baseRegs.withReg(cont.paramReg, v),
                    heap = nextHeap,
                    statics = cont.initStatics,
                    initClasses = cont.initClasses,
                    allocCounter = nextAlloc,
                    entryThisId = cont.entryThisId,
                    runPreInit = cont.runPreInit
                )
                val spawned = baseSpawned.copy(
                    isSecondary = isHollowShell,
                    choiceRank = rankAdd,
                    channelHops = nextHops,
                    lazyNext = lazyNext
                )
                val added = enqueuePath(cont.ep, spawned, checkCoverage = true)
                if (added) wakeEntrypoint(cont.ep)
                added
            }
        }
    }

    private fun materializeFact(
        fact: ChannelStore.ChannelFact,
        baseHeap: PersistentIntMap<HeapObj>,
        nextAllocId: Int,
        baseTaint: Long,
        baseTag: String?,
        extraKey: String?,
        ownerClassId: Int,
        forceIncomingParcelable: Boolean,
        forceStaticEscaped: Boolean = false
    ): Triple<SymVal, PersistentIntMap<HeapObj>, Int> {
        val mergedTaint = fact.value.taint or baseTaint
        val mergedTags = if (baseTag != null) fact.value.sourceTags + baseTag else fact.value.sourceTags
        val preserveFresh = (fact.hasExactList && (
            fact.listEntries.isNotEmpty() ||
                (fact.concreteClassId >= 0 && source.classDescriptor(fact.concreteClassId) in EXACT_COLLECTION_CLASSES)
            )) || (fact.arrayLength != null && (fact.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 && fact.arrayElems.isNotEmpty())
        val cleanFlags = if (preserveFresh) {
            fact.flags and ObjFlags.PREINIT_CONSTRUCTED.inv()
        } else {
            fact.flags and (ObjFlags.FRESH_LOCAL_NEW or ObjFlags.PREINIT_CONSTRUCTED).inv()
        }
        val needsObj = fact.concreteClassId >= 0 || cleanFlags != ObjFlags.NONE ||
            fact.mapEntries.isNotEmpty() || fact.fields.isNotEmpty() || fact.listEntries.isNotEmpty() ||
            fact.cryptoAlgo != null || fact.arrayLength != null || fact.arrayElems.isNotEmpty() || forceIncomingParcelable
        if (!needsObj) {
            val v = fact.value.copy(taint = mergedTaint, sourceTags = mergedTags)
                .withExtraProvenance(extraKey ?: fact.value.extraKeyTag, if (extraKey != null) ownerClassId else fact.value.extraOwnerClassId)
            return Triple(v, baseHeap, nextAllocId)
        }
        var curHeap = baseHeap
        var curAlloc = nextAllocId
        val oid = curAlloc++
        val matList = if (fact.listEntries.isNotEmpty()) {
            val out = ArrayList<SymVal>(fact.listEntries.size)
            for (entry in fact.listEntries) {
                val lv = entry.value
                val lcid = entry.concreteClassId
                if (lcid >= 0) {
                    val elemOid = curAlloc++
                    curHeap = curHeap.put(
                        elemOid,
                        HeapObj(
                            concreteClassId = lcid,
                            fields = entry.fields,
                            taint = lv.taint,
                            sourceTags = lv.sourceTags,
                            stringContent = lv.strVal
                        )
                    )
                    out.add(lv.copy(nullness = Nullness.NON_NULL, objId = elemOid))
                } else {
                    out.add(lv)
                }
            }
            out
        } else emptyList()
        val matArrayElems = if (fact.arrayElems.isNotEmpty()) {
            var arr = PersistentIntMap.empty<SymVal>()
            for ((idx, entry) in fact.arrayElems) {
                val av = entry.value
                val acid = entry.concreteClassId
                val elemVal = if (acid >= 0 && (acid != stringClassId || av.strVal == null || entry.fields.isNotEmpty())) {
                    val elemOid = curAlloc++
                    curHeap = curHeap.put(
                        elemOid,
                        HeapObj(
                            concreteClassId = acid,
                            fields = entry.fields,
                            taint = av.taint,
                            sourceTags = av.sourceTags,
                            stringContent = av.strVal
                        )
                    )
                    av.copy(nullness = Nullness.NON_NULL, objId = elemOid)
                } else {
                    av
                }
                arr = arr.put(idx, elemVal)
            }
            arr
        } else PersistentIntMap.empty()
        val objFlags = cleanFlags or
            (if (forceIncomingParcelable) ObjFlags.INTENT_INCOMING else 0) or
            (if (forceStaticEscaped) ObjFlags.STATIC_ESCAPED else 0)
        val obj = HeapObj(
            concreteClassId = fact.concreteClassId,
            fields = fact.fields,
            arrayElems = matArrayElems,
            arrayLength = fact.arrayLength,
            mapEntries = fact.mapEntries,
            listEntries = matList,
            taint = mergedTaint,
            sourceTags = mergedTags,
            stringContent = fact.stringContent ?: fact.value.strVal,
            flags = objFlags,
            cryptoAlgo = fact.cryptoAlgo
        )
        val v = fact.value.copy(
            nullness = Nullness.NON_NULL,
            objId = oid,
            taint = mergedTaint,
            sourceTags = mergedTags
        ).withExtraProvenance(extraKey ?: fact.value.extraKeyTag, if (extraKey != null) ownerClassId else fact.value.extraOwnerClassId)
        return Triple(v, curHeap.put(oid, obj), curAlloc)
    }

    // ==================== Helpers ====================

    private fun isCurrentlyPreInit(path: ExecPath): Boolean {
        var f = path.callerStack
        while (f != null) {
            if (f.isPreInit) return true
            f = f.parent
        }
        return false
    }

    private fun isCurrentlyClinit(path: ExecPath): Boolean {
        var f = path.callerStack
        while (f != null) {
            if (f.isClinit) return true
            f = f.parent
        }
        return false
    }

    private fun isCurrentlyUncachedClinit(path: ExecPath): Boolean {
        var f = path.callerStack
        while (f != null) {
            if (f.isClinit && f.clinitClassId !in clinitCache) return true
            f = f.parent
        }
        return false
    }

    private fun isFinalExactClass(classId: Int): Boolean {
        if (classId < 0) return false
        val desc = source.classDescriptor(classId)
        if (desc in FINAL_BOOT_CLASSES) return true
        if (source.isDefinedInDex(classId)) {
            val flags = source.classMeta(classId).accessFlags
            return (flags and 0x0010) != 0 && (flags and 0x0200) == 0
        }
        return false
    }

    private fun clampReturnRange(v: SymVal, retDesc: String): SymVal {
        val ranged = when {
            v.intVal != null || v.hasBoundedRange -> v
            retDesc == "Z" -> v.copy(nullness = Nullness.NON_NULL, intMin = 0L, intMax = 1L)
            retDesc == "C" -> v.copy(nullness = Nullness.NON_NULL, intMin = 0L, intMax = 65535L)
            retDesc == "B" -> v.copy(nullness = Nullness.NON_NULL, intMin = -128L, intMax = 127L)
            retDesc == "S" -> v.copy(nullness = Nullness.NON_NULL, intMin = -32768L, intMax = 32767L)
            else -> v
        }
        if (ranged.objId < 0 && !ranged.isDefNull && ranged.exactClassId < 0 && retDesc.startsWith("L")) {
            val cid = source.classIdOf(retDesc)
            if (cid >= 0 && isFinalExactClass(cid)) {
                return ranged.copy(exactClassId = cid)
            }
        }
        return ranged
    }

    private fun methodAllowedFieldsFor(methodId: Int, definingClassId: Int): Set<String> {
        methodAllowedFieldsCache[methodId]?.let { return it }
        val ir = source.decodeMethod(methodId)
        val computed = if (ir != null) {
            var isLeaf = true
            var readFields: HashSet<String>? = null
            for (ins in ir.instructions) {
                when (ins.op) {
                    IrOp.INVOKE -> {
                        val cm = source.methodMeta(ins.refId)
                        val isObjectInit = cm.name == "<init>" && source.classDescriptor(cm.definingClassId) == "Ljava/lang/Object;"
                        if (!isObjectInit) {
                            isLeaf = false
                            break
                        }
                    }
                    IrOp.IGET -> {
                        (readFields ?: HashSet<String>(4).also { readFields = it }).add(source.fieldMeta(ins.refId).name)
                    }
                    else -> Unit
                }
            }
            if (isLeaf) {
                readFields ?: emptySet()
            } else {
                hierarchyFieldsCache.getOrPut(definingClassId) {
                    SummaryMemoizer.collectHierarchyFieldNames(source, definingClassId)
                }
            }
        } else {
            hierarchyFieldsCache.getOrPut(definingClassId) {
                SummaryMemoizer.collectHierarchyFieldNames(source, definingClassId)
            }
        }
        methodAllowedFieldsCache[methodId] = computed
        return computed
    }

    /**
     * Exact amortized JVM reachability GC on loop back-edges (`targetPc <= curPc`).
     * Triggers only when the heap doubles past `max(16, lastGcHeapSize * 2)` so loops building
     * live chains (`O(N)` nodes) pay O(1) amortized GC cost instead of O(N^2), while loops creating
     * short-lived temporaries (`StringBuilder` / `Iterator`) keep heaps O(live objects) with zero widening.
     */
    private fun maybeGcHeapOnBackEdge(
        targetPc: Int,
        curPc: Int,
        regs: RegFile,
        path: ExecPath
    ): Pair<PersistentIntMap<HeapObj>, Int> {
        val heap = path.heap
        val threshold = maxOf(16, path.lastGcHeapSize * 2)
        if (targetPc > curPc || heap.size < threshold) return heap to path.lastGcHeapSize
        val marked = HashSet<Int>(heap.size * 2)
        val work = ArrayList<Int>(16)
        fun mark(oid: Int) {
            if (oid >= 0 && oid in heap && marked.add(oid)) work.add(oid)
        }
        for (v in regs.slots) if (v != null) mark(v.objId)
        var f = path.callerStack
        while (f != null) {
            for (v in f.regs.slots) if (v != null) mark(v.objId)
            f.overrideReturnVal?.let { mark(it.objId) }
            when (val pr = f.postReturn) {
                is ModelOutcome.PostReturnAction.PopulateCollectionFromArray -> mark(pr.targetObjId)
                is ModelOutcome.PostReturnAction.SortListStep -> {
                    mark(pr.listObjId)
                    pr.comparatorVal?.let { mark(it.objId) }
                }
                is ModelOutcome.PostReturnAction.BinarySearchStep -> {
                    mark(pr.listObjId)
                    mark(pr.keyVal.objId)
                    pr.comparatorVal?.let { mark(it.objId) }
                }
                is ModelOutcome.PostReturnAction.ForEachStep -> {
                    mark(pr.listObjId)
                    mark(pr.consumerVal.objId)
                }
                is ModelOutcome.PostReturnAction.ReplaceAllStep -> {
                    mark(pr.listObjId)
                    mark(pr.opVal.objId)
                }
                is ModelOutcome.PostReturnAction.MapForEachStep -> {
                    mark(pr.mapObjId)
                    mark(pr.biFuncVal.objId)
                }
                ModelOutcome.PostReturnAction.ThrowNpeWithReturnedMsg,
                ModelOutcome.PostReturnAction.RequireNonNullReturn,
                null -> Unit
            }
            f = f.parent
        }
        path.statics.forEach { _, v -> mark(v.objId) }
        mark(path.entryThisObjId)
        path.cryptoState.ciphers.forEach { id, _ -> mark(id) }
        path.cryptoState.ivs.forEach { id, _ -> mark(id) }
        path.cryptoState.digests.forEach { id, _ -> mark(id) }

        while (work.isNotEmpty()) {
            val oid = work.removeAt(work.size - 1)
            val obj = heap[oid] ?: continue
            for (v in obj.fields.values) mark(v.objId)
            obj.arrayElems.forEach { _, v -> mark(v.objId) }
            obj.arrayUnknown?.let { mark(it.objId) }
            for (v in obj.mapEntries.values) mark(v.objId)
            obj.mapUnknown?.let { mark(it.objId) }
            for (lv in obj.listEntries) mark(lv.objId)
            obj.listUnknown?.let { mark(it.objId) }
        }
        if (marked.size >= heap.size) return heap to heap.size
        var compacted = PersistentIntMap.empty<HeapObj>()
        for (oid in marked) {
            heap[oid]?.let { compacted = compacted.put(oid, it) }
        }
        return compacted to compacted.size
    }

    private fun defaultFieldValue(typeDesc: String): SymVal = when (typeDesc) {
        "Z", "B", "S", "C", "I", "J", "F", "D" -> SymVal.intConst(0L)
        else -> SymVal.NULL
    }

    private fun defaultFreshArrayElement(arrObj: HeapObj): SymVal {
        if ((arrObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 && arrObj.concreteClassId >= 0) {
            val arrDesc = source.classDescriptor(arrObj.concreteClassId)
            if (arrDesc.startsWith("[")) {
                return when (arrDesc.substring(1)) {
                    "Z", "B", "S", "C", "I", "J", "F", "D" -> SymVal.intConst(0L, arrObj.taint, arrObj.sourceTags)
                    else -> SymVal.NULL
                }
            }
        }
        return SymVal(taint = arrObj.taint, sourceTags = arrObj.sourceTags)
    }

    private fun lockIdOf(v: SymVal): Int = when {
        v.objId >= 0 -> v.objId
        v.classId >= 0 -> -(v.classId + 100)
        v.strVal != null -> -(source.internString(v.strVal) + 1_000_000)
        else -> Int.MIN_VALUE
    }

    private fun packageOf(descriptor: String): String {
        val inner = descriptor.removePrefix("L").removeSuffix(";")
        val slash = inner.lastIndexOf('/')
        return if (slash >= 0) inner.substring(0, slash) else ""
    }

    private fun isClassAccessibleFrom(targetClassId: Int, callerClassId: Int): Boolean {
        if (targetClassId < 0 || callerClassId < 0 || targetClassId == callerClassId) return true
        if (source.isDefinedInDex(targetClassId)) {
            if ((source.classMeta(targetClassId).accessFlags and 0x0001) != 0) return true
            return packageOf(source.classDescriptor(targetClassId)) == packageOf(source.classDescriptor(callerClassId))
        }
        var desc = source.classDescriptor(targetClassId)
        if (!desc.startsWith("[")) return true
        while (desc.startsWith("[")) desc = desc.substring(1)
        if (!desc.startsWith("L")) return true
        val elemCid = source.classIdOf(desc)
        if (elemCid < 0 || !source.isDefinedInDex(elemCid)) return true
        if ((source.classMeta(elemCid).accessFlags and 0x0001) != 0) return true
        return packageOf(desc) == packageOf(source.classDescriptor(callerClassId))
    }

    private fun topLevelClassName(descriptor: String): String {
        val dollar = descriptor.indexOf('$')
        return if (dollar >= 0) descriptor.substring(0, dollar) else descriptor.removeSuffix(";")
    }

    private fun isMemberAccessibleFrom(memberOwnerClassId: Int, memberAccessFlags: Int, callerClassId: Int): Boolean {
        if (memberOwnerClassId < 0 || callerClassId < 0 || memberOwnerClassId == callerClassId) return true
        if (!source.isDefinedInDex(memberOwnerClassId)) return true
        if ((memberAccessFlags and 0x0001) != 0) return true // public
        val callerDesc = source.classDescriptor(callerClassId)
        val ownerDesc = source.classDescriptor(memberOwnerClassId)
        if ((memberAccessFlags and 0x0002) != 0) { // private
            return topLevelClassName(callerDesc) == topLevelClassName(ownerDesc)
        }
        if (packageOf(callerDesc) == packageOf(ownerDesc)) return true
        if ((memberAccessFlags and 0x0004) != 0) { // protected
            if (source.isSubclassOfId(callerClassId, memberOwnerClassId)) return true
            val topCaller = topLevelClassName(callerDesc)
            if (topCaller.length + 1 < callerDesc.length) {
                val outerCid = source.classIdOf("$topCaller;")
                if (outerCid >= 0 && source.isSubclassOfId(outerCid, memberOwnerClassId)) return true
            }
        }
        return false
    }

    private fun isKnownAvailableClass(classId: Int): Boolean {
        if (classId < 0) return false
        if (source.isDefinedInDex(classId)) return true
        var dc = source.classDescriptor(classId)
        while (dc.startsWith("[")) dc = dc.substring(1)
        if (dc.length == 1) return true
        val elemCid = source.classIdOf(dc)
        if (elemCid >= 0 && source.isDefinedInDex(elemCid)) return true
        if (dc.startsWith("Landroid/support/") ||
            dc.startsWith("Landroid/arch/") ||
            dc.startsWith("Landroid/databinding/")
        ) return false
        if (dc.startsWith("Ljava/") || dc.startsWith("Ljavax/")) {
            return bootClassAvailableCache.getOrPut(dc) {
                try {
                    Class.forName(DexBytecodeSource.smaliToJava(dc), false, Any::class.java.classLoader)
                    true
                } catch (_: ClassNotFoundException) {
                    false
                } catch (_: LinkageError) {
                    false
                }
            }
        }
        return dc.startsWith("Landroid/") ||
            dc.startsWith("Ldalvik/") ||
            dc.startsWith("Lcom/android/org/conscrypt/") ||
            dc.startsWith("Lcom/android/org/bouncycastle/") ||
            dc.startsWith("Lcom/android/internal/") ||
            dc == "Lsun/misc/Unsafe;" ||
            dc == "Ljdk/internal/misc/Unsafe;" ||
            dc.startsWith("Lorg/apache/http/") ||
            dc.startsWith("Lorg/json/") ||
            dc.startsWith("Lorg/w3c/") ||
            dc.startsWith("Lorg/xml/") ||
            dc.startsWith("Lorg/xmlpull/")
    }

    private fun isProvenSafeArrayAccess(arrVal: SymVal, idxVal: SymVal, heap: PersistentIntMap<HeapObj>): Boolean {
        if (!arrVal.isDefNonNull || arrVal.objId < 0) return false
        val idx = idxVal.intVal ?: return false
        if (idx < 0L) return false
        val len = heap[arrVal.objId]?.arrayLength ?: return false
        return idx < len.toLong()
    }

    private fun buildPathStackMethodIds(path: ExecPath): IntArray {
        val ids = ArrayList<Int>(8)
        ids.add(path.methodId)
        var f = path.callerStack
        while (f != null && ids.size < 64) {
            if (!f.isClinit && !f.isPreInit) {
                ids.add(f.callerMethodId)
            }
            f = f.parent
        }
        return ids.toIntArray()
    }

    private fun resolveBootclasspathStaticField(ownerClassId: Int, fieldName: String): SymVal? {
        val dc = source.classDescriptor(ownerClassId)
        if (fieldName == "TYPE") {
            val primDesc = when (dc) {
                "Ljava/lang/Boolean;" -> "Z"
                "Ljava/lang/Byte;" -> "B"
                "Ljava/lang/Character;" -> "C"
                "Ljava/lang/Short;" -> "S"
                "Ljava/lang/Integer;" -> "I"
                "Ljava/lang/Long;" -> "J"
                "Ljava/lang/Float;" -> "F"
                "Ljava/lang/Double;" -> "D"
                "Ljava/lang/Void;" -> "V"
                else -> null
            }
            if (primDesc != null) return SymVal.classConst(source.internClassId(primDesc))
        }
        return when {
            dc.startsWith("Landroid/provider/ContactsContract") && fieldName.endsWith("URI") ->
                SymVal.strConst("content://com.android.contacts/$fieldName")
            dc.startsWith("Landroid/provider/CallLog") && fieldName.endsWith("URI") ->
                SymVal.strConst("content://call_log/calls")
            dc.startsWith("Landroid/provider/CalendarContract") && fieldName.endsWith("URI") ->
                SymVal.strConst("content://com.android.calendar/$fieldName")
            dc.startsWith("Landroid/provider/Telephony\$Sms") && fieldName.endsWith("URI") ->
                SymVal.strConst("content://sms")
            dc == "Landroid/provider/Browser;" && fieldName == "BOOKMARKS_URI" ->
                SymVal.strConst("content://browser/bookmarks")
            dc == "Ljava/io/File;" && fieldName == "separator" -> SymVal.strConst("/")
            dc == "Ljava/io/File;" && fieldName == "separatorChar" -> SymVal.intConst('/'.code.toLong())
            dc == "Ljava/io/File;" && fieldName == "pathSeparator" -> SymVal.strConst(":")
            dc == "Landroid/os/Build\$VERSION;" -> {
                val sdk = maxOf(34, resources.manifest.targetSdkVersion)
                val release = when {
                    sdk >= 36 -> "16"
                    sdk == 35 -> "15"
                    else -> "14"
                }
                when (fieldName) {
                    "SDK_INT" -> SymVal.intConst(sdk.toLong())
                    "CODENAME" -> SymVal.strConst("REL")
                    "PREVIEW_SDK_INT" -> SymVal.intConst(0L)
                    "RELEASE", "RELEASE_OR_CODENAME", "RELEASE_OR_PREVIEW_DISPLAY" -> SymVal.strConst(release)
                    "SDK" -> SymVal.strConst(sdk.toString())
                    "INCREMENTAL" -> SymVal.strConst("1")
                    "BASE_OS" -> SymVal.strConst("")
                    "SECURITY_PATCH" -> SymVal.strConst("2026-01-01")
                    else -> null
                }
            }
            dc == "Ljavax/crypto/Cipher;" && fieldName == "ENCRYPT_MODE" -> SymVal.intConst(1L)
            dc == "Ljavax/crypto/Cipher;" && fieldName == "DECRYPT_MODE" -> SymVal.intConst(2L)
            dc == "Landroid/os/Build;" -> when (fieldName) {
                "SERIAL" -> SymVal.tainted(TaintBits.SENSITIVE_DEVICE_ID, "Build.SERIAL")
                "MODEL", "MANUFACTURER", "BRAND" -> SymVal.strConst("Android")
                "DEVICE" -> SymVal.strConst("generic")
                "PRODUCT" -> SymVal.strConst("sdk")
                "HARDWARE" -> SymVal.strConst("ranchu")
                "BOARD" -> SymVal.strConst("unknown")
                "CPU_ABI" -> SymVal.strConst("arm64-v8a")
                "CPU_ABI2" -> SymVal.strConst("")
                "TYPE" -> SymVal.strConst("user")
                "TAGS" -> SymVal.strConst("release-keys")
                "FINGERPRINT" -> SymVal.strConst("Android/sdk/generic:14/REL/1:user/release-keys")
                else -> null
            }
            else -> null
        }
    }

    private fun extractLogicalArgs(
        rawRegs: IntArray,
        isStatic: Boolean,
        paramDescs: Array<String>,
        regs: RegFile
    ): List<SymVal> {
        val cap = paramDescs.size + (if (isStatic) 0 else 1)
        val out = ArrayList<SymVal>(cap)
        var wi = 0
        if (!isStatic && wi < rawRegs.size) {
            out.add(regs.getOrUnknown(rawRegs[wi]))
            wi++
        }
        for (pDesc in paramDescs) {
            if (wi >= rawRegs.size) break
            out.add(regs.getOrUnknown(rawRegs[wi]))
            wi += if (pDesc == "J" || pDesc == "D") 2 else 1
        }
        return out
    }

    private fun encodedToSymVal(enc: Any): SymVal = when (enc) {
        is String -> SymVal.strConst(enc)
        is Long -> SymVal.intConst(enc)
        is Boolean -> SymVal.intConst(if (enc) 1L else 0L)
        else -> SymVal.UNKNOWN
    }

    private fun tryDecodePayloadString(width: Int, elems: LongArray): String? {
        if (elems.isEmpty() || elems.size > 4096) return null
        return when (width) {
            1 -> {
                val bytes = ByteArray(elems.size) { elems[it].toByte() }
                if (bytes.all { it in 0x20..0x7E || it == 0x0A.toByte() || it == 0x0D.toByte() }) {
                    String(bytes, Charsets.UTF_8)
                } else null
            }
            2 -> {
                val chars = CharArray(elems.size) { elems[it].toInt().toChar() }
                if (chars.all { it.code in 0x20..0x7E }) String(chars) else null
            }
            else -> null
        }
    }

    private fun isSecurityCriticalType(cid: Int): Boolean =
        source.isSubclassOf(cid, "Ljavax/net/ssl/X509TrustManager;") ||
            source.isSubclassOf(cid, "Ljavax/net/ssl/HostnameVerifier;") ||
            source.isSubclassOf(cid, "Landroid/webkit/WebViewClient;")

    private fun isAppCallbackType(cid: Int): Boolean =
        source.isSubclassOf(cid, "Landroid/app/Fragment;") ||
            source.isSubclassOf(cid, "Landroid/view/View\$OnClickListener;") ||
            source.isSubclassOf(cid, "Landroid/app/Application\$ActivityLifecycleCallbacks;") ||
            source.isSubclassOf(cid, "Landroid/content/ComponentCallbacks;") ||
            source.isSubclassOf(cid, "Landroid/content/ComponentCallbacks2;") ||
            source.isSubclassOf(cid, "Landroid/os/Binder;") ||
            source.isSubclassOf(cid, "Landroid/os/Handler;") ||
            source.isSubclassOf(cid, "Landroid/os/AsyncTask;") ||
            source.isSubclassOf(cid, "Landroid/content/ServiceConnection;") ||
            source.isSubclassOf(cid, "Landroid/content/SharedPreferences\$OnSharedPreferenceChangeListener;") ||
            source.isSubclassOf(cid, "Landroid/location/LocationListener;")

    private fun isAsyncOrViewType(cid: Int): Boolean =
        source.isSubclassOf(cid, "Landroid/view/View;")

    private fun isEntrypointMethod(mm: com.droidprobe.app.analysis.ir.IrMethodMeta): Boolean {
        if (mm.name !in ENTRYPOINT_NAMES) return false
        if (mm.name == "onCreateView" && mm.paramDescriptors.firstOrNull() != "Landroid/view/LayoutInflater;") {
            return false
        }
        return true
    }

    private fun emitEvent(event: ObserverEvent) {
        for (i in observers.indices) {
            observers[i].onEvent(event)
        }
    }

    // ==================== Data Structures ====================

    private enum class SchedGroup(val invWeight: Long) {
        PRIMARY(1L),
        NETWORK(2L),
        CALLBACK(3L),
        HELPER(8L),
        BACKGROUND(16L)
    }

    private class GroupBucket(val group: SchedGroup) {
        val queue = PriorityQueue<EntrypointQueue>()
        var groupVruntime: Long = 0L
        var minEpVruntime: Long = 0L
    }

    private data class ReceiverSnapshot(
        val thisObjId: Int,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val initClasses: PersistentIntMap<Unit>,
        val nextAllocId: Int,
        val hostActivityVal: SymVal? = null,
        val runPreInit: Boolean = false,
        val overrideArgs: List<SymVal>? = null
    )

    private class ScanClassItem(
        val id: Long,
        val depth: Int,
        val priorityRank: Int,
        val classId: Int
    ) : Comparable<ScanClassItem> {
        override fun compareTo(other: ScanClassItem): Int {
            val c1 = depth.compareTo(other.depth)
            if (c1 != 0) return c1
            val c2 = priorityRank.compareTo(other.priorityRank)
            if (c2 != 0) return c2
            return id.compareTo(other.id)
        }
    }

    private class EntrypointQueue(
        val id: Long,
        val group: SchedGroup,
        val rootMethodId: Int,
        val rootClassId: Int,
        val emitSinks: Boolean,
        val isStandaloneSnap: Boolean,
        var initialSnapshot: ReceiverSnapshot? = null,
        val hostComponentClassId: Int = -1,
        val skipIfCalledAsCallee: Boolean = false,
        val isClinitRoot: Boolean = false,
        var vruntime: Long = 0L
    ) : Comparable<EntrypointQueue> {
        val effectiveRootClassId: Int
            get() = if (hostComponentClassId >= 0) hostComponentClassId else rootClassId
        var totalSteps: Long = 0L
        var seeded: Boolean = false
        var preInitRan: Boolean = false
        var isFreshComponentOnCreate: Boolean = false
        var paths: PriorityQueue<ExecPath>? = null
        var visitedStates: HashSet<VisitedStateKey>? = null
        var pcHitCounts: HashMap<CoverageKey, Int>? = null
        var waitedSummaryKeys: HashSet<SummaryMemoizer.SummaryKey>? = null
        var waitedClinits: HashSet<Int>? = null
        var queuedInOuter: Boolean = false
        var emittedAllDone: Boolean = false

        fun markWaitedSummary(key: SummaryMemoizer.SummaryKey): Boolean {
            val set = waitedSummaryKeys ?: HashSet<SummaryMemoizer.SummaryKey>(4).also { waitedSummaryKeys = it }
            return set.add(key)
        }

        fun markWaitedClinit(classId: Int): Boolean {
            val set = waitedClinits ?: HashSet<Int>(4).also { waitedClinits = it }
            return set.add(classId)
        }

        fun ensurePaths(): PriorityQueue<ExecPath> =
            paths ?: PriorityQueue<ExecPath>().also { paths = it }

        fun ensureVisitedStates(): HashSet<VisitedStateKey> =
            visitedStates ?: HashSet<VisitedStateKey>(32).also { visitedStates = it }

        fun recordCoverageHit(key: CoverageKey): Int {
            val map = pcHitCounts ?: HashMap<CoverageKey, Int>(32).also { pcHitCounts = it }
            val prev = map[key] ?: 0
            map[key] = prev + 1
            return prev
        }

        override fun compareTo(other: EntrypointQueue): Int {
            val c1 = vruntime.compareTo(other.vruntime)
            if (c1 != 0) return c1
            return id.compareTo(other.id)
        }
    }

    private class ClinitInProgress(
        val ownerEpId: Long,
        val ownerGroupOrdinal: Int
    ) {
        val yieldedPathIds = HashSet<Long>(4)
    }

    private class PolyDispatchContext(
        val ep: EntrypointQueue,
        val basePath: ExecPath,
        val savedFrame: SavedFrame,
        val targets: IntArray,
        val callArgs: List<SymVal>
    )

    private class SummaryWaiter(
        val ep: EntrypointQueue,
        val path: ExecPath,
        val pc: Int,
        val targetMid: Int,
        val callArgs: List<SymVal>,
        val isVoidReturn: Boolean,
        val overrideReturnVal: SymVal?,
        val receiverClassId: Int,
        val receiverObjId: Int
    ) {
        var fellBackToExecute: Boolean = false
    }

    private sealed interface LazyNext {
        data class ChannelFacts(
            val cont: ChannelContinuation,
            val facts: List<ChannelStore.ChannelFact>,
            val nextIndex: Int
        ) : LazyNext

        data class PolyTargets(
            val ctx: PolyDispatchContext,
            val nextIndex: Int
        ) : LazyNext

        data class SummaryReturns(
            val waiter: SummaryWaiter,
            val returns: List<SummaryMemoizer.MethodReturnSummary>,
            val nextIndex: Int
        ) : LazyNext

        class SymValChoices(
            val ep: EntrypointQueue,
            val basePath: ExecPath,
            val destReg: Int,
            val nextPc: Int,
            val choices: List<SymVal>,
            val nextIndex: Int
        ) : LazyNext

        class SwitchCases(
            val ep: EntrypointQueue,
            val basePath: ExecPath,
            val switchPc: Int,
            val keyReg: Int,
            val keyVal: SymVal,
            val tbl: com.droidprobe.app.analysis.ir.IrSwitchTable,
            val caseIndices: IntArray,
            val nextPc: Int,
            val nextPos: Int
        ) : LazyNext
    }

    private class SavedFrame(
        val callerMethodId: Int,
        val callerIr: IrMethod,
        val returnPc: Int,
        val callPc: Int,
        val regs: RegFile,
        val emitSinks: Boolean,
        val isVoidReturn: Boolean,
        val overrideReturnVal: SymVal?,
        val isPreInit: Boolean,
        val isClinit: Boolean,
        val clinitClassId: Int,
        val localWrittenThisFields: Set<Int>,
        val localWrittenStatics: Set<Int>,
        val callerEntryFpHi: Long,
        val callerEntryFpLo: Long,
        val parent: SavedFrame?,
        val summaryEntry: SummaryMemoizer.SummaryEntry? = null,
        val clinitWrittenFids: MutableSet<Int>? = null,
        val clinitEntryInitClasses: PersistentIntMap<Unit>? = null,
        val isThreadStartFrame: Boolean = false,
        val callerSyncLockOid: Int = Int.MIN_VALUE,
        val savedMonitors: Map<Int, Int>? = null,
        val postReturn: ModelOutcome.PostReturnAction? = null,
        val clinitEntryCryptoState: PathCryptoState? = null,
        val wrapInInvocationTargetException: Boolean = false,
        val boxReturnPrimitive: Boolean = false,
        val proxyUnboxReturnDesc: String? = null
    ) : Fingerprint128 {
        private var fpComputed: Boolean = false
        private var _fpHi: Long = 0L
        private var _fpLo: Long = 0L

        override val fpHi: Long
            get() {
                if (!fpComputed) computeFp()
                return _fpHi
            }

        override val fpLo: Long
            get() {
                if (!fpComputed) computeFp()
                return _fpLo
            }

        private fun computeFp() {
            val flags = (if (isPreInit) 1L else 0L) or
                (if (isClinit) 2L else 0L) or
                (if (emitSinks) 4L else 0L) or
                (if (wrapInInvocationTargetException) 8L else 0L) or
                (if (boxReturnPrimitive) 16L else 0L) or
                (clinitClassId.toLong() shl 8)
            var h1 = Hash128.combineHi(Hash128.SEED_HI, (callerMethodId.toLong() shl 32) xor returnPc.toLong())
            h1 = Hash128.combineHi(h1, flags)
            h1 = Hash128.combineHi(h1, regs.fpHi)
            if (overrideReturnVal != null) h1 = Hash128.combineHi(h1, overrideReturnVal.fpHi)
            if (postReturn != null) h1 = Hash128.combineHi(h1, postReturn.hashCode().toLong())
            if (proxyUnboxReturnDesc != null) h1 = Hash128.combineHi(h1, Hash128.stringHi(proxyUnboxReturnDesc))
            if (parent != null) h1 = Hash128.combineHi(h1, parent.fpHi)

            var h2 = Hash128.combineLo(Hash128.SEED_LO, (callerMethodId.toLong() shl 32) xor returnPc.toLong())
            h2 = Hash128.combineLo(h2, flags)
            h2 = Hash128.combineLo(h2, regs.fpLo)
            if (overrideReturnVal != null) h2 = Hash128.combineLo(h2, overrideReturnVal.fpLo)
            if (postReturn != null) h2 = Hash128.combineLo(h2, postReturn.hashCode().toLong() xor 0x9E3779B97F4A7C15UL.toLong())
            if (proxyUnboxReturnDesc != null) h2 = Hash128.combineLo(h2, Hash128.stringLo(proxyUnboxReturnDesc))
            if (parent != null) h2 = Hash128.combineLo(h2, parent.fpLo)

            _fpHi = h1
            _fpLo = h2
            fpComputed = true
        }

        private var callSiteHashComputed: Boolean = false
        private var _callSiteStackHash: Long = 0L

        val callSiteStackHash: Long
            get() {
                if (!callSiteHashComputed) {
                    var matchAncestor: SavedFrame? = null
                    var cur = parent
                    while (cur != null) {
                        if (cur.callerMethodId == callerMethodId) {
                            matchAncestor = cur
                            break
                        }
                        cur = cur.parent
                    }
                    _callSiteStackHash = matchAncestor?.callSiteStackHash
                        ?: Hash128.combineHi(parent?.callSiteStackHash ?: Hash128.SEED_HI, (callerMethodId.toLong() shl 32) xor callPc.toLong())
                    callSiteHashComputed = true
                }
                return _callSiteStackHash
            }
    }

    private data class CmpOrigin(
        val destReg: Int,
        val op: ArithOp,
        val regB: Int,
        val regC: Int
    )

    private data class CharPredOrigin(
        val destReg: Int,
        val charReg: Int
    )

    private data class ExecPath(
        val id: Long,
        val methodId: Int,
        val ir: IrMethod,
        val pc: Int,
        val regs: RegFile,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val initClasses: PersistentIntMap<Unit>,
        val cryptoState: PathCryptoState,
        val callerStack: SavedFrame?,
        val callDepth: Int,
        var steps: Int,
        val nextAllocId: Int,
        val entryThisObjId: Int,
        val emitSinks: Boolean,
        val localWrittenThisFields: Set<Int>,
        val localWrittenStatics: Set<Int>,
        val entryFpHi: Long,
        val entryFpLo: Long,
        val isSecondary: Boolean = false,
        val revisitCount: Int = 0,
        val choiceRank: Int = 0,
        val channelHops: Int = 0,
        var lazyNext: LazyNext? = null,
        val lastCmp: CmpOrigin? = null,
        val lastCharPred: CharPredOrigin? = null,
        val pendingCharSafeReg: Int = -1,
        val lastGcHeapSize: Int = 0,
        val heldMonitors: Map<Int, Int> = emptyMap(),
        val syncLockOid: Int = Int.MIN_VALUE,
        val failedInitClasses: PersistentIntMap<Unit> = PersistentIntMap.empty()
    ) : Comparable<ExecPath> {
        val band: Int
            get() = bandOf(isSecondary, revisitCount)

        val bfsCost: Long
            get() = steps.toLong() +
                channelHops.toLong() * CHANNEL_HOP_STEPS +
                choiceRank.toLong() * CHOICE_RANK_STEPS +
                (if (isSecondary) SECONDARY_PENALTY_STEPS else 0L) +
                revisitCount.toLong() * REVISIT_PENALTY_STEPS

        override fun compareTo(other: ExecPath): Int {
            val c1 = band.compareTo(other.band)
            if (c1 != 0) return c1
            val c2 = bfsCost.compareTo(other.bfsCost)
            if (c2 != 0) return c2
            val c3 = callDepth.compareTo(other.callDepth)
            if (c3 != 0) return c3
            return id.compareTo(other.id)
        }
    }

    /** Zero-retention 24-byte 128-bit structural visited-state key (retains zero heap/stack refs). */
    private data class VisitedStateKey(
        val methodId: Int,
        val pc: Int,
        val fpHi: Long,
        val fpLo: Long
    ) {
        override fun hashCode(): Int {
            var h = methodId
            h = 31 * h + pc
            h = 31 * h + (fpHi xor (fpHi ushr 32)).toInt()
            h = 31 * h + (fpLo xor (fpLo ushr 32)).toInt()
            return h
        }
    }

    /** Cycle-collapsed call-site + taint/crypto coverage key for prioritizing novel bytecode & taint paths first. */
    private data class CoverageKey(
        val callSiteStackHash: Long,
        val methodId: Int,
        val pc: Int,
        val taintSig: Long
    ) {
        override fun hashCode(): Int {
            var h = (callSiteStackHash xor (callSiteStackHash ushr 32)).toInt()
            h = 31 * h + methodId
            h = 31 * h + pc
            h = 31 * h + (taintSig xor (taintSig ushr 32)).toInt()
            return h
        }
    }

    /**
     * Site-and-taint-deduplicated reactive continuations: prevents duplicate path continuations at
     * the same `(entrypoint, method, pc, dest, liveTaintMask)` from accumulating in [ChannelStore].
     */
    private sealed interface ChannelContinuation : ChannelStore.ReaderContinuation {
        class RegWrite(
            val ep: EntrypointQueue,
            val basePath: ExecPath,
            val destReg: Int,
            val nextPc: Int,
            val fieldId: Int,
            val liveTaintMask: Long,
            val localObjClassId: Int = -1,
            val localObjFlags: Int = 0,
            val isStatic: Boolean = false,
            val recvObjId: Int = -1,
            val fieldName: String = "",
            val ownerTagField: String? = null,
            val ownerTagValue: Long = 0L,
            val expectedCastCid: Int = -1,
            val hasCatchAtNextPc: Boolean = false
        ) : ChannelContinuation {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is RegWrite) return false
                return ep.id == other.ep.id &&
                    basePath.methodId == other.basePath.methodId &&
                    nextPc == other.nextPc &&
                    destReg == other.destReg &&
                    fieldId == other.fieldId &&
                    liveTaintMask == other.liveTaintMask &&
                    ownerTagField == other.ownerTagField &&
                    ownerTagValue == other.ownerTagValue
            }

            override fun hashCode(): Int {
                var h = ep.id.hashCode()
                h = 31 * h + basePath.methodId
                h = 31 * h + nextPc
                h = 31 * h + destReg
                h = 31 * h + fieldId
                h = 31 * h + liveTaintMask.hashCode()
                h = 31 * h + (ownerTagField?.hashCode() ?: 0)
                h = 31 * h + ownerTagValue.hashCode()
                return h
            }
        }

        class InvokeResult(
            val ep: EntrypointQueue,
            val baseAfterPath: ExecPath,
            val baseTaint: Long,
            val baseTag: String?,
            val extraKey: String?,
            val ownerClassId: Int,
            val asIncomingParcelable: Boolean,
            val liveTaintMask: Long
        ) : ChannelContinuation {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is InvokeResult) return false
                return ep.id == other.ep.id &&
                    baseAfterPath.methodId == other.baseAfterPath.methodId &&
                    baseAfterPath.pc == other.baseAfterPath.pc &&
                    extraKey == other.extraKey &&
                    liveTaintMask == other.liveTaintMask
            }

            override fun hashCode(): Int {
                var h = ep.id.hashCode()
                h = 31 * h + baseAfterPath.methodId
                h = 31 * h + baseAfterPath.pc
                h = 31 * h + (extraKey?.hashCode() ?: 0)
                h = 31 * h + liveTaintMask.hashCode()
                return h
            }
        }

        class EntryParam(
            val ep: EntrypointQueue,
            val ir: IrMethod,
            val baseRegs: RegFile,
            val baseHeap: PersistentIntMap<HeapObj>,
            val initStatics: PersistentIntMap<SymVal>,
            val initClasses: PersistentIntMap<Unit>,
            val nextAllocId: Int,
            val entryThisId: Int,
            val paramReg: Int,
            val runPreInit: Boolean
        ) : ChannelContinuation {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is EntryParam) return false
                return ep.id == other.ep.id && paramReg == other.paramReg
            }

            override fun hashCode(): Int = 31 * ep.id.hashCode() + paramReg
        }
    }

    companion object {
        private const val QUANTUM_STEPS = 128
        private const val EXEC_QUANTA_PER_BG_SCAN = 2
        private const val BG_SCAN_BATCH = 8
        private const val CHANNEL_HOP_STEPS = 16L
        private const val CHOICE_RANK_STEPS = 512L
        private const val REVISIT_PENALTY_STEPS = 32L
        private const val SECONDARY_PENALTY_STEPS = 2_048L
        private const val BAND_NOVEL = 0
        private const val BAND_PRIMARY_LOOP = 1
        private const val BAND_EXPLORED = 2
        private const val BAND_SECONDARY = 3
        private const val PRIMARY_LOOP_BAND_THRESHOLD = 256

        private fun bandOf(isSecondary: Boolean, revisitCount: Int): Int = when {
            isSecondary -> BAND_SECONDARY
            revisitCount == 0 -> BAND_NOVEL
            revisitCount <= PRIMARY_LOOP_BAND_THRESHOLD -> BAND_PRIMARY_LOOP
            else -> BAND_EXPLORED
        }
        private const val JVM_STACK_FRAME_LIMIT = 512
        private val EMPTY_INTS = IntArray(0)

        private val CORE_INHERITED_ENTRYPOINT_NAMES = setOf(
            "onCreate", "onStart", "onResume", "onNewIntent", "onActivityResult",
            "onStartCommand", "onHandleIntent", "onHandleWork", "onBind",
            "onReceive",
            "query", "insert", "update", "delete", "getType", "openFile", "openAssetFile", "call"
        )

        private val ACTIVITY_LIFECYCLE_CALLBACK_NAMES = setOf(
            "onActivityCreated", "onActivityStarted", "onActivityResumed",
            "onActivityPaused", "onActivityStopped", "onActivitySaveInstanceState", "onActivityDestroyed",
            "onLowMemory", "onTrimMemory", "onConfigurationChanged"
        )
        private val PROVIDER_ENTRY_METHODS = setOf(
            "query", "insert", "update", "delete", "getType", "openFile", "openAssetFile", "call"
        )
        private val SERVICE_IPC_METHODS = setOf(
            "onStartCommand", "onHandleIntent", "onHandleWork", "onBind", "onUnbind", "onRebind", "onStart"
        )
        private val ACTIVITY_IPC_METHODS = setOf(
            "onCreate", "onNewIntent", "onActivityResult", "onRestoreInstanceState"
        )

        private val VIEW_RENDER_CALLBACKS = setOf(
            "onDraw", "onMeasure", "onLayout", "onFinishInflate", "onAttachedToWindow"
        )
        private val FRAGMENT_LIFECYCLE_METHODS = setOf(
            "onAttach", "onCreate", "onCreateView", "onViewCreated", "onActivityCreated", "onStart", "onResume"
        )
        private val FRAGMENT_LIFECYCLE_ORDER = mapOf(
            "onAttach" to 0,
            "onCreate" to 1,
            "onCreateView" to 2,
            "onViewCreated" to 3,
            "onActivityCreated" to 4,
            "onStart" to 5,
            "onResume" to 6
        )
        private val FINAL_BOOT_CLASSES = setOf(
            "Ljava/lang/String;",
            "Ljava/lang/Class;",
            "Ljava/lang/Boolean;",
            "Ljava/lang/Byte;",
            "Ljava/lang/Short;",
            "Ljava/lang/Character;",
            "Ljava/lang/Integer;",
            "Ljava/lang/Long;",
            "Ljava/lang/Float;",
            "Ljava/lang/Double;",
            "Ljava/lang/Void;",
            "Ljava/lang/StringBuilder;",
            "Ljava/lang/StringBuffer;",
            "Ljava/lang/reflect/Method;",
            "Ljava/lang/reflect/Field;",
            "Ljava/lang/reflect/Constructor;",
            "Ljava/lang/StackTraceElement;"
        )

        private val EXACT_COLLECTION_CLASSES = setOf(
            "Ljava/util/ArrayList;", "Ljava/util/LinkedList;", "Ljava/util/Vector;",
            "Ljava/util/Stack;", "Ljava/util/ArrayDeque;", "Ljava/util/concurrent/CopyOnWriteArrayList;",
            "Ljava/util/HashSet;", "Ljava/util/LinkedHashSet;", "Ljava/util/TreeSet;",
            "Ljava/util/concurrent/CopyOnWriteArraySet;", "Ljava/util/List;", "Ljava/util/Set;",
            "Ljava/util/Collection;",
            "Ljava/util/HashMap;", "Ljava/util/LinkedHashMap;", "Ljava/util/TreeMap;",
            "Ljava/util/Hashtable;", "Ljava/util/IdentityHashMap;", "Ljava/util/WeakHashMap;",
            "Ljava/util/concurrent/ConcurrentHashMap;", "Ljava/util/Map;"
        )

        private val ENTRYPOINT_NAMES = setOf(
            "onCreate", "onStart", "onResume", "onPause", "onStop", "onRestart", "onDestroy",
            "onNewIntent", "onActivityResult", "onSaveInstanceState", "onRestoreInstanceState",
            "onUserLeaveHint", "onContentChanged", "onSharedPreferenceChanged",
            "onStartCommand", "onHandleIntent", "onHandleWork", "onBind", "onUnbind", "onRebind",
            "onReceive", "onCreateView", "onViewCreated", "onAttach",
            "onActivityCreated", "onActivityStarted", "onActivityResumed", "onActivityPaused",
            "onActivityStopped", "onActivitySaveInstanceState", "onActivityDestroyed",
            "onDraw", "onMeasure", "onLayout", "onTouchEvent", "onFinishInflate", "onAttachedToWindow",
            "onClick", "onLongClick", "onCheckedChanged", "onItemClick", "onListItemClick", "onOptionsItemSelected",
            "onLocationChanged", "onStatusChanged", "onServiceConnected", "onMessageReceived",
            "handleMessage", "onTransact", "doInBackground", "onPostExecute", "run", "call",
            "query", "insert", "update", "delete", "getType", "openFile", "openAssetFile",
            "checkServerTrusted", "checkClientTrusted", "verify", "shouldOverrideUrlLoading",
            "onReceivedSslError", "shouldInterceptRequest",
            "main", "attachBaseContext", "onLowMemory", "onTrimMemory", "onConfigurationChanged",
            "onRequestPermissionsResult"
        )
    }
}
