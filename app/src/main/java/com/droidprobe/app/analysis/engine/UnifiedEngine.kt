package com.droidprobe.app.analysis.engine

import com.droidprobe.app.analysis.ir.ArithOp
import com.droidprobe.app.analysis.ir.CmpCond
import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.analysis.ir.InvokeKind
import com.droidprobe.app.analysis.ir.IrInstr
import com.droidprobe.app.analysis.ir.IrMethod
import com.droidprobe.app.analysis.ir.IrOp
import com.droidprobe.app.analysis.observers.AnalysisObserver
import com.droidprobe.app.analysis.observers.ApkResourceContext
import com.droidprobe.app.analysis.observers.ObserverEvent
import java.util.PriorityQueue

/**
 * True un-widened, two-level hierarchical fair-BFS bytecode execution engine.
 *
 * Architectural guarantees:
 * - **Zero FIFO queues**: outer scheduler is a [PriorityQueue] balancing quanta fairly across
 *   classes and entrypoints; inner scheduler per entrypoint is a [PriorityQueue] prioritizing
 *   the shortest/shallowest [ExecPath]s first.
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
    private val observers: List<AnalysisObserver> = emptyList()
) {
    private val runtimeModels = RuntimeModels(source, resources, channels, ::emitEvent)

    private val outerFrontier = PriorityQueue<OuterItem>()
    private var nextOuterId = 0L
    private var nextPathId = 0L

    private val scannedClasses = BooleanArray(source.classCount())
    private val bestScanDepth = IntArray(source.classCount()) { Int.MAX_VALUE }
    private val scheduledRootMethods = HashSet<Long>(2048)
    private val executedAsCallee = HashSet<Int>(4096)
    private val scheduledStandaloneSnaps = HashSet<Long>(512)
    private val scheduledInflatedFragments = HashSet<Long>(64)
    private val scheduledClickListeners = HashSet<Long>(128)

    private val arrayOobClassId = source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;")
    private val npeClassId = source.internClassId("Ljava/lang/NullPointerException;")
    private val noSuchFieldErrorClassId = source.internClassId("Ljava/lang/NoSuchFieldError;")
    private val noSuchMethodErrorClassId = source.internClassId("Ljava/lang/NoSuchMethodError;")
    private val abstractMethodErrorClassId = source.internClassId("Ljava/lang/AbstractMethodError;")

    private val clinitCache = HashMap<Int, SummaryMemoizer.ClinitSummary>(256)
    private val methodSummaries = HashMap<SummaryMemoizer.SummaryKey, SummaryMemoizer.SummaryEntry>(512)
    private val hierarchyFieldsCache = HashMap<Int, Set<String>>(256)
    private val activeEpById = HashMap<Long, OuterItem.EntrypointQueue>(256)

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
        get() = outerFrontier.isEmpty()

    /**
     * Advances exploration by ONE fair-BFS quantum (scanning 1 class OR stepping the shallowest
     * [ExecPath] of the lowest-cost active [OuterItem.EntrypointQueue]).
     */
    fun stepQuantum(): Boolean {
        while (outerFrontier.isNotEmpty()) {
            val item = outerFrontier.poll()!!
            when (item) {
                is OuterItem.ScanClassItem -> {
                    if (item.classId !in scannedClasses.indices || scannedClasses[item.classId]) continue
                    scanClass(item.classId, item.depth)
                    return true
                }
                is OuterItem.EntrypointQueue -> {
                    item.queuedInOuter = false
                    item.waitBias = 0L
                    if (!item.seeded) {
                        if (item.priorityRank >= 3 && item.rootMethodId in executedAsCallee) continue
                        if (channels.isListenerExclusivelyCleared(item.rootClassId)) continue
                        item.seeded = true
                        activeEpById[item.id] = item
                        val snap = item.initialSnapshot
                        item.initialSnapshot = null
                        val ir = source.decodeMethod(item.rootMethodId) ?: continue
                        seedEntrypointInitialPaths(item, ir, snap)
                    }
                    val paths = item.paths ?: continue
                    if (paths.isEmpty()) {
                        activeEpById.remove(item.id)
                        continue
                    }
                    if (item.totalSteps == 0L) {
                        if (item.priorityRank >= 3 && item.rootMethodId in executedAsCallee) {
                            paths.clear()
                            activeEpById.remove(item.id)
                            continue
                        }
                        if (channels.isListenerExclusivelyCleared(item.rootClassId)) {
                            paths.clear()
                            activeEpById.remove(item.id)
                            continue
                        }
                    }
                    val path = paths.poll()!!
                    val ln = path.lazyNext
                    if (ln != null) {
                        path.lazyNext = null
                        advanceLazyNext(ln)
                    }
                    val stepsDone = stepExecPath(item, path)
                    item.totalSteps += maxOf(stepsDone, 1)
                    totalStepsExecuted += stepsDone
                    if (paths.isNotEmpty()) {
                        requeueEntrypoint(item)
                    } else {
                        activeEpById.remove(item.id)
                    }
                    return true
                }
            }
        }
        currentPhase = "Exhausted ($exploredClassCount/$totalClassCount classes)"
        return false
    }

    fun close() {
        outerFrontier.clear()
        clinitCache.clear()
        methodSummaries.clear()
        hierarchyFieldsCache.clear()
        activeEpById.clear()
        source.clearIrCache()
    }

    // ==================== Seeding & Class Scanning ====================

    private fun seedInitialFrontier() {
        val dexClasses = source.dexClassIds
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
            var hasRetrofit = false
            for (mid in meta.methodIds) {
                val mm = source.methodMeta(mid)
                if (mm.name == "main" && mm.isStatic &&
                    (mm.paramDescriptors.isEmpty() || (mm.paramDescriptors.size == 1 && mm.paramDescriptors[0] == "[Ljava/lang/String;"))
                ) {
                    hasMain = true
                    hasMainMethod = true
                }
                if (!hasJs || !hasRetrofit) {
                    for (a in mm.annotations) {
                        if (a.typeDescriptor == "Landroid/webkit/JavascriptInterface;") hasJs = true
                        else if (a.typeDescriptor.startsWith("Lretrofit2/http/")) hasRetrofit = true
                    }
                }
            }
            if (hasJs) {
                val desc = meta.descriptor
                if ('$' in desc) {
                    val outerCid = source.classIdOf(desc.substringBefore('$') + ";")
                    if (outerCid >= 0 && source.isDefinedInDex(outerCid)) {
                        enqueueClassScan(outerCid, depth = 1, priorityRank = 1)
                    }
                }
            }
            when {
                (!resources.hasManifestComponents && hasMain) || source.isSubclassOf(cid, "Landroid/app/Application;") ->
                    enqueueClassScan(cid, depth = 0, priorityRank = 0)
                hasJs || hasRetrofit || isSecurityOrCallbackType(cid) ->
                    enqueueClassScan(cid, depth = 1, priorityRank = 1)
                else ->
                    enqueueClassScan(cid, depth = 2, priorityRank = 3)
            }
        }
    }

    private fun enqueueClassScan(classId: Int, depth: Int, priorityRank: Int) {
        if (classId !in scannedClasses.indices || scannedClasses[classId]) return
        if (depth >= bestScanDepth[classId]) return
        bestScanDepth[classId] = depth
        outerFrontier.add(OuterItem.ScanClassItem(nextOuterId++, depth, priorityRank, classId))
    }

    private fun scanClass(classId: Int, depth: Int) {
        scannedClasses[classId] = true
        exploredClassCount++
        currentPhase = "Exploring bytecode ($exploredClassCount/$totalClassCount classes, depth $depth)"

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
        val isCallbackOrSec = !isUnregisteredManifestComp && !isManifestSuper &&
            (isSecurityOrCallbackType(classId) || classId in resources.xmlLayoutClassIds)
        val isStandaloneLibMode = !resources.hasManifestComponents && !hasMainMethod

        val declaredSigs = HashSet<Int>(clsMeta.methodIds.size * 2)
        for (mid in clsMeta.methodIds) {
            declaredSigs.add(source.methodSigId(mid))
            val mm = source.methodMeta(mid)
            if (!mm.hasImplementation) continue
            val ir = source.decodeMethod(mid) ?: continue

            var hasHighValueSink = false
            for (ins in ir.instructions) {
                when (ins.op) {
                    IrOp.INVOKE -> {
                        val calleeMeta = source.methodMeta(ins.refId)
                        val calleeOwnerId = calleeMeta.definingClassId
                        if (source.isDefinedInDex(calleeOwnerId)) {
                            enqueueClassScan(calleeOwnerId, depth + 1, priorityRank = 1)
                        }
                        if (!hasHighValueSink && isHighValueSinkCall(source.classDescriptor(calleeOwnerId), calleeMeta.name)) {
                            hasHighValueSink = true
                        }
                    }
                    IrOp.NEW_INSTANCE, IrOp.CONST_CLASS -> {
                        if (source.isDefinedInDex(ins.refId)) {
                            enqueueClassScan(ins.refId, depth + 1, priorityRank = 1)
                        }
                    }
                    IrOp.SGET, IrOp.SPUT -> {
                        val canonFid = source.resolveField(ins.refId)
                        val ownerId = source.fieldMeta(canonFid).definingClassId
                        if (source.isDefinedInDex(ownerId)) {
                            enqueueClassScan(ownerId, depth + 1, priorityRank = 1)
                        }
                    }
                    IrOp.IGET, IrOp.IPUT -> {
                        val canonFid = source.resolveField(ins.refId)
                        val ownerId = source.fieldMeta(canonFid).definingClassId
                        if (source.isDefinedInDex(ownerId)) {
                            enqueueClassScan(ownerId, depth + 1, priorityRank = 2)
                        }
                    }
                    else -> Unit
                }
            }

            val isMain = mm.name == "main" && mm.isStatic &&
                (mm.paramDescriptors.isEmpty() || (mm.paramDescriptors.size == 1 && mm.paramDescriptors[0] == "[Ljava/lang/String;"))
            val isJvmMain = !resources.hasManifestComponents && isMain
            val hasJsAnno = mm.annotations.any { it.typeDescriptor == "Landroid/webkit/JavascriptInterface;" }
            val isXmlOnClick = isRegisteredComp && mm.name in resources.xmlOnClickMethods &&
                mm.paramDescriptors.size == 1 && mm.paramDescriptors[0] == "Landroid/view/View;"
            when {
                isJvmMain || hasJsAnno || isXmlOnClick || (isRegisteredComp && isEntrypointMethod(mm)) ->
                    enqueueEntrypoint(mid, depth = 0, priorityRank = 1, emitSinks = true, receiverClassId = classId)
                isCallbackOrSec && isEntrypointMethod(mm) -> {
                    val isLowPriViewRender = mm.name in VIEW_RENDER_CALLBACKS &&
                        classId !in resources.xmlLayoutClassIds &&
                        source.isSubclassOf(classId, "Landroid/view/View;")
                    enqueueEntrypoint(
                        mid,
                        depth = if (isLowPriViewRender) 2 else 1,
                        priorityRank = if (isLowPriViewRender) 3 else 2,
                        emitSinks = true,
                        receiverClassId = classId
                    )
                }
                isStandaloneLibMode && mm.isConstructor && mm.isPublic && mm.paramDescriptors.isEmpty() ->
                    enqueueEntrypoint(mid, depth = 0, priorityRank = 1, emitSinks = true, receiverClassId = classId)
                isStandaloneLibMode && !mm.isConstructor && !mm.isClinit && mm.isStatic && mm.isPublic ->
                    enqueueEntrypoint(mid, depth = 0, priorityRank = 2, emitSinks = true, receiverClassId = classId)
                mm.isClinit ->
                    enqueueEntrypoint(mid, depth = 2, priorityRank = 3, emitSinks = false, receiverClassId = classId)
                !isUnregisteredManifestComp && !isManifestSuper && hasHighValueSink ->
                    enqueueEntrypoint(mid, depth = if (isStandaloneLibMode) 1 else 2, priorityRank = 4, emitSinks = isStandaloneLibMode, receiverClassId = classId)
                !isManifestSuper && !mm.isConstructor && (mm.isPublic || isStandaloneLibMode) ->
                    enqueueEntrypoint(mid, depth = if (isStandaloneLibMode) 2 else 3, priorityRank = 4, emitSinks = false, receiverClassId = classId)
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
                        enqueueEntrypoint(smid, depth = 1, priorityRank = 2, emitSinks = true, receiverClassId = classId)
                    }
                }
                curSuper = superMeta.superClassId
            }
        }
    }

    private fun enqueueEntrypoint(
        methodId: Int,
        depth: Int,
        priorityRank: Int,
        emitSinks: Boolean,
        receiverClassId: Int = source.methodMeta(methodId).definingClassId,
        snapshot: ReceiverSnapshot? = null,
        hostComponentClassId: Int = -1
    ) {
        if (!source.methodMeta(methodId).hasImplementation) return
        val rootKey = (receiverClassId.toLong() shl 32) or (methodId.toLong() and 0xFFFFFFFFL)
        if (snapshot == null && !scheduledRootMethods.add(rootKey)) return
        val ep = OuterItem.EntrypointQueue(
            id = nextOuterId++,
            depth = depth,
            priorityRank = priorityRank,
            rootMethodId = methodId,
            rootClassId = receiverClassId,
            emitSinks = emitSinks,
            isStandaloneSnap = snapshot != null,
            initialSnapshot = snapshot,
            hostComponentClassId = hostComponentClassId
        )
        ep.queuedInOuter = true
        outerFrontier.add(ep)
    }

    private fun requeueEntrypoint(ep: OuterItem.EntrypointQueue) {
        if (!ep.queuedInOuter && ep.paths?.isNotEmpty() == true) {
            ep.queuedInOuter = true
            activeEpById[ep.id] = ep
            outerFrontier.add(ep)
        }
    }

    private fun seedEntrypointInitialPaths(
        ep: OuterItem.EntrypointQueue,
        ir: IrMethod,
        snapshot: ReceiverSnapshot?
    ) {
        val meta = source.methodMeta(ep.rootMethodId)
        val classId = ep.rootClassId
        var nextAlloc = 1
        fun alloc(): Int = nextAlloc++

        var initHeap = PersistentIntMap.empty<HeapObj>()
        var initStatics = PersistentIntMap.empty<SymVal>()
        var initClasses = emptySet<Int>()

        for ((fid, enc) in source.classMeta(classId).staticInitialValues) {
            initStatics = initStatics.put(fid, encodedToSymVal(enc))
        }

        val entryThisId: Int
        if (snapshot != null) {
            initHeap = snapshot.heap
            initStatics = snapshot.statics
            initClasses = snapshot.initClasses
            entryThisId = snapshot.thisObjId
            nextAlloc = maxOf(nextAlloc, snapshot.nextAllocId)
        } else if (!meta.isStatic) {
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

        for ((pIdx, pDesc) in meta.paramDescriptors.withIndex()) {
            if (wordIdx >= ir.paramRegs.size) break
            val reg = ir.paramRegs[wordIdx]
            if (reg in 0 until ir.registerCount) {
                if (snapshot?.hostActivityVal != null && meta.name == "onAttach" &&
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
                runPreInit = !meta.isStatic && !meta.isConstructor && !meta.isClinit && snapshot == null && entryThisId >= 0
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
                runPreInit = !meta.isStatic && !meta.isConstructor && !meta.isClinit && snapshot == null && entryThisId >= 0
            )
            val facts = channels.registerReader(ChannelStore.prefChangedKey(classId), cont)
            if (facts.isNotEmpty()) {
                deliverNextFromList(cont, facts, 0)
            }
        }

        val runPreInit = !meta.isStatic && !meta.isConstructor && !meta.isClinit &&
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
            enqueuePath(ep, restorePath.copy(penalty = restorePath.penalty + RESTORE_STATE_PENALTY))
        }
    }

    private fun buildStartPath(
        ep: OuterItem.EntrypointQueue,
        ir: IrMethod,
        regs: RegFile,
        heap: PersistentIntMap<HeapObj>,
        statics: PersistentIntMap<SymVal>,
        initClasses: Set<Int>,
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
            penalty = 0L,
            nextAllocId = allocCounter,
            entryThisObjId = entryThisId,
            emitSinks = ep.emitSinks,
            localWrittenThisFields = emptySet(),
            localWrittenStatics = emptySet(),
            entryFpHi = rootFpHi,
            entryFpLo = rootFpLo
        )
        if (runPreInit && entryThisId >= 0) {
            val initMid = source.getNoArgInitMethodId(ep.rootClassId)
            if (initMid >= 0 && initMid != ep.rootMethodId) {
                val initIr = source.decodeMethod(initMid)
                if (initIr != null) {
                    val initSlots = arrayOfNulls<SymVal?>(initIr.registerCount + 2)
                    if (initIr.paramRegs.isNotEmpty()) {
                        val r0 = initIr.paramRegs[0]
                        if (r0 in 0 until initIr.registerCount) initSlots[r0] = SymVal.obj(entryThisId)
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

    private fun visitedKeyOf(path: ExecPath): VisitedStateKey {
        val stackHi = path.callerStack?.fpHi ?: 0L
        val stackLo = path.callerStack?.fpLo ?: 0L
        var h1 = Hash128.combineHi(stackHi, path.regs.fpHi)
        h1 = Hash128.combineHi(h1, path.heap.fpHi)
        h1 = Hash128.combineHi(h1, path.statics.fpHi)
        h1 = Hash128.combineHi(h1, path.cryptoState.fpHi)
        var h2 = Hash128.combineLo(stackLo, path.regs.fpLo)
        h2 = Hash128.combineLo(h2, path.heap.fpLo)
        h2 = Hash128.combineLo(h2, path.statics.fpLo)
        h2 = Hash128.combineLo(h2, path.cryptoState.fpLo)
        return VisitedStateKey(path.methodId, path.pc, h1, h2)
    }

    private fun stateEntryFpHi(regs: RegFile, heap: PersistentIntMap<HeapObj>, statics: PersistentIntMap<SymVal>): Long =
        Hash128.combineHi(Hash128.combineHi(regs.fpHi, heap.fpHi), statics.fpHi)

    private fun stateEntryFpLo(regs: RegFile, heap: PersistentIntMap<HeapObj>, statics: PersistentIntMap<SymVal>): Long =
        Hash128.combineLo(Hash128.combineLo(regs.fpLo, heap.fpLo), statics.fpLo)

    private fun liveTaintSig(path: ExecPath): Long {
        var mask = 0L
        val slots = path.regs.slots
        val heap = path.heap
        for (i in slots.indices) {
            val v = slots[i] ?: continue
            mask = mask or v.taint
            if (v.objId >= 0) {
                heap[v.objId]?.let { obj -> mask = mask or obj.taint }
            }
        }
        val cs = path.cryptoState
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

    private fun enqueuePath(
        ep: OuterItem.EntrypointQueue,
        path: ExecPath,
        checkCoverage: Boolean = false,
        skipCoverage: Boolean = false
    ): Boolean {
        val cfg = path.ir.cfg
        if (path.pc !in 0 until cfg.size) return false
        val visited = ep.ensureVisitedStates()
        if (!visited.add(visitedKeyOf(path))) return false
        val toEnqueue = if (!skipCoverage && (checkCoverage || cfg.isBlockLeader[path.pc])) {
            val prevHits = ep.recordCoverageHit(coverageKeyOf(path))
            if (prevHits > 0) {
                val w = if (isCurrentlyClinit(path)) CLINIT_REVISIT_WEIGHT else REVISIT_WEIGHT
                path.copy(penalty = path.penalty + w)
            } else {
                path
            }
        } else {
            path
        }
        ep.ensurePaths().add(toEnqueue)
        return true
    }

    /**
     * Advances [startPath] for up to [QUANTUM_STEPS] straight-line instructions, returning the
     * exact number of instructions executed. Any branches/calls/returns/continuations enqueue
     * exact successor [ExecPath]s into `ep.paths`.
     */
    private fun stepExecPath(ep: OuterItem.EntrypointQueue, startPath: ExecPath): Int {
        var cur = startPath
        var stepsInQuantum = 0
        var curCheckedVisited = false

        while (stepsInQuantum < QUANTUM_STEPS) {
            val ir = cur.ir
            val pc = cur.pc
            if (pc !in ir.instructions.indices) {
                val retRes = finishFrameReturn(ep, cur, SymVal.UNKNOWN, isNormalReturn = true)
                if (retRes is StepResult.Continue) {
                    enqueuePath(ep, retRes.nextPath, checkCoverage = retRes.checkCoverage, skipCoverage = retRes.skipCoverage)
                }
                return stepsInQuantum
            }
            val ins = ir.instructions[pc]
            stepsInQuantum++
            cur.steps++
            curCheckedVisited = false

            when (val res = executeInstruction(ep, cur, pc, ins)) {
                is StepResult.Continue -> {
                    cur = res.nextPath
                    val isLeader = cur.pc in cur.ir.cfg.isBlockLeader.indices && cur.ir.cfg.isBlockLeader[cur.pc]
                    var shouldCheckPriority = res.checkPriority
                    if (isLeader || res.checkCoverage) {
                        if (!ep.ensureVisitedStates().add(visitedKeyOf(cur))) return stepsInQuantum
                        curCheckedVisited = true
                        if (!res.skipCoverage) {
                            val prevHits = ep.recordCoverageHit(coverageKeyOf(cur))
                            if (prevHits > 0) {
                                val w = if (isCurrentlyClinit(cur)) CLINIT_REVISIT_WEIGHT else STEP_REVISIT_WEIGHT
                                cur = cur.copy(penalty = cur.penalty + w)
                            }
                        }
                    }
                    if (shouldCheckPriority) {
                        val topCost = ep.paths?.peek()?.pathCost
                        if (topCost != null && cur.pathCost > topCost) {
                            if (!curCheckedVisited) {
                                if (!ep.ensureVisitedStates().add(visitedKeyOf(cur))) return stepsInQuantum
                            }
                            ep.ensurePaths().add(cur)
                            return stepsInQuantum
                        }
                    }
                }
                StepResult.YieldedOrTerminated -> return stepsInQuantum
            }
        }

        if (curCheckedVisited) {
            if (cur.pc in 0 until cur.ir.cfg.size) {
                ep.ensurePaths().add(cur)
            }
        } else {
            enqueuePath(ep, cur, skipCoverage = true)
        }
        return stepsInQuantum
    }

    private sealed interface StepResult {
        class Continue(
            val nextPath: ExecPath,
            val checkCoverage: Boolean = false,
            val skipCoverage: Boolean = false,
            val checkPriority: Boolean = false
        ) : StepResult
        data object YieldedOrTerminated : StepResult
    }

    private fun executeInstruction(
        ep: OuterItem.EntrypointQueue,
        path: ExecPath,
        pc: Int,
        ins: IrInstr
    ): StepResult {
        val callerMeta = source.methodMeta(path.methodId)
        val callerClassId = callerMeta.definingClassId
        val nextPc = pc + 1

        fun fallthrough(
            base: ExecPath = path,
            regs: RegFile = base.regs,
            heap: PersistentIntMap<HeapObj> = base.heap,
            statics: PersistentIntMap<SymVal> = base.statics,
            initClasses: Set<Int> = base.initClasses,
            cryptoState: PathCryptoState = base.cryptoState,
            nextAllocId: Int = base.nextAllocId,
            writtenThis: Set<Int> = base.localWrittenThisFields,
            writtenStatics: Set<Int> = base.localWrittenStatics,
            mayThrow: Boolean = false,
            allowArrayOob: Boolean = true
        ): StepResult {
            val updated = base.copy(
                pc = nextPc,
                regs = regs,
                heap = heap,
                statics = statics,
                initClasses = initClasses,
                cryptoState = cryptoState,
                nextAllocId = nextAllocId,
                localWrittenThisFields = writtenThis,
                localWrittenStatics = writtenStatics,
                lastCmp = null
            )
            if (mayThrow) {
                enqueueImplicitExceptionEdges(ep, base, pc, allowArrayOob = allowArrayOob)
            }
            return StepResult.Continue(updated)
        }

        return when (ins.op) {
            IrOp.NOP, IrOp.OTHER_NOOP -> fallthrough()

            IrOp.OTHER_WRITE -> fallthrough(
                regs = path.regs.withReg(ins.regA, SymVal.UNKNOWN),
                mayThrow = ins.canThrow,
                allowArrayOob = false
            )

            IrOp.MOVE -> fallthrough(regs = path.regs.withReg(ins.regA, path.regs.getOrUnknown(ins.regB)))

            IrOp.MOVE_RESULT -> fallthrough(regs = path.regs.withReg(ins.regA, path.regs.resultOrUnknown()))

            IrOp.MOVE_EXCEPTION -> fallthrough(regs = path.regs.withReg(ins.regA, path.regs.exceptionOrUnknown()))

            IrOp.RETURN_VOID -> finishFrameReturn(ep, path, SymVal.UNKNOWN, isNormalReturn = true)

            IrOp.RETURN -> {
                val rv = path.regs.getOrUnknown(ins.regA)
                finishFrameReturn(ep, path, rv, isNormalReturn = true)
            }

            IrOp.CONST_INT -> {
                val v = if (ins.longLit == 0L) {
                    SymVal(nullness = Nullness.NULL, intVal = 0L, intMin = 0L, intMax = 0L)
                } else {
                    SymVal.intConst(ins.longLit)
                }
                fallthrough(regs = path.regs.withReg(ins.regA, v))
            }

            IrOp.CONST_STRING -> {
                val s = source.stringValue(ins.refId)
                fallthrough(regs = path.regs.withReg(ins.regA, SymVal.strConst(s)))
            }

            IrOp.CONST_CLASS -> {
                fallthrough(
                    regs = path.regs.withReg(ins.regA, SymVal.classConst(ins.refId)),
                    mayThrow = ins.canThrow && !isKnownAvailableClass(ins.refId),
                    allowArrayOob = false
                )
            }

            IrOp.CHECK_CAST -> {
                val curVal = path.regs.getOrUnknown(ins.regA)
                if (curVal.objId >= 0) {
                    recordSummaryInstanceOfIfThis(path, curVal.objId, ins.refId, expectedResult = true)
                }
                val provenSafe = curVal.isDefNull ||
                    (curVal.objId >= 0 && path.heap[curVal.objId]?.concreteClassId?.let { cid ->
                        cid >= 0 && source.isSubclassOfId(cid, ins.refId)
                    } == true)
                fallthrough(mayThrow = ins.canThrow && !provenSafe, allowArrayOob = false)
            }

            IrOp.INSTANCE_OF -> {
                val objVal = path.regs.getOrUnknown(ins.regB)
                val res = DomainOps.evalInstanceOf(objVal, ins.refId, path.heap, source)
                if (objVal.objId >= 0 && res.intVal != null) {
                    recordSummaryInstanceOfIfThis(path, objVal.objId, ins.refId, expectedResult = res.intVal == 1L)
                }
                fallthrough(
                    regs = path.regs.withReg(ins.regA, res),
                    mayThrow = ins.canThrow && !isKnownAvailableClass(ins.refId),
                    allowArrayOob = false
                )
            }

            IrOp.ARRAY_LENGTH -> {
                val arrVal = path.regs.getOrUnknown(ins.regB)
                if (arrVal.isDefNull) {
                    return throwBootException(ep, path, pc, npeClassId)
                }
                val knownLen = if (arrVal.objId >= 0) path.heap[arrVal.objId]?.arrayLength else null
                val lenSym = if (knownLen != null) SymVal.intConst(knownLen.toLong()) else SymVal.INT_UNKNOWN
                fallthrough(
                    regs = path.regs.withReg(ins.regA, lenSym),
                    mayThrow = ins.canThrow && !arrVal.isDefNonNull,
                    allowArrayOob = false
                )
            }

            IrOp.NEW_INSTANCE -> {
                val p0 = maybePushClinit(ep, path, pc, ins.refId) ?: return StepResult.YieldedOrTerminated
                channels.recordInstantiated(ins.refId)
                val oid = p0.nextAllocId
                val obj = HeapObj(concreteClassId = ins.refId, flags = ObjFlags.FRESH_LOCAL_NEW)
                fallthrough(
                    base = p0,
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
                val arrDesc = source.classDescriptor(ins.refId)
                val initTaint = if (arrDesc == "[B" || arrDesc == "[C") TaintBits.BYTE_ZERO_INIT else TaintBits.NONE
                val knownLen = lenVal.intVal?.toInt()?.takeIf { it >= 0 }
                val obj = HeapObj(
                    concreteClassId = ins.refId,
                    arrayLength = knownLen,
                    taint = initTaint,
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
                fallthrough(
                    regs = path.regs.withReg(ins.regA, SymVal.obj(oid, initTaint)),
                    heap = path.heap.put(oid, obj),
                    nextAllocId = oid + 1,
                    mayThrow = ins.canThrow && knownLen == null,
                    allowArrayOob = false
                )
            }

            IrOp.FILLED_NEW_ARRAY -> {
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
                fallthrough(
                    regs = path.regs.withResult(SymVal.obj(oid, unionTaint).copy(sourceTags = unionTags)),
                    heap = path.heap.put(oid, obj),
                    nextAllocId = oid + 1
                )
            }

            IrOp.FILL_ARRAY_DATA -> {
                val arrVal = path.regs.getOrUnknown(ins.regA)
                val payload = path.ir.arrayPayloads.getOrNull(ins.targetIdx)
                var nextHeap = path.heap
                if (payload != null && arrVal.objId >= 0) {
                    val obj = path.heap[arrVal.objId]
                    if (obj != null) {
                        var elems = obj.arrayElems
                        val raw = payload.elements
                        for (k in raw.indices) {
                            elems = elems.put(k, SymVal.intConst(raw[k]))
                        }
                        val strContent = tryDecodePayloadString(payload.elementWidth, raw)
                        val nextTaint = (obj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or TaintBits.BYTE_CONSTANT
                        nextHeap = path.heap.put(
                            arrVal.objId,
                            obj.copy(
                                arrayElems = elems,
                                arrayLength = raw.size,
                                taint = nextTaint,
                                stringContent = strContent ?: obj.stringContent
                            )
                        )
                    }
                }
                fallthrough(heap = nextHeap, mayThrow = ins.canThrow && !arrVal.isDefNonNull, allowArrayOob = false)
            }

            IrOp.THROW -> {
                val exVal = path.regs.getOrUnknown(ins.regA)
                unwindException(ep, path, pc, exVal)
                StepResult.YieldedOrTerminated
            }

            IrOp.GOTO -> {
                val gcHeap = maybeGcHeapOnBackEdge(ins.targetIdx, pc, path.regs, path)
                StepResult.Continue(path.copy(pc = ins.targetIdx, heap = gcHeap))
            }

            IrOp.SWITCH -> {
                val keyVal = path.regs.getOrUnknown(ins.regA)
                val tbl = path.ir.switchTables.getOrNull(ins.targetIdx)
                if (tbl == null) {
                    StepResult.Continue(path.copy(pc = nextPc))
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
                        val gcHeap = maybeGcHeapOnBackEdge(matchedTarget, pc, path.regs, path)
                        StepResult.Continue(path.copy(pc = matchedTarget, heap = gcHeap))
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
                    lastCmp = CmpOrigin(ins.regA, op, ins.regB, ins.regC)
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
                        val gcHeap = maybeGcHeapOnBackEdge(ins.targetIdx, pc, path.regs, path)
                        StepResult.Continue(path.copy(pc = ins.targetIdx, heap = gcHeap))
                    }
                    false -> StepResult.Continue(path.copy(pc = nextPc))
                    null -> {
                        val trueRegs = DomainOps.refineIntCmp(path.regs, cond, ins.regA, lhs, ins.regB, rhs)
                        val falseRegs = DomainOps.refineIntCmp(path.regs, DomainOps.negateCond(cond), ins.regA, lhs, ins.regB, rhs)
                        val trueHeap = maybeGcHeapOnBackEdge(ins.targetIdx, pc, trueRegs, path)
                        enqueuePath(ep, path.copy(id = nextPathId++, pc = ins.targetIdx, regs = trueRegs, heap = trueHeap, lastCmp = null))
                        enqueuePath(ep, path.copy(id = nextPathId++, pc = nextPc, regs = falseRegs, lastCmp = null))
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
                        val gcHeap = maybeGcHeapOnBackEdge(ins.targetIdx, pc, path.regs, path)
                        StepResult.Continue(path.copy(pc = ins.targetIdx, heap = gcHeap))
                    }
                    false -> StepResult.Continue(path.copy(pc = nextPc))
                    null -> {
                        val negCond = DomainOps.negateCond(cond)
                        var trueRegs = DomainOps.refineIntZero(path.regs, cond, ins.regA, v)
                        var falseRegs = DomainOps.refineIntZero(path.regs, negCond, ins.regA, v)
                        val origin = path.lastCmp
                        if (origin != null && origin.destReg == ins.regA) {
                            trueRegs = DomainOps.refineCmpOrigin(trueRegs, cond, origin.op, origin.regB, origin.regC)
                            falseRegs = DomainOps.refineCmpOrigin(falseRegs, negCond, origin.op, origin.regB, origin.regC)
                        }
                        val trueHeap = maybeGcHeapOnBackEdge(ins.targetIdx, pc, trueRegs, path)
                        enqueuePath(ep, path.copy(id = nextPathId++, pc = ins.targetIdx, regs = trueRegs, heap = trueHeap, lastCmp = null))
                        enqueuePath(ep, path.copy(id = nextPathId++, pc = nextPc, regs = falseRegs, lastCmp = null))
                        StepResult.YieldedOrTerminated
                    }
                }
            }

            IrOp.AGET -> {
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
                    fallthrough(
                        regs = path.regs.withReg(ins.regA, out),
                        mayThrow = ins.canThrow && !safeBounds,
                        allowArrayOob = !safeBounds
                    )
                } else if (exactIdx != null) {
                    val exact = arrObj.arrayElems[exactIdx]
                    val out = exact ?: arrObj.arrayUnknown ?: defaultFreshArrayElement(arrObj)
                    fallthrough(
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
                    if (distinct.size == 1) {
                        fallthrough(regs = path.regs.withReg(ins.regA, distinct.first()))
                    } else {
                        val ordered = distinct.sortedByDescending { DomainOps.combinedTaint(it, path.heap) != 0L }
                        deliverNextSymValChoice(ep, path, ins.regA, nextPc, ordered, 0)
                        StepResult.YieldedOrTerminated
                    }
                }
            }

            IrOp.APUT -> {
                val elemVal = path.regs.getOrUnknown(ins.regA)
                val arrVal = path.regs.getOrUnknown(ins.regB)
                if (arrVal.isDefNull) {
                    return throwBootException(ep, path, pc, npeClassId)
                }
                val idxVal = path.regs.getOrUnknown(ins.regC)
                val safeBounds = isProvenSafeArrayAccess(arrVal, idxVal, path.heap)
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
                        val elemTaint = DomainOps.combinedTaint(elemVal, path.heap)
                        val elemOrigin = if (elemVal.intVal != null) TaintBits.BYTE_CONSTANT else TaintBits.byteOriginOf(elemTaint)
                        val elemTags = DomainOps.combinedSourceTags(elemVal, path.heap)
                        val arrDesc = if (obj.concreteClassId >= 0) source.classDescriptor(obj.concreteClassId) else ""
                        val isPrimByteArr = arrDesc == "[B" || arrDesc == "[C"
                        val nextElems = if (exactIdx != null) obj.arrayElems.put(exactIdx, elemVal) else obj.arrayElems
                        val nextUnknown = if (exactIdx == null) elemVal else obj.arrayUnknown
                        val smearOntoArray = exactIdx == null || isPrimByteArr
                        val nextTaint = if (smearOntoArray) {
                            (obj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or elemTaint or elemOrigin
                        } else {
                            (obj.taint and TaintBits.BYTE_ZERO_INIT.inv()) or elemOrigin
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
                fallthrough(heap = nextHeap, mayThrow = ins.canThrow && !safeBounds, allowArrayOob = !safeBounds)
            }

            IrOp.IGET -> {
                val objVal = path.regs.getOrUnknown(ins.regB)
                if (objVal.isDefNull) {
                    return throwBootException(ep, path, pc, npeClassId)
                }
                val fid = source.resolveField(ins.refId)
                val fMeta = source.fieldMeta(fid)
                val obj = if (objVal.objId >= 0) path.heap[objVal.objId] else null
                val localVal = obj?.fields?.get(fMeta.name)
                val isFreshLocal = obj != null &&
                    ((obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 ||
                        (objVal.objId == path.entryThisObjId &&
                            (isCurrentlyPreInit(path) || (ep.isFreshComponentOnCreate && ep.preInitRan))))
                val isFinalInitField = fMeta.isFinal && localVal != null
                val needChannelFallback = objVal.objId < 0 ||
                    (!isFreshLocal && !isFinalInitField &&
                        (localVal == null || (objVal.objId == path.entryThisObjId && fid !in path.localWrittenThisFields)))

                if (ins.canThrow && !objVal.isDefNonNull) {
                    enqueueImplicitExceptionEdges(ep, path, pc, allowArrayOob = false)
                }

                if (!needChannelFallback) {
                    val out = localVal ?: if (source.isDefinedInDex(fMeta.definingClassId)) {
                        defaultFieldValue(fMeta.typeDescriptor)
                    } else {
                        SymVal.UNKNOWN
                    }
                    fallthrough(regs = path.regs.withReg(ins.regA, out))
                } else {
                    val recvCid = obj?.concreteClassId ?: -1
                    val ownerScope = resolveFieldOwnerScope(ep, obj, recvCid)
                    val localObj = localVal?.let { if (it.objId >= 0) path.heap[it.objId] else null }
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
                        fieldName = fMeta.name
                    )
                    val scopedFacts = channels.registerReader(ChannelStore.fieldKey(fid, recvCid, ownerScope), cont)
                    val facts = if (ownerScope >= 0) {
                        val globalFacts = channels.registerReader(ChannelStore.fieldKey(fid, recvCid, -1), cont)
                        if (globalFacts.isEmpty()) scopedFacts else (scopedFacts + globalFacts).distinct()
                    } else {
                        scopedFacts
                    }
                    val isPreInitConstructed = obj != null &&
                        ((obj.flags and ObjFlags.PREINIT_CONSTRUCTED) != 0 ||
                            (objVal.objId == path.entryThisObjId && ep.preInitRan))
                    val rawBaseOut = localVal ?: if (isPreInitConstructed && source.isDefinedInDex(fMeta.definingClassId)) {
                        defaultFieldValue(fMeta.typeDescriptor)
                    } else {
                        SymVal.UNKNOWN
                    }
                    // For preInit-constructed DEX objects in manifest-backed APKs, an unwritten field's
                    // baseline value is its exact JLS default (null/0); any callback that writes this field
                    // delivers its exact value reactively via ChannelStore above. For non-preInit objects
                    // (e.g. parameterized-constructor adapters or standalone library classes), keep MAYBE_NULL.
                    val baseOut = if (rawBaseOut.isDefNull && !(resources.hasManifestComponents && isPreInitConstructed && source.isDefinedInDex(fMeta.definingClassId))) {
                        SymVal.UNKNOWN
                    } else {
                        rawBaseOut
                    }
                    if (facts.isEmpty()) {
                        fallthrough(regs = path.regs.withReg(ins.regA, baseOut))
                    } else {
                        deliverNextFromList(cont, facts, 0)
                        markActiveSummariesUncacheable(path)
                        val unknownFallbackPenalty = if (obj != null && objVal.objId != path.entryThisObjId && localVal == null) {
                            CHANNEL_HOP_PENALTY * 2
                        } else {
                            0L
                        }
                        enqueuePath(
                            ep,
                            path.copy(
                                id = nextPathId++,
                                pc = nextPc,
                                regs = path.regs.withReg(ins.regA, baseOut),
                                penalty = path.penalty + unknownFallbackPenalty,
                                lazyNext = null
                            )
                        )
                        StepResult.YieldedOrTerminated
                    }
                }
            }

            IrOp.IPUT -> {
                val valReg = path.regs.getOrUnknown(ins.regA)
                val objVal = path.regs.getOrUnknown(ins.regB)
                if (objVal.isDefNull) {
                    return throwBootException(ep, path, pc, npeClassId)
                }
                val fid = source.resolveField(ins.refId)
                val fMeta = source.fieldMeta(fid)
                var nextHeap = path.heap
                var nextWrittenThis = path.localWrittenThisFields
                var recvCid = -1
                var targetObj: HeapObj? = null
                if (objVal.objId >= 0) {
                    checkSummaryExternalMutation(path, objVal.objId)
                    val obj = path.heap[objVal.objId]
                    if (obj != null) {
                        recvCid = obj.concreteClassId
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
                    publishFieldChannel(fid, recvCid, valReg, nextHeap, path.channelHops, ownerScope)
                }
                fallthrough(
                    heap = nextHeap,
                    writtenThis = nextWrittenThis,
                    mayThrow = ins.canThrow && !objVal.isDefNonNull,
                    allowArrayOob = false
                )
            }

            IrOp.SGET -> {
                val fid = source.resolveField(ins.refId)
                val fMeta = source.fieldMeta(fid)
                val p0 = maybePushClinit(ep, path, pc, fMeta.definingClassId) ?: return StepResult.YieldedOrTerminated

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
                        baseOut = resolveBootclasspathStaticField(fMeta.definingClassId, fMeta.name)
                    }
                }

                val isKnownFinalStatic = baseOut != null &&
                    (!source.isDefinedInDex(fMeta.definingClassId) ||
                        (fMeta.isFinal && (fMeta.definingClassId in p0.initClasses ||
                            fid in source.classMeta(fMeta.definingClassId).staticInitialValues)))
                if (fid in p0.localWrittenStatics || isKnownFinalStatic) {
                    fallthrough(base = p0, regs = p0.regs.withReg(ins.regA, baseOut ?: SymVal.UNKNOWN))
                } else {
                    val baseObj = baseOut?.let { if (it.objId >= 0) p0.heap[it.objId] else null }
                    val cont = ChannelContinuation.RegWrite(
                        ep = ep,
                        basePath = p0,
                        destReg = ins.regA,
                        nextPc = nextPc,
                        fieldId = fid,
                        liveTaintMask = p0.regs.liveTaintMask(),
                        localObjClassId = baseObj?.concreteClassId ?: -1,
                        localObjFlags = baseObj?.flags ?: 0,
                        isStatic = true
                    )
                    val facts = channels.registerReader(ChannelStore.fieldKey(fid, -1, -1), cont)
                    if (facts.isEmpty()) {
                        fallthrough(base = p0, regs = p0.regs.withReg(ins.regA, baseOut ?: SymVal.UNKNOWN))
                    } else {
                        markActiveSummariesUncacheable(p0)
                        deliverNextFromList(cont, facts, 0)
                        enqueuePath(ep, p0.copy(id = nextPathId++, pc = nextPc, regs = p0.regs.withReg(ins.regA, baseOut ?: SymVal.UNKNOWN), lazyNext = null))
                        StepResult.YieldedOrTerminated
                    }
                }
            }

            IrOp.SPUT -> {
                val fid = source.resolveField(ins.refId)
                val fMeta = source.fieldMeta(fid)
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
                fallthrough(base = p0, heap = nextHeap, statics = nextStatics, writtenStatics = nextWrittenStatics)
            }

            IrOp.UNARY_OP -> {
                val res = DomainOps.evalUnary(ins.arithOp ?: ArithOp.OTHER, path.regs.getOrUnknown(ins.regB))
                fallthrough(regs = path.regs.withReg(ins.regA, res))
            }

            IrOp.BINARY_OP -> {
                val res = DomainOps.evalBinary(
                    ins.arithOp ?: ArithOp.OTHER,
                    path.regs.getOrUnknown(ins.regB),
                    path.regs.getOrUnknown(ins.regC)
                )
                fallthrough(regs = path.regs.withReg(ins.regA, res), mayThrow = ins.canThrow, allowArrayOob = false)
            }

            IrOp.BINARY_LIT -> {
                val res = DomainOps.evalBinary(
                    ins.arithOp ?: ArithOp.OTHER,
                    path.regs.getOrUnknown(ins.regB),
                    SymVal.intConst(ins.longLit)
                )
                fallthrough(regs = path.regs.withReg(ins.regA, res), mayThrow = ins.canThrow, allowArrayOob = false)
            }

            IrOp.INVOKE -> executeInvoke(ep, path, pc, ins)
        }
    }

    // ==================== Invoke & Call-Frame Handling ====================

    private fun executeInvoke(
        ep: OuterItem.EntrypointQueue,
        path: ExecPath,
        pc: Int,
        ins: IrInstr
    ): StepResult {
        val mMeta = source.methodMeta(ins.refId)
        val kind = ins.invokeKind!!
        val isStatic = kind == InvokeKind.STATIC
        val callerMeta = source.methodMeta(path.methodId)
        val callerClassId = callerMeta.definingClassId
        val nextPc = pc + 1

        val p0 = if (isStatic && !(callerMeta.isClinit && callerClassId == mMeta.definingClassId)) {
            maybePushClinit(ep, path, pc, mMeta.definingClassId) ?: return StepResult.YieldedOrTerminated
        } else {
            path
        }

        val logicalArgs = extractLogicalArgs(ins.args ?: EMPTY_INTS, isStatic, mMeta.paramDescriptors, p0.regs)
        if (!isStatic && logicalArgs.firstOrNull()?.isDefNull == true) {
            return throwBootException(ep, p0, pc, npeClassId)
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
            allocSiteId = allocFn
        )

        val ownerDesc = source.classDescriptor(mMeta.definingClassId)
        when (outcome) {
            is ModelOutcome.Handled -> {
                if (p0.callerStack != null) {
                    checkSummaryBootCall(p0, ownerDesc, mMeta.name, logicalArgs, outcome)
                }
                for ((chKey, chVal) in outcome.publishedChannels) {
                    publishChannel(chKey, chVal, outcome.heap, p0.channelHops)
                }
                for ((fromKey, toKey) in outcome.channelBridges) {
                    bridgeChannel(fromKey, toKey, p0.channelHops)
                }
                if (outcome.registeredDynamicReceiverClassId >= 0) {
                    val recCid = outcome.registeredDynamicReceiverClassId
                    channels.recordDynamicReceiver(recCid)
                    if (source.isDefinedInDex(recCid)) {
                        for (mid in source.classMeta(recCid).methodIds) {
                            if (source.methodMeta(mid).name == "onReceive") {
                                enqueueEntrypoint(mid, depth = 0, priorityRank = 1, emitSinks = true, receiverClassId = recCid)
                            }
                        }
                    }
                }
                if (outcome.wakeupPrefListeners.isNotEmpty()) {
                    for (lcid in outcome.wakeupPrefListeners) {
                        if (source.isDefinedInDex(lcid)) {
                            for (mid in source.classMeta(lcid).methodIds) {
                                if (source.methodMeta(mid).name == "onSharedPreferenceChanged") {
                                    enqueueEntrypoint(mid, depth = 1, priorityRank = 1, emitSinks = true, receiverClassId = lcid)
                                }
                            }
                        }
                    }
                }

                if (outcome.registeredJsBridgeClassId >= 0) {
                    val bridgeCid = outcome.registeredJsBridgeClassId
                    channels.recordJsBridge(bridgeCid)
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
                                        enqueueEntrypoint(mid, depth = 1, priorityRank = 1, emitSinks = true, receiverClassId = bridgeCid, snapshot = snap)
                                    }
                                } else {
                                    enqueueEntrypoint(mid, depth = 1, priorityRank = 1, emitSinks = true, receiverClassId = bridgeCid)
                                }
                            }
                        }
                    }
                }

                if (outcome.registeredLifecycleCallbackClassId >= 0) {
                    val cbCid = outcome.registeredLifecycleCallbackClassId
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
                                        enqueueEntrypoint(mid, depth = 1, priorityRank = 2, emitSinks = true, receiverClassId = cbCid, snapshot = snap)
                                    }
                                } else {
                                    enqueueEntrypoint(mid, depth = 1, priorityRank = 2, emitSinks = true, receiverClassId = cbCid)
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
                        for (mid in source.classMeta(fragCid).methodIds) {
                            val pm = source.methodMeta(mid)
                            if (!pm.isStatic && pm.hasImplementation &&
                                (pm.name in FRAGMENT_LIFECYCLE_METHODS || isEntrypointMethod(pm))
                            ) {
                                val prio = when {
                                    pm.name == "onAttach" -> 0
                                    pm.name in FRAGMENT_LIFECYCLE_METHODS -> 1
                                    else -> 2
                                }
                                enqueueEntrypoint(
                                    methodId = mid,
                                    depth = 0,
                                    priorityRank = prio,
                                    emitSinks = true,
                                    receiverClassId = fragCid,
                                    snapshot = snap,
                                    hostComponentClassId = ownerCompCid
                                )
                            }
                        }
                    }
                }

                if (outcome.registeredCallbacks.isNotEmpty()) {
                    val ownerCompCid = ep.effectiveRootClassId
                    for (cb in outcome.registeredCallbacks) {
                        val lcid = cb.classId
                        val loid = cb.objId
                        if (lcid < 0 || loid < 0 || !source.isDefinedInDex(lcid)) continue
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
                                        depth = 0,
                                        priorityRank = 1,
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

                if (ins.canThrow && outcome.mayThrow) {
                    enqueueImplicitExceptionEdges(ep, p0, pc, allowArrayOob = outcome.mayThrowArrayOob)
                }

                val isVoid = mMeta.returnDescriptor == "V"
                val baseAfter = p0.copy(
                    pc = nextPc,
                    heap = outcome.heap,
                    statics = outcome.statics,
                    cryptoState = outcome.cryptoState,
                    nextAllocId = allocCounter,
                    lazyNext = null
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
                        return StepResult.Continue(baseAfter.copy(regs = baseAfter.regs.withResult(outcome.returnVals[0])))
                    }
                    if (existingFacts.isNotEmpty()) {
                        deliverNextFromList(cont, existingFacts.toList(), 0)
                    }
                    val orderedRvs = if (outcome.returnVals.size > 1) {
                        outcome.returnVals.sortedByDescending { DomainOps.combinedTaint(it, baseAfter.heap) != 0L }
                    } else {
                        outcome.returnVals
                    }
                    deliverNextSymValChoice(ep, baseAfter, destReg = -1, nextPc = nextPc, choices = orderedRvs, startIdx = 0)
                    return StepResult.YieldedOrTerminated
                }

                if (isVoid) {
                    return StepResult.Continue(baseAfter.copy(regs = baseAfter.regs.withResult(null)))
                }
                if (outcome.returnVals.size == 1) {
                    return StepResult.Continue(baseAfter.copy(regs = baseAfter.regs.withResult(outcome.returnVals[0])))
                }
                val orderedRvs = outcome.returnVals.sortedByDescending { DomainOps.combinedTaint(it, baseAfter.heap) != 0L }
                deliverNextSymValChoice(ep, baseAfter, destReg = -1, nextPc = nextPc, choices = orderedRvs, startIdx = 0)
                return StepResult.YieldedOrTerminated
            }

            is ModelOutcome.DispatchDex -> {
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
                    preInitMethodId = outcome.preInitMethodId
                )
            }

            is ModelOutcome.Throws -> {
                val exOid = allocCounter++
                val exHeap = outcome.heap.put(exOid, HeapObj(concreteClassId = outcome.exceptionClassId))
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

        if (p0.callerStack != null && isRootSensitiveSinkOrApi(ownerDesc, mMeta.name, logicalArgs, p0.heap)) {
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
                emitSinks = p0.emitSinks
            )
        )

        val targets = resolveDexTargets(kind, ins.refId, callerClassId, logicalArgs, p0.heap)
        if ((kind == InvokeKind.VIRTUAL || kind == InvokeKind.INTERFACE) && p0.callerStack != null) {
            val recvOid = logicalArgs.firstOrNull()?.objId ?: -1
            if (recvOid >= 0) {
                recordSummaryVirtualIfThis(p0, recvOid, source.methodSigId(ins.refId), targets)
            }
        }
        if (targets.isEmpty()) {
            var unionTaint = TaintBits.NONE
            val unionTags = LinkedHashSet<String>()
            for (a in logicalArgs) {
                unionTaint = unionTaint or DomainOps.combinedTaint(a, p0.heap)
                unionTags.addAll(DomainOps.combinedSourceTags(a, p0.heap))
            }
            val retDesc = mMeta.returnDescriptor
            val ret = if (retDesc == "V") null else SymVal(
                nullness = if (retDesc.length == 1) Nullness.NON_NULL else Nullness.MAYBE_NULL,
                taint = unionTaint and (TaintBits.ATTACKER_MASK or TaintBits.SENSITIVE_DATA_MASK or TaintBits.SENSITIVE_KEY_LITERAL),
                sourceTags = unionTags
            )
            if (ins.canThrow) enqueueImplicitExceptionEdges(ep, p0, pc, allowArrayOob = false)
            return StepResult.Continue(p0.copy(pc = nextPc, regs = p0.regs.withResult(ret)))
        }

        return dispatchDexTargets(
            ep = ep,
            path = p0,
            pc = pc,
            targets = targets,
            callArgs = logicalArgs,
            isVoidReturn = mMeta.returnDescriptor == "V",
            overrideReturnVal = null
        )
    }

    private fun resolveDexTargets(
        kind: InvokeKind,
        calleeMethodId: Int,
        callerClassId: Int,
        args: List<SymVal>,
        heap: PersistentIntMap<HeapObj>
    ): IntArray {
        val mMeta = source.methodMeta(calleeMethodId)
        val sigId = source.methodSigId(calleeMethodId)
        return when (kind) {
            InvokeKind.STATIC, InvokeKind.DIRECT -> {
                val resolved = if (mMeta.hasImplementation) calleeMethodId else source.resolveConcreteMethod(mMeta.definingClassId, sigId)
                if (resolved >= 0) intArrayOf(resolved) else EMPTY_INTS
            }
            InvokeKind.SUPER -> {
                val superId = source.classMeta(callerClassId).superClassId
                val resolved = if (superId >= 0) source.resolveConcreteMethod(superId, sigId) else -1
                if (resolved >= 0) intArrayOf(resolved) else EMPTY_INTS
            }
            InvokeKind.VIRTUAL, InvokeKind.INTERFACE -> {
                val recv = args.firstOrNull()
                if (recv != null && recv.objId >= 0) {
                    val cid = heap[recv.objId]?.concreteClassId ?: -1
                    if (cid >= 0 && source.isDefinedInDex(cid)) {
                        val r = source.resolveConcreteMethod(cid, sigId)
                        if (r >= 0) return intArrayOf(r)
                        if ((source.classMeta(cid).accessFlags and 0x0600) == 0 && !source.hasDexSubtypes(cid)) {
                            return EMPTY_INTS
                        }
                    }
                }
                // Zero MAX_POLY_TARGETS cap: return ALL concrete implementations, instantiated classes prioritized first!
                val all = source.resolveAllConcreteImplementations(mMeta.definingClassId, sigId)
                if (all.size <= 1) return all
                all.sortedBy { mid ->
                    val cid = source.methodMeta(mid).definingClassId
                    when {
                        cid == mMeta.definingClassId -> 0
                        channels.isInstantiated(cid) -> 1
                        else -> 2
                    }
                }.toIntArray()
            }
        }
    }

    private fun dispatchDexTargets(
        ep: OuterItem.EntrypointQueue,
        path: ExecPath,
        pc: Int,
        targets: IntArray,
        callArgs: List<SymVal>,
        isVoidReturn: Boolean,
        overrideReturnVal: SymVal?,
        skipSummary: Boolean = false,
        preInitMethodId: Int = -1
    ): StepResult {
        var newSummaryEntry: SummaryMemoizer.SummaryEntry? = null
        if (!skipSummary && preInitMethodId < 0 && targets.size == 1 && overrideReturnVal == null) {
            val targetMid = targets[0]
            when (val smRes = tryConsultSummary(ep, path, pc, targetMid, callArgs, isVoidReturn)) {
                is SummaryConsultResult.Handled -> return smRes.stepResult
                is SummaryConsultResult.TrackNew -> newSummaryEntry = smRes.entry
                SummaryConsultResult.ExecuteDirect -> Unit
            }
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
            summaryEntry = newSummaryEntry
        )

        if (targets.size == 1) {
            val targetMid = targets[0]
            val child = buildCalleeChildPath(ep, path, saved, targetMid, callArgs, penaltyAdd = 0L, lazyNext = null)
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
                        return StepResult.Continue(preInitChild, checkCoverage = true, checkPriority = false)
                    }
                }
                return StepResult.Continue(child, checkCoverage = true, checkPriority = false)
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
        ep: OuterItem.EntrypointQueue,
        path: ExecPath,
        pc: Int,
        targetMid: Int,
        callArgs: List<SymVal>,
        isVoidReturn: Boolean
    ): SummaryConsultResult {
        if (!path.cryptoState.isEmpty) return SummaryConsultResult.ExecuteDirect
        val targetMeta = source.methodMeta(targetMid)
        if (!targetMeta.hasImplementation || targetMeta.isClinit) return SummaryConsultResult.ExecuteDirect
        // Avoid memoizing tiny trivial methods (<= 8 instrs, e.g. getters/setters) to save key-hashing overhead
        val targetIr = source.decodeMethod(targetMid) ?: return SummaryConsultResult.ExecuteDirect
        if (targetIr.instructions.size <= 8) return SummaryConsultResult.ExecuteDirect
        // Avoid self-recursion deadlock on summary table
        if (path.methodId == targetMid) return SummaryConsultResult.ExecuteDirect
        var sf = path.callerStack
        while (sf != null) {
            if (sf.callerMethodId == targetMid) return SummaryConsultResult.ExecuteDirect
            sf = sf.parent
        }

        val isStatic = targetMeta.isStatic
        val recvObjId: Int
        val recvCid: Int
        val recvFpHi: Long
        val recvFpLo: Long
        val nonRecvStart: Int
        if (!isStatic) {
            val recv = callArgs.firstOrNull() ?: return SummaryConsultResult.ExecuteDirect
            if (recv.objId < 0) return SummaryConsultResult.ExecuteDirect
            if ((recv.taint and SummaryMemoizer.FORBIDDEN_SUMMARY_TAINT) != 0L) return SummaryConsultResult.ExecuteDirect
            val rObj = path.heap[recv.objId] ?: return SummaryConsultResult.ExecuteDirect
            val allowedFields = hierarchyFieldsCache.getOrPut(targetMeta.definingClassId) {
                SummaryMemoizer.collectHierarchyFieldNames(source, targetMeta.definingClassId)
            }
            val rFp = SummaryMemoizer.computeReceiverSubgraphFp(allowedFields, recv.objId, path.heap)
                ?: return SummaryConsultResult.ExecuteDirect
            recvObjId = recv.objId
            recvCid = rObj.concreteClassId
            recvFpHi = rFp.first
            recvFpLo = rFp.second
            nonRecvStart = 1
        } else {
            recvObjId = -1
            recvCid = -1
            recvFpHi = 0L
            recvFpLo = 0L
            nonRecvStart = 0
        }

        var aHi = Hash128.SEED_HI
        var aLo = Hash128.SEED_LO
        for (k in nonRecvStart until callArgs.size) {
            val a = callArgs[k]
            if (a.objId >= 0) return SummaryConsultResult.ExecuteDirect
            if ((a.taint and SummaryMemoizer.FORBIDDEN_SUMMARY_TAINT) != 0L) return SummaryConsultResult.ExecuteDirect
            aHi = Hash128.combineHi(aHi, a.fpHi)
            aLo = Hash128.combineLo(aLo, a.fpLo)
        }

        val key = SummaryMemoizer.SummaryKey(targetMid, aHi, aLo, recvFpHi, recvFpLo)
        val existing = methodSummaries[key]
        if (existing != null) {
            if (existing.uncacheable) return SummaryConsultResult.ExecuteDirect
            val matching = ArrayList<SummaryMemoizer.MethodReturnSummary>(existing.returns.size)
            var guardFailed = false
            for (retSum in existing.returns) {
                if (retSum.matchesReceiver(source, recvCid)) {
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
                return SummaryConsultResult.Handled(StepResult.Continue(firstResumed, checkCoverage = true, checkPriority = false))
            }
            // In-progress summary: yield ONCE via waitBias (strictly < TIER1_BASE_COST) so the
            // owner gets a head start to complete and publish its return summary. Never suspend,
            // so even if the owner branches heavily or diverges, callers always resume cleanly.
            val ownerEp = activeEpById[existing.ownerEpId]
            if (existing.ownerEpId < ep.id &&
                existing.ownerDepth <= ep.depth &&
                ownerEp != null &&
                (ownerEp.paths?.size ?: Int.MAX_VALUE) <= 64 &&
                ep.markWaitedSummary(key)
            ) {
                ep.waitBias = SUMMARY_WAIT_BIAS
                ep.ensurePaths().add(path)
                return SummaryConsultResult.Handled(StepResult.YieldedOrTerminated)
            }
            return SummaryConsultResult.ExecuteDirect
        }

        val initialThisFields = if (recvObjId >= 0) path.heap[recvObjId]?.fields.orEmpty() else emptyMap()
        val entry = SummaryMemoizer.SummaryEntry(
            key = key,
            ownerEpId = ep.id,
            ownerDepth = ep.depth,
            thisObjId = recvObjId,
            entryNextAllocId = path.nextAllocId,
            entryChannelHops = path.channelHops,
            initialThisFields = initialThisFields,
            entryInitClasses = path.initClasses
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
            templateObjs = retSum.templateObjs
        )
        val effectiveRet = waiter.overrideReturnVal ?: if (waiter.isVoidReturn) null else inst.returnVal
        val nextInitClasses = if (retSum.initClasses.isEmpty()) {
            basePath.initClasses
        } else {
            val s = HashSet<Int>(basePath.initClasses.size + retSum.initClasses.size)
            s.addAll(basePath.initClasses)
            for (c in retSum.initClasses) s.add(c)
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
        val child = buildCalleeChildPath(w.ep, w.path, saved, w.targetMid, w.callArgs, penaltyAdd = 0L, lazyNext = null)
        if (child != null) {
            if (enqueuePath(w.ep, child, checkCoverage = true)) {
                requeueEntrypoint(w.ep)
            }
        } else {
            val ret = w.overrideReturnVal ?: if (w.isVoidReturn) null else SymVal.UNKNOWN
            if (enqueuePath(w.ep, w.path.copy(id = nextPathId++, pc = w.pc + 1, regs = w.path.regs.withResult(ret)), checkCoverage = true)) {
                requeueEntrypoint(w.ep)
            }
        }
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
            ownerDesc == "Ljava/security/KeyGenerator;" ||
            ownerDesc == "Ljava/security/SecureRandom;" ||
            ownerDesc == "Ljava/security/KeyStore;" ||
            ownerDesc == "Lretrofit2/Retrofit\$Builder;" ||
            ownerDesc == "Lokhttp3/Request\$Builder;"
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
    }

    private fun buildCalleeChildPath(
        ep: OuterItem.EntrypointQueue,
        path: ExecPath,
        saved: SavedFrame,
        targetMid: Int,
        callArgs: List<SymVal>,
        penaltyAdd: Long,
        lazyNext: LazyNext?
    ): ExecPath? {
        val ir = source.decodeMethod(targetMid) ?: return null
        val targetMeta = source.methodMeta(targetMid)
        executedAsCallee.add(targetMid)

        val targetClsId = targetMeta.definingClassId
        if (targetClsId in scannedClasses.indices && !scannedClasses[targetClsId]) {
            enqueueClassScan(targetClsId, ep.depth + 1, priorityRank = 1)
        }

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
        val calleeFpHi = stateEntryFpHi(calleeRegs, path.heap, path.statics)
        val calleeFpLo = stateEntryFpLo(calleeRegs, path.heap, path.statics)

        // Exact same-state cycle guard on recursive calls (O(1) 128-bit comparison, zero depth cap)
        if (isExactRecursiveCycle(path, targetMid, calleeFpHi, calleeFpLo)) {
            return null
        }

        return path.copy(
            id = nextPathId++,
            methodId = targetMid,
            ir = ir,
            pc = 0,
            regs = calleeRegs,
            callerStack = saved,
            callDepth = path.callDepth + 1,
            penalty = path.penalty + penaltyAdd,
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
        var i = startIdx
        while (i < targets.size) {
            val targetMid = targets[i]
            val nextLazy = if (i + 1 < targets.size) LazyNext.PolyTargets(ctx, i + 1) else null
            val childPath = buildCalleeChildPath(
                ep = ep,
                path = path,
                saved = ctx.savedFrame,
                targetMid = targetMid,
                callArgs = callArgs,
                penaltyAdd = i.toLong() * POLY_TARGET_PENALTY,
                lazyNext = nextLazy
            )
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

    /**
     * Ensures `<clinit>` for [classId] has run on [path].
     * Returns updated [ExecPath] immediately if already initialized or replayed from [clinitCache];
     * returns `null` if a `<clinit>` call frame was pushed onto `ep.paths`.
     */
    private fun maybePushClinit(
        ep: OuterItem.EntrypointQueue,
        path: ExecPath,
        pc: Int,
        classId: Int
    ): ExecPath? {
        if (classId < 0 || classId in path.initClasses) return path
        val cached = clinitCache[classId]
        if (cached != null) {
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
            val nextInits = HashSet<Int>(path.initClasses.size + cached.initClasses.size + 1)
            nextInits.addAll(path.initClasses)
            nextInits.add(classId)
            for (c in cached.initClasses) nextInits.add(c)
            // Record static fids on any active parent clinit/summary frames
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

        val clinitMid = source.getClinitMethodId(classId)
        if (clinitMid < 0) return path
        if (path.methodId == clinitMid) return path
        var f = path.callerStack
        while (f != null) {
            if (f.callerMethodId == clinitMid) return path
            f = f.parent
        }
        val clinitIr = source.decodeMethod(clinitMid) ?: return path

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
        val nextInits = path.initClasses + classId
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
            clinitEntryInitClasses = entryInitClasses
        )
        val clinitPath = path.copy(
            id = nextPathId++,
            methodId = clinitMid,
            ir = clinitIr,
            pc = 0,
            regs = clinitRegs,
            statics = seededStatics,
            initClasses = nextInits,
            callerStack = saved,
            callDepth = path.callDepth + 1,
            entryFpHi = stateEntryFpHi(clinitRegs, path.heap, seededStatics),
            entryFpLo = stateEntryFpLo(clinitRegs, path.heap, seededStatics)
        )
        enqueuePath(ep, clinitPath)
        return null
    }

    private fun finishFrameReturn(
        ep: OuterItem.EntrypointQueue,
        path: ExecPath,
        returnVal: SymVal,
        isNormalReturn: Boolean
    ): StepResult {
        val meta = source.methodMeta(path.methodId)
        val parent = path.callerStack

        // Record click listeners assigned on this path
        if (!isCurrentlyPreInit(path)) {
            path.heap.forEach { _, obj ->
                val cl = obj.fields["\$clickListener"]
                if (cl != null && cl.objId >= 0) {
                    val lcid = path.heap[cl.objId]?.concreteClassId ?: -1
                    if (lcid >= 0 && source.isDefinedInDex(lcid)) {
                        channels.markListenerRegistered(lcid)
                    }
                }
            }
        }

        // In standalone library mode (no manifest components and no main), schedule instance methods
        // using the constructed object's exact heap/statics snapshot!
        if (meta.isConstructor && !isCurrentlyPreInit(path) && !ep.isStandaloneSnap &&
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
                            enqueueEntrypoint(pubMid, ep.depth + 1, priorityRank = 2, emitSinks = true, receiverClassId = clsId, snapshot = snap)
                        }
                    }
                }
            }
        }

        if (parent == null) {
            completedPathCount++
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
                path.cryptoState.markCipherEscaped(returnVal.objId).markDigestEscaped(returnVal.objId)
            } else {
                path.cryptoState
            }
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
                    allPathsForRootDone = ep.paths?.isEmpty() != false
                )
            )
            return StepResult.YieldedOrTerminated
        }

        // Capture global <clinit> snapshot on first clean return
        if (parent.isClinit && isNormalReturn && parent.clinitClassId !in clinitCache && path.cryptoState.isEmpty) {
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
                for (c in path.initClasses) {
                    if (c != parent.clinitClassId && (preInits == null || c !in preInits)) {
                        newlyInit.add(c)
                    }
                }
                clinitCache[parent.clinitClassId] = SummaryMemoizer.ClinitSummary(
                    staticEntries = tpl.writtenStatics,
                    templateObjs = tpl.templateObjs,
                    initClasses = newlyInit.toIntArray()
                )
            }
        }

        // Publish guarded multi-path return summary & wake suspended waiters
        val sumEntry = parent.summaryEntry
        if (sumEntry != null && !sumEntry.uncacheable && isNormalReturn) {
            if (!path.cryptoState.isEmpty || path.channelHops != sumEntry.entryChannelHops ||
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
                } else if (sumEntry.addReturnIfNew(retSum) && sumEntry.waiters.isNotEmpty()) {
                    val waiterSnap = sumEntry.waiters.toList()
                    for (raw in waiterSnap) {
                        val w = raw as? SummaryWaiter ?: continue
                        if (w.fellBackToExecute) continue
                        if (retSum.matchesReceiver(source, w.receiverClassId)) {
                            val resumed = applyReturnSummaryToWaiter(w, retSum, lazyNext = null)
                            if (enqueuePath(w.ep, resumed, checkCoverage = true)) {
                                requeueEntrypoint(w.ep)
                            }
                        } else {
                            w.fellBackToExecute = true
                            dispatchWaiterDirectly(w)
                        }
                    }
                }
            }
        }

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
                initClasses = path.initClasses + parent.clinitClassId,
                callerStack = parent.parent,
                callDepth = maxOf(path.callDepth - 1, 0),
                emitSinks = parent.emitSinks,
                localWrittenThisFields = parent.localWrittenThisFields,
                localWrittenStatics = parent.localWrittenStatics,
                entryFpHi = parent.callerEntryFpHi,
                entryFpLo = parent.callerEntryFpLo
            )
            else -> {
                val effectiveRet = parent.overrideReturnVal ?: if (parent.isVoidReturn) null else returnVal
                path.copy(
                    id = nextPathId++,
                    methodId = parent.callerMethodId,
                    ir = parent.callerIr,
                    pc = parent.returnPc,
                    regs = parent.regs.withResult(effectiveRet),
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
            checkCoverage = !parent.isClinit,
            skipCoverage = parent.isClinit,
            checkPriority = false
        )
    }

    private fun unwindException(
        ep: OuterItem.EntrypointQueue,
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
        while (f != null) {
            depth = maxOf(depth - 1, 0)
            if (!f.isPreInit && !f.isClinit) {
                val match = findMatchingCatchHandler(f.callerIr.cfg.handlersAt[f.callPc], exCid)
                if (match != null) {
                    enqueuePath(
                        ep,
                        path.copy(
                            id = nextPathId++,
                            methodId = f.callerMethodId,
                            ir = f.callerIr,
                            pc = match.handlerIdx,
                            regs = f.regs.withException(exVal),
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
            f = f.parent
        }

        // 3. Uncaught exception exits root path
        completedPathCount++
        emitEvent(
            ObserverEvent.PathFinishedEvent(
                rootMethodId = ep.rootMethodId,
                rootClassId = ep.effectiveRootClassId,
                returnVal = SymVal.UNKNOWN,
                heap = path.heap,
                threwException = true,
                reachedReturn = false,
                cryptoState = path.cryptoState,
                emitSinks = ep.emitSinks,
                allPathsForRootDone = ep.paths?.isEmpty() != false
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
        ep: OuterItem.EntrypointQueue,
        path: ExecPath,
        pc: Int,
        exClassId: Int
    ): StepResult {
        val exOid = path.nextAllocId
        val exHeap = path.heap.put(exOid, HeapObj(concreteClassId = exClassId))
        val exPath = path.copy(heap = exHeap, nextAllocId = exOid + 1)
        unwindException(ep, exPath, pc, SymVal.obj(exOid))
        return StepResult.YieldedOrTerminated
    }

    private fun isBootExceptionSubtype(exCid: Int, handlerCid: Int): Boolean {
        if (source.isDefinedInDex(exCid)) return false
        val hDesc = source.classDescriptor(handlerCid)
        if (hDesc == "Ljava/lang/Throwable;") return true
        val eDesc = source.classDescriptor(exCid)
        if (hDesc == "Ljava/lang/Exception;") {
            return eDesc.endsWith("Exception;")
        }
        if (hDesc == "Ljava/lang/RuntimeException;") {
            return eDesc == "Ljava/lang/NullPointerException;" ||
                eDesc == "Ljava/lang/ArrayIndexOutOfBoundsException;" ||
                eDesc == "Ljava/lang/StringIndexOutOfBoundsException;" ||
                eDesc == "Ljava/lang/IndexOutOfBoundsException;" ||
                eDesc == "Ljava/lang/ClassCastException;" ||
                eDesc == "Ljava/lang/IllegalArgumentException;" ||
                eDesc == "Ljava/lang/NumberFormatException;" ||
                eDesc == "Ljava/lang/IllegalStateException;" ||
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
        ep: OuterItem.EntrypointQueue,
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
                    penalty = path.penalty + EXCEPTION_PENALTY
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
        ep: OuterItem.EntrypointQueue,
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
        return if (ep.effectiveRootClassId >= 0) ep.effectiveRootClassId else -1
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
                for ((fname, fval) in obj.fields) {
                    if (fname.startsWith("$")) continue
                    val fid = findFieldIdInHierarchy(cid, fname)
                    if (fid >= 0) {
                        publishFieldChannel(fid, cid, fval, h, sourceHops, ownerScopeId = -1)
                    }
                    if (fval.objId >= 0 && visited.add(fval.objId)) stack.add(fval.objId)
                }
            }
        }
        return h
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
        ownerScopeId: Int = -1
    ) {
        publishChannel(ChannelStore.fieldKey(fieldId, receiverClassId, ownerScopeId), value, heap, sourceHops)
        if (receiverClassId >= 0) {
            // Also publish to wildcard (-1) receiver class within the same owner scope
            publishChannel(ChannelStore.fieldKey(fieldId, -1, ownerScopeId), value, heap, sourceHops)
        }
    }

    private fun publishChannel(
        key: ChannelStore.ChannelKey,
        value: SymVal,
        heap: PersistentIntMap<HeapObj>,
        sourceHops: Int
    ) {
        channels.publish(key, value, heap)?.let { pub ->
            val rankPenalty = pub.factIndex.toLong() * FACT_RANK_PENALTY
            for (r in pub.readers) {
                if (r is ChannelContinuation) {
                    deliverFactToContinuation(r, pub.fact, factPenalty = rankPenalty, sourceHops = sourceHops, lazyNext = null)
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
                val rankPenalty = pub.factIndex.toLong() * FACT_RANK_PENALTY
                for (r in pub.readers) {
                    if (r is ChannelContinuation) {
                        deliverFactToContinuation(r, pub.fact, factPenalty = rankPenalty, sourceHops = sourceHops, lazyNext = null)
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
            if (deliverFactToContinuation(cont, facts[i], factPenalty = i.toLong() * FACT_RANK_PENALTY, sourceHops = 0, lazyNext = nextLazy)) {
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
        ep: OuterItem.EntrypointQueue,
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
            val isTainted = DomainOps.combinedTaint(ev, basePath.heap) != 0L
            val rankPen = if (isTainted) 0L else i.toLong() * FACT_RANK_PENALTY
            val nextRegs = if (destReg >= 0) basePath.regs.withReg(destReg, ev) else basePath.regs.withResult(ev)
            val spawned = basePath.copy(
                id = nextPathId++,
                pc = nextPc,
                regs = nextRegs,
                penalty = basePath.penalty + rankPen,
                lazyNext = nextLazy
            )
            if (enqueuePath(ep, spawned, checkCoverage = true)) {
                return
            }
            i++
        }
    }

    private fun deliverNextSwitchCase(
        ep: OuterItem.EntrypointQueue,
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
            val rankPen = p.toLong() * FACT_RANK_PENALTY
            val spawned = if (p < caseIndices.size) {
                val k = caseIndices[p]
                val caseKey = tbl.keys[k].toLong()
                val refined = SymVal.intConst(caseKey, keyVal.taint, keyVal.sourceTags)
                    .withExtraProvenance(keyVal.extraKeyTag, keyVal.extraOwnerClassId)
                val caseRegs = basePath.regs.withReg(keyReg, refined)
                val gcHeap = maybeGcHeapOnBackEdge(tbl.targets[k], switchPc, caseRegs, basePath)
                basePath.copy(
                    id = nextPathId++,
                    pc = tbl.targets[k],
                    regs = caseRegs,
                    heap = gcHeap,
                    penalty = basePath.penalty + rankPen,
                    lazyNext = nextLazy
                )
            } else {
                basePath.copy(
                    id = nextPathId++,
                    pc = nextPc,
                    penalty = basePath.penalty + rankPen,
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
            cleanFlags == 0
    }

    private fun deliverFactToContinuation(
        cont: ChannelContinuation,
        fact: ChannelStore.ChannelFact,
        factPenalty: Long,
        sourceHops: Int,
        lazyNext: LazyNext?
    ): Boolean {
        val effectiveFactPenalty = when {
            fact.value.taint != 0L -> 0L
            isEmptyUntaintedHollowShell(fact) -> HOLLOW_SHELL_PENALTY + factPenalty
            else -> factPenalty
        }
        return when (cont) {
            is ChannelContinuation.RegWrite -> {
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
                val spawned = cont.basePath.copy(
                    id = nextPathId++,
                    pc = cont.nextPc,
                    regs = cont.basePath.regs.withReg(cont.destReg, v),
                    heap = nextHeap,
                    statics = nextStatics,
                    nextAllocId = nextAlloc,
                    localWrittenThisFields = nextWrittenThis,
                    localWrittenStatics = nextWrittenStatics,
                    penalty = cont.basePath.penalty + effectiveFactPenalty + nextHops.toLong() * CHANNEL_HOP_PENALTY,
                    channelHops = nextHops,
                    lazyNext = lazyNext
                )
                val added = enqueuePath(cont.ep, spawned, checkCoverage = true)
                if (added) requeueEntrypoint(cont.ep)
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
                    penalty = cont.baseAfterPath.penalty + effectiveFactPenalty + nextHops.toLong() * CHANNEL_HOP_PENALTY,
                    channelHops = nextHops,
                    lazyNext = lazyNext
                )
                val added = enqueuePath(cont.ep, spawned, checkCoverage = true)
                if (added) requeueEntrypoint(cont.ep)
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
                    penalty = baseSpawned.penalty + effectiveFactPenalty + nextHops.toLong() * CHANNEL_HOP_PENALTY,
                    channelHops = nextHops,
                    lazyNext = lazyNext
                )
                val added = enqueuePath(cont.ep, spawned, checkCoverage = true)
                if (added) requeueEntrypoint(cont.ep)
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
        val preserveFresh = fact.hasExactList && (
            fact.listEntries.isNotEmpty() ||
                (fact.concreteClassId >= 0 && source.classDescriptor(fact.concreteClassId) in EXACT_COLLECTION_CLASSES)
            )
        val cleanFlags = if (preserveFresh) {
            fact.flags and ObjFlags.PREINIT_CONSTRUCTED.inv()
        } else {
            fact.flags and (ObjFlags.FRESH_LOCAL_NEW or ObjFlags.PREINIT_CONSTRUCTED).inv()
        }
        val needsObj = fact.concreteClassId >= 0 || cleanFlags != ObjFlags.NONE ||
            fact.mapEntries.isNotEmpty() || fact.fields.isNotEmpty() || fact.listEntries.isNotEmpty() ||
            fact.cryptoAlgo != null || fact.arrayLength != null || forceIncomingParcelable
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
            for ((lv, lcid) in fact.listEntries) {
                if (lcid >= 0) {
                    val elemOid = curAlloc++
                    curHeap = curHeap.put(
                        elemOid,
                        HeapObj(
                            concreteClassId = lcid,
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
        val objFlags = cleanFlags or
            (if (forceIncomingParcelable) ObjFlags.INTENT_INCOMING else 0) or
            (if (forceStaticEscaped) ObjFlags.STATIC_ESCAPED else 0)
        val obj = HeapObj(
            concreteClassId = fact.concreteClassId,
            fields = fact.fields,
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

    /**
     * Exact JVM reachability GC on loop back-edges (`targetPc <= curPc`).
     * Drops dead temporary [HeapObj]s (e.g., `StringBuilder` / `Iterator` from prior iterations)
     * with zero widening or approximation so symbolic heaps remain O(live objects).
     */
    private fun maybeGcHeapOnBackEdge(
        targetPc: Int,
        curPc: Int,
        regs: RegFile,
        path: ExecPath
    ): PersistentIntMap<HeapObj> {
        val heap = path.heap
        if (targetPc > curPc || heap.size <= 4) return heap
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
            for (v in obj.listEntries) mark(v.objId)
            obj.listUnknown?.let { mark(it.objId) }
        }
        if (marked.size >= heap.size) return heap
        var compacted = PersistentIntMap.empty<HeapObj>()
        for (oid in marked) {
            heap[oid]?.let { compacted = compacted.put(oid, it) }
        }
        return compacted
    }

    private fun defaultFieldValue(typeDesc: String): SymVal = when (typeDesc) {
        "Z", "B", "S", "C", "I", "J" -> SymVal.intConst(0L)
        "F", "D" -> SymVal.NON_NULL_UNKNOWN
        else -> SymVal.NULL
    }

    private fun defaultFreshArrayElement(arrObj: HeapObj): SymVal {
        if ((arrObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 && arrObj.concreteClassId >= 0) {
            val arrDesc = source.classDescriptor(arrObj.concreteClassId)
            if (arrDesc.startsWith("[")) {
                return when (arrDesc.substring(1)) {
                    "Z", "B", "S", "C", "I", "J" -> SymVal.intConst(0L, arrObj.taint, arrObj.sourceTags)
                    "F", "D" -> SymVal(nullness = Nullness.NON_NULL, taint = arrObj.taint, sourceTags = arrObj.sourceTags)
                    else -> if (arrObj.taint == 0L) SymVal.NULL else SymVal(taint = arrObj.taint, sourceTags = arrObj.sourceTags)
                }
            }
        }
        return SymVal(taint = arrObj.taint, sourceTags = arrObj.sourceTags)
    }

    private fun isKnownAvailableClass(classId: Int): Boolean {
        if (classId < 0) return false
        if (source.isDefinedInDex(classId)) return true
        val dc = source.classDescriptor(classId)
        if (dc.startsWith("Landroid/support/") ||
            dc.startsWith("Landroid/arch/") ||
            dc.startsWith("Landroid/databinding/")
        ) return false
        return dc.startsWith("[") ||
            dc.startsWith("Ljava/") ||
            dc.startsWith("Ljavax/") ||
            dc.startsWith("Landroid/") ||
            dc.startsWith("Ldalvik/")
    }

    private fun isProvenSafeArrayAccess(arrVal: SymVal, idxVal: SymVal, heap: PersistentIntMap<HeapObj>): Boolean {
        if (!arrVal.isDefNonNull || arrVal.objId < 0) return false
        val idx = idxVal.intVal ?: return false
        if (idx < 0L) return false
        val len = heap[arrVal.objId]?.arrayLength ?: return false
        return idx < len.toLong()
    }

    private fun resolveBootclasspathStaticField(ownerClassId: Int, fieldName: String): SymVal? {
        val dc = source.classDescriptor(ownerClassId)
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
            dc == "Landroid/os/Build\$VERSION;" && fieldName == "SDK_INT" ->
                SymVal.intConst(maxOf(34, resources.manifest.targetSdkVersion).toLong())
            dc == "Landroid/os/Build\$VERSION;" && fieldName == "CODENAME" -> SymVal.strConst("REL")
            dc == "Landroid/os/Build\$VERSION;" && fieldName == "PREVIEW_SDK_INT" -> SymVal.intConst(0L)
            dc == "Ljavax/crypto/Cipher;" && fieldName == "ENCRYPT_MODE" -> SymVal.intConst(1L)
            dc == "Ljavax/crypto/Cipher;" && fieldName == "DECRYPT_MODE" -> SymVal.intConst(2L)
            dc == "Landroid/os/Build;" && fieldName == "SERIAL" ->
                SymVal.tainted(TaintBits.SENSITIVE_DEVICE_ID, "Build.SERIAL")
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

    private fun isSecurityOrCallbackType(cid: Int): Boolean =
        source.isSubclassOf(cid, "Ljavax/net/ssl/X509TrustManager;") ||
            source.isSubclassOf(cid, "Ljavax/net/ssl/HostnameVerifier;") ||
            source.isSubclassOf(cid, "Landroid/webkit/WebViewClient;") ||
            source.isSubclassOf(cid, "Landroid/app/Fragment;") ||
            source.isSubclassOf(cid, "Landroidx/fragment/app/Fragment;") ||
            source.isSubclassOf(cid, "Landroid/support/v4/app/Fragment;") ||
            source.isSubclassOf(cid, "Landroid/view/View;") ||
            source.isSubclassOf(cid, "Landroid/view/View\$OnClickListener;") ||
            source.isSubclassOf(cid, "Landroid/app/Application\$ActivityLifecycleCallbacks;") ||
            source.isSubclassOf(cid, "Landroid/content/ComponentCallbacks;") ||
            source.isSubclassOf(cid, "Landroid/content/ComponentCallbacks2;") ||
            source.isSubclassOf(cid, "Landroid/os/Binder;") ||
            source.isSubclassOf(cid, "Landroid/os/Handler;") ||
            source.isSubclassOf(cid, "Landroid/os/AsyncTask;") ||
            source.isSubclassOf(cid, "Landroid/content/ServiceConnection;") ||
            source.isSubclassOf(cid, "Landroid/content/SharedPreferences\$OnSharedPreferenceChangeListener;") ||
            source.isSubclassOf(cid, "Landroid/location/LocationListener;") ||
            source.isSubclassOf(cid, "Ljava/lang/Runnable;") ||
            source.isSubclassOf(cid, "Ljava/lang/Thread;")

    private fun isEntrypointMethod(mm: com.droidprobe.app.analysis.ir.IrMethodMeta): Boolean {
        if (mm.name !in ENTRYPOINT_NAMES) return false
        if (mm.name == "onCreateView" && mm.paramDescriptors.firstOrNull() != "Landroid/view/LayoutInflater;") {
            return false
        }
        return true
    }

    private fun isHighValueSinkCall(dc: String, mn: String): Boolean = when (dc) {
        "Ljavax/crypto/Cipher;", "Ljavax/crypto/spec/SecretKeySpec;", "Ljavax/crypto/spec/IvParameterSpec;",
        "Ljavax/crypto/spec/GCMParameterSpec;", "Ljavax/crypto/spec/PBEKeySpec;", "Ljavax/crypto/spec/PBEParameterSpec;",
        "Ljavax/crypto/Mac;", "Ljava/security/MessageDigest;", "Ljava/security/KeyPairGenerator;",
        "Ljava/security/KeyGenerator;", "Ljava/security/SecureRandom;", "Ljava/security/KeyStore;",
        "Landroid/webkit/WebView;", "Landroid/webkit/WebSettings;", "Landroid/webkit/SslErrorHandler;",
        "Landroid/app/PendingIntent;", "Landroid/database/sqlite/SQLiteDatabase;",
        "Landroid/content/ContentResolver;", "Landroid/content/UriMatcher;", "Landroid/content/Intent;",
        "Landroid/telephony/SmsManager;", "Landroid/util/Log;", "Ljava/lang/Runtime;", "Ljava/lang/ProcessBuilder;",
        "Landroid/os/ParcelFileDescriptor;",
        "Landroidx/core/content/FileProvider;", "Landroid/support/v4/content/FileProvider;",
        "Lretrofit2/Retrofit\$Builder;", "Lokhttp3/Request\$Builder;" -> true
        else -> mn == "startActivity" || mn == "startActivityForResult" || mn == "startService" ||
            mn == "startForegroundService" || mn == "sendBroadcast" || mn == "sendOrderedBroadcast" ||
            mn == "sendStickyBroadcast" || mn == "sendStickyOrderedBroadcast" || mn == "sendStickyBroadcastAsUser" ||
            mn == "checkCallingOrSelfPermission" || mn == "enforceCallingOrSelfPermission" ||
            mn == "checkPermission" || mn == "enforcePermission" ||
            mn == "registerReceiver" || mn == "bindService"
    }

    private fun emitEvent(event: ObserverEvent) {
        for (i in observers.indices) {
            observers[i].onEvent(event)
        }
    }

    // ==================== Data Structures ====================

    private data class ReceiverSnapshot(
        val thisObjId: Int,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val initClasses: Set<Int>,
        val nextAllocId: Int,
        val hostActivityVal: SymVal? = null,
        val runPreInit: Boolean = false
    )

    private sealed class OuterItem(
        val id: Long,
        val depth: Int,
        val priorityRank: Int
    ) : Comparable<OuterItem> {
        var totalSteps: Long = 0L

        abstract val effectiveCost: Long

        override fun compareTo(other: OuterItem): Int {
            val c1 = effectiveCost.compareTo(other.effectiveCost)
            if (c1 != 0) return c1
            val c2 = priorityRank.compareTo(other.priorityRank)
            if (c2 != 0) return c2
            return id.compareTo(other.id)
        }

        class ScanClassItem(
            id: Long,
            depth: Int,
            priorityRank: Int,
            val classId: Int
        ) : OuterItem(id, depth, priorityRank) {
            override val effectiveCost: Long
                get() = depth.toLong() * SCAN_DEPTH_WEIGHT
        }

        class EntrypointQueue(
            id: Long,
            depth: Int,
            priorityRank: Int,
            val rootMethodId: Int,
            val rootClassId: Int,
            val emitSinks: Boolean,
            val isStandaloneSnap: Boolean,
            var initialSnapshot: ReceiverSnapshot? = null,
            val hostComponentClassId: Int = -1
        ) : OuterItem(id, depth, priorityRank) {
            val effectiveRootClassId: Int
                get() = if (hostComponentClassId >= 0) hostComponentClassId else rootClassId
            var seeded: Boolean = false
            var preInitRan: Boolean = false
            var isFreshComponentOnCreate: Boolean = false
            var paths: PriorityQueue<ExecPath>? = null
            var visitedStates: HashSet<VisitedStateKey>? = null
            var pcHitCounts: HashMap<CoverageKey, Int>? = null
            var waitBias: Long = 0L
            var waitedSummaryKeys: HashSet<SummaryMemoizer.SummaryKey>? = null
            var queuedInOuter: Boolean = false

            fun markWaitedSummary(key: SummaryMemoizer.SummaryKey): Boolean {
                val set = waitedSummaryKeys ?: HashSet<SummaryMemoizer.SummaryKey>(4).also { waitedSummaryKeys = it }
                return set.add(key)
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

            override val effectiveCost: Long
                get() = totalSteps + waitBias + when (depth) {
                    0 -> 0L
                    1 -> TIER1_BASE_COST
                    2 -> TIER2_BASE_COST
                    else -> TIER3_BASE_COST + (depth - 3).toLong() * TIER2_BASE_COST
                }
        }
    }

    private class PolyDispatchContext(
        val ep: OuterItem.EntrypointQueue,
        val basePath: ExecPath,
        val savedFrame: SavedFrame,
        val targets: IntArray,
        val callArgs: List<SymVal>
    )

    private class SummaryWaiter(
        val ep: OuterItem.EntrypointQueue,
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
            val ep: OuterItem.EntrypointQueue,
            val basePath: ExecPath,
            val destReg: Int,
            val nextPc: Int,
            val choices: List<SymVal>,
            val nextIndex: Int
        ) : LazyNext

        class SwitchCases(
            val ep: OuterItem.EntrypointQueue,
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
        val clinitEntryInitClasses: Set<Int>? = null
    ) : Fingerprint128 {
        override val fpHi: Long
        override val fpLo: Long
        val callSiteStackHash: Long

        init {
            val flags = (if (isPreInit) 1L else 0L) or
                (if (isClinit) 2L else 0L) or
                (if (emitSinks) 4L else 0L) or
                (clinitClassId.toLong() shl 8)
            var h1 = Hash128.combineHi(Hash128.SEED_HI, (callerMethodId.toLong() shl 32) xor returnPc.toLong())
            h1 = Hash128.combineHi(h1, flags)
            h1 = Hash128.combineHi(h1, regs.fpHi)
            if (overrideReturnVal != null) h1 = Hash128.combineHi(h1, overrideReturnVal.fpHi)
            if (parent != null) h1 = Hash128.combineHi(h1, parent.fpHi)

            var h2 = Hash128.combineLo(Hash128.SEED_LO, (callerMethodId.toLong() shl 32) xor returnPc.toLong())
            h2 = Hash128.combineLo(h2, flags)
            h2 = Hash128.combineLo(h2, regs.fpLo)
            if (overrideReturnVal != null) h2 = Hash128.combineLo(h2, overrideReturnVal.fpLo)
            if (parent != null) h2 = Hash128.combineLo(h2, parent.fpLo)

            fpHi = h1
            fpLo = h2

            var matchAncestor: SavedFrame? = null
            var cur = parent
            while (cur != null) {
                if (cur.callerMethodId == callerMethodId) {
                    matchAncestor = cur
                    break
                }
                cur = cur.parent
            }
            callSiteStackHash = matchAncestor?.callSiteStackHash
                ?: Hash128.combineHi(parent?.callSiteStackHash ?: Hash128.SEED_HI, (callerMethodId.toLong() shl 32) xor callPc.toLong())
        }
    }

    private data class CmpOrigin(
        val destReg: Int,
        val op: ArithOp,
        val regB: Int,
        val regC: Int
    )

    private data class ExecPath(
        val id: Long,
        val methodId: Int,
        val ir: IrMethod,
        val pc: Int,
        val regs: RegFile,
        val heap: PersistentIntMap<HeapObj>,
        val statics: PersistentIntMap<SymVal>,
        val initClasses: Set<Int>,
        val cryptoState: PathCryptoState,
        val callerStack: SavedFrame?,
        val callDepth: Int,
        var steps: Int,
        val penalty: Long,
        val nextAllocId: Int,
        val entryThisObjId: Int,
        val emitSinks: Boolean,
        val localWrittenThisFields: Set<Int>,
        val localWrittenStatics: Set<Int>,
        val entryFpHi: Long,
        val entryFpLo: Long,
        val channelHops: Int = 0,
        var lazyNext: LazyNext? = null,
        val lastCmp: CmpOrigin? = null
    ) : Comparable<ExecPath> {
        val pathCost: Long
            get() = steps.toLong() + callDepth.toLong() * CALL_WEIGHT + penalty

        override fun compareTo(other: ExecPath): Int {
            val c1 = pathCost.compareTo(other.pathCost)
            if (c1 != 0) return c1
            val c2 = callDepth.compareTo(other.callDepth)
            if (c2 != 0) return c2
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
            val ep: OuterItem.EntrypointQueue,
            val basePath: ExecPath,
            val destReg: Int,
            val nextPc: Int,
            val fieldId: Int,
            val liveTaintMask: Long,
            val localObjClassId: Int = -1,
            val localObjFlags: Int = 0,
            val isStatic: Boolean = false,
            val recvObjId: Int = -1,
            val fieldName: String = ""
        ) : ChannelContinuation {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is RegWrite) return false
                return ep.id == other.ep.id &&
                    basePath.methodId == other.basePath.methodId &&
                    nextPc == other.nextPc &&
                    destReg == other.destReg &&
                    fieldId == other.fieldId &&
                    liveTaintMask == other.liveTaintMask
            }

            override fun hashCode(): Int {
                var h = ep.id.hashCode()
                h = 31 * h + basePath.methodId
                h = 31 * h + nextPc
                h = 31 * h + destReg
                h = 31 * h + fieldId
                h = 31 * h + liveTaintMask.hashCode()
                return h
            }
        }

        class InvokeResult(
            val ep: OuterItem.EntrypointQueue,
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
            val ep: OuterItem.EntrypointQueue,
            val ir: IrMethod,
            val baseRegs: RegFile,
            val baseHeap: PersistentIntMap<HeapObj>,
            val initStatics: PersistentIntMap<SymVal>,
            val initClasses: Set<Int>,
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
        private const val QUANTUM_STEPS = 32
        private const val SCAN_DEPTH_WEIGHT = 1024L
        private const val TIER1_BASE_COST = 32_768L
        private const val TIER2_BASE_COST = 131_072L
        private const val TIER3_BASE_COST = 524_288L
        private const val CALL_WEIGHT = 128L
        private const val EXCEPTION_PENALTY = 64L
        private const val CHANNEL_HOP_PENALTY = 64L
        private const val FACT_RANK_PENALTY = 16L
        private const val POLY_TARGET_PENALTY = 16L
        private const val REVISIT_WEIGHT = 2_048L
        private const val STEP_REVISIT_WEIGHT = 32L
        private const val CLINIT_REVISIT_WEIGHT = 4L
        private const val SUMMARY_WAIT_BIAS = 4_096L
        private const val HOLLOW_SHELL_PENALTY = 4_096L
        private const val RESTORE_STATE_PENALTY = 16_384L
        private val EMPTY_INTS = IntArray(0)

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
        private val EXACT_COLLECTION_CLASSES = setOf(
            "Ljava/util/ArrayList;", "Ljava/util/LinkedList;", "Ljava/util/Vector;",
            "Ljava/util/Stack;", "Ljava/util/ArrayDeque;", "Ljava/util/concurrent/CopyOnWriteArrayList;",
            "Ljava/util/HashSet;", "Ljava/util/LinkedHashSet;", "Ljava/util/TreeSet;",
            "Ljava/util/concurrent/CopyOnWriteArraySet;", "Ljava/util/List;", "Ljava/util/Set;",
            "Ljava/util/Collection;"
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
