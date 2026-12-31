package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.TaintConfig
import com.droidprobe.app.data.model.OutgoingIntentInfo

/**
 * Detects high-signal security vulnerabilities and verified outgoing IPC edges during DEX Pass 2
 * using the shared [InterproceduralTaintEngine], [LocalHeapTaintEngine], [MethodCFG.FeasibleFlowResult],
 * and [MethodContext] dynamic/resource/reflection resolution:
 *
 * - **Intent Redirection**: Heap-/object-sensitive forward taint from incoming `Intent.getParcelableExtra`
 *   (or `Intent.getExtras().getParcelable`) into component launch sinks, killed by destination pinning
 *   (`setComponent`, `setClass`, `setClassName`, `setPackage`) and non-Intent type casts.
 * - **Path Traversal**: Heap-/object-sensitive taint (`Uri` path/segment -> `File`/`Path` -> actual I/O open
 *   or metadata oracle sink) inside `ContentProvider`/`DocumentsProvider`, killed by canonical-path
 *   prefix validation (`getCanonicalPath().startsWith(...)` including R8 Kotlin helpers) or basename
 *   stripping (`File.getName()`).
 * - **WebView URL Injection**: Heap-/object-sensitive taint from incoming `Intent` data/extras into
 *   `WebView.loadUrl` / `loadData*` / `postUrl` / `evaluateJavascript`, suppressed when `Uri.getHost()` /
 *   `getAuthority()` is allowlist-checked. Also records class-level `setJavaScriptEnabled(true)` and
 *   `setAllowUniversalAccessFromFileURLs(true)` / `setAllowFileAccessFromFileURLs(true)` capabilities.
 * - **Mutable / Unflagged Implicit PendingIntent**: Feasible-flow interval folding + shared local
 *   `Intent` object-ID explicitness proof.
 * - **TLS Bypass**: Reachable `SslErrorHandler.proceed()`.
 * - **Outgoing IPC Edges**: Feasible-flow CFG object-ID tracking of locally constructed `Intent`s passed
 *   into `startActivity*` / `startService` / `bindService` / `sendBroadcast*` with heap-verified
 *   incoming-data taint.
 */
class SecurityPatternDetector(
    private val taintEngine: InterproceduralTaintEngine,
    private val packageName: String = ""
) {
    data class DetectedPattern(
        val category: String,
        val detail: String,
        val sourceClass: String,
        val sourceMethod: String?
    )

    private val classHierarchy: Map<String, String> get() = taintEngine.classHierarchy
    private val results = mutableListOf<DetectedPattern>()
    private val outgoingIntents = mutableListOf<OutgoingIntentInfo>()
    private val seenOutgoing = mutableSetOf<String>()
    private val internalTaintedTransitions = mutableListOf<Pair<String, String>>()
    private val seenTransitions = mutableSetOf<String>()

    // Class-level WebView capability metadata used by SecurityAnalyzer to grade WEBVIEW_URL_INJECTION
    private val jsEnabledClasses = mutableSetOf<String>()
    private val fileAccessClasses = mutableSetOf<String>()
    private val universalFileAccessClasses = mutableSetOf<String>()

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val isProvider = DexUtils.isSubclassOfAny(classDef.type, PATH_TRAVERSAL_PROVIDER_BASES, classHierarchy)

        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
                ?: MethodContext(method, impl, taintEngine)
            if (ctx.instructions.isEmpty()) continue
            processMethod(
                classType = classDef.type,
                methodName = method.name,
                instructions = ctx.instructions,
                isProvider = isProvider,
                ctx = ctx,
                tryBlocks = impl.tryBlocks
            )
        }
    }

    internal fun processMethod(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        isProvider: Boolean,
        ctx: MethodContext? = null,
        tryBlocks: List<com.android.tools.smali.dexlib2.iface.TryBlock<out com.android.tools.smali.dexlib2.iface.ExceptionHandler>> = emptyList()
    ) {
        if (instructions.isEmpty()) return

        // Fast pre-check: skip methods with no relevant security sinks/sources
        var hasWebSettings = false
        var hasWebViewLoad = false
        var hasIntentReadSource = false
        var hasUriReadSource = false
        var hasParcelableSource = false
        var hasGetExtras = false
        var hasBundleParcelable = false
        var hasPathSource = false
        var hasPendingIntent = false
        var hasSslProceed = false
        var hasLaunchCall = false
        var hasReflection = false
        var hasParseUri = false
        var hasExtStorageWebViewSource = false
        var hasStickyBroadcast = false
        var hasServiceLaunch = false
        var hasSmsSink = false
        var hasNetworkUrlSink = false
        var hasEditTextSource = false

        for (instr in instructions) {
            if (instr !is ReferenceInstruction) continue
            when (val rawRef = instr.reference) {
                is StringReference -> {
                    if ((instr.opcode == Opcode.CONST_STRING || instr.opcode == Opcode.CONST_STRING_JUMBO) &&
                        (InterproceduralTaintEngine.isExternalStoragePathLiteral(rawRef.string) ||
                            isExternalStorageFileUrl(rawRef.string))
                    ) {
                        hasExtStorageWebViewSource = true
                    }
                }
                is MethodReference -> {
                    val dc = rawRef.definingClass
                    val mn = rawRef.name
                    if (dc == "Landroid/webkit/WebSettings;" &&
                        (mn == "setJavaScriptEnabled" || mn in FILE_ACCESS_METHODS || mn in UNIVERSAL_FILE_ACCESS_METHODS)
                    ) {
                        hasWebSettings = true
                    }
                    if (mn in WEBVIEW_LOAD_METHODS && DexUtils.isSubclassOf(dc, DexUtils.WEBVIEW_CLASS, classHierarchy)) {
                        hasWebViewLoad = true
                    }
                    if (dc == "Landroid/content/Intent;" && mn in INTENT_DATA_SOURCES) {
                        hasIntentReadSource = true
                    }
                    if (dc == "Landroid/content/Intent;" && mn == "parseUri") {
                        hasParseUri = true
                    }
                    if (dc == "Landroid/net/Uri;" && mn in URI_INCOMING_DATA_SOURCES) {
                        hasUriReadSource = true
                    }
                    if (InterproceduralTaintEngine.isExternalStorageApi(dc, mn)) {
                        hasExtStorageWebViewSource = true
                    }
                    if (isDirectIntentParcelableSource(dc, mn)) {
                        hasParcelableSource = true
                    }
                    if (dc == "Landroid/content/Intent;" && mn == "getExtras") {
                        hasGetExtras = true
                    }
                    if (isBundleParcelableSource(dc, mn)) {
                        hasBundleParcelable = true
                    }
                    if (isProvider && dc == "Landroid/net/Uri;" && mn in URI_PATH_SOURCES) {
                        hasPathSource = true
                    }
                    if (dc == "Landroid/app/PendingIntent;" && mn in PENDING_INTENT_FACTORY_METHODS) {
                        hasPendingIntent = true
                    }
                    if (dc == "Landroid/webkit/SslErrorHandler;" && mn == "proceed") {
                        hasSslProceed = true
                    }
                    if (mn in LAUNCH_METHODS) {
                        hasLaunchCall = true
                    }
                    if (mn in SERVICE_LAUNCH_METHODS) {
                        hasServiceLaunch = true
                    }
                    if (mn in STICKY_BROADCAST_METHODS) {
                        hasStickyBroadcast = true
                    }
                    if (dc == "Landroid/telephony/SmsManager;" && mn in SMS_SEND_METHODS) {
                        hasSmsSink = true
                    }
                    if ((dc == "Lokhttp3/OkHttpClient;" && mn == "newCall") ||
                        (dc == "Ljava/net/URL;" && (mn == "openConnection" || mn == "openStream")) ||
                        (dc == "Lorg/apache/http/client/HttpClient;" && mn == "execute")
                    ) {
                        hasNetworkUrlSink = true
                    }
                    if (mn == "getText" && rawRef.parameterTypes.isEmpty() && isEditTextClass(dc)) {
                        hasEditTextSource = true
                    }
                    if (dc == "Ljava/lang/reflect/Method;" && mn == "invoke") {
                        hasReflection = true
                    }
                }
            }
        }

        val checkWebViewTaint = hasWebViewLoad && (hasIntentReadSource || hasGetExtras)
        val checkWebViewUserUrl = hasWebViewLoad && hasEditTextSource
        val checkWebViewExtStorage = hasWebViewLoad && hasExtStorageWebViewSource
        val checkUnsafeParseUri = hasParseUri && (hasLaunchCall || hasReflection)
        val checkIntentRedirect = (hasParcelableSource || (hasGetExtras && hasBundleParcelable)) &&
            (hasLaunchCall || hasReflection)
        val checkIntentSms = hasSmsSink && (hasIntentReadSource || hasGetExtras)
        val checkIntentSsrf = hasNetworkUrlSink && (hasIntentReadSource || hasGetExtras || hasUriReadSource)
        if (!hasWebSettings && !checkWebViewTaint && !checkWebViewUserUrl && !checkWebViewExtStorage &&
            !checkUnsafeParseUri && !checkIntentRedirect && !checkIntentSms && !checkIntentSsrf &&
            !hasPathSource && !hasPendingIntent && !hasSslProceed && !hasLaunchCall && !hasStickyBroadcast
        ) {
            return
        }

        val method: DexBackedMethod? = ctx?.method
        val impl: MethodImplementation? = ctx?.implementation
        val cfg by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfg ?: MethodCFG(instructions, tryBlocks) }
        val feasibleFlow by lazy(LazyThreadSafetyMode.NONE) {
            ctx?.feasibleFlow ?: taintEngine.computeFeasibleFlow(instructions, cfg)
        }
        val reflectionInfo by lazy(LazyThreadSafetyMode.NONE) {
            ctx?.reflectionInfo ?: if (hasReflection && method != null && impl != null &&
                taintEngine.reflectionResolver.containsReflection(instructions)
            ) {
                taintEngine.reflectionResolver.analyze(classType, method, impl, instructions, cfg, feasibleFlow)
            } else null
        }
        val resolvedStrings by lazy(LazyThreadSafetyMode.NONE) {
            ctx?.resolvedStrings ?: if (taintEngine.reflectionResolver.containsDynamicStringOps(instructions)) {
                taintEngine.reflectionResolver.evaluateStrings(instructions, cfg, feasibleFlow)
            } else if (feasibleFlow.hasPrunedEdges) {
                cfg.computeStringRegisters(feasibleFlow)
            } else {
                cfg.computeStringRegisters()
            }
        }
        val resolvedClasses by lazy(LazyThreadSafetyMode.NONE) {
            ctx?.resolvedClasses ?: if (feasibleFlow.hasPrunedEdges) {
                cfg.computeClassRegisters(feasibleFlow)
            } else {
                cfg.computeClassRegisters()
            }
        }
        val cfgInts by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgInts ?: cfg.computeIntRegisters() }
        fun resolveIntAt(idx: Int, reg: Int): Int? =
            ctx?.resolveIntAt(idx, reg)
                ?: feasibleFlow.intervals.getOrNull(idx)?.get(reg)?.constVal()
                ?: taintEngine.resolveIntAt(instructions, cfg, cfgInts, idx, reg)

        // Shared feasible-flow Intent object-ID map (computed once for OutgoingIntents, PendingIntent, and implicit Service checks)
        val intentObjectsAt by lazy(LazyThreadSafetyMode.NONE) {
            cfg.computeObjectIds(
                allocateUnknownCallResults = true,
                feasibleFlow = feasibleFlow
            ) { _, prev, prevRef, pre ->
                if (prevRef.definingClass == "Landroid/content/Intent;" &&
                    prevRef.returnType == "Landroid/content/Intent;"
                ) {
                    DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                } else null
            }
        }
        val localIntentAnalysis by lazy(LazyThreadSafetyMode.NONE) {
            analyzeLocalIntentExplicitness(instructions, feasibleFlow, intentObjectsAt)
        }
        val intentExtrasBundleRegs by lazy(LazyThreadSafetyMode.NONE) {
            computeIntentExtrasBundleRegs(method, impl, instructions, cfg, resolvedStrings, feasibleFlow, reflectionInfo)
        }

        // 1. Outgoing IPC edge extraction for cross-app graph & intra-app tainted transitions
        if (hasLaunchCall) {
            extractOutgoingIntents(
                classType = classType,
                methodName = methodName,
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                feasibleFlow = feasibleFlow,
                resolvedStrings = resolvedStrings,
                resolvedClasses = resolvedClasses,
                reflectionInfo = reflectionInfo,
                regObjectsAt = intentObjectsAt,
                hasIncomingRead = hasIntentReadSource || hasUriReadSource || hasParcelableSource || hasGetExtras
            )
        }

        // 2. WebView URL injection, user-URL load, external-storage load, Intent.parseUri, SMS, and SSRF heap taint
        if (checkWebViewTaint) {
            detectWebViewUrlInjection(
                classType = classType,
                methodName = methodName,
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                feasibleFlow = feasibleFlow,
                resolvedStrings = resolvedStrings,
                reflectionInfo = reflectionInfo,
                intentExtrasBundleRegs = if (hasGetExtras) intentExtrasBundleRegs else null
            )
        }
        if (checkWebViewUserUrl) {
            detectWebViewUserUrlLoad(
                classType = classType,
                methodName = methodName,
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                feasibleFlow = feasibleFlow,
                resolvedStrings = resolvedStrings,
                reflectionInfo = reflectionInfo
            )
        }
        if (checkWebViewExtStorage) {
            detectWebViewExternalStorageLoad(
                classType = classType,
                methodName = methodName,
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                feasibleFlow = feasibleFlow,
                resolvedStrings = resolvedStrings,
                reflectionInfo = reflectionInfo
            )
        }
        if (checkUnsafeParseUri) {
            detectUnsafeIntentUriScheme(
                classType = classType,
                methodName = methodName,
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                feasibleFlow = feasibleFlow,
                resolvedStrings = resolvedStrings,
                reflectionInfo = reflectionInfo,
                resolveIntAt = ::resolveIntAt
            )
        }
        if (checkIntentSms) {
            detectIntentSmsInjection(
                classType = classType,
                methodName = methodName,
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                feasibleFlow = feasibleFlow,
                resolvedStrings = resolvedStrings,
                reflectionInfo = reflectionInfo,
                intentExtrasBundleRegs = if (hasGetExtras) intentExtrasBundleRegs else null
            )
        }
        if (checkIntentSsrf) {
            detectIntentSsrf(
                classType = classType,
                methodName = methodName,
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                feasibleFlow = feasibleFlow,
                resolvedStrings = resolvedStrings,
                reflectionInfo = reflectionInfo,
                intentExtrasBundleRegs = if (hasGetExtras) intentExtrasBundleRegs else null
            )
        }

        // 3. Per-instruction detectors (strictly gated by feasibleFlow.reachable)
        for ((index, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[index]) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            val calleeName = ref.name
            val defClass = ref.definingClass

            when {
                // WebView capability recording (no standalone warning for plain JS/fileAccess)
                defClass == "Landroid/webkit/WebSettings;" && calleeName == "setJavaScriptEnabled" -> {
                    val argReg = DexUtils.getArgReg(instr, 1)
                    if (argReg != null && resolveIntAt(index, argReg) == 1) {
                        jsEnabledClasses.add(classType)
                    }
                }

                defClass == "Landroid/webkit/WebSettings;" && calleeName in FILE_ACCESS_METHODS -> {
                    val argReg = DexUtils.getArgReg(instr, 1)
                    if (argReg != null && resolveIntAt(index, argReg) == 1) {
                        fileAccessClasses.add(classType)
                    }
                }

                defClass == "Landroid/webkit/WebSettings;" && calleeName in UNIVERSAL_FILE_ACCESS_METHODS -> {
                    val argReg = DexUtils.getArgReg(instr, 1)
                    if (argReg != null && resolveIntAt(index, argReg) == 1) {
                        universalFileAccessClasses.add(classType)
                        results.add(
                            DetectedPattern(
                                category = "WEBVIEW_UNIVERSAL_FILE_ACCESS",
                                detail = "$calleeName(true)",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        )
                    }
                }

                // WebView SslErrorHandler.proceed() (TLS MITM vulnerability)
                defClass == "Landroid/webkit/SslErrorHandler;" && calleeName == "proceed" -> {
                    results.add(
                        DetectedPattern(
                            category = "SSL_ERROR_PROCEED",
                            detail = "SslErrorHandler.proceed() ignores TLS certificate errors",
                            sourceClass = classType,
                            sourceMethod = methodName
                        )
                    )
                }

                // Mutable / unflagged PendingIntent wrapping a provably implicit locally-constructed Intent
                defClass == "Landroid/app/PendingIntent;" && calleeName in PENDING_INTENT_FACTORY_METHODS -> {
                    checkPendingIntentMutability(
                        instr = instr,
                        ref = ref,
                        index = index,
                        resolveIntAt = ::resolveIntAt,
                        intentAnalysis = localIntentAnalysis,
                        classType = classType,
                        methodName = methodName
                    )
                }

                // Implicit Service Intent (startService / bindService / startForegroundService with unpinned local Intent)
                hasServiceLaunch && calleeName in SERVICE_LAUNCH_METHODS &&
                    DexUtils.isSubclassOfAny(defClass, DexUtils.CONTEXT_CLASSES, classHierarchy) -> {
                    checkImplicitServiceIntent(
                        instr = instr,
                        ref = ref,
                        index = index,
                        intentAnalysis = localIntentAnalysis,
                        classType = classType,
                        methodName = methodName
                    )
                }

                // Deprecated sticky broadcast (any app can read or inject/replace sticky broadcast data)
                hasStickyBroadcast && calleeName in STICKY_BROADCAST_METHODS &&
                    DexUtils.isSubclassOfAny(defClass, DexUtils.CONTEXT_CLASSES, classHierarchy) -> {
                    results.add(
                        DetectedPattern(
                            category = "STICKY_BROADCAST",
                            detail = "$calleeName() broadcasts mutable sticky Intent readable/injectable by any app",
                            sourceClass = classType,
                            sourceMethod = methodName
                        )
                    )
                }

                // Intent redirection: heap forward taint from Intent.getParcelableExtra (or Intent.getExtras().getParcelable)
                checkIntentRedirect && isTaintedParcelableSourceAt(
                    instr, defClass, calleeName, index, if (hasGetExtras) intentExtrasBundleRegs else null
                ) -> {
                    if (!isExplicitlyNonIntentParcelable(instructions, cfg, resolvedClasses, index, ref)) {
                        val sinkMethod = findTaintedIntentLaunchSink(
                            method = method,
                            impl = impl,
                            instructions = instructions,
                            cfg = cfg,
                            resolvedStrings = resolvedStrings,
                            feasibleFlow = feasibleFlow,
                            reflectionInfo = reflectionInfo,
                            sourceCallIndex = index
                        )
                        if (sinkMethod != null) {
                            results.add(
                                DetectedPattern(
                                    category = "INTENT_REDIRECTION",
                                    detail = "$calleeName result flows unsanitized into $sinkMethod()",
                                    sourceClass = classType,
                                    sourceMethod = methodName
                                )
                            )
                        }
                    }
                }

                // Path traversal: heap forward taint (Uri -> File/Path -> open/metadata sink)
                // with object-ID canonical-path prefix validation kill
                isProvider && defClass == "Landroid/net/Uri;" && calleeName in URI_PATH_SOURCES -> {
                    val hit = findTaintedFileSink(
                        method = method,
                        impl = impl,
                        instructions = instructions,
                        cfg = cfg,
                        resolvedStrings = resolvedStrings,
                        feasibleFlow = feasibleFlow,
                        reflectionInfo = reflectionInfo,
                        sourceCallIndex = index
                    )
                    if (hit != null) {
                        val category = if (hit.isOpenSink) "PATH_TRAVERSAL_OPEN" else "PATH_TRAVERSAL_META"
                        results.add(
                            DetectedPattern(
                                category = category,
                                detail = "Uri.$calleeName() flows without canonical-path validation into ${hit.sinkName}",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        )
                    }
                }
            }
        }
    }

    fun getResults(): List<DetectedPattern> = results.toList()
    fun getOutgoingIntents(): List<OutgoingIntentInfo> = outgoingIntents.toList()
    fun getInternalTaintedTransitions(): List<Pair<String, String>> = internalTaintedTransitions.toList()
    fun getJsEnabledClasses(): Set<String> = jsEnabledClasses.toSet()
    fun getFileAccessClasses(): Set<String> = fileAccessClasses.toSet()
    fun getUniversalFileAccessClasses(): Set<String> = universalFileAccessClasses.toSet()

    // ==================== Intent Redirection ====================

    private fun isDirectIntentParcelableSource(defClass: String, methodName: String): Boolean =
        (defClass == "Landroid/content/Intent;" || defClass == "Landroidx/core/content/IntentCompat;") &&
            methodName == "getParcelableExtra"

    private fun isBundleParcelableSource(defClass: String, methodName: String): Boolean =
        (defClass == "Landroid/os/Bundle;" || defClass == "Landroidx/core/os/BundleCompat;") &&
            methodName == "getParcelable"

    /**
     * Track which registers hold a `Bundle` returned by `Intent.getExtras()` via [LocalHeapTaintEngine],
     * so `intent.getExtras().getParcelable(...)` / `getString(...)` is treated as an incoming IPC source
     * while `savedInstanceState.getParcelable(...)` and `Fragment.getArguments()` are excluded.
     */
    private fun computeIntentExtrasBundleRegs(
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        resolvedStrings: Array<Map<Int, String>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?
    ): Array<Set<Int>?> {
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/content/Intent;" && ref.name == "getExtras") {
                val resReg = DexUtils.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seeds.add((i + 2) to resReg)
            }
        }
        if (seeds.isEmpty()) return arrayOfNulls(instructions.size)
        return taintEngine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateStringsAndBuilders = false,
                propagateNumericToString = false,
                propagateArraysAndCollections = false,
                propagateJsonSerialization = false,
                propagateMultiHopHelpers = true
            ),
            reflectionInfo = reflectionInfo
        ).taintedRegsAt
    }

    private fun isTaintedParcelableSourceAt(
        instr: Instruction,
        defClass: String,
        methodName: String,
        index: Int,
        intentExtrasBundleRegs: Array<Set<Int>?>?
    ): Boolean {
        if (isDirectIntentParcelableSource(defClass, methodName)) return true
        if (!isBundleParcelableSource(defClass, methodName)) return false
        val bundleReg = DexUtils.getArgReg(instr, 0) ?: return false
        return intentExtrasBundleRegs?.getOrNull(index)?.contains(bundleReg) == true
    }

    private fun isExplicitlyNonIntentParcelable(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        resolvedClasses: Array<Map<Int, String>?>,
        callIndex: Int,
        ref: MethodReference
    ): Boolean {
        val classParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Ljava/lang/Class;" }
        if (classParamIdx < 0) return false
        val isStatic = instructions[callIndex].opcode == Opcode.INVOKE_STATIC ||
            instructions[callIndex].opcode == Opcode.INVOKE_STATIC_RANGE
        val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, classParamIdx)
        val clsReg = DexUtils.getArgReg(instructions[callIndex], wordPos) ?: return false
        resolvedClasses.getOrNull(callIndex)?.get(clsReg)?.let { return it !in INTENT_COMPATIBLE_TYPES }
        val defs = cfg.findReachingDefs(callIndex, clsReg)
        if (defs.isEmpty()) return false
        val resolvedTypes = defs.mapNotNull { defIdx ->
            val ins = instructions[defIdx]
            if (ins.opcode == Opcode.CONST_CLASS && ins is ReferenceInstruction) {
                (ins.reference as? TypeReference)?.type
            } else null
        }
        return resolvedTypes.isNotEmpty() && resolvedTypes.all { it !in INTENT_COMPATIBLE_TYPES }
    }

    /**
     * Heap-/object-sensitive forward taint from an incoming `Intent` Parcelable extra
     * to any component launch sink (direct or reflective) where the tainted register occupies the
     * `Intent` argument slot. Kills taint on destination pinning or non-Intent `CHECK_CAST`.
     */
    private fun findTaintedIntentLaunchSink(
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        resolvedStrings: Array<Map<Int, String>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?,
        sourceCallIndex: Int
    ): String? {
        val resultReg = DexUtils.getMoveResultRegister(instructions, sourceCallIndex) ?: return null
        val startIdx = sourceCallIndex + 2
        if (startIdx >= instructions.size || !feasibleFlow.reachable[startIdx]) return null

        var hitMethod: String? = null
        val heapRes = taintEngine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = listOf(startIdx to resultReg),
            config = TaintConfig(
                propagateStringsAndBuilders = false,
                propagateNumericToString = false,
                propagateJsonSerialization = false,
                killOnCheckCastNotIn = INTENT_COMPATIBLE_TYPES,
                killReceiverOnMethods = INTENT_PINNING_KILL_MAP,
                onInstruction = { _, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    if (ref.name in LAUNCH_METHODS) {
                        val isStatic = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
                        for ((pIdx, pType) in ref.parameterTypes.withIndex()) {
                            val pt = pType.toString()
                            if (pt == "Landroid/content/Intent;" || pt == "[Landroid/content/Intent;") {
                                val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, pIdx)
                                val argReg = DexUtils.getArgReg(ins, wordPos)
                                if (argReg != null && argReg in pre) {
                                    hitMethod = ref.name
                                    return@TaintConfig true
                                }
                            }
                        }
                    }
                    false
                }
            ),
            reflectionInfo = reflectionInfo
        )
        if (hitMethod != null) return hitMethod

        if (reflectionInfo != null && heapRes.taintedReflectedArgs.isNotEmpty()) {
            for ((rIdx, taintedArgs) in heapRes.taintedReflectedArgs) {
                val rSite = reflectionInfo.invokeSites[rIdx] ?: continue
                if (rSite.methodName in LAUNCH_METHODS && taintedArgs.isNotEmpty()) {
                    return rSite.methodName
                }
            }
        }
        return null
    }

    // ==================== Path Traversal (Heap + Object-ID Canonicalization Kill) ====================

    private data class FileSinkHit(val sinkName: String, val isOpenSink: Boolean)

    /**
     * Heap-/object-sensitive forward taint from `Uri.getLastPathSegment()` / `Uri.getPath()` /
     * `Uri.getEncodedPath()` / `Uri.getPathSegments()` inside a `ContentProvider` with
     * object-ID canonical-path prefix validation kill (`getCanonicalPath().startsWith(...)`,
     * including R8 Kotlin prefix helpers) and basename stripping (`File.getName()`).
     */
    private fun findTaintedFileSink(
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        resolvedStrings: Array<Map<Int, String>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?,
        sourceCallIndex: Int
    ): FileSinkHit? {
        val resultReg = DexUtils.getMoveResultRegister(instructions, sourceCallIndex) ?: return null
        val startIdx = sourceCallIndex + 2
        if (startIdx >= instructions.size || !feasibleFlow.reachable[startIdx]) return null

        var openHit: FileSinkHit? = null
        var metaHit: FileSinkHit? = null

        taintEngine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = listOf(startIdx to resultReg),
            config = TaintConfig(
                propagateNumericToString = false,
                propagateFilesAndUris = true,
                propagateJsonSerialization = false,
                killOnCanonicalPathCheck = true,
                onInstruction = { _, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val isStatic = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
                    val openSink = checkFileOpenSink(ins, ref, isStatic, pre)
                    if (openSink != null) {
                        openHit = FileSinkHit(openSink, isOpenSink = true)
                        return@TaintConfig true
                    }
                    if (metaHit == null) {
                        val metaSink = checkFileMetaSink(ins, ref, pre)
                        if (metaSink != null) metaHit = FileSinkHit(metaSink, isOpenSink = false)
                    }
                    false
                }
            ),
            reflectionInfo = reflectionInfo
        )

        return openHit ?: metaHit
    }

    private fun checkFileOpenSink(
        instr: Instruction,
        ref: MethodReference,
        isStatic: Boolean,
        taintedRegs: Set<Int>
    ): String? {
        val dc = ref.definingClass
        val mn = ref.name
        val isSink = when {
            dc == "Ljava/io/FileInputStream;" && mn == "<init>" -> true
            dc == "Ljava/io/FileOutputStream;" && mn == "<init>" -> true
            dc == "Ljava/io/RandomAccessFile;" && mn == "<init>" -> true
            dc == "Ljava/io/FileReader;" && mn == "<init>" -> true
            dc == "Ljava/io/FileWriter;" && mn == "<init>" -> true
            dc == "Landroid/os/ParcelFileDescriptor;" && mn == "open" -> true
            dc == "Landroid/content/res/AssetManager;" && (mn == "open" || mn == "openFd" || mn == "openNonAssetFd") -> true
            dc == "Ljava/nio/file/Files;" && mn in NIO_FILES_OPEN_METHODS -> true
            dc == "Ljava/io/File;" && (mn == "delete" || mn == "renameTo") -> {
                val recv = DexUtils.getArgReg(instr, 0)
                if (recv != null && recv in taintedRegs) return "File.$mn"
                false
            }
            else -> false
        }
        if (!isSink) return null

        val startWord = if (isStatic) 0 else 1
        var word = startWord
        for (pType in ref.parameterTypes) {
            val argReg = DexUtils.getArgReg(instr, word)
            if (argReg != null && argReg in taintedRegs) {
                return "${DexUtils.shortClassName(dc)}.$mn"
            }
            val pt = pType.toString()
            word += if (pt == "J" || pt == "D") 2 else 1
        }
        return null
    }

    private fun checkFileMetaSink(
        instr: Instruction,
        ref: MethodReference,
        taintedRegs: Set<Int>
    ): String? {
        if (ref.definingClass != "Ljava/io/File;") return null
        if (ref.name !in FILE_META_SINKS) return null
        val recv = DexUtils.getArgReg(instr, 0) ?: return null
        return if (recv in taintedRegs) "File.${ref.name}" else null
    }

    // ==================== WebView URL Injection ====================

    /**
     * Heap-/object-sensitive forward taint from incoming `Intent` data/extras into `WebView.loadUrl` /
     * `loadData*` / `postUrl` / `evaluateJavascript`, suppressed when `Uri.getHost()` /
     * `getAuthority()` is allowlist-checked against a constant string.
     */
    private fun detectWebViewUrlInjection(
        classType: String,
        methodName: String,
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        resolvedStrings: Array<Map<Int, String>?>,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?,
        intentExtrasBundleRegs: Array<Set<Int>?>?
    ) {
        val seeds = collectIncomingIntentSeeds(instructions, feasibleFlow, intentExtrasBundleRegs)
        if (seeds.isEmpty()) return

        val hits = linkedSetOf<String>()
        val hostCheckSeeds = mutableListOf<Pair<Int, Int>>()

        val heapRes = taintEngine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateFilesAndUris = true,
                onInstruction = { idx, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val dc = ref.definingClass
                    val mn = ref.name

                    if (mn in WEBVIEW_LOAD_METHODS && DexUtils.isSubclassOf(dc, DexUtils.WEBVIEW_CLASS, classHierarchy)) {
                        val arg1 = DexUtils.getArgReg(ins, 1)
                        val arg2 = if (mn == "loadDataWithBaseURL") DexUtils.getArgReg(ins, 2) else null
                        if ((arg1 != null && arg1 in pre) || (arg2 != null && arg2 in pre)) {
                            hits.add("WebView.$mn()")
                        }
                    }

                    if (dc == "Landroid/net/Uri;" && (mn == "getHost" || mn == "getAuthority")) {
                        val recv = DexUtils.getArgReg(ins, 0)
                        val res = DexUtils.getMoveResultRegister(instructions, idx)
                        if (recv != null && recv in pre && res != null && idx + 2 < instructions.size) {
                            hostCheckSeeds.add((idx + 2) to res)
                        }
                    }
                    false
                }
            ),
            reflectionInfo = reflectionInfo
        )

        if (reflectionInfo != null && heapRes.taintedReflectedArgs.isNotEmpty()) {
            for ((rIdx, taintedArgs) in heapRes.taintedReflectedArgs) {
                val rSite = reflectionInfo.invokeSites[rIdx] ?: continue
                if (rSite.methodName in WEBVIEW_LOAD_METHODS &&
                    DexUtils.isSubclassOf(rSite.ownerClass, DexUtils.WEBVIEW_CLASS, classHierarchy) &&
                    (0 in taintedArgs || (rSite.methodName == "loadDataWithBaseURL" && 1 in taintedArgs))
                ) {
                    hits.add("WebView.${rSite.methodName}()")
                }
            }
        }

        if (hits.isEmpty()) return

        // Suppress if any tainted Uri host/authority was allowlist-checked against a constant/collection
        val hasHostAllowlistCheck = hasHostAllowlistValidation(
            method, impl, instructions, cfg, feasibleFlow, resolvedStrings, reflectionInfo, hostCheckSeeds
        )

        if (!hasHostAllowlistCheck) {
            for (sink in hits) {
                results.add(
                    DetectedPattern(
                        category = "WEBVIEW_URL_INJECTION",
                        detail = "Incoming Intent data/extra flows into $sink without host validation",
                        sourceClass = classType,
                        sourceMethod = methodName
                    )
                )
            }
        }
    }

    /**
     * Detects unsafe `Intent.parseUri(url, ...)` -> `startActivity*`/`startService*`/`sendBroadcast*`
     * flows in `WebViewClient` callbacks or from incoming `Intent`/`Uri`/`WebResourceRequest` data
     * where the parsed `Intent` is neither destination-pinned (`setPackage`/`setClass`/`setClassName`),
     * nor stripped via Android's browsable recipe (`setComponent(null)` + `addCategory(CATEGORY_BROWSABLE)`),
     * nor validated on `getPackage()`/`getComponent()` before launch.
     */
    private fun detectUnsafeIntentUriScheme(
        classType: String,
        methodName: String,
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        resolvedStrings: Array<Map<Int, String>?>,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?,
        resolveIntAt: (Int, Int) -> Int?
    ) {
        val isWebViewClientMethod = methodName == "shouldOverrideUrlLoading" ||
            DexUtils.isSubclassOf(classType, "Landroid/webkit/WebViewClient;", classHierarchy)

        // When outside WebViewClient, require parseUri's URI argument to be tainted by incoming Intent/Uri/WebResourceRequest
        val untrustedUriRegs: Array<Set<Int>?>? = if (isWebViewClientMethod) null else {
            val uriSeeds = mutableListOf<Pair<Int, Int>>()
            for ((i, ins) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = ref.definingClass
                val mn = ref.name
                val isSrc = (dc == "Landroid/content/Intent;" && mn in INTENT_DATA_SOURCES) ||
                    (dc == "Landroid/net/Uri;" && mn in URI_INCOMING_DATA_SOURCES) ||
                    (dc == "Landroid/webkit/WebResourceRequest;" && mn == "getUrl")
                if (isSrc) {
                    val res = DexUtils.getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) uriSeeds.add((i + 2) to res)
                }
            }
            if (uriSeeds.isEmpty()) return
            taintEngine.heapEngine.propagate(
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                cfgStrings = resolvedStrings,
                feasibleFlow = feasibleFlow,
                initialSeeds = uriSeeds,
                config = TaintConfig(propagateFilesAndUris = true),
                reflectionInfo = reflectionInfo
            ).taintedRegsAt
        }

        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/content/Intent;" || ref.name != "parseUri") continue
            val uriReg = DexUtils.getArgReg(ins, 0) ?: continue
            if (resolvedStrings.getOrNull(i)?.get(uriReg) != null) continue
            if (untrustedUriRegs != null && untrustedUriRegs[i]?.contains(uriReg) != true) continue

            val resultReg = DexUtils.getMoveResultRegister(instructions, i) ?: continue
            val startIdx = i + 2
            if (startIdx >= instructions.size || !feasibleFlow.reachable[startIdx]) continue

            var launchSink: String? = null
            var hasExplicitPin = false
            var strippedComponentNull = false
            var addedBrowsable = false
            var hasPackageOrComponentCheck = false
            var hasResolveActivityCheck = false

            val heapRes = taintEngine.heapEngine.propagate(
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                cfgStrings = resolvedStrings,
                feasibleFlow = feasibleFlow,
                initialSeeds = listOf(startIdx to resultReg),
                config = TaintConfig(
                    propagateStringsAndBuilders = false,
                    propagateNumericToString = false,
                    propagateJsonSerialization = false,
                    killOnCheckCastNotIn = INTENT_COMPATIBLE_TYPES,
                    onInstruction = { idx, cIns, pre, _, _ ->
                        val cRef = (cIns as? ReferenceInstruction)?.reference as? MethodReference
                            ?: return@TaintConfig false
                        val dc = cRef.definingClass
                        val mn = cRef.name

                        if (dc == "Landroid/content/Intent;" && DexUtils.getArgReg(cIns, 0)?.let { it in pre } == true) {
                            when (mn) {
                                "setPackage", "setClass", "setClassName" -> hasExplicitPin = true
                                "setComponent" -> {
                                    val compReg = DexUtils.getArgReg(cIns, 1)
                                    val isNull = compReg != null && resolveIntAt(idx, compReg) == 0
                                    if (isNull) strippedComponentNull = true else hasExplicitPin = true
                                }
                                "addCategory" -> {
                                    val cat = DexUtils.getArgReg(cIns, 1)?.let { resolvedStrings.getOrNull(idx)?.get(it) }
                                    if (cat == "android.intent.category.BROWSABLE") addedBrowsable = true
                                }
                                "getPackage", "getComponent" -> hasPackageOrComponentCheck = true
                            }
                        } else if (dc == "Landroid/content/pm/PackageManager;" &&
                            (mn == "resolveActivity" || mn == "queryIntentActivities") &&
                            DexUtils.getArgReg(cIns, 1)?.let { it in pre } == true
                        ) {
                            hasResolveActivityCheck = true
                        }

                        if (mn in LAUNCH_METHODS) {
                            val isStatic = cIns.opcode == Opcode.INVOKE_STATIC || cIns.opcode == Opcode.INVOKE_STATIC_RANGE
                            for ((pIdx, pType) in cRef.parameterTypes.withIndex()) {
                                val pt = pType.toString()
                                if (pt == "Landroid/content/Intent;" || pt == "[Landroid/content/Intent;") {
                                    val wordPos = DexUtils.paramIndexToWordPos(cRef.parameterTypes, isStatic, pIdx)
                                    val argReg = DexUtils.getArgReg(cIns, wordPos)
                                    if (argReg != null && argReg in pre) {
                                        launchSink = mn
                                        break
                                    }
                                }
                            }
                        }
                        false
                    }
                ),
                reflectionInfo = reflectionInfo
            )

            if (launchSink == null && reflectionInfo != null && heapRes.taintedReflectedArgs.isNotEmpty()) {
                for ((rIdx, taintedArgs) in heapRes.taintedReflectedArgs) {
                    val rSite = reflectionInfo.invokeSites[rIdx] ?: continue
                    if (rSite.methodName in LAUNCH_METHODS && taintedArgs.isNotEmpty()) {
                        launchSink = rSite.methodName
                        break
                    }
                }
            }

            val isSanitized = hasExplicitPin ||
                (strippedComponentNull && addedBrowsable) ||
                hasPackageOrComponentCheck ||
                hasResolveActivityCheck
            if (launchSink != null && !isSanitized) {
                results.add(
                    DetectedPattern(
                        category = "UNSAFE_INTENT_URI_SCHEME",
                        detail = "Intent.parseUri() flows into $launchSink() without component stripping/BROWSABLE or package validation",
                        sourceClass = classType,
                        sourceMethod = methodName
                    )
                )
            }
        }
    }

    /**
     * Detects `WebView.loadUrl()` loading a `file://` URL from world-writable external storage
     * (either via a literal `file:///sdcard/...` / `file:///storage/emulated/...` URL or via
     * CFG heap taint from `Environment.getExternalStorageDirectory()` / `getExternalFilesDir()`).
     */
    private fun detectWebViewExternalStorageLoad(
        classType: String,
        methodName: String,
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        resolvedStrings: Array<Map<Int, String>?>,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?
    ) {
        // 1. Direct literal check at reachable WebView.loadUrl(url)
        var reported = false
        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name == "loadUrl" && DexUtils.isSubclassOf(ref.definingClass, DexUtils.WEBVIEW_CLASS, classHierarchy)) {
                val url = DexUtils.getArgReg(ins, 1)?.let { resolvedStrings.getOrNull(i)?.get(it) } ?: continue
                if (isExternalStorageFileUrl(url)) {
                    results.add(
                        DetectedPattern(
                            category = "WEBVIEW_EXTERNAL_STORAGE_LOAD",
                            detail = "WebView.loadUrl(\"$url\") loads content from world-writable external storage",
                            sourceClass = classType,
                            sourceMethod = methodName
                        )
                    )
                    reported = true
                }
            }
        }
        if (reported) return

        // 2. Dynamic heap taint from external storage APIs/literals into WebView.loadUrl()
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            when {
                (ins.opcode == Opcode.CONST_STRING || ins.opcode == Opcode.CONST_STRING_JUMBO) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val s = (ins.reference as? StringReference)?.string ?: continue
                    if (InterproceduralTaintEngine.isExternalStoragePathLiteral(s) || isExternalStorageFileUrl(s)) {
                        for (succ in feasibleFlow.feasibleNormalSuccessors[i]) seeds.add(succ to ins.registerA)
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    if (InterproceduralTaintEngine.isExternalStorageApi(ref.definingClass, ref.name)) {
                        val res = DexUtils.getMoveResultRegister(instructions, i) ?: continue
                        if (i + 2 < instructions.size) seeds.add((i + 2) to res)
                    }
                }
            }
        }
        if (seeds.isEmpty()) return

        taintEngine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateFilesAndUris = true,
                propagateJsonSerialization = false,
                onInstruction = { _, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    if (ref.name == "loadUrl" &&
                        DexUtils.isSubclassOf(ref.definingClass, DexUtils.WEBVIEW_CLASS, classHierarchy) &&
                        DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                    ) {
                        results.add(
                            DetectedPattern(
                                category = "WEBVIEW_EXTERNAL_STORAGE_LOAD",
                                detail = "WebView.loadUrl() loads untrusted content from world-writable external storage",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        )
                        return@TaintConfig true
                    }
                    false
                }
            ),
            reflectionInfo = reflectionInfo
        )
    }

    private fun isExternalStorageFileUrl(url: String): Boolean {
        val low = url.lowercase()
        return low.startsWith("file:///sdcard") ||
            low.startsWith("file:///storage/emulated/") ||
            low.startsWith("file:///mnt/sdcard")
    }

    // ==================== Outgoing IPC Edge Extraction ====================

    private data class OutgoingTargetAcc(
        val targetPackages: MutableSet<String> = linkedSetOf(),
        val targetComponents: MutableSet<String> = linkedSetOf(),
        val actions: MutableSet<String> = linkedSetOf(),
        val extraKeys: MutableSet<String> = linkedSetOf(),
        val mimeTypes: MutableSet<String> = linkedSetOf(),
        var carriesIncomingData: Boolean = false,
        var isOwnPackageBound: Boolean = false
    )

    private data class ComponentNameTarget(
        val targetPackage: String?,
        val targetComponent: String?,
        val isOwnPackageBound: Boolean
    )

    /**
     * Extract verified outgoing cross-app / implicit IPC calls (`startActivity*`, `startService`,
     * `bindService`, `sendBroadcast*`) using feasible-flow CFG object-ID tracking and heap taint.
     * Intra-app `Context`-bound (`Intent(ctx, Cls)`, `setClass`, `ComponentName(ctx, ...)`) and
     * `Context.getPackageName()`-bound calls are recognized and excluded from cross-app edges.
     */
    private fun extractOutgoingIntents(
        classType: String,
        methodName: String,
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        resolvedStrings: Array<Map<Int, String>?>,
        resolvedClasses: Array<Map<Int, String>?>,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?,
        regObjectsAt: Array<Map<Int, Set<Int>>?>,
        hasIncomingRead: Boolean
    ) {
        val incomingTaintedAt = if (hasIncomingRead) {
            computeIncomingDataTaint(method, impl, instructions, cfg, resolvedStrings, feasibleFlow, reflectionInfo)
        } else null

        val ownPkg = packageName.ifEmpty { null }
        val compNameTargets = mutableMapOf<Int, ComponentNameTarget>()
        val intentAccByObj = mutableMapOf<Int, OutgoingTargetAcc>()

        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name

            if (dc == "Landroid/content/ComponentName;" && mn == "<init>") {
                val objIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                val params = ref.parameterTypes.map { it.toString() }
                val target: ComponentNameTarget? = when (params) {
                    listOf("Ljava/lang/String;", "Ljava/lang/String;") -> {
                        val pReg = DexUtils.getArgReg(instr, 1)
                        val cReg = DexUtils.getArgReg(instr, 2)
                        val isOwn = pReg != null && isOwnPackageReg(instructions, cfg, i, pReg)
                        val p = pReg?.let { resolvedStrings[i]?.get(it) } ?: if (isOwn) ownPkg else null
                        val c = cReg?.let { resolvedStrings[i]?.get(it) }
                        if (p != null || c != null || isOwn) {
                            ComponentNameTarget(p, resolveClassName(p, c), isOwn || (ownPkg != null && p == ownPkg))
                        } else null
                    }
                    listOf("Landroid/content/Context;", "Ljava/lang/Class;") -> {
                        val cls = DexUtils.getArgReg(instr, 2)?.let { resolvedClasses[i]?.get(it) }
                        ComponentNameTarget(ownPkg, cls?.let(DexUtils::smaliToJava), isOwnPackageBound = true)
                    }
                    listOf("Landroid/content/Context;", "Ljava/lang/String;") -> {
                        val c = DexUtils.getArgReg(instr, 2)?.let { resolvedStrings[i]?.get(it) }
                        ComponentNameTarget(ownPkg, resolveClassName(ownPkg, c), isOwnPackageBound = true)
                    }
                    else -> null
                }
                if (target != null) {
                    for (id in objIds) compNameTargets[id] = target
                }
                continue
            }

            if (dc != "Landroid/content/Intent;") continue
            val intentIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
            val taintedHere = incomingTaintedAt?.get(i)

            when (mn) {
                "<init>" -> {
                    val params = ref.parameterTypes.map { it.toString() }
                    when (params) {
                        listOf("Ljava/lang/String;") -> {
                            val aReg = DexUtils.getArgReg(instr, 1)
                            val act = aReg?.let { resolvedStrings[i]?.get(it) }
                            val isTainted = aReg != null && taintedHere != null && aReg in taintedHere
                            for (id in intentIds) {
                                val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                                if (act != null) acc.actions.add(act)
                                if (isTainted) acc.carriesIncomingData = true
                            }
                        }
                        listOf("Ljava/lang/String;", "Landroid/net/Uri;") -> {
                            val aReg = DexUtils.getArgReg(instr, 1)
                            val uReg = DexUtils.getArgReg(instr, 2)
                            val act = aReg?.let { resolvedStrings[i]?.get(it) }
                            val isTainted = taintedHere != null &&
                                ((aReg != null && aReg in taintedHere) || (uReg != null && uReg in taintedHere))
                            for (id in intentIds) {
                                val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                                if (act != null) acc.actions.add(act)
                                if (isTainted) acc.carriesIncomingData = true
                            }
                        }
                        listOf("Landroid/content/Context;", "Ljava/lang/Class;") -> {
                            val cls = DexUtils.getArgReg(instr, 2)?.let { resolvedClasses[i]?.get(it) }
                            for (id in intentIds) {
                                val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                                acc.isOwnPackageBound = true
                                if (ownPkg != null) acc.targetPackages.add(ownPkg)
                                if (cls != null) acc.targetComponents.add(DexUtils.smaliToJava(cls))
                            }
                        }
                        listOf("Ljava/lang/String;", "Landroid/net/Uri;", "Landroid/content/Context;", "Ljava/lang/Class;") -> {
                            val act = DexUtils.getArgReg(instr, 1)?.let { resolvedStrings[i]?.get(it) }
                            val uReg = DexUtils.getArgReg(instr, 2)
                            val cls = DexUtils.getArgReg(instr, 4)?.let { resolvedClasses[i]?.get(it) }
                            val isTainted = uReg != null && taintedHere != null && uReg in taintedHere
                            for (id in intentIds) {
                                val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                                acc.isOwnPackageBound = true
                                if (ownPkg != null) acc.targetPackages.add(ownPkg)
                                if (act != null) acc.actions.add(act)
                                if (cls != null) acc.targetComponents.add(DexUtils.smaliToJava(cls))
                                if (isTainted) acc.carriesIncomingData = true
                            }
                        }
                    }
                }
                "setAction" -> {
                    val aReg = DexUtils.getArgReg(instr, 1)
                    val act = aReg?.let { resolvedStrings[i]?.get(it) }
                    val isTainted = aReg != null && taintedHere != null && aReg in taintedHere
                    for (id in intentIds) {
                        val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                        if (act != null) acc.actions.add(act)
                        if (isTainted) acc.carriesIncomingData = true
                    }
                }
                "setPackage" -> {
                    val pReg = DexUtils.getArgReg(instr, 1)
                    val isOwn = pReg != null && isOwnPackageReg(instructions, cfg, i, pReg)
                    val pkg = pReg?.let { resolvedStrings[i]?.get(it) } ?: if (isOwn) ownPkg else null
                    if (isOwn || !pkg.isNullOrEmpty()) {
                        for (id in intentIds) {
                            val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                            if (isOwn || (ownPkg != null && pkg == ownPkg)) acc.isOwnPackageBound = true
                            if (!pkg.isNullOrEmpty()) acc.targetPackages.add(pkg)
                        }
                    }
                }
                "setClass" -> {
                    val cls = DexUtils.getArgReg(instr, 2)?.let { resolvedClasses[i]?.get(it) }
                    for (id in intentIds) {
                        val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                        acc.isOwnPackageBound = true
                        if (ownPkg != null) acc.targetPackages.add(ownPkg)
                        if (cls != null) acc.targetComponents.add(DexUtils.smaliToJava(cls))
                    }
                }
                "setClassName" -> {
                    val params = ref.parameterTypes.map { it.toString() }
                    if (params == listOf("Ljava/lang/String;", "Ljava/lang/String;")) {
                        val pReg = DexUtils.getArgReg(instr, 1)
                        val isOwn = pReg != null && isOwnPackageReg(instructions, cfg, i, pReg)
                        val pkg = pReg?.let { resolvedStrings[i]?.get(it) } ?: if (isOwn) ownPkg else null
                        val cls = DexUtils.getArgReg(instr, 2)?.let { resolvedStrings[i]?.get(it) }
                        val resolved = resolveClassName(pkg, cls)
                        for (id in intentIds) {
                            val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                            if (isOwn || (ownPkg != null && pkg == ownPkg)) {
                                acc.isOwnPackageBound = true
                            } else if (!pkg.isNullOrEmpty()) {
                                acc.isOwnPackageBound = false
                            }
                            if (!pkg.isNullOrEmpty()) acc.targetPackages.add(pkg)
                            if (!resolved.isNullOrEmpty()) acc.targetComponents.add(resolved)
                        }
                    } else if (params == listOf("Landroid/content/Context;", "Ljava/lang/String;")) {
                        val cls = DexUtils.getArgReg(instr, 2)?.let { resolvedStrings[i]?.get(it) }
                        val resolved = resolveClassName(ownPkg, cls)
                        for (id in intentIds) {
                            val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                            acc.isOwnPackageBound = true
                            if (ownPkg != null) acc.targetPackages.add(ownPkg)
                            if (!resolved.isNullOrEmpty()) acc.targetComponents.add(resolved)
                        }
                    }
                }
                "setComponent" -> {
                    val cnIds = DexUtils.getArgReg(instr, 1)?.let { pre[it] }.orEmpty()
                    for (cnId in cnIds) {
                        val target = compNameTargets[cnId] ?: continue
                        for (id in intentIds) {
                            val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                            if (target.isOwnPackageBound) {
                                acc.isOwnPackageBound = true
                            } else if (!target.targetPackage.isNullOrEmpty()) {
                                acc.isOwnPackageBound = false
                            }
                            if (!target.targetPackage.isNullOrEmpty()) acc.targetPackages.add(target.targetPackage)
                            if (!target.targetComponent.isNullOrEmpty()) acc.targetComponents.add(target.targetComponent)
                        }
                    }
                }
                "setType" -> {
                    val mime = DexUtils.getArgReg(instr, 1)?.let { resolvedStrings[i]?.get(it) }
                    if (!mime.isNullOrEmpty()) {
                        for (id in intentIds) {
                            intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }.mimeTypes.add(mime)
                        }
                    }
                }
                "putExtra", "putExtras", "setData", "setDataAndType" -> {
                    if (mn == "putExtra") {
                        val key = DexUtils.getArgReg(instr, 1)?.let { resolvedStrings[i]?.get(it) }
                        if (!key.isNullOrEmpty()) {
                            for (id in intentIds) {
                                intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }.extraKeys.add(key)
                            }
                        }
                    } else if (mn == "setDataAndType") {
                        val mime = DexUtils.getArgReg(instr, 2)?.let { resolvedStrings[i]?.get(it) }
                        if (!mime.isNullOrEmpty()) {
                            for (id in intentIds) {
                                intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }.mimeTypes.add(mime)
                            }
                        }
                    }
                    if (taintedHere != null && DexUtils.hasAnyRegIn(instr, taintedHere, startPos = 1)) {
                        for (id in intentIds) {
                            intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }.carriesIncomingData = true
                        }
                    }
                }
            }
        }

        // Emit cross-app / implicit OutgoingIntentInfo strictly at reachable launch / send calls
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name !in LAUNCH_METHODS) continue

            val isStatic = instr.opcode == Opcode.INVOKE_STATIC || instr.opcode == Opcode.INVOKE_STATIC_RANGE
            val intentParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Landroid/content/Intent;" }
            if (intentParamIdx < 0) continue
            val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, intentParamIdx)
            val intentReg = DexUtils.getArgReg(instr, wordPos) ?: continue
            val intentIds = pre[intentReg] ?: continue

            for (id in intentIds) {
                val acc = intentAccByObj[id] ?: continue
                if (acc.targetPackages.isEmpty() && acc.targetComponents.isEmpty() && acc.actions.isEmpty()) continue

                // Record intra-app Context-bound transitions carrying incoming attacker data
                // (e.g. exported DeeplinkActivity -> non-exported WebViewActivity with tainted URL extra)
                val isStrictlyIntraApp = acc.isOwnPackageBound && acc.targetPackages.all { ownPkg == null || it == ownPkg }
                if (isStrictlyIntraApp) {
                    if (acc.carriesIncomingData) {
                        for (c in acc.targetComponents) {
                            val targetSmali = DexUtils.javaToSmali(c)
                            if (seenTransitions.add("$classType->$targetSmali")) {
                                internalTaintedTransitions.add(classType to targetSmali)
                            }
                        }
                    }
                    continue
                }

                val pkgs = acc.targetPackages.ifEmpty { setOf<String?>(null) }
                val comps = acc.targetComponents.ifEmpty { setOf<String?>(null) }
                val acts = acc.actions.ifEmpty { setOf<String?>(null) }
                val extraKeysList = acc.extraKeys.toList()
                val mimeType = acc.mimeTypes.firstOrNull()
                for (p in pkgs) {
                    if (ownPkg != null && p == ownPkg) {
                        if (acc.carriesIncomingData) {
                            for (c in acc.targetComponents) {
                                val targetSmali = DexUtils.javaToSmali(c)
                                if (seenTransitions.add("$classType->$targetSmali")) {
                                    internalTaintedTransitions.add(classType to targetSmali)
                                }
                            }
                        }
                        continue
                    }
                    for (c in comps) {
                        for (a in acts) {
                            if (p == null && c == null && a == null) continue
                            val key = "$classType|$methodName|${ref.name}|${p.orEmpty()}|${c.orEmpty()}|${a.orEmpty()}|${extraKeysList.joinToString(",")}|${mimeType.orEmpty()}|${acc.carriesIncomingData}"
                            if (!seenOutgoing.add(key)) continue
                            outgoingIntents.add(
                                OutgoingIntentInfo(
                                    sourceClass = classType,
                                    sourceMethod = methodName,
                                    launchMethod = ref.name,
                                    targetPackage = p,
                                    targetComponent = c,
                                    action = a,
                                    extraKeys = extraKeysList,
                                    mimeType = mimeType,
                                    carriesIncomingData = acc.carriesIncomingData
                                )
                            )
                        }
                    }
                }
            }
        }
    }

    private fun computeIncomingDataTaint(
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        resolvedStrings: Array<Map<Int, String>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?
    ): Array<Set<Int>?> {
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val isSource = (ref.definingClass == "Landroid/content/Intent;" &&
                (ref.name in INTENT_DATA_SOURCES || ref.name == "getExtras" || ref.name == "getParcelableExtra")) ||
                (ref.definingClass == "Landroid/net/Uri;" && ref.name in URI_INCOMING_DATA_SOURCES)
            if (isSource) {
                val res = DexUtils.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seeds.add((i + 2) to res)
            }
        }
        if (seeds.isEmpty()) return arrayOfNulls(instructions.size)
        return taintEngine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = seeds,
            config = TaintConfig(propagateFilesAndUris = true),
            reflectionInfo = reflectionInfo
        ).taintedRegsAt
    }

    private fun isOwnPackageReg(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        callIndex: Int,
        reg: Int
    ): Boolean {
        val defs = cfg.findReachingDefs(callIndex, reg)
        if (defs.isEmpty()) return false
        return defs.all { defIdx ->
            val defIns = instructions[defIdx]
            if (defIns.opcode != Opcode.MOVE_RESULT_OBJECT) return@all false
            val prevRef = (instructions.getOrNull(defIdx - 1) as? ReferenceInstruction)
                ?.reference as? MethodReference ?: return@all false
            prevRef.name == "getPackageName" &&
                prevRef.parameterTypes.isEmpty() &&
                DexUtils.isSubclassOfAny(prevRef.definingClass, DexUtils.CONTEXT_CLASSES, classHierarchy)
        }
    }

    // ==================== PendingIntent Mutability ====================

    private data class LocalIntentExplicitness(
        val regObjectsAt: Array<Map<Int, Set<Int>>?>,
        val localIntentAllocIds: Set<Int>,
        val explicitIntentIds: Set<Int>
    )

    private fun analyzeLocalIntentExplicitness(
        instructions: List<Instruction>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        regObjectsAt: Array<Map<Int, Set<Int>>?>
    ): LocalIntentExplicitness {
        val localIntentIds = mutableSetOf<Int>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            if (instr.opcode == Opcode.NEW_INSTANCE && instr is ReferenceInstruction &&
                (instr.reference as? TypeReference)?.type == "Landroid/content/Intent;"
            ) {
                localIntentIds.add(i)
            }
        }
        if (localIntentIds.isEmpty()) {
            return LocalIntentExplicitness(arrayOfNulls(instructions.size), emptySet(), emptySet())
        }

        val explicitIds = mutableSetOf<Int>()
        val copyEdges = mutableMapOf<Int, MutableSet<Int>>()

        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/content/Intent;") continue
            val intentIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue

            when (ref.name) {
                "<init>" -> {
                    val params = ref.parameterTypes.map { it.toString() }
                    when {
                        params.contains("Ljava/lang/Class;") -> explicitIds.addAll(intentIds)
                        params == listOf("Landroid/content/Intent;") -> {
                            val srcIds = DexUtils.getArgReg(instr, 1)?.let { pre[it] }
                            if (!srcIds.isNullOrEmpty()) {
                                for (src in srcIds) {
                                    if (src !in localIntentIds) {
                                        explicitIds.addAll(intentIds)
                                    } else {
                                        copyEdges.getOrPut(src) { mutableSetOf() }.addAll(intentIds)
                                    }
                                }
                            } else {
                                explicitIds.addAll(intentIds)
                            }
                        }
                    }
                }
                "setClass", "setClassName", "setComponent", "setPackage", "setSelector" -> {
                    explicitIds.addAll(intentIds)
                }
            }
        }

        if (copyEdges.isNotEmpty() && explicitIds.isNotEmpty()) {
            val queue = ArrayDeque(explicitIds)
            while (queue.isNotEmpty()) {
                val cur = queue.removeFirst()
                for (dst in copyEdges[cur].orEmpty()) {
                    if (explicitIds.add(dst)) queue.add(dst)
                }
            }
        }

        return LocalIntentExplicitness(regObjectsAt, localIntentIds, explicitIds)
    }

    private fun checkPendingIntentMutability(
        instr: Instruction,
        ref: MethodReference,
        index: Int,
        resolveIntAt: (Int, Int) -> Int?,
        intentAnalysis: LocalIntentExplicitness,
        classType: String,
        methodName: String
    ) {
        val intentParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Landroid/content/Intent;" }
        if (intentParamIdx < 0) return
        val flagParamIdx = ref.parameterTypes.indexOfLast { it.toString() == "I" }
        if (flagParamIdx < 0) return

        val intentWord = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic = true, paramIndex = intentParamIdx)
        val flagWord = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic = true, paramIndex = flagParamIdx)

        val intentReg = DexUtils.getArgReg(instr, intentWord) ?: return
        val flagReg = DexUtils.getArgReg(instr, flagWord) ?: return

        val flags = resolveIntAt(index, flagReg) ?: return
        val isExplicitlyMutable = (flags and FLAG_MUTABLE) != 0
        val isImmutable = (flags and FLAG_IMMUTABLE) != 0
        if (isImmutable && !isExplicitlyMutable) return

        val objIds = intentAnalysis.regObjectsAt[index]?.get(intentReg) ?: return
        if (objIds.isEmpty()) return
        val allLocalImplicit = objIds.all { id ->
            id in intentAnalysis.localIntentAllocIds && id !in intentAnalysis.explicitIntentIds
        }
        if (!allLocalImplicit) return

        val hexFlags = "0x${flags.toString(16)}"
        if (isExplicitlyMutable) {
            results.add(
                DetectedPattern(
                    category = "MUTABLE_IMPLICIT_PENDING_INTENT",
                    detail = "PendingIntent.${ref.name}() with FLAG_MUTABLE ($hexFlags) wraps an implicit Intent",
                    sourceClass = classType,
                    sourceMethod = methodName
                )
            )
        } else {
            results.add(
                DetectedPattern(
                    category = "UNFLAGGED_IMPLICIT_PENDING_INTENT",
                    detail = "PendingIntent.${ref.name}() without FLAG_IMMUTABLE ($hexFlags) wraps an implicit Intent",
                    sourceClass = classType,
                    sourceMethod = methodName
                )
            )
        }
    }

    private fun checkImplicitServiceIntent(
        instr: Instruction,
        ref: MethodReference,
        index: Int,
        intentAnalysis: LocalIntentExplicitness,
        classType: String,
        methodName: String
    ) {
        val isStatic = instr.opcode == Opcode.INVOKE_STATIC || instr.opcode == Opcode.INVOKE_STATIC_RANGE
        val intentParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Landroid/content/Intent;" }
        if (intentParamIdx < 0) return
        val intentWord = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, intentParamIdx)
        val intentReg = DexUtils.getArgReg(instr, intentWord) ?: return
        val objIds = intentAnalysis.regObjectsAt[index]?.get(intentReg) ?: return
        if (objIds.isEmpty()) return
        val allLocalImplicit = objIds.all { id ->
            id in intentAnalysis.localIntentAllocIds && id !in intentAnalysis.explicitIntentIds
        }
        if (!allLocalImplicit) return

        results.add(
            DetectedPattern(
                category = "IMPLICIT_SERVICE_INTENT",
                detail = "${ref.name}() called with an implicit locally constructed Intent (no component/class/package)",
                sourceClass = classType,
                sourceMethod = methodName
            )
        )
    }

    private fun collectIncomingIntentSeeds(
        instructions: List<Instruction>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        intentExtrasBundleRegs: Array<Set<Int>?>?,
        includeUriGetters: Boolean = false
    ): List<Pair<Int, Int>> {
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            val isSource = (dc == "Landroid/content/Intent;" && mn in INTENT_DATA_SOURCES) ||
                (includeUriGetters && dc == "Landroid/net/Uri;" && mn in URI_INCOMING_DATA_SOURCES) ||
                ((dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                    (mn == "getString" || mn == "getCharSequence") &&
                    DexUtils.getArgReg(ins, 0)?.let { intentExtrasBundleRegs?.getOrNull(i)?.contains(it) } == true)
            if (isSource) {
                val res = DexUtils.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seeds.add((i + 2) to res)
            }
        }
        return seeds
    }

    private fun hasHostAllowlistValidation(
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        resolvedStrings: Array<Map<Int, String>?>,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?,
        hostSeeds: List<Pair<Int, Int>>
    ): Boolean {
        if (hostSeeds.isEmpty()) return false
        var hasCheck = false
        taintEngine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = hostSeeds.distinct(),
            config = TaintConfig(
                propagateNumericToString = false,
                propagateJsonSerialization = false,
                onInstruction = { idx, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val dc = ref.definingClass
                    val mn = ref.name
                    if ((dc == "Ljava/lang/String;" && (mn == "equals" || mn == "equalsIgnoreCase" || mn == "endsWith")) ||
                        (dc == "Lkotlin/jvm/internal/Intrinsics;" && mn == "areEqual") ||
                        (dc == "Lkotlin/text/StringsKt;" && (mn == "equals" || mn == "equals\$default" || mn == "endsWith" || mn == "endsWith\$default"))
                    ) {
                        val r0 = DexUtils.getArgReg(ins, 0)
                        val r1 = DexUtils.getArgReg(ins, 1)
                        val s0 = r0?.let { resolvedStrings.getOrNull(idx)?.get(it) }
                        val s1 = r1?.let { resolvedStrings.getOrNull(idx)?.get(it) }
                        val isEndsWith = mn == "endsWith" || mn == "endsWith\$default"
                        val hostInArg0 = r0 != null && r0 in pre && s1 != null && (!isEndsWith || s1.startsWith("."))
                        val hostInArg1 = r1 != null && r1 in pre && s0 != null && (!isEndsWith || s0.startsWith("."))
                        if (hostInArg0 || hostInArg1) {
                            hasCheck = true
                            return@TaintConfig true
                        }
                    }
                    if ((dc == "Ljava/util/Set;" || dc == "Ljava/util/List;" || dc == "Ljava/util/Collection;") &&
                        mn == "contains"
                    ) {
                        val r1 = DexUtils.getArgReg(ins, 1)
                        if (r1 != null && r1 in pre) {
                            hasCheck = true
                            return@TaintConfig true
                        }
                    }
                    false
                }
            ),
            reflectionInfo = reflectionInfo
        )
        return hasCheck
    }

    /**
     * Detects `EditText.getText()` (including `TextInputEditText` / `AppCompatEditText`) flowing
     * into `WebView.loadUrl()` without host allowlist validation. Graded in [SecurityAnalyzer]
     * only when the hosting WebView also enables JavaScript AND exposes a `@JavascriptInterface` bridge.
     */
    private fun detectWebViewUserUrlLoad(
        classType: String,
        methodName: String,
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        resolvedStrings: Array<Map<Int, String>?>,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?
    ) {
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name == "getText" && ref.parameterTypes.isEmpty() && isEditTextClass(ref.definingClass)) {
                val res = DexUtils.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seeds.add((i + 2) to res)
            }
        }
        if (seeds.isEmpty()) return

        var hitLoadUrl = false
        val hostCheckSeeds = mutableListOf<Pair<Int, Int>>()
        taintEngine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateFilesAndUris = true,
                propagateJsonSerialization = false,
                onInstruction = { idx, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val dc = ref.definingClass
                    val mn = ref.name
                    if (mn == "loadUrl" && DexUtils.isSubclassOf(dc, DexUtils.WEBVIEW_CLASS, classHierarchy)) {
                        val arg1 = DexUtils.getArgReg(ins, 1)
                        if (arg1 != null && arg1 in pre &&
                            !isFixedHostUrlConcat(instructions, cfg, resolvedStrings, idx, arg1)
                        ) {
                            hitLoadUrl = true
                        }
                    }
                    if (dc == "Landroid/net/Uri;" && (mn == "getHost" || mn == "getAuthority")) {
                        val recv = DexUtils.getArgReg(ins, 0)
                        val res = DexUtils.getMoveResultRegister(instructions, idx)
                        if (recv != null && recv in pre && res != null && idx + 2 < instructions.size) {
                            hostCheckSeeds.add((idx + 2) to res)
                        }
                    }
                    false
                }
            ),
            reflectionInfo = reflectionInfo
        )
        if (!hitLoadUrl) return
        if (hasHostAllowlistValidation(method, impl, instructions, cfg, feasibleFlow, resolvedStrings, reflectionInfo, hostCheckSeeds)) {
            return
        }
        results.add(
            DetectedPattern(
                category = "WEBVIEW_USER_URL_LOAD",
                detail = "User-entered EditText URL flows into WebView.loadUrl() without host allowlist validation",
                sourceClass = classType,
                sourceMethod = methodName
            )
        )
    }

    /**
     * Detects incoming `Intent` data/extras flowing into `SmsManager.send*Message(...)`
     * (SMS privilege escalation when reachable from an unprotected exported component).
     */
    private fun detectIntentSmsInjection(
        classType: String,
        methodName: String,
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        resolvedStrings: Array<Map<Int, String>?>,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?,
        intentExtrasBundleRegs: Array<Set<Int>?>?
    ) {
        val seeds = collectIncomingIntentSeeds(instructions, feasibleFlow, intentExtrasBundleRegs)
        if (seeds.isEmpty()) return

        var hitSink: String? = null
        taintEngine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateJsonSerialization = false,
                onInstruction = { _, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    if (ref.definingClass == "Landroid/telephony/SmsManager;" &&
                        ref.name in SMS_SEND_METHODS &&
                        DexUtils.hasAnyRegIn(ins, pre, startPos = 1)
                    ) {
                        hitSink = "SmsManager.${ref.name}()"
                        return@TaintConfig true
                    }
                    false
                }
            ),
            reflectionInfo = reflectionInfo
        )
        hitSink?.let { sink ->
            results.add(
                DetectedPattern(
                    category = "INTENT_SMS_INJECTION",
                    detail = "Incoming Intent data/extra flows into $sink",
                    sourceClass = classType,
                    sourceMethod = methodName
                )
            )
        }
    }

    /**
     * Detects incoming `Intent`/`Uri` data controlling the host or full URL of an outgoing
     * HTTP request (`HttpUrl.Builder.host`, `Request.Builder.url`, `URL.openConnection`/`openStream`,
     * `HttpClient.execute`) without host allowlist validation, excluding fixed-host path/query appends.
     */
    private fun detectIntentSsrf(
        classType: String,
        methodName: String,
        method: DexBackedMethod?,
        impl: MethodImplementation?,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        resolvedStrings: Array<Map<Int, String>?>,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?,
        intentExtrasBundleRegs: Array<Set<Int>?>?
    ) {
        val seeds = collectIncomingIntentSeeds(
            instructions, feasibleFlow, intentExtrasBundleRegs, includeUriGetters = true
        )
        if (seeds.isEmpty()) return

        var hitSink: String? = null
        val hostCheckSeeds = mutableListOf<Pair<Int, Int>>()
        val taintedHttpUrlRegs = mutableSetOf<Int>()

        taintEngine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateFilesAndUris = true,
                propagateJsonSerialization = false,
                onInstruction = { idx, ins, pre, post, taintMoveResult ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val dc = ref.definingClass
                    val mn = ref.name

                    if (dc == "Landroid/net/Uri;" && (mn == "getHost" || mn == "getAuthority")) {
                        val recv = DexUtils.getArgReg(ins, 0)
                        val res = DexUtils.getMoveResultRegister(instructions, idx)
                        if (recv != null && recv in pre && res != null && idx + 2 < instructions.size) {
                            hostCheckSeeds.add((idx + 2) to res)
                        }
                    }

                    when {
                        // OkHttp HttpUrl.Builder.host(tainted) -> HttpUrl.Builder.build() -> Request.Builder.url(httpUrl) -> newCall()
                        dc == "Lokhttp3/HttpUrl\$Builder;" && mn == "host" -> {
                            val recv = DexUtils.getArgReg(ins, 0)
                            val hostArg = DexUtils.getArgReg(ins, 1)
                            if (recv != null && hostArg != null && hostArg in pre) {
                                post.add(recv)
                                taintMoveResult()
                                DexUtils.getMoveResultRegister(instructions, idx)?.let { taintedHttpUrlRegs.add(it) }
                                taintedHttpUrlRegs.add(recv)
                            }
                        }
                        dc == "Lokhttp3/HttpUrl\$Builder;" &&
                            (mn == "scheme" || mn == "port" || mn == "addPathSegment" || mn == "addPathSegments" ||
                                mn == "addEncodedPathSegment" || mn == "addQueryParameter" || mn == "build") -> {
                            val recv = DexUtils.getArgReg(ins, 0)
                            if (recv != null && recv in pre && recv in taintedHttpUrlRegs) {
                                taintMoveResult()
                                DexUtils.getMoveResultRegister(instructions, idx)?.let { taintedHttpUrlRegs.add(it) }
                            }
                        }
                        dc == "Lokhttp3/HttpUrl;" && (mn == "parse" || mn == "get") -> {
                            val arg0 = DexUtils.getArgReg(ins, 0)
                            if (arg0 != null && arg0 in pre &&
                                !isFixedHostUrlConcat(instructions, cfg, resolvedStrings, idx, arg0)
                            ) {
                                taintMoveResult()
                                DexUtils.getMoveResultRegister(instructions, idx)?.let { taintedHttpUrlRegs.add(it) }
                            }
                        }
                        dc == "Lokhttp3/Request\$Builder;" && mn == "url" -> {
                            val recv = DexUtils.getArgReg(ins, 0)
                            val urlArg = DexUtils.getArgReg(ins, 1)
                            val isHostControlled = urlArg != null && urlArg in pre && (
                                urlArg in taintedHttpUrlRegs ||
                                    !isFixedHostUrlConcat(instructions, cfg, resolvedStrings, idx, urlArg)
                                )
                            if (recv != null && isHostControlled) {
                                post.add(recv)
                                taintMoveResult()
                                taintedHttpUrlRegs.add(recv)
                                DexUtils.getMoveResultRegister(instructions, idx)?.let { taintedHttpUrlRegs.add(it) }
                            }
                        }
                        dc == "Lokhttp3/Request\$Builder;" && mn != "<init>" -> {
                            val recv = DexUtils.getArgReg(ins, 0)
                            if (recv != null && recv in pre && recv in taintedHttpUrlRegs) {
                                taintMoveResult()
                                DexUtils.getMoveResultRegister(instructions, idx)?.let { taintedHttpUrlRegs.add(it) }
                            }
                        }
                        dc == "Lokhttp3/OkHttpClient;" && mn == "newCall" -> {
                            val reqArg = DexUtils.getArgReg(ins, 1)
                            if (reqArg != null && reqArg in pre && reqArg in taintedHttpUrlRegs) {
                                hitSink = "OkHttpClient.newCall()"
                                return@TaintConfig true
                            }
                        }
                        dc == "Ljava/net/URI;" && (mn == "<init>" || mn == "create" || mn == "toURL") -> {
                            val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
                            if (mn == "<init>") {
                                val recv = DexUtils.getArgReg(ins, 0)
                                val a1 = DexUtils.getArgReg(ins, 1)
                                if (recv != null && a1 != null && a1 in pre &&
                                    !isFixedHostUrlConcat(instructions, cfg, resolvedStrings, idx, a1)
                                ) {
                                    post.add(recv)
                                    taintedHttpUrlRegs.add(recv)
                                }
                            } else if (mn == "create") {
                                val a0 = DexUtils.getArgReg(ins, if (isSt) 0 else 1)
                                if (a0 != null && a0 in pre &&
                                    !isFixedHostUrlConcat(instructions, cfg, resolvedStrings, idx, a0)
                                ) {
                                    taintMoveResult()
                                    DexUtils.getMoveResultRegister(instructions, idx)?.let { taintedHttpUrlRegs.add(it) }
                                }
                            } else if (mn == "toURL") {
                                val recv = DexUtils.getArgReg(ins, 0)
                                if (recv != null && recv in pre && recv in taintedHttpUrlRegs) {
                                    taintMoveResult()
                                    DexUtils.getMoveResultRegister(instructions, idx)?.let { taintedHttpUrlRegs.add(it) }
                                }
                            }
                        }
                        dc == "Ljava/net/URL;" && mn == "<init>" -> {
                            val recv = DexUtils.getArgReg(ins, 0)
                            val params = ref.parameterTypes.map { it.toString() }
                            val hostControlled = when {
                                params == listOf("Ljava/lang/String;") -> {
                                    val specReg = DexUtils.getArgReg(ins, 1)
                                    specReg != null && specReg in pre &&
                                        !isFixedHostUrlConcat(instructions, cfg, resolvedStrings, idx, specReg)
                                }
                                params.size >= 3 && params[0] == "Ljava/lang/String;" && params[1] == "Ljava/lang/String;" -> {
                                    val hostReg = DexUtils.getArgReg(ins, 2)
                                    hostReg != null && hostReg in pre
                                }
                                else -> false
                            }
                            if (recv != null && hostControlled) {
                                post.add(recv)
                                taintedHttpUrlRegs.add(recv)
                            }
                        }
                        dc == "Ljava/net/URL;" && (mn == "openConnection" || mn == "openStream") -> {
                            val recv = DexUtils.getArgReg(ins, 0)
                            if (recv != null && recv in pre && recv in taintedHttpUrlRegs) {
                                hitSink = "URL.$mn()"
                                return@TaintConfig true
                            }
                        }
                        dc == "Lorg/apache/http/client/HttpClient;" && mn == "execute" -> {
                            val reqArg = DexUtils.getArgReg(ins, 1)
                            if (reqArg != null && reqArg in pre &&
                                !isFixedHostUrlConcat(instructions, cfg, resolvedStrings, idx, reqArg)
                            ) {
                                hitSink = "HttpClient.execute()"
                                return@TaintConfig true
                            }
                        }
                    }
                    false
                }
            ),
            reflectionInfo = reflectionInfo
        )

        val sink = hitSink ?: return
        // Suppress if either a Uri host or any raw incoming Intent seed string was host-allowlist validated
        if (hasHostAllowlistValidation(
                method, impl, instructions, cfg, feasibleFlow, resolvedStrings, reflectionInfo,
                hostCheckSeeds + seeds
            )
        ) {
            return
        }
        results.add(
            DetectedPattern(
                category = "INTENT_SSRF",
                detail = "Incoming Intent data controls target URL/host in $sink without host validation",
                sourceClass = classType,
                sourceMethod = methodName
            )
        )
    }

    /**
     * Returns true if [reg] at [idx] is produced by string concatenation / StringBuilder whose
     * constant prefix already fixes the URL scheme + host (e.g. `"https://api.example.com/"`),
     * meaning tainted input only appends path/query data rather than hijacking the target host.
     */
    private fun isFixedHostUrlConcat(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        resolvedStrings: Array<Map<Int, String>?>,
        idx: Int,
        reg: Int
    ): Boolean {
        val defs = cfg.findReachingDefs(idx, reg)
        if (defs.isEmpty()) return false
        for (d in defs) {
            val ins = instructions[d]
            if (ins.opcode != Opcode.MOVE_RESULT_OBJECT || d <= 0) continue
            val prev = instructions[d - 1]
            val pRef = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (pRef.definingClass == "Ljava/lang/String;" && pRef.name == "concat") {
                val baseReg = DexUtils.getArgReg(prev, 0) ?: continue
                val baseStr = resolvedStrings.getOrNull(d - 1)?.get(baseReg)
                if (baseStr != null && FIXED_HOST_URL_PREFIX_REGEX.containsMatchIn(baseStr)) return true
            } else if ((pRef.definingClass == "Ljava/lang/StringBuilder;" || pRef.definingClass == "Ljava/lang/StringBuffer;") &&
                pRef.name == "toString"
            ) {
                val sbReg = DexUtils.getArgReg(prev, 0) ?: continue
                val sbDefs = cfg.findReachingDefs(d - 1, sbReg)
                // Walk backward along chained append() calls to find the first constant prefix
                for (sd in sbDefs) {
                    var cur = sd
                    var hops = 0
                    while (cur > 0 && hops++ < 12) {
                        val cIns = instructions[cur]
                        if (cIns.opcode == Opcode.NEW_INSTANCE) {
                            // Check immediate <init>(String) or first append(String) after NEW_INSTANCE
                            for (k in (cur + 1) until minOf(cur + 6, d)) {
                                val kRef = (instructions[k] as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                                if ((kRef.definingClass == "Ljava/lang/StringBuilder;" || kRef.definingClass == "Ljava/lang/StringBuffer;") &&
                                    (kRef.name == "<init>" || kRef.name == "append") &&
                                    kRef.parameterTypes.firstOrNull()?.toString() == "Ljava/lang/String;"
                                ) {
                                    val sReg = DexUtils.getArgReg(instructions[k], 1) ?: break
                                    val lit = resolvedStrings.getOrNull(k)?.get(sReg)
                                    if (lit != null && FIXED_HOST_URL_PREFIX_REGEX.containsMatchIn(lit)) return true
                                    break
                                }
                            }
                            break
                        }
                        if (cIns.opcode == Opcode.MOVE_RESULT_OBJECT) {
                            val call = instructions[cur - 1]
                            val cRef = (call as? ReferenceInstruction)?.reference as? MethodReference ?: break
                            if ((cRef.definingClass == "Ljava/lang/StringBuilder;" || cRef.definingClass == "Ljava/lang/StringBuffer;") &&
                                cRef.name == "append"
                            ) {
                                val recv = DexUtils.getArgReg(call, 0) ?: break
                                val nextDefs = cfg.findReachingDefs(cur - 1, recv)
                                if (nextDefs.size == 1) {
                                    cur = nextDefs.first()
                                    continue
                                }
                            }
                        }
                        break
                    }
                }
            }
        }
        return false
    }

    private fun isEditTextClass(type: String): Boolean =
        type == "Landroid/widget/EditText;" ||
            type == "Lcom/google/android/material/textfield/TextInputEditText;" ||
            type == "Landroidx/appcompat/widget/AppCompatEditText;" ||
            DexUtils.isSubclassOf(type, "Landroid/widget/EditText;", classHierarchy)

    private fun resolveClassName(pkg: String?, cls: String?): String? {
        if (cls.isNullOrEmpty()) return null
        return if (cls.startsWith(".") && !pkg.isNullOrEmpty()) "$pkg$cls" else cls
    }

    companion object {
        private const val FLAG_MUTABLE = 0x02000000
        private const val FLAG_IMMUTABLE = 0x04000000

        private val FIXED_HOST_URL_PREFIX_REGEX = Regex("^https?://[^/?#]+(/|\\?)")

        private val PATH_TRAVERSAL_PROVIDER_BASES = setOf(
            "Landroid/content/ContentProvider;",
            "Landroid/provider/DocumentsProvider;"
        )

        private val PENDING_INTENT_FACTORY_METHODS = setOf(
            "getActivity", "getBroadcast", "getService", "getForegroundService"
        )

        private val SERVICE_LAUNCH_METHODS = setOf(
            "startService", "startForegroundService", "bindService"
        )

        private val STICKY_BROADCAST_METHODS = setOf(
            "sendStickyBroadcast",
            "sendStickyBroadcastAsUser",
            "sendStickyOrderedBroadcast",
            "sendStickyOrderedBroadcastAsUser"
        )

        private val SMS_SEND_METHODS = setOf(
            "sendTextMessage",
            "sendMultipartTextMessage",
            "sendDataMessage",
            "sendTextMessageWithoutPersisting"
        )

        private val FILE_ACCESS_METHODS = setOf(
            "setAllowFileAccess"
        )

        private val UNIVERSAL_FILE_ACCESS_METHODS = setOf(
            "setAllowFileAccessFromFileURLs",
            "setAllowUniversalAccessFromFileURLs"
        )

        private val WEBVIEW_LOAD_METHODS = setOf(
            "loadUrl", "loadData", "loadDataWithBaseURL", "postUrl", "evaluateJavascript"
        )

        private val INTENT_DATA_SOURCES = setOf(
            "getData", "getDataString", "getStringExtra", "getCharSequenceExtra"
        )

        private val URI_INCOMING_DATA_SOURCES = setOf(
            "getQueryParameter", "getQueryParameters", "getPath",
            "getLastPathSegment", "getEncodedPath", "getFragment"
        )

        private val URI_PATH_SOURCES = setOf(
            "getLastPathSegment", "getPath", "getEncodedPath", "getPathSegments"
        )

        private val NIO_FILES_OPEN_METHODS = setOf(
            "newInputStream", "newOutputStream", "newBufferedReader", "newBufferedWriter",
            "readAllBytes", "readAllLines", "readString", "write", "writeString", "delete", "deleteIfExists"
        )

        private val FILE_META_SINKS = setOf(
            "exists", "length", "listFiles", "isFile", "isDirectory"
        )

        private val INTENT_PINNING_KILL_MAP = mapOf(
            "Landroid/content/Intent;" to setOf("setComponent", "setClass", "setClassName", "setPackage")
        )

        private val LAUNCH_METHODS = setOf(
            "startActivity", "startActivityForResult", "startActivities",
            "startService", "startForegroundService", "bindService",
            "sendBroadcast", "sendOrderedBroadcast", "sendStickyBroadcast"
        )

        private val INTENT_COMPATIBLE_TYPES = setOf(
            "Landroid/content/Intent;",
            "Landroid/os/Parcelable;",
            "Ljava/lang/Object;"
        )
    }
}
