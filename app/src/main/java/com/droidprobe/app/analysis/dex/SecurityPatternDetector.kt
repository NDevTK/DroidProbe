package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.droidprobe.app.data.model.OutgoingIntentInfo

/**
 * Detects high-signal security vulnerabilities and verified outgoing IPC edges during DEX Pass 2
 * using CFG dataflow, object-ID tracking, and forward register taint with sanitization kills:
 *
 * - **Intent Redirection**: CFG forward taint from incoming `Intent.getParcelableExtra` (or
 *   `Intent.getExtras().getParcelable`) into component launch sinks, killed by destination pinning
 *   (`setComponent`, `setClass`, `setClassName`, `setPackage`) and non-Intent type casts.
 * - **Path Traversal**: Two-stage CFG taint (`Uri` path/segment -> `File`/`Path` -> actual I/O open
 *   or metadata oracle sink) inside `ContentProvider`/`DocumentsProvider`, killed by canonical-path
 *   prefix validation (`getCanonicalPath().startsWith(...)`) or basename stripping (`File.getName()`).
 * - **WebView URL Injection**: CFG forward taint from incoming `Intent` data/extras into
 *   `WebView.loadUrl` / `loadData*` / `postUrl` / `evaluateJavascript`, suppressed when `Uri.getHost()`
 *   is allowlist-checked. Also records class-level `setJavaScriptEnabled(true)` and
 *   `setAllowUniversalAccessFromFileURLs(true)` / `setAllowFileAccessFromFileURLs(true)` capabilities.
 * - **Mutable / Unflagged Implicit PendingIntent**: CFG int bitwise constant folding + local `Intent`
 *   object-ID explicitness proof.
 * - **TLS Bypass**: `SslErrorHandler.proceed()`.
 * - **Outgoing IPC Edges**: CFG object-ID tracking of locally constructed `Intent`s passed into
 *   `startActivity*` / `startService` / `bindService` / `sendBroadcast*` along with incoming-data taint.
 */
class SecurityPatternDetector(
    private val classHierarchy: Map<String, String>,
    private val packageName: String = "",
    private val classIndex: Map<String, DexBackedClassDef> = emptyMap()
) {
    data class DetectedPattern(
        val category: String,
        val detail: String,
        val sourceClass: String,
        val sourceMethod: String?
    )

    private val results = mutableListOf<DetectedPattern>()
    private val outgoingIntents = mutableListOf<OutgoingIntentInfo>()
    private val seenOutgoing = mutableSetOf<String>()
    private val internalTaintedTransitions = mutableListOf<Pair<String, String>>()
    private val seenTransitions = mutableSetOf<String>()
    private val passthroughParamCache = mutableMapOf<String, Set<Int>>()

    // Class-level WebView capability metadata used by SecurityAnalyzer to grade WEBVIEW_URL_INJECTION
    private val jsEnabledClasses = mutableSetOf<String>()
    private val fileAccessClasses = mutableSetOf<String>()
    private val universalFileAccessClasses = mutableSetOf<String>()

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val isProvider = isContentProviderClass(classDef.type)

        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue
            processMethod(
                classType = classDef.type,
                methodName = method.name,
                instructions = instructions,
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
        // Fast pre-check: skip methods with no relevant security sinks/sources
        var hasWebSettings = false
        var hasWebViewLoad = false
        var hasIntentReadSource = false
        var hasUriReadSource = false
        var hasParcelableSource = false
        var hasPathSource = false
        var hasPendingIntent = false
        var hasSslProceed = false
        var hasLaunchCall = false

        for (instr in instructions) {
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            if (dc == "Landroid/webkit/WebSettings;" &&
                (mn == "setJavaScriptEnabled" || mn in FILE_ACCESS_METHODS || mn in UNIVERSAL_FILE_ACCESS_METHODS)
            ) {
                hasWebSettings = true
            }
            if (mn in WEBVIEW_LOAD_METHODS && isWebViewClass(dc)) {
                hasWebViewLoad = true
            }
            if (isIncomingIntentDataSource(dc, mn)) {
                hasIntentReadSource = true
            }
            if (dc == "Landroid/net/Uri;" && mn in URI_INCOMING_DATA_SOURCES) {
                hasUriReadSource = true
            }
            if (isDirectIntentParcelableSource(dc, mn) ||
                (dc == "Landroid/content/Intent;" && mn == "getExtras")
            ) {
                hasParcelableSource = true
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
        }

        val checkWebViewTaint = hasWebViewLoad && hasIntentReadSource
        val checkIntentRedirect = hasParcelableSource && hasLaunchCall
        if (!hasWebSettings && !checkWebViewTaint && !checkIntentRedirect &&
            !hasPathSource && !hasPendingIntent && !hasSslProceed && !hasLaunchCall
        ) {
            return
        }

        val cfg by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfg ?: MethodCFG(instructions, tryBlocks) }
        val cfgInts by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgInts ?: cfg.computeIntRegisters() }
        val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgStrings ?: cfg.computeStringRegisters() }
        val cfgClasses by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgClasses ?: cfg.computeClassRegisters() }

        val pendingIntentAnalysis by lazy(LazyThreadSafetyMode.NONE) {
            analyzeLocalIntentExplicitness(instructions, cfg)
        }
        val intentExtrasBundleRegs by lazy(LazyThreadSafetyMode.NONE) {
            computeIntentExtrasBundleRegs(instructions, cfg)
        }

        // 1. Outgoing IPC edge extraction for cross-app graph & intra-app tainted transitions
        if (hasLaunchCall) {
            extractOutgoingIntents(
                classType = classType,
                methodName = methodName,
                instructions = instructions,
                cfg = cfg,
                cfgStrings = cfgStrings,
                cfgClasses = cfgClasses,
                hasIncomingRead = hasIntentReadSource || hasUriReadSource || hasParcelableSource
            )
        }

        // 2. WebView URL injection CFG taint (incoming Intent data/extras -> WebView.load*)
        if (checkWebViewTaint) {
            detectWebViewUrlInjection(classType, methodName, instructions, cfg, cfgStrings)
        }

        // 3. Per-instruction detectors
        for ((index, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            val calleeName = ref.name
            val defClass = ref.definingClass

            when {
                // WebView capability recording (no standalone warning for plain JS/fileAccess)
                defClass == "Landroid/webkit/WebSettings;" && calleeName == "setJavaScriptEnabled" -> {
                    val argReg = DexUtils.getArgReg(instr, 1)
                    if (argReg != null && cfgInts[index]?.get(argReg) == 1) {
                        jsEnabledClasses.add(classType)
                    }
                }

                defClass == "Landroid/webkit/WebSettings;" && calleeName in FILE_ACCESS_METHODS -> {
                    val argReg = DexUtils.getArgReg(instr, 1)
                    if (argReg != null && cfgInts[index]?.get(argReg) == 1) {
                        fileAccessClasses.add(classType)
                    }
                }

                defClass == "Landroid/webkit/WebSettings;" && calleeName in UNIVERSAL_FILE_ACCESS_METHODS -> {
                    val argReg = DexUtils.getArgReg(instr, 1)
                    if (argReg != null && cfgInts[index]?.get(argReg) == 1) {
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
                        cfgInts = cfgInts,
                        intentAnalysis = pendingIntentAnalysis,
                        classType = classType,
                        methodName = methodName
                    )
                }

                // Intent redirection: CFG forward taint from Intent.getParcelableExtra (or Intent.getExtras().getParcelable)
                checkIntentRedirect && isTaintedParcelableSourceAt(
                    instr, defClass, calleeName, index, intentExtrasBundleRegs
                ) -> {
                    if (!isExplicitlyNonIntentParcelable(instructions, cfg, index, ref)) {
                        val sinkMethod = findTaintedIntentLaunchSink(instructions, cfg, index)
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

                // Path traversal: two-stage CFG forward taint (Uri -> File/Path -> open/metadata sink)
                // with canonical-path prefix validation kill
                isProvider && defClass == "Landroid/net/Uri;" && calleeName in URI_PATH_SOURCES -> {
                    val hit = findTaintedFileSink(instructions, cfg, index)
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
     * Track which registers hold a `Bundle` returned by `Intent.getExtras()`, so
     * `intent.getExtras().getParcelable(...)` is treated as an incoming IPC source while
     * `savedInstanceState.getParcelable(...)` and `Fragment.getArguments().getParcelable(...)` are not.
     */
    private fun computeIntentExtrasBundleRegs(
        instructions: List<Instruction>,
        cfg: MethodCFG
    ): Array<Set<Int>?> {
        val result = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val worklist = ArrayDeque<Int>()
        val inWorklist = BooleanArray(instructions.size)

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/content/Intent;" && ref.name == "getExtras") {
                val resReg = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                val start = i + 2
                if (start < instructions.size) {
                    mergeTaint(result, worklist, inWorklist, start, setOf(resReg))
                }
            }
        }

        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            inWorklist[idx] = false
            val pre = result[idx] ?: continue
            if (pre.isEmpty()) continue

            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA)
                else post.remove(ins.registerA)
            } else if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
                if (op.setsWideRegister()) post.remove(ins.registerA + 1)
            }

            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) {
                mergeTaint(result, worklist, inWorklist, s, post)
            }
        }

        return Array(instructions.size) { idx -> result[idx] }
    }

    private fun isTaintedParcelableSourceAt(
        instr: Instruction,
        defClass: String,
        methodName: String,
        index: Int,
        intentExtrasBundleRegs: Array<Set<Int>?>
    ): Boolean {
        if (isDirectIntentParcelableSource(defClass, methodName)) return true
        if (!isBundleParcelableSource(defClass, methodName)) return false
        val bundleArgWord = if (defClass == "Landroidx/core/os/BundleCompat;") 0 else 0
        val bundleReg = DexUtils.getArgReg(instr, bundleArgWord) ?: return false
        val tracked = intentExtrasBundleRegs[index] ?: return false
        return bundleReg in tracked
    }

    private fun isExplicitlyNonIntentParcelable(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        callIndex: Int,
        ref: MethodReference
    ): Boolean {
        val classParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Ljava/lang/Class;" }
        if (classParamIdx < 0) return false
        val isStatic = instructions[callIndex].opcode == Opcode.INVOKE_STATIC ||
            instructions[callIndex].opcode == Opcode.INVOKE_STATIC_RANGE
        val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, classParamIdx)
        val clsReg = DexUtils.getArgReg(instructions[callIndex], wordPos) ?: return false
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
     * Forward CFG register-taint tracking from an incoming `Intent` Parcelable extra
     * to any component launch sink where the tainted register occupies the `Intent` argument slot.
     * Kills taint if the destination is explicitly pinned (`setComponent`, `setClass`, `setClassName`,
     * `setPackage`) before launch.
     */
    private fun findTaintedIntentLaunchSink(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        sourceCallIndex: Int
    ): String? {
        val resultReg = ForwardValueScanner.getMoveResultRegister(instructions, sourceCallIndex) ?: return null
        val startIdx = sourceCallIndex + 2
        if (startIdx >= instructions.size) return null

        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        taintedAt[startIdx] = mutableSetOf(resultReg)
        val worklist = ArrayDeque<Int>()
        worklist.add(startIdx)
        val inWorklist = BooleanArray(instructions.size)
        inWorklist[startIdx] = true

        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            inWorklist[idx] = false
            val pre = taintedAt[idx] ?: continue
            if (pre.isEmpty()) continue

            val instr = instructions[idx]
            val op = instr.opcode
            val post = pre.toMutableSet()

            if (DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction) {
                if (instr.registerB in pre) post.add(instr.registerA)
                else post.remove(instr.registerA)
            } else if (op == Opcode.CHECK_CAST && instr is OneRegisterInstruction && instr is ReferenceInstruction) {
                val targetType = (instr.reference as? TypeReference)?.type
                if (instr.registerA in pre && targetType != null && targetType !in INTENT_COMPATIBLE_TYPES) {
                    post.remove(instr.registerA)
                }
            } else if (instr is ReferenceInstruction) {
                val ref = instr.reference as? MethodReference
                if (ref != null) {
                    val isStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                    // Sanitization kill: pinning component/class/package prevents arbitrary redirection
                    if (ref.definingClass == "Landroid/content/Intent;" &&
                        ref.name in INTENT_PINNING_METHODS
                    ) {
                        val recv = DexUtils.getArgReg(instr, 0)
                        if (recv != null && recv in pre) {
                            post.remove(recv)
                        }
                    }

                    // Check component-launch sinks
                    if (ref.name in LAUNCH_METHODS) {
                        for ((pIdx, pType) in ref.parameterTypes.withIndex()) {
                            val pt = pType.toString()
                            if (pt == "Landroid/content/Intent;" || pt == "[Landroid/content/Intent;") {
                                val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, pIdx)
                                val argReg = DexUtils.getArgReg(instr, wordPos)
                                if (argReg != null && argReg in post) {
                                    return ref.name
                                }
                            }
                        }
                    }

                    // Propagate through Intent copy constructor: new Intent(taintedIntent)
                    if (ref.definingClass == "Landroid/content/Intent;" && ref.name == "<init>" &&
                        ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "Landroid/content/Intent;"
                    ) {
                        val thisReg = DexUtils.getArgReg(instr, 0)
                        val srcReg = DexUtils.getArgReg(instr, 1)
                        if (thisReg != null && srcReg != null && srcReg in pre) {
                            post.add(thisReg)
                        }
                    }

                    // Propagate through Intent.clone() / cloneFilter() / Intent.createChooser(tainted, ...)
                    if (ref.definingClass == "Landroid/content/Intent;" &&
                        (ref.name == "clone" || ref.name == "cloneFilter" || ref.name == "createChooser")
                    ) {
                        val srcReg = DexUtils.getArgReg(instr, 0)
                        val resReg = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (srcReg != null && srcReg in pre && resReg != null) {
                            val nextAfterRes = idx + 2
                            if (nextAfterRes < instructions.size) {
                                mergeTaint(taintedAt, worklist, inWorklist, nextAfterRes, post + resReg)
                            }
                        }
                    }

                    // Propagate through passthrough / null-check helpers (Objects.requireNonNullElseGet,
                    // D8 $$ExternalSyntheticBackport*, Preconditions.checkNotNull, etc.)
                    if (ref.returnType.startsWith("L")) {
                        val passWords = findPassthroughReturnWords(ref, isStatic)
                        if (passWords.isNotEmpty()) {
                            val taintedPass = passWords.any { w ->
                                DexUtils.getArgReg(instr, w)?.let { it in pre } == true
                            }
                            if (taintedPass) {
                                val resReg = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                                if (resReg != null && idx + 2 < instructions.size) {
                                    mergeTaint(taintedAt, worklist, inWorklist, idx + 2, post + resReg)
                                }
                            }
                        }
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) &&
                instr is OneRegisterInstruction
            ) {
                post.remove(instr.registerA)
                if (op.setsWideRegister()) post.remove(instr.registerA + 1)
            }

            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) {
                mergeTaint(taintedAt, worklist, inWorklist, s, post)
            }
        }

        return null
    }

    // ==================== Path Traversal (Two-Stage + Canonicalization Kill) ====================

    private data class FileSinkHit(val sinkName: String, val isOpenSink: Boolean)

    private data class PathTaintState(
        val strRegs: MutableSet<Int> = mutableSetOf(),
        val fileRegs: MutableSet<Int> = mutableSetOf(),
        val canonOrigins: MutableMap<Int, MutableSet<Int>> = mutableMapOf() // canonReg -> source fileRegs
    ) {
        fun copy(): PathTaintState = PathTaintState(
            strRegs = strRegs.toMutableSet(),
            fileRegs = fileRegs.toMutableSet(),
            canonOrigins = canonOrigins.mapValuesTo(mutableMapOf()) { it.value.toMutableSet() }
        )

        fun isEmpty(): Boolean = strRegs.isEmpty() && fileRegs.isEmpty() && canonOrigins.isEmpty()

        fun mergeFrom(other: PathTaintState): Boolean {
            var changed = false
            if (strRegs.addAll(other.strRegs)) changed = true
            if (fileRegs.addAll(other.fileRegs)) changed = true
            for ((k, v) in other.canonOrigins) {
                val dst = canonOrigins.getOrPut(k) { mutableSetOf() }
                if (dst.addAll(v)) changed = true
            }
            return changed
        }
    }

    /**
     * Two-stage CFG forward taint from `Uri.getLastPathSegment()` / `Uri.getPath()` /
     * `Uri.getEncodedPath()` / `Uri.getPathSegments()` inside a `ContentProvider`:
     * - Stage 1 (`strRegs`): tainted path Strings/Lists; killed by `File.getName()` or `..` checks
     * - Stage 2 (`fileRegs`): tainted `File`/`Path` instances constructed from `strRegs`;
     *   killed when `getCanonicalPath()`/`getCanonicalFile()`/`normalize()` is checked with `startsWith()`.
     * - Only fires on actual I/O opens (`PATH_TRAVERSAL_OPEN`) or file metadata probes (`PATH_TRAVERSAL_META`),
     *   never on bare `File.<init>` alone.
     */
    private fun findTaintedFileSink(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        sourceCallIndex: Int
    ): FileSinkHit? {
        val resultReg = ForwardValueScanner.getMoveResultRegister(instructions, sourceCallIndex) ?: return null
        val startIdx = sourceCallIndex + 2
        if (startIdx >= instructions.size) return null

        val states = arrayOfNulls<PathTaintState>(instructions.size)
        states[startIdx] = PathTaintState(strRegs = mutableSetOf(resultReg))
        val worklist = ArrayDeque<Int>()
        worklist.add(startIdx)
        val inWorklist = BooleanArray(instructions.size)
        inWorklist[startIdx] = true

        var metaHit: FileSinkHit? = null

        fun enqueue(target: Int, incoming: PathTaintState) {
            if (target !in states.indices || incoming.isEmpty()) return
            val existing = states[target]
            if (existing == null) {
                states[target] = incoming.copy()
                if (!inWorklist[target]) {
                    worklist.add(target)
                    inWorklist[target] = true
                }
            } else if (existing.mergeFrom(incoming)) {
                if (!inWorklist[target]) {
                    worklist.add(target)
                    inWorklist[target] = true
                }
            }
        }

        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            inWorklist[idx] = false
            val pre = states[idx] ?: continue
            if (pre.isEmpty()) continue

            val instr = instructions[idx]
            val op = instr.opcode
            val post = pre.copy()

            if (DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction) {
                val src = instr.registerB
                val dst = instr.registerA
                if (src in pre.strRegs) post.strRegs.add(dst) else post.strRegs.remove(dst)
                if (src in pre.fileRegs) {
                    post.fileRegs.add(dst)
                    for (origSet in post.canonOrigins.values) {
                        if (src in origSet) origSet.add(dst)
                    }
                } else {
                    post.fileRegs.remove(dst)
                }
                val canonSrc = pre.canonOrigins[src]
                if (canonSrc != null) post.canonOrigins[dst] = canonSrc.toMutableSet() else post.canonOrigins.remove(dst)
            } else if (instr is ReferenceInstruction) {
                val ref = instr.reference as? MethodReference
                if (ref != null) {
                    val dc = ref.definingClass
                    val mn = ref.name
                    val isStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                    // 1. Check actual I/O open sinks (returns immediately — highest priority)
                    val openSink = checkFileOpenSink(instr, ref, isStatic, pre)
                    if (openSink != null) return FileSinkHit(openSink, isOpenSink = true)

                    // 2. Check metadata/oracle sinks on unsanitized tainted File objects
                    if (metaHit == null) {
                        val metaSink = checkFileMetaSink(instr, ref, pre)
                        if (metaSink != null) metaHit = FileSinkHit(metaSink, isOpenSink = false)
                    }

                    // 3. Canonical-path validation kill:
                    //    file.getCanonicalPath() / getCanonicalFile() / path.normalize() -> startsWith(...)
                    if (dc == "Ljava/io/File;" && (mn == "getCanonicalPath" || mn == "getCanonicalFile")) {
                        val recv = DexUtils.getArgReg(instr, 0)
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (recv != null && recv in pre.fileRegs && res != null && idx + 2 < instructions.size) {
                            val nextPost = post.copy()
                            nextPost.canonOrigins.getOrPut(res) { mutableSetOf() }.add(recv)
                            enqueue(idx + 2, nextPost)
                        }
                    } else if (dc == "Ljava/nio/file/Path;" && (mn == "normalize" || mn == "toRealPath")) {
                        val recv = DexUtils.getArgReg(instr, 0)
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (recv != null && recv in pre.fileRegs && res != null && idx + 2 < instructions.size) {
                            val nextPost = post.copy()
                            nextPost.canonOrigins.getOrPut(res) { mutableSetOf() }.add(recv)
                            enqueue(idx + 2, nextPost)
                        }
                    } else if (((dc == "Ljava/io/File;" && (mn == "getPath" || mn == "getAbsolutePath" || mn == "toString")) ||
                            (dc == "Ljava/nio/file/Path;" && mn == "toString")) &&
                        DexUtils.getArgReg(instr, 0)?.let { it in pre.canonOrigins } == true
                    ) {
                        val recv = DexUtils.getArgReg(instr, 0)!!
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        val origins = pre.canonOrigins[recv]
                        if (res != null && origins != null && idx + 2 < instructions.size) {
                            val nextPost = post.copy()
                            nextPost.canonOrigins.getOrPut(res) { mutableSetOf() }.addAll(origins)
                            enqueue(idx + 2, nextPost)
                        }
                    } else if ((dc == "Ljava/lang/String;" || dc == "Ljava/nio/file/Path;") && mn == "startsWith") {
                        val recv = DexUtils.getArgReg(instr, 0)
                        val origins = recv?.let { pre.canonOrigins[it] }
                        if (!origins.isNullOrEmpty()) {
                            // Canonical path prefix check sanitizes the File/Path object and its derived strings
                            post.fileRegs.removeAll(origins)
                            post.canonOrigins.remove(recv)
                        }
                    } else if (dc == "Ljava/io/File;" && mn == "getName") {
                        // File.getName() strips directory separators -> safe basename, do NOT propagate
                    } else if (dc == "Ljava/io/File;" && mn == "<init>") {
                        // Stage 1 -> Stage 2: File.<init>(tainted) or File.<init>(parent, tainted)
                        val thisReg = DexUtils.getArgReg(instr, 0)
                        if (thisReg != null && hasAnyTaintedArg(instr, pre.strRegs, startPos = 1)) {
                            post.fileRegs.add(thisReg)
                        } else if (thisReg != null && hasAnyTaintedArg(instr, pre.fileRegs, startPos = 1)) {
                            post.fileRegs.add(thisReg)
                        }
                    } else if ((dc == "Ljava/nio/file/Paths;" && mn == "get") ||
                        (dc == "Ljava/nio/file/Path;" && mn == "resolve") ||
                        (dc == "Lkotlin/io/FilesKt;" && mn == "resolve") ||
                        (dc == "Ljava/io/File;" && mn == "getAbsoluteFile")
                    ) {
                        if (hasAnyTaintedArg(instr, pre.strRegs) || hasAnyTaintedArg(instr, pre.fileRegs)) {
                            val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                            if (res != null && idx + 2 < instructions.size) {
                                val nextPost = post.copy()
                                nextPost.fileRegs.add(res)
                                enqueue(idx + 2, nextPost)
                            }
                        }
                    } else if ((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "append") {
                        val recv = DexUtils.getArgReg(instr, 0)
                        val arg = DexUtils.getArgReg(instr, 1)
                        if (recv != null && arg != null && (arg in pre.strRegs || recv in pre.strRegs)) {
                            post.strRegs.add(recv)
                            val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                            if (res != null && idx + 2 < instructions.size) {
                                val nextPost = post.copy()
                                nextPost.strRegs.add(res)
                                enqueue(idx + 2, nextPost)
                            }
                        }
                    } else {
                        val propagatesToStr = when {
                            (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "toString" ->
                                DexUtils.getArgReg(instr, 0)?.let { it in pre.strRegs } == true
                            dc == "Ljava/lang/String;" && mn in STRING_PROPAGATION_METHODS ->
                                hasAnyTaintedArg(instr, pre.strRegs)
                            (dc == "Landroid/net/Uri;" || dc == "Ljava/net/URLDecoder;") && mn == "decode" ->
                                hasAnyTaintedArg(instr, pre.strRegs)
                            dc == "Lkotlin/text/StringsKt;" ->
                                hasAnyTaintedArg(instr, pre.strRegs)
                            (dc == "Ljava/util/List;" && mn == "get") ||
                                (dc == "Ljava/util/List;" && mn == "iterator") ||
                                (dc == "Ljava/util/Iterator;" && mn == "next") ->
                                DexUtils.getArgReg(instr, 0)?.let { it in pre.strRegs } == true
                            dc == "Ljava/io/File;" && (mn == "getPath" || mn == "getAbsolutePath") ->
                                DexUtils.getArgReg(instr, 0)?.let { it in pre.fileRegs } == true
                            else -> false
                        }
                        if (propagatesToStr) {
                            val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                            if (res != null && idx + 2 < instructions.size) {
                                val nextPost = post.copy()
                                nextPost.strRegs.add(res)
                                enqueue(idx + 2, nextPost)
                            }
                        }
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && instr is OneRegisterInstruction) {
                val r = instr.registerA
                post.strRegs.remove(r)
                post.fileRegs.remove(r)
                post.canonOrigins.remove(r)
                if (op.setsWideRegister()) {
                    post.strRegs.remove(r + 1)
                    post.fileRegs.remove(r + 1)
                    post.canonOrigins.remove(r + 1)
                }
            }

            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) {
                enqueue(s, post)
            }
        }

        return metaHit
    }

    private fun checkFileOpenSink(
        instr: Instruction,
        ref: MethodReference,
        isStatic: Boolean,
        state: PathTaintState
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
                if (recv != null && recv in state.fileRegs) return "File.$mn"
                false
            }
            else -> false
        }
        if (!isSink) return null

        val combined = state.strRegs + state.fileRegs
        val startWord = if (isStatic) 0 else 1
        var word = startWord
        for (pType in ref.parameterTypes) {
            val argReg = DexUtils.getArgReg(instr, word)
            if (argReg != null && argReg in combined) {
                val shortClass = dc.removePrefix("L").removeSuffix(";").substringAfterLast('/')
                return "$shortClass.$mn"
            }
            val pt = pType.toString()
            word += if (pt == "J" || pt == "D") 2 else 1
        }
        return null
    }

    private fun checkFileMetaSink(
        instr: Instruction,
        ref: MethodReference,
        state: PathTaintState
    ): String? {
        if (ref.definingClass != "Ljava/io/File;") return null
        if (ref.name !in FILE_META_SINKS) return null
        val recv = DexUtils.getArgReg(instr, 0) ?: return null
        return if (recv in state.fileRegs) "File.${ref.name}" else null
    }

    // ==================== WebView URL Injection ====================

    private fun isIncomingIntentDataSource(defClass: String, methodName: String): Boolean =
        when (defClass) {
            "Landroid/content/Intent;" -> methodName in INTENT_DATA_SOURCES
            else -> false
        }

    /**
     * CFG forward taint from incoming `Intent` data/extras into `WebView.loadUrl` /
     * `loadData*` / `postUrl` / `evaluateJavascript`, suppressed when `Uri.getHost()` /
     * `getAuthority()` is allowlist-checked against a constant string.
     */
    private fun detectWebViewUrlInjection(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val extrasBundleAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val hostCheckRegs = arrayOfNulls<MutableSet<Int>>(instructions.size)

        val worklist = ArrayDeque<Int>()
        val inWorklist = BooleanArray(instructions.size)

        var anySeed = false
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/content/Intent;") continue
            val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
            val start = i + 2
            if (start >= instructions.size) continue
            when {
                ref.name == "getExtras" -> {
                    mergeTaint(extrasBundleAt, worklist, inWorklist, start, setOf(res))
                    anySeed = true
                }
                ref.name in INTENT_DATA_SOURCES -> {
                    mergeTaint(taintedAt, worklist, inWorklist, start, setOf(res))
                    anySeed = true
                }
            }
        }
        if (!anySeed) return

        var hasHostAllowlistCheck = false
        val hits = linkedSetOf<String>()

        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            inWorklist[idx] = false
            val preT = taintedAt[idx] ?: mutableSetOf()
            val preB = extrasBundleAt[idx] ?: mutableSetOf()
            val preH = hostCheckRegs[idx] ?: mutableSetOf()
            if (preT.isEmpty() && preB.isEmpty() && preH.isEmpty()) continue

            val instr = instructions[idx]
            val op = instr.opcode
            val postT = preT.toMutableSet()
            val postB = preB.toMutableSet()
            val postH = preH.toMutableSet()

            if (DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction) {
                if (instr.registerB in preT) postT.add(instr.registerA) else postT.remove(instr.registerA)
                if (instr.registerB in preB) postB.add(instr.registerA) else postB.remove(instr.registerA)
                if (instr.registerB in preH) postH.add(instr.registerA) else postH.remove(instr.registerA)
            } else if (instr is ReferenceInstruction) {
                val ref = instr.reference as? MethodReference
                if (ref != null) {
                    val dc = ref.definingClass
                    val mn = ref.name

                    // Check WebView load sinks
                    if (mn in WEBVIEW_LOAD_METHODS && isWebViewClass(dc)) {
                        val arg1 = DexUtils.getArgReg(instr, 1)
                        val arg2 = if (mn == "loadDataWithBaseURL") DexUtils.getArgReg(instr, 2) else null
                        if ((arg1 != null && arg1 in preT) || (arg2 != null && arg2 in preT)) {
                            hits.add("WebView.$mn()")
                        }
                    }

                    // Track host allowlist checks on tainted Uri
                    if (dc == "Landroid/net/Uri;" && (mn == "getHost" || mn == "getAuthority")) {
                        val recv = DexUtils.getArgReg(instr, 0)
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (recv != null && recv in preT && res != null && idx + 2 < instructions.size) {
                            mergeTaint(hostCheckRegs, worklist, inWorklist, idx + 2, postH + res)
                        }
                    }
                    if ((dc == "Ljava/lang/String;" && (mn == "equals" || mn == "equalsIgnoreCase" || mn == "endsWith")) ||
                        (dc == "Lkotlin/jvm/internal/Intrinsics;" && mn == "areEqual") ||
                        (dc == "Lkotlin/text/StringsKt;" && (mn == "equals" || mn == "equals\$default" || mn == "endsWith" || mn == "endsWith\$default"))
                    ) {
                        val r0 = DexUtils.getArgReg(instr, 0)
                        val r1 = DexUtils.getArgReg(instr, 1)
                        val s0 = r0?.let { cfgStrings[idx]?.get(it) }
                        val s1 = r1?.let { cfgStrings[idx]?.get(it) }
                        val isEndsWith = mn == "endsWith" || mn == "endsWith\$default"
                        val hostInArg0 = r0 != null && r0 in preH && s1 != null && (!isEndsWith || s1.startsWith("."))
                        val hostInArg1 = r1 != null && r1 in preH && s0 != null && (!isEndsWith || s0.startsWith("."))
                        if (hostInArg0 || hostInArg1) {
                            hasHostAllowlistCheck = true
                        }
                    }
                    if ((dc == "Ljava/util/Set;" || dc == "Ljava/util/List;" || dc == "Ljava/util/Collection;") &&
                        mn == "contains"
                    ) {
                        val r1 = DexUtils.getArgReg(instr, 1)
                        if (r1 != null && r1 in preH) hasHostAllowlistCheck = true
                    }

                    // Intent.getExtras().getString(...) -> tainted
                    if ((dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                        (mn == "getString" || mn == "getCharSequence")
                    ) {
                        val recv = DexUtils.getArgReg(instr, 0)
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (recv != null && recv in preB && res != null && idx + 2 < instructions.size) {
                            mergeTaint(taintedAt, worklist, inWorklist, idx + 2, postT + res)
                        }
                    }

                    // StringBuilder / StringBuffer propagation
                    if ((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "append") {
                        val recv = DexUtils.getArgReg(instr, 0)
                        val arg = DexUtils.getArgReg(instr, 1)
                        if (recv != null && arg != null && (arg in preT || recv in preT)) {
                            postT.add(recv)
                            val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                            if (res != null && idx + 2 < instructions.size) {
                                mergeTaint(taintedAt, worklist, inWorklist, idx + 2, postT + res)
                            }
                        }
                    }

                    // String / Uri transforms and passthrough null-check helpers
                    val isStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE
                    val propagates = when {
                        (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "toString" ->
                            DexUtils.getArgReg(instr, 0)?.let { it in preT } == true
                        dc == "Ljava/lang/String;" && mn in STRING_PROPAGATION_METHODS ->
                            hasAnyTaintedArg(instr, preT)
                        dc == "Ljava/lang/CharSequence;" && mn == "toString" ->
                            DexUtils.getArgReg(instr, 0)?.let { it in preT } == true
                        dc == "Landroid/net/Uri;" && mn in URI_TO_WEBVIEW_PROPAGATION ->
                            hasAnyTaintedArg(instr, preT)
                        dc == "Ljava/net/URLDecoder;" && mn == "decode" ->
                            hasAnyTaintedArg(instr, preT)
                        dc == "Lkotlin/text/StringsKt;" ->
                            hasAnyTaintedArg(instr, preT)
                        ref.returnType.startsWith("L") -> {
                            val passWords = findPassthroughReturnWords(ref, isStatic)
                            passWords.any { w -> DexUtils.getArgReg(instr, w)?.let { it in preT } == true }
                        }
                        else -> false
                    }
                    if (propagates) {
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (res != null && idx + 2 < instructions.size) {
                            mergeTaint(taintedAt, worklist, inWorklist, idx + 2, postT + res)
                        }
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && instr is OneRegisterInstruction) {
                val r = instr.registerA
                postT.remove(r); postB.remove(r); postH.remove(r)
                if (op.setsWideRegister()) {
                    postT.remove(r + 1); postB.remove(r + 1); postH.remove(r + 1)
                }
            }

            for (s in cfg.successors[idx]) {
                if (postT.isNotEmpty()) mergeTaint(taintedAt, worklist, inWorklist, s, postT)
                if (postB.isNotEmpty()) mergeTaint(extrasBundleAt, worklist, inWorklist, s, postB)
                if (postH.isNotEmpty()) mergeTaint(hostCheckRegs, worklist, inWorklist, s, postH)
            }
        }

        if (hits.isNotEmpty() && !hasHostAllowlistCheck) {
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
     * `bindService`, `sendBroadcast*`) using CFG object-ID tracking on the `Intent` argument.
     * Intra-app `Context`-bound (`Intent(ctx, Cls)`, `setClass`, `ComponentName(ctx, ...)`) and
     * `Context.getPackageName()`-bound calls are recognized and excluded from cross-app edges.
     */
    private fun extractOutgoingIntents(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        cfgClasses: Array<Map<Int, String>?>,
        hasIncomingRead: Boolean
    ) {
        val regObjectsAt = cfg.computeObjectIds(
            allocateUnknownCallResults = true
        ) { _, prev, prevRef, pre ->
            if (prevRef.definingClass == "Landroid/content/Intent;" &&
                prevRef.returnType == "Landroid/content/Intent;"
            ) {
                DexUtils.getArgReg(prev, 0)?.let { pre[it] }
            } else null
        }

        // Optional lightweight incoming-data register taint (to mark carriesIncomingData on putExtra/setData)
        val incomingTaintedAt = if (hasIncomingRead) {
            computeSimpleIncomingTaint(instructions, cfg)
        } else null

        val ownPkg = packageName.ifEmpty { null }
        // Track ComponentName(pkg, cls) / ComponentName(ctx, Cls) object IDs
        val compNameTargets = mutableMapOf<Int, ComponentNameTarget>()
        val intentAccByObj = mutableMapOf<Int, OutgoingTargetAcc>()

        for ((i, instr) in instructions.withIndex()) {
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
                        val p = pReg?.let { cfgStrings[i]?.get(it) } ?: if (isOwn) ownPkg else null
                        val c = cReg?.let { cfgStrings[i]?.get(it) }
                        if (p != null || c != null || isOwn) {
                            ComponentNameTarget(p, resolveClassName(p, c), isOwn || (ownPkg != null && p == ownPkg))
                        } else null
                    }
                    listOf("Landroid/content/Context;", "Ljava/lang/Class;") -> {
                        val cls = DexUtils.getArgReg(instr, 2)?.let { cfgClasses[i]?.get(it) }
                        ComponentNameTarget(ownPkg, cls?.let(::smaliToJava), isOwnPackageBound = true)
                    }
                    listOf("Landroid/content/Context;", "Ljava/lang/String;") -> {
                        val c = DexUtils.getArgReg(instr, 2)?.let { cfgStrings[i]?.get(it) }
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
                            val act = aReg?.let { cfgStrings[i]?.get(it) }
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
                            val act = aReg?.let { cfgStrings[i]?.get(it) }
                            val isTainted = taintedHere != null &&
                                ((aReg != null && aReg in taintedHere) || (uReg != null && uReg in taintedHere))
                            for (id in intentIds) {
                                val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                                if (act != null) acc.actions.add(act)
                                if (isTainted) acc.carriesIncomingData = true
                            }
                        }
                        listOf("Landroid/content/Context;", "Ljava/lang/Class;") -> {
                            val cls = DexUtils.getArgReg(instr, 2)?.let { cfgClasses[i]?.get(it) }
                            for (id in intentIds) {
                                val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                                acc.isOwnPackageBound = true
                                if (ownPkg != null) acc.targetPackages.add(ownPkg)
                                if (cls != null) acc.targetComponents.add(smaliToJava(cls))
                            }
                        }
                        listOf("Ljava/lang/String;", "Landroid/net/Uri;", "Landroid/content/Context;", "Ljava/lang/Class;") -> {
                            val act = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                            val uReg = DexUtils.getArgReg(instr, 2)
                            val cls = DexUtils.getArgReg(instr, 4)?.let { cfgClasses[i]?.get(it) }
                            val isTainted = uReg != null && taintedHere != null && uReg in taintedHere
                            for (id in intentIds) {
                                val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                                acc.isOwnPackageBound = true
                                if (ownPkg != null) acc.targetPackages.add(ownPkg)
                                if (act != null) acc.actions.add(act)
                                if (cls != null) acc.targetComponents.add(smaliToJava(cls))
                                if (isTainted) acc.carriesIncomingData = true
                            }
                        }
                    }
                }
                "setAction" -> {
                    val aReg = DexUtils.getArgReg(instr, 1)
                    val act = aReg?.let { cfgStrings[i]?.get(it) }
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
                    val pkg = pReg?.let { cfgStrings[i]?.get(it) } ?: if (isOwn) ownPkg else null
                    if (isOwn || !pkg.isNullOrEmpty()) {
                        for (id in intentIds) {
                            val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                            if (isOwn || (ownPkg != null && pkg == ownPkg)) acc.isOwnPackageBound = true
                            if (!pkg.isNullOrEmpty()) acc.targetPackages.add(pkg)
                        }
                    }
                }
                "setClass" -> {
                    val cls = DexUtils.getArgReg(instr, 2)?.let { cfgClasses[i]?.get(it) }
                    for (id in intentIds) {
                        val acc = intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }
                        acc.isOwnPackageBound = true
                        if (ownPkg != null) acc.targetPackages.add(ownPkg)
                        if (cls != null) acc.targetComponents.add(smaliToJava(cls))
                    }
                }
                "setClassName" -> {
                    val params = ref.parameterTypes.map { it.toString() }
                    if (params == listOf("Ljava/lang/String;", "Ljava/lang/String;")) {
                        val pReg = DexUtils.getArgReg(instr, 1)
                        val isOwn = pReg != null && isOwnPackageReg(instructions, cfg, i, pReg)
                        val pkg = pReg?.let { cfgStrings[i]?.get(it) } ?: if (isOwn) ownPkg else null
                        val cls = DexUtils.getArgReg(instr, 2)?.let { cfgStrings[i]?.get(it) }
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
                        val cls = DexUtils.getArgReg(instr, 2)?.let { cfgStrings[i]?.get(it) }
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
                    val mime = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                    if (!mime.isNullOrEmpty()) {
                        for (id in intentIds) {
                            intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }.mimeTypes.add(mime)
                        }
                    }
                }
                "putExtra", "putExtras", "setData", "setDataAndType" -> {
                    if (mn == "putExtra") {
                        val key = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                        if (!key.isNullOrEmpty()) {
                            for (id in intentIds) {
                                intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }.extraKeys.add(key)
                            }
                        }
                    } else if (mn == "setDataAndType") {
                        val mime = DexUtils.getArgReg(instr, 2)?.let { cfgStrings[i]?.get(it) }
                        if (!mime.isNullOrEmpty()) {
                            for (id in intentIds) {
                                intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }.mimeTypes.add(mime)
                            }
                        }
                    }
                    if (taintedHere != null && hasAnyTaintedArg(instr, taintedHere, startPos = 1)) {
                        for (id in intentIds) {
                            intentAccByObj.getOrPut(id) { OutgoingTargetAcc() }.carriesIncomingData = true
                        }
                    }
                }
            }
        }

        // Emit cross-app / implicit OutgoingIntentInfo strictly at actual launch / send calls
        for ((i, instr) in instructions.withIndex()) {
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
                            val targetSmali = "L${c.replace('.', '/')};"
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
                                val targetSmali = "L${c.replace('.', '/')};"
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
                isContextClass(prevRef.definingClass)
        }
    }

    private fun isContextClass(className: String): Boolean {
        if (className in KNOWN_CONTEXT_CLASSES) return true
        var current: String? = className
        val visited = mutableSetOf<String>()
        while (current != null && visited.add(current)) {
            if (current in KNOWN_CONTEXT_CLASSES) return true
            current = classHierarchy[current]
        }
        return false
    }

    /**
     * Returns the argument word offsets of [ref] that can flow directly to its return value
     * (e.g. `Objects.requireNonNullElseGet`, `Preconditions.checkNotNull`, or D8 synthetic
     * `$$ExternalSyntheticBackport*` helpers analyzed via CFG parameter tracking).
     */
    private fun findPassthroughReturnWords(ref: MethodReference, isStatic: Boolean): Set<Int> {
        val dc = ref.definingClass
        val mn = ref.name
        if (dc == "Ljava/util/Objects;") {
            return when (mn) {
                "requireNonNull", "requireNonNullElseGet" -> setOf(0)
                "requireNonNullElse" -> setOf(0, 1)
                else -> emptySet()
            }
        }
        if ((dc == "Lcom/google/common/base/Preconditions;" ||
                dc == "Lcom/google/android/gms/common/internal/Preconditions;") &&
            mn == "checkNotNull"
        ) {
            return setOf(0)
        }
        if (classIndex.isEmpty() || DexUtils.isFrameworkClass(dc)) return emptySet()

        val key = "$dc->$mn(${ref.parameterTypes.joinToString("")})${ref.returnType}|$isStatic"
        passthroughParamCache[key]?.let { return it }

        val cls = classIndex[dc] ?: return emptySet<Int>().also { passthroughParamCache[key] = it }
        val method = cls.methods.firstOrNull { m ->
            m.name == mn &&
                m.returnType == ref.returnType &&
                m.parameterTypes.size == ref.parameterTypes.size &&
                m.parameterTypes.zip(ref.parameterTypes).all { (a, b) -> a.toString() == b.toString() }
        } ?: return emptySet<Int>().also { passthroughParamCache[key] = it }

        val impl = method.implementation ?: return emptySet<Int>().also { passthroughParamCache[key] = it }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty() || instrs.size > 40) {
            return emptySet<Int>().also { passthroughParamCache[key] = it }
        }

        val mStatic = (method.accessFlags and 0x0008) != 0
        var totalWords = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            totalWords += if (s == "J" || s == "D") 2 else 1
        }
        val firstParamReg = impl.registerCount - totalWords
        if (firstParamReg < 0) return emptySet<Int>().also { passthroughParamCache[key] = it }

        val initParams = mutableMapOf<Int, Int>()
        var word = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            if (s.startsWith("L") || s.startsWith("[")) {
                initParams[firstParamReg + word] = word
            }
            word += if (s == "J" || s == "D") 2 else 1
        }
        if (initParams.isEmpty()) return emptySet<Int>().also { passthroughParamCache[key] = it }

        val cfg = MethodCFG(instrs, impl.tryBlocks)
        val paramAt = cfg.computeParamRegisters(initParams)
        val returnedWords = linkedSetOf<Int>()
        for ((idx, ins) in instrs.withIndex()) {
            if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction) {
                paramAt[idx]?.get(ins.registerA)?.let { returnedWords.add(it) }
            }
        }
        return returnedWords.also { passthroughParamCache[key] = it }
    }

    private fun computeSimpleIncomingTaint(
        instructions: List<Instruction>,
        cfg: MethodCFG
    ): Array<Set<Int>?> {
        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val worklist = ArrayDeque<Int>()
        val inWorklist = BooleanArray(instructions.size)

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val isSource = (ref.definingClass == "Landroid/content/Intent;" &&
                (ref.name in INTENT_DATA_SOURCES || ref.name == "getExtras" || ref.name == "getParcelableExtra")) ||
                (ref.definingClass == "Landroid/net/Uri;" && ref.name in URI_INCOMING_DATA_SOURCES)
            if (isSource) {
                val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) {
                    mergeTaint(taintedAt, worklist, inWorklist, i + 2, setOf(res))
                }
            }
        }

        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            inWorklist[idx] = false
            val pre = taintedAt[idx] ?: continue
            if (pre.isEmpty()) continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
            } else if (ins is ReferenceInstruction) {
                val ref = ins.reference as? MethodReference
                if (ref != null) {
                    val dc = ref.definingClass
                    val mn = ref.name
                    val isStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE
                    if ((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "append") {
                        val recv = DexUtils.getArgReg(ins, 0)
                        val arg = DexUtils.getArgReg(ins, 1)
                        if (recv != null && arg != null && (arg in pre || recv in pre)) {
                            post.add(recv)
                            val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                            if (res != null && idx + 2 < instructions.size) {
                                mergeTaint(taintedAt, worklist, inWorklist, idx + 2, post + res)
                            }
                        }
                    } else {
                        val propagates = when {
                            (dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                                (mn == "getString" || mn == "getCharSequence" || mn == "get" || mn == "getParcelable") ->
                                DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                            (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "toString" ->
                                DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                            dc == "Ljava/lang/String;" && mn in STRING_PROPAGATION_METHODS ->
                                hasAnyTaintedArg(ins, pre)
                            dc == "Landroid/net/Uri;" && mn in URI_TO_WEBVIEW_PROPAGATION ->
                                hasAnyTaintedArg(ins, pre)
                            ref.returnType.startsWith("L") -> {
                                val passWords = findPassthroughReturnWords(ref, isStatic)
                                passWords.any { w -> DexUtils.getArgReg(ins, w)?.let { it in pre } == true }
                            }
                            else -> false
                        }
                        if (propagates) {
                            val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                            if (res != null && idx + 2 < instructions.size) {
                                mergeTaint(taintedAt, worklist, inWorklist, idx + 2, post + res)
                            }
                        }
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
                if (op.setsWideRegister()) post.remove(ins.registerA + 1)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) {
                mergeTaint(taintedAt, worklist, inWorklist, s, post)
            }
        }

        return Array(instructions.size) { idx -> taintedAt[idx] }
    }

    // ==================== PendingIntent Mutability ====================

    private data class LocalIntentExplicitness(
        val regObjectsAt: Array<Map<Int, Set<Int>>?>,
        val localIntentAllocIds: Set<Int>,
        val explicitIntentIds: Set<Int>
    )

    private fun analyzeLocalIntentExplicitness(
        instructions: List<Instruction>,
        cfg: MethodCFG
    ): LocalIntentExplicitness {
        val localIntentIds = mutableSetOf<Int>()
        for ((i, instr) in instructions.withIndex()) {
            if (instr.opcode == Opcode.NEW_INSTANCE && instr is ReferenceInstruction &&
                (instr.reference as? TypeReference)?.type == "Landroid/content/Intent;"
            ) {
                localIntentIds.add(i)
            }
        }
        if (localIntentIds.isEmpty()) {
            return LocalIntentExplicitness(arrayOfNulls(instructions.size), emptySet(), emptySet())
        }

        val regObjectsAt = cfg.computeObjectIds(
            allocateUnknownCallResults = true
        ) { _, prev, prevRef, pre ->
            if (prevRef.definingClass == "Landroid/content/Intent;" &&
                prevRef.returnType == "Landroid/content/Intent;"
            ) {
                DexUtils.getArgReg(prev, 0)?.let { pre[it] }
            } else null
        }

        val explicitIds = mutableSetOf<Int>()
        val copyEdges = mutableMapOf<Int, MutableSet<Int>>()

        for ((i, instr) in instructions.withIndex()) {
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
        cfgInts: Array<Map<Int, Int>?>,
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

        val flags = cfgInts[index]?.get(flagReg) ?: return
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

    // ==================== Helpers ====================

    private fun hasAnyTaintedArg(instr: Instruction, tainted: Set<Int>, startPos: Int = 0): Boolean {
        val count = DexUtils.getArgCount(instr)
        for (pos in startPos until count) {
            val reg = DexUtils.getArgReg(instr, pos) ?: break
            if (reg in tainted) return true
        }
        return false
    }

    private fun mergeTaint(
        taintedAt: Array<MutableSet<Int>?>,
        worklist: ArrayDeque<Int>,
        inWorklist: BooleanArray,
        targetIdx: Int,
        incoming: Set<Int>
    ) {
        if (targetIdx !in taintedAt.indices) return
        val existing = taintedAt[targetIdx]
        if (existing == null) {
            taintedAt[targetIdx] = incoming.toMutableSet()
            if (!inWorklist[targetIdx]) {
                worklist.add(targetIdx)
                inWorklist[targetIdx] = true
            }
        } else if (existing.addAll(incoming)) {
            if (!inWorklist[targetIdx]) {
                worklist.add(targetIdx)
                inWorklist[targetIdx] = true
            }
        }
    }

    private fun isContentProviderClass(className: String): Boolean {
        var current: String? = className
        val visited = mutableSetOf<String>()
        while (current != null && visited.add(current)) {
            if (current == "Landroid/content/ContentProvider;" ||
                current == "Landroid/provider/DocumentsProvider;"
            ) return true
            current = classHierarchy[current]
        }
        return false
    }

    private fun isWebViewClass(className: String): Boolean {
        if (className == "Landroid/webkit/WebView;") return true
        var current: String? = className
        val visited = mutableSetOf<String>()
        while (current != null && visited.add(current)) {
            if (current == "Landroid/webkit/WebView;") return true
            current = classHierarchy[current]
        }
        return false
    }

    private fun smaliToJava(smali: String): String =
        smali.removePrefix("L").removeSuffix(";").replace('/', '.')

    private fun resolveClassName(pkg: String?, cls: String?): String? {
        if (cls.isNullOrEmpty()) return null
        return if (cls.startsWith(".") && !pkg.isNullOrEmpty()) "$pkg$cls" else cls
    }

    companion object {
        private const val FLAG_MUTABLE = 0x02000000
        private const val FLAG_IMMUTABLE = 0x04000000

        private val PENDING_INTENT_FACTORY_METHODS = setOf(
            "getActivity", "getBroadcast", "getService", "getForegroundService"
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

        private val URI_TO_WEBVIEW_PROPAGATION = setOf(
            "parse", "decode", "toString", "getQueryParameter", "getPath", "getFragment", "getSchemeSpecificPart"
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

        private val INTENT_PINNING_METHODS = setOf(
            "setComponent", "setClass", "setClassName", "setPackage"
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

        private val STRING_PROPAGATION_METHODS = setOf(
            "concat", "trim", "strip", "substring", "replace", "replaceAll", "replaceFirst",
            "toLowerCase", "toUpperCase", "format", "valueOf"
        )

        private val KNOWN_CONTEXT_CLASSES = setOf(
            "Landroid/content/Context;",
            "Landroid/content/ContextWrapper;",
            "Landroid/app/Application;",
            "Landroid/app/Activity;",
            "Landroid/app/Service;",
            "Landroidx/activity/ComponentActivity;",
            "Landroidx/fragment/app/FragmentActivity;",
            "Landroidx/appcompat/app/AppCompatActivity;"
        )
    }
}
