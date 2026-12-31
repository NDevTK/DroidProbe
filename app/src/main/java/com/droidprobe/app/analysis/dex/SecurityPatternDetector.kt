package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference

/**
 * Detects security-relevant bytecode patterns during DEX pass 2 using CFG dataflow
 * and forward register taint tracking (no fixed instruction-window proximity guesses):
 * - WebSettings.setJavaScriptEnabled(true) via CFG int dataflow
 * - WebSettings.setAllowFileAccess*(true) via CFG int dataflow
 * - Intent redirection: CFG forward taint from getParcelableExtra / getParcelable
 *   into startActivity / startService / sendBroadcast Intent argument slot
 * - Path traversal: CFG forward taint from Uri.getLastPathSegment() / Uri.getPath()
 *   in a ContentProvider / DocumentsProvider into a filesystem sink (File, FileInputStream,
 *   FileOutputStream, ParcelFileDescriptor.open, Paths.get, AssetManager.open)
 */
class SecurityPatternDetector(
    private val classHierarchy: Map<String, String>
) {
    data class DetectedPattern(
        val category: String,
        val detail: String,
        val sourceClass: String,
        val sourceMethod: String?
    )

    private val results = mutableListOf<DetectedPattern>()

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
        var hasParcelableSource = false
        var hasPathSource = false
        var hasPendingIntent = false
        var hasSslProceed = false
        for (instr in instructions) {
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            if (dc == "Landroid/webkit/WebSettings;" &&
                (mn == "setJavaScriptEnabled" || mn in FILE_ACCESS_METHODS)
            ) {
                hasWebSettings = true
            } else if (isParcelableExtraSource(dc, mn)) {
                hasParcelableSource = true
            } else if (isProvider && dc == "Landroid/net/Uri;" &&
                (mn == "getLastPathSegment" || mn == "getPath")
            ) {
                hasPathSource = true
            } else if (dc == "Landroid/app/PendingIntent;" && mn in PENDING_INTENT_FACTORY_METHODS) {
                hasPendingIntent = true
            } else if (dc == "Landroid/webkit/SslErrorHandler;" && mn == "proceed") {
                hasSslProceed = true
            }
        }
        if (!hasWebSettings && !hasParcelableSource && !hasPathSource && !hasPendingIntent && !hasSslProceed) return

        val cfg by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfg ?: MethodCFG(instructions, tryBlocks) }
        val cfgInts by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgInts ?: cfg.computeIntRegisters() }
        val pendingIntentAnalysis by lazy(LazyThreadSafetyMode.NONE) {
            analyzeLocalIntentExplicitness(instructions, cfg)
        }

        for ((index, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            val calleeName = ref.name
            val defClass = ref.definingClass

            when {
                // WebView JavaScript enabled (CFG int dataflow)
                defClass == "Landroid/webkit/WebSettings;" && calleeName == "setJavaScriptEnabled" -> {
                    val argReg = DexUtils.getArgReg(instr, 1)
                    if (argReg != null && cfgInts[index]?.get(argReg) == 1) {
                        results.add(
                            DetectedPattern(
                                category = "WEBVIEW_JS_ENABLED",
                                detail = "setJavaScriptEnabled(true)",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        )
                    }
                }

                // WebView file access (CFG int dataflow)
                defClass == "Landroid/webkit/WebSettings;" && calleeName in FILE_ACCESS_METHODS -> {
                    val argReg = DexUtils.getArgReg(instr, 1)
                    if (argReg != null && cfgInts[index]?.get(argReg) == 1) {
                        results.add(
                            DetectedPattern(
                                category = "WEBVIEW_FILE_ACCESS",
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

                // Intent redirection: CFG forward taint from getParcelableExtra -> launch sink
                isParcelableExtraSource(defClass, calleeName) -> {
                    if (!isExplicitlyNonIntentParcelable(instructions, cfg, index, ref)) {
                        val sinkMethod = findTaintedIntentLaunchSink(instructions, cfg, index)
                        if (sinkMethod != null) {
                            results.add(
                                DetectedPattern(
                                    category = "INTENT_REDIRECTION",
                                    detail = "$calleeName result flows into $sinkMethod()",
                                    sourceClass = classType,
                                    sourceMethod = methodName
                                )
                            )
                        }
                    }
                }

                // Path traversal: CFG forward taint from Uri.getLastPathSegment/getPath -> filesystem sink
                isProvider && defClass == "Landroid/net/Uri;" &&
                    (calleeName == "getLastPathSegment" || calleeName == "getPath") -> {
                    val sink = findTaintedFileSink(instructions, cfg, index)
                    if (sink != null) {
                        results.add(
                            DetectedPattern(
                                category = "PATH_TRAVERSAL",
                                detail = "Uri.$calleeName() flows into $sink in ContentProvider",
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

    private fun isParcelableExtraSource(defClass: String, methodName: String): Boolean {
        return when (defClass) {
            "Landroid/content/Intent;", "Landroidx/core/content/IntentCompat;" ->
                methodName == "getParcelableExtra"
            "Landroid/os/Bundle;", "Landroidx/core/os/BundleCompat;" ->
                methodName == "getParcelable"
            else -> false
        }
    }

    /**
     * For typed overloads like `getParcelableExtra(String, Class)` or `IntentCompat.getParcelableExtra(Intent, String, Class)`,
     * reject immediately when the Class literal is provably NOT `Intent` (e.g. `Uri::class.java`).
     */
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
     * Forward CFG register-taint tracking from a `getParcelableExtra`/`getParcelable` call
     * to any component launch sink where the tainted value occupies the `Intent` argument slot.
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

            // Propagate move-object
            if (DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction) {
                if (instr.registerB in pre) post.add(instr.registerA)
                else post.remove(instr.registerA)
            } else if (op == Opcode.CHECK_CAST && instr is OneRegisterInstruction && instr is ReferenceInstruction) {
                // Kill taint if cast proves this Parcelable is NOT an Intent (e.g. Uri, custom Parcelable)
                val targetType = (instr.reference as? TypeReference)?.type
                if (instr.registerA in pre && targetType != null && targetType !in INTENT_COMPATIBLE_TYPES) {
                    post.remove(instr.registerA)
                }
            } else if (instr is ReferenceInstruction) {
                val ref = instr.reference as? MethodReference
                if (ref != null) {
                    val isStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                    // Check component-launch sinks: verify a tainted register is passed as an Intent parameter!
                    if (ref.name in LAUNCH_METHODS) {
                        for ((pIdx, pType) in ref.parameterTypes.withIndex()) {
                            val pt = pType.toString()
                            if (pt == "Landroid/content/Intent;" || pt == "[Landroid/content/Intent;") {
                                val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, pIdx)
                                val argReg = DexUtils.getArgReg(instr, wordPos)
                                if (argReg != null && argReg in pre) {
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
                        val srcWord = if (isStatic) 0 else 0
                        val srcReg = DexUtils.getArgReg(instr, srcWord)
                        val resReg = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (srcReg != null && srcReg in pre && resReg != null) {
                            // Propagate to move-result-object instruction directly
                            val nextAfterRes = idx + 2
                            if (nextAfterRes < instructions.size) {
                                mergeTaint(taintedAt, worklist, inWorklist, nextAfterRes, post + resReg)
                            }
                        }
                    }
                }
            }

            // Kill overwritten register (for non-move instructions that write a register)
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

    /**
     * Forward CFG register-taint tracking from `Uri.getLastPathSegment()` / `Uri.getPath()`
     * inside a ContentProvider into a filesystem sink.
     */
    private fun findTaintedFileSink(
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
            } else if (instr is ReferenceInstruction) {
                val ref = instr.reference as? MethodReference
                if (ref != null) {
                    val dc = ref.definingClass
                    val mn = ref.name
                    val isStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                    // Check filesystem sinks
                    val sinkName = checkFilesystemSink(instr, ref, isStatic, pre)
                    if (sinkName != null) return sinkName

                    // Propagate through StringBuilder.append(tainted)
                    if ((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "append") {
                        val recv = DexUtils.getArgReg(instr, 0)
                        val arg = DexUtils.getArgReg(instr, 1)
                        if (recv != null && arg != null && (arg in pre || recv in pre)) {
                            post.add(recv)
                            val resReg = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                            if (resReg != null && idx + 2 < instructions.size) {
                                mergeTaint(taintedAt, worklist, inWorklist, idx + 2, post + resReg)
                            }
                        }
                    }

                    // Propagate through StringBuilder.toString(), String transforms, Uri.decode, URLDecoder.decode
                    val propagatesToResult = when {
                        (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "toString" ->
                            DexUtils.getArgReg(instr, 0)?.let { it in pre } == true
                        dc == "Ljava/lang/String;" && mn in STRING_PROPAGATION_METHODS ->
                            hasAnyTaintedArg(instr, pre)
                        (dc == "Landroid/net/Uri;" || dc == "Ljava/net/URLDecoder;") && mn == "decode" ->
                            hasAnyTaintedArg(instr, pre)
                        dc == "Lkotlin/text/StringsKt;" ->
                            hasAnyTaintedArg(instr, pre)
                        else -> false
                    }
                    if (propagatesToResult) {
                        val resReg = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (resReg != null && idx + 2 < instructions.size) {
                            mergeTaint(taintedAt, worklist, inWorklist, idx + 2, post + resReg)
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

    private fun checkFilesystemSink(
        instr: Instruction,
        ref: MethodReference,
        isStatic: Boolean,
        tainted: Set<Int>
    ): String? {
        val dc = ref.definingClass
        val mn = ref.name
        val isSink = when {
            dc == "Ljava/io/File;" && mn == "<init>" -> true
            dc == "Ljava/io/FileInputStream;" && mn == "<init>" -> true
            dc == "Ljava/io/FileOutputStream;" && mn == "<init>" -> true
            dc == "Ljava/io/RandomAccessFile;" && mn == "<init>" -> true
            dc == "Landroid/os/ParcelFileDescriptor;" && mn == "open" -> true
            dc == "Ljava/nio/file/Paths;" && mn == "get" -> true
            dc == "Ljava/nio/file/Path;" && mn == "resolve" -> true
            dc == "Landroid/content/res/AssetManager;" && (mn == "open" || mn == "openFd" || mn == "openNonAssetFd") -> true
            dc == "Lkotlin/io/FilesKt;" && mn == "resolve" -> true
            else -> false
        }
        if (!isSink) return null

        val startWord = if (isStatic) 0 else 1
        var word = startWord
        for (pType in ref.parameterTypes) {
            val argReg = DexUtils.getArgReg(instr, word)
            if (argReg != null && argReg in tainted) {
                val shortClass = dc.removePrefix("L").removeSuffix(";").substringAfterLast('/')
                return "$shortClass.$mn"
            }
            val pt = pType.toString()
            word += if (pt == "J" || pt == "D") 2 else 1
        }
        return null
    }

    private fun hasAnyTaintedArg(instr: Instruction, tainted: Set<Int>): Boolean {
        val count = DexUtils.getArgCount(instr)
        for (pos in 0 until count) {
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

    private data class LocalIntentExplicitness(
        val regObjectsAt: Array<Map<Int, Set<Int>>?>,
        val localIntentAllocIds: Set<Int>,
        val explicitIntentIds: Set<Int>
    )

    /**
     * Track locally-allocated `Intent` objects (`new-instance Landroid/content/Intent;`) via CFG
     * object IDs and determine which ones are made explicit (`Intent(ctx, Cls)`, `setClass`,
     * `setClassName`, `setComponent`, `setPackage`, or `Intent(explicitIntent)` copy).
     */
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
        val copyEdges = mutableMapOf<Int, MutableSet<Int>>() // srcId -> dstIds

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
                                    // If source Intent was not locally allocated (came from param/field/call),
                                    // conservatively treat the copy as explicit to avoid false positives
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

        // Propagate explicitness across Intent(Intent) copy edges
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

        // Only flag when every object ID reaching the Intent argument is a locally-allocated
        // implicit Intent (none marked explicit via setClass/setComponent/setPackage/Intent(ctx, Cls))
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

    companion object {
        private const val FLAG_MUTABLE = 0x02000000
        private const val FLAG_IMMUTABLE = 0x04000000

        private val PENDING_INTENT_FACTORY_METHODS = setOf(
            "getActivity", "getBroadcast", "getService", "getForegroundService"
        )

        private val FILE_ACCESS_METHODS = setOf(
            "setAllowFileAccess",
            "setAllowFileAccessFromFileURLs",
            "setAllowUniversalAccessFromFileURLs"
        )

        private val LAUNCH_METHODS = setOf(
            "startActivity", "startActivityForResult", "startActivities",
            "startService", "startForegroundService",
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
    }
}
