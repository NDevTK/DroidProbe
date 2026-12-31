package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference

/**
 * Inter-procedural DEX bytecode security analyzer complementing [SecurityPatternDetector].
 *
 * Uses CFG forward/backward dataflow and 1-hop method summaries to detect:
 * - **URI-Permission Grant / Intent Result Proxy** (`INTENT_RESULT_PROXY`): exported Activity
 *   echoing `getIntent()` (directly or via instance field) or an implicit `startActivityForResult`
 *   result back through `setResult(resultCode, intent)`.
 * - **Untrusted Dynamic Code Loading** (`UNTRUSTED_PACKAGE_CODE_LOAD`, `EXTERNAL_DEX_LOAD`):
 *   `createPackageContext(pkg, CONTEXT_INCLUDE_CODE)` without signature verification, and
 *   `DexClassLoader`/`PathClassLoader`/`System.load` fed from external storage or untrusted Intent/Uri.
 * - **Inter-procedural Arbitrary File Write & External URI Copy** (`ARBITRARY_FILE_WRITE`,
 *   `UNTRUSTED_URI_EXTERNAL_COPY`): incoming `Intent`/`Uri`/`_display_name` flowing across 1-hop
 *   source/sink helpers into file creation/write sinks without canonical-path validation, or
 *   `onActivityResult` `Uri` copied via `openInputStream` into external cache/storage.
 * - **Weak Cryptography** (`WEAK_CRYPTO_ECB`, `HARDCODED_CRYPTO_KEY`): `Cipher.getInstance` using
 *   ECB (or bare `"AES"`/`"DES"`/`"DESede"`/`"Blowfish"`) and `SecretKeySpec` fed from constant bytes.
 * - **Unsafe Deserialization / Parcelable Reflection** (`UNSAFE_DESERIALIZATION`): `Parcel.readString`
 *   flowing into `Class.forName`, or `ObjectInputStream.readObject` deleting files / executing commands.
 * - **Credential Logging** (`CREDENTIAL_LOG_LEAK`): dynamic password/credential values logged via `Log.*`.
 * - **Hardcoded Auth Credentials** (`HARDCODED_AUTH_CREDENTIALS`): password-verification method
 *   comparing input against constant strings or a constant-populated credential Map.
 * - **SharedPreferences-Bridged Network URL Hijacking** (`TAINTED_PREF_NETWORK_URL`): incoming
 *   Intent/Uri parameter written to `SharedPreferences` key `k` and read back into Retrofit `@Url`
 *   or HTTP client URL sinks.
 */
class DeepBytecodeSecurityAnalyzer(
    private val classHierarchy: Map<String, String>,
    private val classIndex: Map<String, DexBackedClassDef>,
    private val staticUriFields: Map<String, String> = emptyMap()
) {
    private val patterns = mutableListOf<SecurityPatternDetector.DetectedPattern>()
    private val seen = mutableSetOf<String>()

    // Activity class -> fields holding incoming getIntent()
    private val getIntentFieldsByActivity = mutableMapOf<String, MutableSet<String>>()
    // Activity classes that call startActivityForResult on an implicit Intent (directly or via inner class)
    private val implicitResultActivities = mutableSetOf<String>()
    // Deferred setResult / external-copy sites (resolved in finalizeAndGetResults after all classes are scanned)
    private data class DeferredSetResult(
        val classType: String,
        val methodName: String,
        val kind: String, // "FIELD", "ON_ACTIVITY_RESULT"
        val ownerActivitySmali: String,
        val fieldKey: String? = null
    )
    private val deferredSetResults = mutableListOf<DeferredSetResult>()

    private data class DeferredExternalCopy(
        val activitySmali: String,
        val methodName: String,
        val helperDesc: String
    )
    private val deferredExternalCopies = mutableListOf<DeferredExternalCopy>()

    // Cross-method SharedPreferences-bridged URL hijacking
    private data class PrefTaintSource(val sourceClass: String, val sourceMethod: String)
    private data class PrefUrlSink(val sinkClass: String, val sinkMethod: String, val sinkApi: String)
    private val taintedPrefWrites = mutableMapOf<String, MutableList<PrefTaintSource>>()
    private val prefNetworkUrlReads = mutableMapOf<String, MutableList<PrefUrlSink>>()

    // Inter-component sensitive data -> implicit Intent leak tracking
    private val sensitiveFields = mutableSetOf<String>() // "Lclass;->field"
    private val sensitiveInsertedUris = mutableSetOf<String>() // normalized content:// URI or authority
    private data class CursorFieldWrite(val uri: String, val fieldKey: String)
    private val cursorFieldWrites = mutableListOf<CursorFieldWrite>()
    private var hasSensitiveOrderedBroadcastResult = false

    private data class DeferredImplicitSensitiveSend(
        val sourceClass: String,
        val sourceMethod: String,
        val launchMethod: String,
        val action: String?,
        val kind: String, // "FIELD", "RESULT_DATA"
        val fieldKey: String? = null
    )
    private val deferredImplicitSends = mutableListOf<DeferredImplicitSensitiveSend>()

    // Caches for 1-hop helper summaries & static string field resolution
    private val staticStringFieldCache = mutableMapOf<String, String?>()
    private val prefSetterCache = mutableMapOf<String, Pair<Int, String>?>() // methodKey -> (paramWord, prefKey)
    private val prefGetterCache = mutableMapOf<String, String?>() // methodKey -> prefKey
    private val sourceHelperCache = mutableMapOf<String, Pair<Int, String>?>() // methodKey -> (paramWord, sourceDesc)
    private val fileSinkHelperCache = mutableMapOf<String, Pair<Int, String>?>() // methodKey -> (paramWord, sinkDesc)
    private val extCopyHelperCache = mutableMapOf<String, Int?>() // methodKey -> uriParamWord
    private val sensitiveGetterCache = mutableMapOf<String, Boolean>()
    private val constCredMapCache = mutableMapOf<String, List<Pair<String, String>>>()
    private val sigCheckCache = mutableMapOf<String, Boolean>()
    private val retrofitUrlParamsCache = mutableMapOf<String, Set<Int>>()

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val classType = classDef.type
        val isActivity = isSubclassOf(classType, "Landroid/app/Activity;")
        val isProvider = isSubclassOf(classType, "Landroid/content/ContentProvider;") ||
            isSubclassOf(classType, "Landroid/provider/DocumentsProvider;")
        val isSerializable = implementsSerializable(classDef)

        if (isSerializable) {
            detectSerializableNativeFinalize(classDef, methodContexts)
        }

        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue

            // Fast pre-scan of opcodes/callees in this method
            var hasSetResult = false
            var hasGetIntent = false
            var hasStartActForResult = false
            var hasCreatePkgCtx = false
            var hasDexOrLibLoad = false
            var hasCipher = false
            var hasSecretKeySpec = false
            var hasClassForName = false
            var hasLogCall = false
            var hasIncomingOrUri = false
            var hasPrefOp = false
            var hasNetUrlSink = false
            var hasFileOrCopyCall = false
            var hasAppHelperCall = false
            var hasSqlSink = false
            var hasLaunchCall = false
            var hasSensitiveOrChannelOp = false

            val isOnActivityResult = method.name == "onActivityResult" &&
                method.parameterTypes.map { it.toString() } == listOf("I", "I", "Landroid/content/Intent;")
            val isReadObject = method.name == "readObject" &&
                method.parameterTypes.map { it.toString() } == listOf("Ljava/io/ObjectInputStream;")
            val isParcelMethod = method.parameterTypes.any { it.toString() == "Landroid/os/Parcel;" }
            val isAuthVerifyMethod = method.returnType == "Z" && isAuthVerifyMethodName(method.name)

            for (ins in instructions) {
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = ref.definingClass
                val mn = ref.name
                when {
                    mn == "setResult" && ref.parameterTypes.size == 2 &&
                        ref.parameterTypes[1].toString() == "Landroid/content/Intent;" -> hasSetResult = true
                    mn == "getIntent" && ref.parameterTypes.isEmpty() -> hasGetIntent = true
                    mn == "startActivityForResult" -> hasStartActForResult = true
                    mn == "createPackageContext" && ref.parameterTypes.size == 2 -> hasCreatePkgCtx = true
                    (dc in DEX_CLASSLOADER_TYPES && mn == "<init>") ||
                        (dc == "Ljava/lang/System;" && mn == "load") -> hasDexOrLibLoad = true
                    dc == "Ljavax/crypto/Cipher;" && mn == "getInstance" -> hasCipher = true
                    dc == "Ljavax/crypto/spec/SecretKeySpec;" && mn == "<init>" -> hasSecretKeySpec = true
                    dc == "Ljava/lang/Class;" && mn == "forName" -> hasClassForName = true
                    dc == "Landroid/util/Log;" && mn in LOG_METHODS -> hasLogCall = true
                    (dc == "Landroid/content/Intent;" && (mn in INTENT_DATA_SOURCES || mn == "getExtras" || mn == "getParcelableExtra")) ||
                        (dc == "Landroid/net/Uri;" && mn in URI_INCOMING_SOURCES) -> hasIncomingOrUri = true
                    (dc == "Landroid/content/SharedPreferences\$Editor;" && mn == "putString") ||
                        (dc == "Landroid/content/SharedPreferences;" && mn == "getString") -> hasPrefOp = true
                    (dc == "Lokhttp3/Request\$Builder;" && mn == "url") ||
                        (dc == "Lretrofit2/Retrofit\$Builder;" && mn == "baseUrl") ||
                        (dc == "Ljava/net/URL;" && mn == "<init>") -> hasNetUrlSink = true
                    (dc in FILE_WRITE_SINK_CLASSES) ||
                        (dc == "Landroid/content/ContentResolver;" && (mn == "openOutputStream" || mn == "openInputStream")) ||
                        (dc == "Landroid/os/ParcelFileDescriptor;" && mn == "open") -> hasFileOrCopyCall = true
                    (dc == "Landroid/database/sqlite/SQLiteDatabase;" && mn in SQL_SINK_METHODS) ||
                        (dc == "Landroid/database/sqlite/SQLiteQueryBuilder;" && mn == "appendWhere") -> hasSqlSink = true
                }
                if (mn in LAUNCH_METHODS) hasLaunchCall = true
                if (isDirectSensitiveSourceCall(dc, mn) ||
                    mn == "setResultData" || mn == "getResultData" ||
                    (dc == "Landroid/content/ContentResolver;" && (mn == "insert" || mn == "query"))
                ) {
                    hasSensitiveOrChannelOp = true
                }
                if (!DexUtils.isFrameworkClass(dc)) {
                    hasAppHelperCall = true
                    if (findRetrofitUrlParamWords(ref).isNotEmpty()) hasNetUrlSink = true
                }
            }

            val isIntentEntryMethod = method.name == "onHandleIntent" ||
                method.name == "onStartCommand" ||
                method.name == "onReceive"
            if (!hasSetResult && !hasGetIntent && !hasStartActForResult && !hasCreatePkgCtx &&
                !hasDexOrLibLoad && !hasCipher && !hasSecretKeySpec && !hasClassForName &&
                !hasLogCall && !hasIncomingOrUri && !hasPrefOp && !hasNetUrlSink &&
                !hasSqlSink && !hasLaunchCall && !hasSensitiveOrChannelOp &&
                !isOnActivityResult && !isReadObject && !isAuthVerifyMethod && !isIntentEntryMethod
            ) {
                continue
            }

            val cfg by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks) }
            val cfgInts by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgInts ?: cfg.computeIntRegisters() }
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgStrings ?: cfg.computeStringRegisters() }

            if (isActivity && hasGetIntent) {
                recordGetIntentFieldWrites(classType, instructions, cfg)
            }
            if (hasStartActForResult) {
                recordImplicitStartActivityForResult(classType, instructions, cfg)
            }
            if (hasSetResult) {
                detectIntentResultProxy(classType, method, impl, instructions, cfg, isOnActivityResult)
            }
            if (hasCreatePkgCtx) {
                detectUntrustedPackageCodeLoad(classType, method.name, instructions, cfgInts)
            }
            if (hasDexOrLibLoad) {
                detectExternalDexLoad(classType, method.name, instructions, cfg, cfgStrings)
            }
            if (hasCipher) {
                detectWeakCipherMode(classType, method.name, instructions, cfg, cfgStrings)
            }
            if (hasSecretKeySpec) {
                detectHardcodedCryptoKey(classType, method.name, instructions, cfg, cfgStrings)
            }
            if (isParcelMethod && hasClassForName) {
                detectParcelUnsafeReflection(classType, method.name, instructions, cfg)
            }
            if (isReadObject) {
                detectUnsafeReadObject(classType, method.name, instructions, cfg)
            }
            if (hasLogCall) {
                detectCredentialLogLeak(classType, method.name, instructions, cfg, cfgStrings)
            }
            if (isAuthVerifyMethod) {
                detectHardcodedAuthCredentials(classType, method, impl, instructions, cfg, cfgStrings)
            }
            if (isProvider && hasSqlSink && hasIncomingOrUri) {
                detectContentProviderSqlInjection(classType, method.name, instructions, cfg)
            }
            if (!isProvider && (hasIncomingOrUri || isOnActivityResult || isIntentEntryMethod) &&
                (hasFileOrCopyCall || hasAppHelperCall)
            ) {
                detectInterproceduralFileFlows(classType, method, impl, instructions, cfg, cfgInts, isOnActivityResult)
            }
            if ((hasIncomingOrUri || method.parameterTypes.any { it.toString() == "Landroid/net/Uri;" || it.toString() == "Landroid/content/Intent;" }) &&
                (hasPrefOp || hasAppHelperCall)
            ) {
                recordTaintedPrefWrites(classType, method, impl, instructions, cfg, cfgStrings)
            }
            if (hasNetUrlSink && (hasPrefOp || hasAppHelperCall)) {
                recordPrefNetworkUrlReads(classType, method.name, instructions, cfg, cfgStrings)
            }
            if (hasLaunchCall || hasSensitiveOrChannelOp) {
                analyzeSensitiveImplicitIntentsAndChannels(classType, method.name, instructions, cfg, cfgStrings)
            }
        }
    }

    /**
     * Resolve cross-method / cross-class findings (deferred `setResult` checks, external URI copies,
     * SharedPreferences-bridged URL hijacking, and inter-component sensitive implicit Intents)
     * and return all detected patterns.
     */
    fun finalizeAndGetResults(): List<SecurityPatternDetector.DetectedPattern> {
        for (d in deferredSetResults) {
            when (d.kind) {
                "FIELD" -> {
                    val actFields = getIntentFieldsByActivity[d.ownerActivitySmali].orEmpty()
                    if (d.fieldKey != null && d.fieldKey in actFields) {
                        addPattern(
                            category = "INTENT_RESULT_PROXY",
                            detail = "setResult() echoes stored incoming getIntent() field back to caller",
                            sourceClass = d.ownerActivitySmali,
                            sourceMethod = d.methodName
                        )
                    }
                }
                "ON_ACTIVITY_RESULT" -> {
                    if (d.ownerActivitySmali in implicitResultActivities) {
                        addPattern(
                            category = "INTENT_RESULT_PROXY",
                            detail = "onActivityResult() proxies implicit startActivityForResult() Intent directly into setResult()",
                            sourceClass = d.ownerActivitySmali,
                            sourceMethod = d.methodName
                        )
                    }
                }
            }
        }

        for (c in deferredExternalCopies) {
            if (c.activitySmali in implicitResultActivities) {
                addPattern(
                    category = "UNTRUSTED_URI_EXTERNAL_COPY",
                    detail = "onActivityResult() copies untrusted returned Uri from implicit startActivityForResult() via ${c.helperDesc} into external storage",
                    sourceClass = c.activitySmali,
                    sourceMethod = c.methodName
                )
            }
        }

        for ((prefKey, sources) in taintedPrefWrites) {
            val sinks = prefNetworkUrlReads[prefKey] ?: continue
            val src = sources.first()
            for (sink in sinks) {
                addPattern(
                    category = "TAINTED_PREF_NETWORK_URL",
                    detail = "Incoming Intent/Uri data stored in SharedPreferences[\"$prefKey\"] (${shortClass(src.sourceClass)}) flows into ${sink.sinkApi}",
                    sourceClass = src.sourceClass,
                    sourceMethod = src.sourceMethod
                )
            }
        }

        // Propagate sensitive data inserted into a ContentProvider URI -> Cursor.getString() field writes
        if (sensitiveInsertedUris.isNotEmpty() && cursorFieldWrites.isNotEmpty()) {
            for (cw in cursorFieldWrites) {
                if (cw.uri in sensitiveInsertedUris || extractUriAuthority(cw.uri)?.let { it in sensitiveInsertedUris } == true) {
                    sensitiveFields.add(cw.fieldKey)
                }
            }
        }

        for (s in deferredImplicitSends) {
            val matched = when (s.kind) {
                "RESULT_DATA" -> hasSensitiveOrderedBroadcastResult
                "FIELD" -> s.fieldKey != null && s.fieldKey in sensitiveFields
                else -> false
            }
            if (matched) {
                val actNote = s.action?.let { " [$it]" } ?: ""
                val srcDesc = if (s.kind == "RESULT_DATA") "ordered broadcast result data" else "stored sensitive field"
                addPattern(
                    category = "SENSITIVE_DATA_IN_IMPLICIT_INTENT",
                    detail = "${s.launchMethod}() sends $srcDesc in an implicit unprotected Intent$actNote",
                    sourceClass = s.sourceClass,
                    sourceMethod = s.sourceMethod
                )
            }
        }

        return patterns.toList()
    }

    // ==================== 1. URI-Permission Grant / Intent Result Proxy ====================

    private fun recordGetIntentFieldWrites(
        activitySmali: String,
        instructions: List<Instruction>,
        cfg: MethodCFG
    ) {
        val getIntentRegs = computeTaintFromMethodCalls(instructions, cfg) { ref ->
            ref.name == "getIntent" && ref.parameterTypes.isEmpty()
        }
        for ((i, ins) in instructions.withIndex()) {
            if (ins.opcode == Opcode.IPUT_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                val fRef = ins.reference as? FieldReference ?: continue
                if (fRef.type != "Landroid/content/Intent;") continue
                if (getIntentRegs[i]?.contains(ins.registerA) == true) {
                    getIntentFieldsByActivity.getOrPut(fRef.definingClass) { mutableSetOf() }
                        .add("${fRef.definingClass}->${fRef.name}")
                    getIntentFieldsByActivity.getOrPut(activitySmali) { mutableSetOf() }
                        .add("${fRef.definingClass}->${fRef.name}")
                }
            }
        }
    }

    private fun recordImplicitStartActivityForResult(
        classType: String,
        instructions: List<Instruction>,
        cfg: MethodCFG
    ) {
        val localAllocIds = mutableSetOf<Int>()
        for ((i, ins) in instructions.withIndex()) {
            if (ins.opcode == Opcode.NEW_INSTANCE && ins is ReferenceInstruction &&
                (ins.reference as? TypeReference)?.type == "Landroid/content/Intent;"
            ) {
                localAllocIds.add(i)
            }
        }
        if (localAllocIds.isEmpty()) return

        val regObjs = cfg.computeObjectIds(allocateUnknownCallResults = true) { _, prev, prevRef, pre ->
            if (prevRef.definingClass == "Landroid/content/Intent;" && prevRef.returnType == "Landroid/content/Intent;") {
                DexUtils.getArgReg(prev, 0)?.let { pre[it] }
            } else null
        }

        val explicitIds = mutableSetOf<Int>()
        for ((i, ins) in instructions.withIndex()) {
            val pre = regObjs[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/content/Intent;") continue
            val ids = DexUtils.getArgReg(ins, 0)?.let { pre[it] } ?: continue
            if ((ref.name == "<init>" && ref.parameterTypes.any { it.toString() == "Ljava/lang/Class;" }) ||
                ref.name in setOf("setClass", "setClassName", "setComponent", "setPackage")
            ) {
                explicitIds.addAll(ids)
            }
        }

        for ((i, ins) in instructions.withIndex()) {
            val pre = regObjs[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name != "startActivityForResult") continue
            val intentParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Landroid/content/Intent;" }
            if (intentParamIdx < 0) continue
            val isStatic = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
            val word = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, intentParamIdx)
            val intentReg = DexUtils.getArgReg(ins, word) ?: continue
            val ids = pre[intentReg] ?: continue
            if (ids.any { it in localAllocIds && it !in explicitIds }) {
                if (isSubclassOf(ref.definingClass, "Landroid/app/Activity;")) {
                    implicitResultActivities.add(ref.definingClass)
                }
                if (isSubclassOf(classType, "Landroid/app/Activity;")) {
                    implicitResultActivities.add(classType)
                } else {
                    var outer = classType
                    while (outer.contains('$')) {
                        outer = outer.substring(0, outer.lastIndexOf('$')) + ";"
                        if (isSubclassOf(outer, "Landroid/app/Activity;")) {
                            implicitResultActivities.add(outer)
                            break
                        }
                    }
                }
            }
        }
    }

    private fun detectIntentResultProxy(
        classType: String,
        method: DexBackedMethod,
        impl: com.android.tools.smali.dexlib2.iface.MethodImplementation,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        isOnActivityResult: Boolean
    ) {
        val getIntentRegs = computeTaintFromMethodCalls(instructions, cfg) { ref ->
            ref.name == "getIntent" && ref.parameterTypes.isEmpty()
        }

        val onActivityResultDataRegs = if (isOnActivityResult) {
            val firstParam = impl.registerCount - 4 // this(0), reqCode(1), resCode(2), data(3)
            if (firstParam >= 0) computeTaintFromSeedRegs(instructions, cfg, setOf(firstParam + 3)) else null
        } else null

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name != "setResult" || ref.parameterTypes.size != 2 ||
                ref.parameterTypes[1].toString() != "Landroid/content/Intent;"
            ) continue
            val isStatic = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
            if (isStatic) continue
            val intentReg = DexUtils.getArgReg(ins, 2) ?: continue

            // Case A: direct getIntent() echoed into setResult()
            if (getIntentRegs[i]?.contains(intentReg) == true) {
                addPattern(
                    category = "INTENT_RESULT_PROXY",
                    detail = "Activity echoes incoming getIntent() directly into setResult(), exposing private ContentProvider URI grants",
                    sourceClass = classType,
                    sourceMethod = method.name
                )
                continue
            }

            // Case B: onActivityResult(req, res, data) passes data unmodified into setResult()
            if (onActivityResultDataRegs != null && onActivityResultDataRegs[i]?.contains(intentReg) == true) {
                deferredSetResults.add(
                    DeferredSetResult(
                        classType = classType,
                        methodName = method.name,
                        kind = "ON_ACTIVITY_RESULT",
                        ownerActivitySmali = classType
                    )
                )
                continue
            }

            // Case C: Activity field written from getIntent() and later passed into setResult() (e.g. Button listener)
            for (defIdx in cfg.findReachingDefs(i, intentReg)) {
                val def = instructions[defIdx]
                if (def.opcode == Opcode.IGET_OBJECT && def is ReferenceInstruction) {
                    val fRef = def.reference as? FieldReference ?: continue
                    if (fRef.type == "Landroid/content/Intent;") {
                        deferredSetResults.add(
                            DeferredSetResult(
                                classType = classType,
                                methodName = method.name,
                                kind = "FIELD",
                                ownerActivitySmali = fRef.definingClass,
                                fieldKey = "${fRef.definingClass}->${fRef.name}"
                            )
                        )
                    }
                }
            }
        }
    }

    // ==================== 2. Untrusted Dynamic Code Loading ====================

    private fun detectUntrustedPackageCodeLoad(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfgInts: Array<Map<Int, Int>?>
    ) {
        var hasClassLoaderUse = false
        for (ins in instructions) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name == "getClassLoader" || ref.name == "loadClass") {
                hasClassLoaderUse = true
                break
            }
        }

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name != "createPackageContext" || ref.parameterTypes.size != 2) continue
            val flagsReg = DexUtils.getArgReg(ins, 2) ?: continue
            val flags = cfgInts[i]?.get(flagsReg) ?: continue
            val includesCode = (flags and 0x1) != 0
            val ignoresSecurity = (flags and 0x2) != 0
            if (!includesCode || (!ignoresSecurity && !hasClassLoaderUse)) continue

            if (!hasSignatureVerificationInMethodOrCallees(instructions)) {
                addPattern(
                    category = "UNTRUSTED_PACKAGE_CODE_LOAD",
                    detail = "createPackageContext(..., 0x${flags.toString(16)}) loads executable code from another package without signature verification",
                    sourceClass = classType,
                    sourceMethod = methodName
                )
            }
        }
    }

    private fun hasSignatureVerificationInMethodOrCallees(instructions: List<Instruction>): Boolean {
        if (containsSignatureCheck(instructions)) return true
        for (ins in instructions) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (DexUtils.isFrameworkClass(ref.definingClass)) continue
            val key = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})"
            val cached = sigCheckCache[key]
            if (cached != null) {
                if (cached) return true
                continue
            }
            val target = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
            val hasCheck = target?.implementation?.instructions?.toList()?.let(::containsSignatureCheck) ?: false
            sigCheckCache[key] = hasCheck
            if (hasCheck) return true
        }
        return false
    }

    private fun containsSignatureCheck(instructions: List<Instruction>): Boolean {
        for (ins in instructions) {
            if (ins !is ReferenceInstruction) continue
            when (val r = ins.reference) {
                is MethodReference -> {
                    val dc = r.definingClass
                    val mn = r.name
                    if ((dc == "Landroid/content/pm/PackageManager;" &&
                            (mn == "checkSignatures" || mn == "hasSigningCertificate")) ||
                        dc == "Landroid/content/pm/SigningInfo;" ||
                        dc == "Landroid/content/pm/Signature;" ||
                        (dc == "Lcom/google/android/gms/common/GoogleSignatureVerifier;" &&
                            mn.contains("GoogleSigned"))
                    ) {
                        return true
                    }
                }
                is FieldReference -> {
                    if (r.definingClass == "Landroid/content/pm/PackageInfo;" &&
                        (r.name == "signingInfo" || r.name == "signatures")
                    ) {
                        return true
                    }
                }
            }
        }
        return false
    }

    private fun detectExternalDexLoad(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val worklist = ArrayDeque<Int>()
        val inWorklist = BooleanArray(instructions.size)

        // Seed external storage paths & incoming Intent/Uri paths
        for ((i, ins) in instructions.withIndex()) {
            when {
                (ins.opcode == Opcode.CONST_STRING || ins.opcode == Opcode.CONST_STRING_JUMBO) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val s = (ins.reference as? com.android.tools.smali.dexlib2.iface.reference.StringReference)?.string ?: continue
                    if (isExternalStoragePathLiteral(s)) {
                        for (succ in cfg.successors[i]) {
                            mergeIntSet(taintedAt, worklist, inWorklist, succ, setOf(ins.registerA))
                        }
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val isUntrustedPathSource = isExternalStorageApi(ref.definingClass, ref.name) ||
                        (ref.definingClass == "Landroid/content/Intent;" && ref.name in INTENT_DATA_SOURCES) ||
                        (ref.definingClass == "Landroid/net/Uri;" && ref.name in URI_INCOMING_SOURCES)
                    if (isUntrustedPathSource) {
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                        if (i + 2 < instructions.size) {
                            mergeIntSet(taintedAt, worklist, inWorklist, i + 2, setOf(res))
                        }
                    }
                }
            }
        }

        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            inWorklist[idx] = false
            val pre = taintedAt[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
            } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                val dc = ref.definingClass
                val mn = ref.name
                val isStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                // Check sinks: DexClassLoader/PathClassLoader/BaseDexClassLoader.<init>(dexPath, ...) or System.load(path)
                if (dc in DEX_CLASSLOADER_TYPES && mn == "<init>") {
                    val dexPathReg = DexUtils.getArgReg(ins, 1)
                    if (dexPathReg != null && dexPathReg in pre) {
                        val lit = cfgStrings[idx]?.get(dexPathReg)?.let { " (\"$it\")" } ?: ""
                        addPattern(
                            category = "EXTERNAL_DEX_LOAD",
                            detail = "${shortClass(dc)} loads executable code from world-writable external storage or untrusted path$lit",
                            sourceClass = classType,
                            sourceMethod = methodName
                        )
                        return
                    }
                } else if (dc == "Ljava/lang/System;" && mn == "load") {
                    val pathReg = DexUtils.getArgReg(ins, 0)
                    if (pathReg != null && pathReg in pre) {
                        addPattern(
                            category = "EXTERNAL_DEX_LOAD",
                            detail = "System.load() loads native library from external storage or untrusted path",
                            sourceClass = classType,
                            sourceMethod = methodName
                        )
                        return
                    }
                }

                // Propagate through File.<init>, File.getAbsolutePath/getPath/toString, StringBuilder, String ops
                if (dc == "Ljava/io/File;" && mn == "<init>") {
                    val fileReg = DexUtils.getArgReg(ins, 0)
                    if (fileReg != null && hasAnyRegIn(ins, pre, startPos = 1)) {
                        post.add(fileReg)
                    }
                } else if ((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "append") {
                    val recv = DexUtils.getArgReg(ins, 0)
                    if (recv != null && hasAnyRegIn(ins, pre, startPos = 0)) {
                        post.add(recv)
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (res != null && idx + 2 < instructions.size) {
                            mergeIntSet(taintedAt, worklist, inWorklist, idx + 2, post + res)
                        }
                    }
                } else if ((dc == "Ljava/io/File;" && mn in setOf("getAbsolutePath", "getPath", "toString", "getCanonicalPath")) ||
                    ((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "toString") ||
                    (dc == "Ljava/lang/String;" && mn in setOf("concat", "trim", "replace", "substring", "valueOf"))
                ) {
                    if (hasAnyRegIn(ins, pre, startPos = if (isStatic) 0 else 0)) {
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (res != null && idx + 2 < instructions.size) {
                            mergeIntSet(taintedAt, worklist, inWorklist, idx + 2, post + res)
                        }
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) {
                mergeIntSet(taintedAt, worklist, inWorklist, s, post)
            }
        }
    }

    // ==================== 3. Inter-Procedural Arbitrary File Write & External URI Copy ====================

    private fun detectInterproceduralFileFlows(
        classType: String,
        method: DexBackedMethod,
        impl: com.android.tools.smali.dexlib2.iface.MethodImplementation,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgInts: Array<Map<Int, Int>?>,
        isOnActivityResult: Boolean
    ) {
        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val incomingIntentRegs = mutableSetOf<Int>()
        val incomingUriAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val worklist = ArrayDeque<Int>()
        val inWorklist = BooleanArray(instructions.size)
        val uriWorklist = ArrayDeque<Int>()
        val uriInWorklist = BooleanArray(instructions.size)

        // Seed Intent parameters on onHandleIntent(Intent) / onActivityResult(int, int, Intent)
        val isStatic = (method.accessFlags and 0x0008) != 0
        var totalWords = if (isStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            totalWords += if (s == "J" || s == "D") 2 else 1
        }
        val firstParamReg = impl.registerCount - totalWords
        if (firstParamReg >= 0) {
            var word = if (isStatic) 0 else 1
            for (pt in method.parameterTypes) {
                val s = pt.toString()
                if (s == "Landroid/content/Intent;") {
                    incomingIntentRegs.add(firstParamReg + word)
                } else if (s == "Landroid/net/Uri;") {
                    mergeIntSet(incomingUriAt, uriWorklist, uriInWorklist, 0, setOf(firstParamReg + word))
                }
                word += if (s == "J" || s == "D") 2 else 1
            }
        }

        // Propagate incoming Intent/Uri registers and extract tainted filename/File registers
        val intentParamTaint = if (incomingIntentRegs.isNotEmpty()) {
            computeTaintFromSeedRegs(instructions, cfg, incomingIntentRegs)
        } else null
        val getIntentTaint = computeTaintFromMethodCalls(instructions, cfg) { ref ->
            ref.name == "getIntent" && ref.parameterTypes.isEmpty()
        }

        fun isIntentRegAt(idx: Int, reg: Int): Boolean =
            intentParamTaint?.get(idx)?.contains(reg) == true || getIntentTaint[idx]?.contains(reg) == true

        // First seed incoming Uri registers from Intent.getData() and Intent.getParcelableExtra("android.intent.extra.STREAM" / Uri)
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            if (dc == "Landroid/content/Intent;" &&
                (mn == "getData" || mn == "getParcelableExtra")
            ) {
                val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) {
                    mergeIntSet(incomingUriAt, uriWorklist, uriInWorklist, i + 2, setOf(res))
                }
            }
        }
        propagateUriRegisters(instructions, cfg, incomingUriAt, uriWorklist, uriInWorklist)

        // Check UNTRUSTED_URI_EXTERNAL_COPY in onActivityResult (deferred until implicit startActivityForResult is verified)
        if (isOnActivityResult) {
            for ((i, ins) in instructions.withIndex()) {
                val uriSet = incomingUriAt[i] ?: continue
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
                if (!DexUtils.isFrameworkClass(ref.definingClass)) {
                    val uriParamWord = findExternalCopyHelperUriWord(ref, isSt)
                    if (uriParamWord != null) {
                        val argReg = DexUtils.getArgReg(ins, uriParamWord)
                        if (argReg != null && argReg in uriSet) {
                            deferredExternalCopies.add(
                                DeferredExternalCopy(
                                    activitySmali = classType,
                                    methodName = method.name,
                                    helperDesc = "${shortClass(ref.definingClass)}.${ref.name}()"
                                )
                            )
                        }
                    }
                }
            }
        }

        // Seed file/path taint from direct Intent/Uri reads AND 1-hop source helpers (getDumpFile, getFilename)
        val extrasBundleRegs = computeTaintFromMethodCalls(instructions, cfg) { ref ->
            ref.definingClass == "Landroid/content/Intent;" && ref.name == "getExtras"
        }

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE

            val directSource = (dc == "Landroid/content/Intent;" && mn in setOf("getStringExtra", "getCharSequenceExtra", "getDataString")) ||
                ((dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                    mn in setOf("getString", "get", "getSerializable", "getParcelable") &&
                    DexUtils.getArgReg(ins, 0)?.let { extrasBundleRegs[i]?.contains(it) } == true) ||
                (dc == "Landroid/net/Uri;" && mn in setOf("getLastPathSegment", "getPath", "getEncodedPath", "getQueryParameter"))

            if (directSource) {
                val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) {
                    mergeIntSet(taintedAt, worklist, inWorklist, i + 2, setOf(res))
                }
                continue
            }

            // 1-hop source helper receiving an incoming Intent or Uri (e.g. getDumpFile(Intent): File, getFilename(Uri): String)
            if (!DexUtils.isFrameworkClass(dc) &&
                (ref.returnType == "Ljava/lang/String;" || ref.returnType == "Ljava/io/File;")
            ) {
                val summary = summarizeSourceHelper(ref, isSt) ?: continue
                val argReg = DexUtils.getArgReg(ins, summary.first) ?: continue
                val argTainted = isIntentRegAt(i, argReg) || incomingUriAt[i]?.contains(argReg) == true
                if (argTainted) {
                    val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) {
                        mergeIntSet(taintedAt, worklist, inWorklist, i + 2, setOf(res))
                    }
                }
            }
        }

        // Propagate path/file taint forward to direct sinks OR 1-hop file-write sink helpers (dumpLogs, makeTempCopy)
        val canonPathRegs = computeTaintFromMethodCalls(instructions, cfg) { ref ->
            ref.definingClass == "Ljava/io/File;" && (ref.name == "getCanonicalPath" || ref.name == "getCanonicalFile")
        }
        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            inWorklist[idx] = false
            val pre = taintedAt[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
            } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                val dc = ref.definingClass
                val mn = ref.name
                val isSt = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                // Canonical-path prefix check kills taint only when startsWith is called on a canonicalized path
                if (dc == "Ljava/lang/String;" && mn == "startsWith" &&
                    DexUtils.getArgReg(ins, 0)?.let { canonPathRegs[idx]?.contains(it) } == true
                ) {
                    post.clear()
                } else if (dc == "Ljava/io/File;" && mn == "getName") {
                    val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                    if (res != null) post.remove(res)
                }

                // Direct file-write sink
                val directSink = checkDirectFileWriteSink(ins, ref, isSt, pre, cfgInts[idx])
                if (directSink != null) {
                    addPattern(
                        category = "ARBITRARY_FILE_WRITE",
                        detail = "Incoming Intent/Uri data flows unsanitized into $directSink",
                        sourceClass = classType,
                        sourceMethod = method.name
                    )
                    return
                }

                // 1-hop file-write sink helper (e.g. dumpLogs(File), makeTempCopy(Uri, String))
                if (!DexUtils.isFrameworkClass(dc)) {
                    val sinkSummary = summarizeFileSinkHelper(ref, isSt)
                    if (sinkSummary != null) {
                        val argReg = DexUtils.getArgReg(ins, sinkSummary.first)
                        if (argReg != null && argReg in pre) {
                            addPattern(
                                category = "ARBITRARY_FILE_WRITE",
                                detail = "Incoming Intent/Uri data flows unsanitized via ${shortClass(dc)}.$mn() into ${sinkSummary.second}",
                                sourceClass = classType,
                                sourceMethod = method.name
                            )
                            return
                        }
                    }
                }

                // Propagate File.<init>, Uri.fromFile(File), StringBuilder, String ops
                if (dc == "Ljava/io/File;" && mn == "<init>") {
                    val fileReg = DexUtils.getArgReg(ins, 0)
                    if (fileReg != null && hasAnyRegIn(ins, pre, startPos = 1)) {
                        post.add(fileReg)
                    }
                } else if ((dc == "Landroid/net/Uri;" && mn == "fromFile") ||
                    (dc == "Ljava/io/File;" && mn in setOf("getPath", "getAbsolutePath", "toString")) ||
                    (dc == "Ljava/lang/String;" && mn in setOf("concat", "trim", "replace", "substring", "valueOf"))
                ) {
                    if (hasAnyRegIn(ins, pre, startPos = 0)) {
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (res != null && idx + 2 < instructions.size) {
                            mergeIntSet(taintedAt, worklist, inWorklist, idx + 2, post + res)
                        }
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) {
                mergeIntSet(taintedAt, worklist, inWorklist, s, post)
            }
        }
    }

    private fun propagateUriRegisters(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        uriAt: Array<MutableSet<Int>?>,
        worklist: ArrayDeque<Int>,
        inWorklist: BooleanArray
    ) {
        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            inWorklist[idx] = false
            val pre = uriAt[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
            } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                if ((ref.definingClass == "Landroid/net/Uri;" && ref.name in setOf("toString", "fromFile", "parse")) ||
                    (ref.definingClass == "Ljava/io/File;" && ref.name == "<init>")
                ) {
                    if (ref.definingClass == "Ljava/io/File;" && ref.name == "<init>") {
                        val fileReg = DexUtils.getArgReg(ins, 0)
                        if (fileReg != null && hasAnyRegIn(ins, pre, startPos = 1)) post.add(fileReg)
                    } else if (hasAnyRegIn(ins, pre, startPos = 0)) {
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (res != null && idx + 2 < instructions.size) {
                            mergeIntSet(uriAt, worklist, inWorklist, idx + 2, post + res)
                        }
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) {
                mergeIntSet(uriAt, worklist, inWorklist, s, post)
            }
        }
    }

    /**
     * Summarize a 1-hop source helper method taking an `Intent` or `Uri` parameter and returning
     * a tainted `String` or `File` (e.g. `getDumpFile(Intent): File`, `getFilename(Uri): String`).
     */
    private fun summarizeSourceHelper(ref: MethodReference, isStatic: Boolean): Pair<Int, String>? {
        val key = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}|$isStatic"
        if (key in sourceHelperCache) return sourceHelperCache[key]

        val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
            ?: return null.also { sourceHelperCache[key] = null }
        val impl = method.implementation ?: return null.also { sourceHelperCache[key] = null }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty() || instrs.size > 120) return null.also { sourceHelperCache[key] = null }

        val mStatic = (method.accessFlags and 0x0008) != 0
        var totalWords = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            totalWords += if (s == "J" || s == "D") 2 else 1
        }
        val firstParamReg = impl.registerCount - totalWords
        if (firstParamReg < 0) return null.also { sourceHelperCache[key] = null }

        val candidateParams = mutableListOf<Pair<Int, Int>>() // (reg, callerWord)
        var word = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            if (s == "Landroid/content/Intent;" || s == "Landroid/net/Uri;") {
                candidateParams.add(firstParamReg + word to word)
            }
            word += if (s == "J" || s == "D") 2 else 1
        }
        if (candidateParams.isEmpty()) return null.also { sourceHelperCache[key] = null }

        val cfg = MethodCFG(instrs, impl.tryBlocks)
        for ((pReg, callerWord) in candidateParams) {
            val taint = arrayOfNulls<MutableSet<Int>>(instrs.size)
            val wl = ArrayDeque<Int>()
            val inWl = BooleanArray(instrs.size)
            mergeIntSet(taint, wl, inWl, 0, setOf(pReg))
            var sawExtractor = false
            var returnsTainted = false

            while (wl.isNotEmpty()) {
                val idx = wl.removeFirst()
                inWl[idx] = false
                val pre = taint[idx] ?: continue
                val ins = instrs[idx]
                val op = ins.opcode
                val post = pre.toMutableSet()

                if (op == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction && ins.registerA in pre && sawExtractor) {
                    returnsTainted = true
                    break
                }
                if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                    if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
                } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                    val mRef = ins.reference as MethodReference
                    val dc = mRef.definingClass
                    val mn = mRef.name
                    // Sanitization check: File.getName() strips path traversal
                    if (dc == "Ljava/io/File;" && mn == "getName") {
                        val res = ForwardValueScanner.getMoveResultRegister(instrs, idx)
                        if (res != null) post.remove(res)
                    } else if (dc == "Ljava/io/File;" && mn == "<init>") {
                        val fileReg = DexUtils.getArgReg(ins, 0)
                        if (fileReg != null && hasAnyRegIn(ins, pre, startPos = 1)) {
                            post.add(fileReg)
                        }
                    } else if (((dc == "Landroid/content/Intent;" &&
                            (mn in INTENT_DATA_SOURCES || mn == "getExtras" || mn == "getParcelableExtra")) ||
                            ((dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                                mn in setOf("get", "getString", "getCharSequence", "getParcelable", "getSerializable")) ||
                            (dc == "Landroid/net/Uri;" && mn in URI_INCOMING_SOURCES) ||
                            (dc == "Landroid/content/ContentResolver;" && mn == "query") ||
                            (dc == "Landroid/database/Cursor;" && mn == "getString")) &&
                        hasAnyRegIn(ins, pre, startPos = 0)
                    ) {
                        sawExtractor = true
                        val res = ForwardValueScanner.getMoveResultRegister(instrs, idx)
                        if (res != null && idx + 2 < instrs.size) {
                            mergeIntSet(taint, wl, inWl, idx + 2, post + res)
                        }
                    }
                }
                if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                    post.remove(ins.registerA)
                }
                if (post.isEmpty()) continue
                for (s in cfg.successors[idx]) {
                    mergeIntSet(taint, wl, inWl, s, post)
                }
            }

            if (returnsTainted) {
                return (callerWord to ref.name).also { sourceHelperCache[key] = it }
            }
        }

        return null.also { sourceHelperCache[key] = null }
    }

    /**
     * Summarize a 1-hop file-write sink helper taking a `File` or `String` parameter
     * (e.g. `dumpLogs(File)` -> `FileWriter`, `makeTempCopy(Uri, String)` -> `File.createNewFile`/`openOutputStream`).
     */
    private fun summarizeFileSinkHelper(ref: MethodReference, isStatic: Boolean): Pair<Int, String>? {
        val key = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}|$isStatic"
        if (key in fileSinkHelperCache) return fileSinkHelperCache[key]

        val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
            ?: return null.also { fileSinkHelperCache[key] = null }
        val impl = method.implementation ?: return null.also { fileSinkHelperCache[key] = null }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty() || instrs.size > 160) return null.also { fileSinkHelperCache[key] = null }

        val mStatic = (method.accessFlags and 0x0008) != 0
        var totalWords = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            totalWords += if (s == "J" || s == "D") 2 else 1
        }
        val firstParamReg = impl.registerCount - totalWords
        if (firstParamReg < 0) return null.also { fileSinkHelperCache[key] = null }

        val candidateParams = mutableListOf<Pair<Int, Int>>() // (reg, callerWord)
        var word = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            if (s == "Ljava/io/File;" || s == "Ljava/lang/String;") {
                candidateParams.add(firstParamReg + word to word)
            }
            word += if (s == "J" || s == "D") 2 else 1
        }
        if (candidateParams.isEmpty()) return null.also { fileSinkHelperCache[key] = null }

        val cfg = MethodCFG(instrs, impl.tryBlocks)
        val helperCfgInts by lazy(LazyThreadSafetyMode.NONE) { cfg.computeIntRegisters() }
        for ((pReg, callerWord) in candidateParams) {
            val taint = arrayOfNulls<MutableSet<Int>>(instrs.size)
            val wl = ArrayDeque<Int>()
            val inWl = BooleanArray(instrs.size)
            mergeIntSet(taint, wl, inWl, 0, setOf(pReg))
            var sawCanon = false

            while (wl.isNotEmpty()) {
                val idx = wl.removeFirst()
                inWl[idx] = false
                val pre = taint[idx] ?: continue
                val ins = instrs[idx]
                val op = ins.opcode
                val post = pre.toMutableSet()

                if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                    if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
                } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                    val mRef = ins.reference as MethodReference
                    val dc = mRef.definingClass
                    val mn = mRef.name
                    val isSt = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                    if (dc == "Ljava/io/File;" && (mn == "getCanonicalPath" || mn == "getCanonicalFile")) {
                        sawCanon = true
                    } else if (dc == "Ljava/lang/String;" && mn == "startsWith" && sawCanon) {
                        post.clear()
                    } else if (dc == "Ljava/io/File;" && mn == "getName") {
                        val res = ForwardValueScanner.getMoveResultRegister(instrs, idx)
                        if (res != null) post.remove(res)
                    }

                    val intsHere = if (dc == "Landroid/os/ParcelFileDescriptor;" && mn == "open") {
                        helperCfgInts[idx]
                    } else null
                    val sink = checkDirectFileWriteSink(ins, mRef, isSt, pre, intsHere)
                    if (sink != null) {
                        return (callerWord to sink).also { fileSinkHelperCache[key] = it }
                    }

                    if (dc == "Ljava/io/File;" && mn == "<init>") {
                        val fileReg = DexUtils.getArgReg(ins, 0)
                        if (fileReg != null && hasAnyRegIn(ins, pre, startPos = 1)) post.add(fileReg)
                    } else if ((dc == "Landroid/net/Uri;" && mn == "fromFile") ||
                        (dc == "Ljava/io/File;" && mn in setOf("getPath", "getAbsolutePath", "toString")) ||
                        (dc == "Ljava/lang/String;" && mn in setOf("concat", "trim", "replace"))
                    ) {
                        if (hasAnyRegIn(ins, pre, startPos = 0)) {
                            val res = ForwardValueScanner.getMoveResultRegister(instrs, idx)
                            if (res != null && idx + 2 < instrs.size) {
                                mergeIntSet(taint, wl, inWl, idx + 2, post + res)
                            }
                        }
                    }
                }
                if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                    post.remove(ins.registerA)
                }
                if (post.isEmpty()) continue
                for (s in cfg.successors[idx]) {
                    mergeIntSet(taint, wl, inWl, s, post)
                }
            }
        }
        return null.also { fileSinkHelperCache[key] = null }
    }

    private fun checkDirectFileWriteSink(
        instr: Instruction,
        ref: MethodReference,
        isStatic: Boolean,
        tainted: Set<Int>,
        intsAtInstr: Map<Int, Int>? = null
    ): String? {
        val dc = ref.definingClass
        val mn = ref.name
        val isSink = when {
            dc == "Ljava/io/FileWriter;" && mn == "<init>" -> true
            dc == "Ljava/io/FileOutputStream;" && mn == "<init>" -> true
            dc == "Ljava/io/RandomAccessFile;" && mn == "<init>" -> true
            dc == "Landroid/os/ParcelFileDescriptor;" && mn == "open" -> {
                // Only treat ParcelFileDescriptor.open(File, int mode) as a file write when mode includes
                // MODE_WRITE_ONLY (0x20000000) / MODE_CREATE (0x08000000), never MODE_READ_ONLY (0x10000000)
                val modeReg = DexUtils.getArgReg(instr, 1)
                val mode = modeReg?.let { intsAtInstr?.get(it) }
                mode == null || (mode and 0x28000000) != 0
            }
            dc == "Landroid/content/ContentResolver;" && mn == "openOutputStream" -> true
            dc == "Ljava/io/File;" && (mn == "createNewFile" || mn == "delete" || mn == "renameTo") -> {
                val recv = DexUtils.getArgReg(instr, 0)
                return if (recv != null && recv in tainted) "File.$mn" else null
            }
            else -> false
        }
        if (!isSink) return null
        val start = if (isStatic) 0 else 1
        return if (hasAnyRegIn(instr, tainted, startPos = start)) "${shortClass(dc)}.$mn" else null
    }

    /**
     * Returns the caller argument word of a `Uri` parameter if [ref] opens `openInputStream(uri)`
     * and writes it into external storage (`getExternalCacheDir` / `getExternalFilesDir` /
     * `Environment.getExternalStorageDirectory`) without checking the URI scheme.
     */
    private fun findExternalCopyHelperUriWord(ref: MethodReference, isStatic: Boolean): Int? {
        val key = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})|$isStatic"
        if (key in extCopyHelperCache) return extCopyHelperCache[key]

        val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
            ?: return null.also { extCopyHelperCache[key] = null }
        val impl = method.implementation ?: return null.also { extCopyHelperCache[key] = null }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty() || instrs.size > 120) return null.also { extCopyHelperCache[key] = null }

        var hasOpenInput = false
        var hasExternalDir = false
        var hasFileOutput = false
        var hasSchemeCheck = false
        for (ins in instrs) {
            val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (r.definingClass == "Landroid/content/ContentResolver;" && r.name == "openInputStream") hasOpenInput = true
            if (isExternalStorageApi(r.definingClass, r.name)) hasExternalDir = true
            if ((r.definingClass == "Ljava/io/FileOutputStream;" && r.name == "<init>") ||
                (r.definingClass == "Landroid/content/ContentResolver;" && r.name == "openOutputStream")
            ) hasFileOutput = true
            if (r.definingClass == "Landroid/net/Uri;" && (r.name == "getScheme" || r.name == "getAuthority")) {
                hasSchemeCheck = true
            }
        }
        if (!hasOpenInput || !hasExternalDir || !hasFileOutput || hasSchemeCheck) {
            return null.also { extCopyHelperCache[key] = null }
        }

        val mStatic = (method.accessFlags and 0x0008) != 0
        var word = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            if (s == "Landroid/net/Uri;") {
                return word.also { extCopyHelperCache[key] = it }
            }
            word += if (s == "J" || s == "D") 2 else 1
        }
        return null.also { extCopyHelperCache[key] = null }
    }

    // ==================== 4. Weak Cryptography (ECB & Hardcoded Keys) ====================

    private fun detectWeakCipherMode(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Ljavax/crypto/Cipher;" || ref.name != "getInstance") continue
            val modeReg = DexUtils.getArgReg(ins, 0) ?: continue
            val mode = DexUtils.resolveStringOrStaticField(
                instructions, cfg, cfgStrings, i, modeReg, ::resolveStaticStringField
            ) ?: continue
            val upper = mode.uppercase()
            val algo = upper.substringBefore('/')
            // Only symmetric block ciphers use ECB mode (JCA uses "RSA/ECB/..." as a dummy placeholder for asymmetric RSA)
            val isWeak = algo in SYMMETRIC_BLOCK_CIPHERS && (upper == algo || upper.contains("/ECB/"))
            if (isWeak) {
                addPattern(
                    category = "WEAK_CRYPTO_ECB",
                    detail = "Cipher.getInstance(\"$mode\") uses insecure ECB block mode",
                    sourceClass = classType,
                    sourceMethod = methodName
                )
            }
        }
    }

    private fun detectHardcodedCryptoKey(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Ljavax/crypto/spec/SecretKeySpec;" || ref.name != "<init>") continue
            val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
            if (isConstantByteArray(instructions, cfg, cfgStrings, i, keyReg)) {
                val alg = ref.parameterTypes.indexOfLast { it.toString() == "Ljava/lang/String;" }
                    .takeIf { it >= 0 }
                    ?.let { pIdx ->
                        val word = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic = false, paramIndex = pIdx)
                        DexUtils.getArgReg(ins, word)?.let {
                            DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                        }
                    }
                val algNote = alg?.let { " ($it)" } ?: ""
                addPattern(
                    category = "HARDCODED_CRYPTO_KEY",
                    detail = "SecretKeySpec initialized from hardcoded constant key material$algNote",
                    sourceClass = classType,
                    sourceMethod = methodName
                )
            }
        }
    }

    private fun isConstantByteArray(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        useIdx: Int,
        reg: Int
    ): Boolean {
        val defs = cfg.findReachingDefs(useIdx, reg)
        if (defs.isEmpty()) return false
        for (defIdx in defs) {
            val def = instructions[defIdx]
            if (def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                val prev = instructions[defIdx - 1]
                val ref = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                // "hardcodedKey".getBytes(...)
                if (ref.definingClass == "Ljava/lang/String;" && ref.name == "getBytes") {
                    val strReg = DexUtils.getArgReg(prev, 0) ?: continue
                    val strVal = DexUtils.resolveStringOrStaticField(
                        instructions, cfg, cfgStrings, defIdx - 1, strReg, ::resolveStaticStringField
                    )
                    if (!strVal.isNullOrEmpty()) return true
                }
                // Base64.decode("hardcodedKey", ...)
                if ((ref.definingClass == "Landroid/util/Base64;" || ref.definingClass == "Ljava/util/Base64\$Decoder;") &&
                    ref.name == "decode"
                ) {
                    val isSt = prev.opcode == Opcode.INVOKE_STATIC || prev.opcode == Opcode.INVOKE_STATIC_RANGE
                    val argReg = DexUtils.getArgReg(prev, if (isSt) 0 else 1) ?: continue
                    val strVal = DexUtils.resolveStringOrStaticField(
                        instructions, cfg, cfgStrings, defIdx - 1, argReg, ::resolveStaticStringField
                    )
                    if (!strVal.isNullOrEmpty()) return true
                }
            }
        }
        return false
    }

    // ==================== 5. Unsafe Deserialization & Parcelable Reflection ====================

    private fun detectParcelUnsafeReflection(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG
    ) {
        val parcelStrings = computeTaintFromMethodCalls(instructions, cfg) { ref ->
            ref.definingClass == "Landroid/os/Parcel;" && ref.name == "readString"
        }
        val taintedClassAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Ljava/lang/Class;" && ref.name == "forName") {
                val clsNameReg = DexUtils.getArgReg(ins, 0) ?: continue
                if (parcelStrings[i]?.contains(clsNameReg) == true) {
                    val resReg = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) mergeIntSet(taintedClassAt, wl, inWl, i + 2, setOf(resReg))
                }
            }
        }
        if (wl.isEmpty()) return

        propagateSimpleMoves(instructions, cfg, taintedClassAt, wl, inWl)
        for ((i, ins) in instructions.withIndex()) {
            val clsRegs = taintedClassAt[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            val dangerousUse = when {
                dc == "Lcom/google/gson/Gson;" && mn == "fromJson" -> hasAnyRegIn(ins, clsRegs, 1)
                dc == "Lcom/fasterxml/jackson/databind/ObjectMapper;" && mn == "readValue" -> hasAnyRegIn(ins, clsRegs, 1)
                dc == "Lcom/squareup/moshi/Moshi;" && mn == "adapter" -> hasAnyRegIn(ins, clsRegs, 1)
                dc == "Ljava/lang/Class;" && mn in setOf(
                    "newInstance", "getConstructor", "getDeclaredConstructor",
                    "getMethod", "getDeclaredMethod", "getField", "getDeclaredField"
                ) -> DexUtils.getArgReg(ins, 0)?.let { it in clsRegs } == true
                else -> false
            }
            if (dangerousUse) {
                addPattern(
                    category = "UNSAFE_DESERIALIZATION",
                    detail = "Parcel.readString() -> Class.forName() flows into ${shortClass(dc)}.$mn() during Parcelable deserialization",
                    sourceClass = classType,
                    sourceMethod = methodName
                )
                return
            }
        }
    }

    private fun detectUnsafeReadObject(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG
    ) {
        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Ljava/io/ObjectInputStream;" &&
                (ref.name == "readUTF" || ref.name == "readObject" || ref.name == "readLine")
            ) {
                val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) mergeIntSet(taintedAt, wl, inWl, i + 2, setOf(res))
            }
        }

        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            val pre = taintedAt[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
            } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                val dc = ref.definingClass
                val mn = ref.name
                val isSt = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                if ((dc == "Ljava/io/File;" && mn == "delete" && hasAnyRegIn(ins, pre, 0)) ||
                    (dc == "Ljava/lang/Runtime;" && mn == "exec" && hasAnyRegIn(ins, pre, 1)) ||
                    (dc == "Ljava/lang/ProcessBuilder;" && mn == "<init>" && hasAnyRegIn(ins, pre, 1))
                ) {
                    addPattern(
                        category = "UNSAFE_DESERIALIZATION",
                        detail = "Serializable.readObject() passes deserialized data into ${shortClass(dc)}.$mn()",
                        sourceClass = classType,
                        sourceMethod = methodName
                    )
                    return
                }
                if (!DexUtils.isFrameworkClass(dc)) {
                    val sink = summarizeFileSinkHelper(ref, isSt)
                    if (sink != null && DexUtils.getArgReg(ins, sink.first)?.let { it in pre } == true) {
                        addPattern(
                            category = "UNSAFE_DESERIALIZATION",
                            detail = "Serializable.readObject() passes deserialized data via ${shortClass(dc)}.$mn() into ${sink.second}",
                            sourceClass = classType,
                            sourceMethod = methodName
                        )
                        return
                    }
                }
                if (dc == "Ljava/io/File;" && mn == "<init>") {
                    val fileReg = DexUtils.getArgReg(ins, 0)
                    if (fileReg != null && hasAnyRegIn(ins, pre, startPos = 1)) post.add(fileReg)
                }
            }
            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) {
                mergeIntSet(taintedAt, wl, inWl, s, post)
            }
        }
    }

    /**
     * Detects `Serializable` classes that store a non-transient `long` field (e.g. native heap pointer)
     * and pass it to a `native` method from `finalize()` (Android deserialization UAF / arbitrary-free gadget).
     */
    private fun detectSerializableNativeFinalize(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val nonTransientLongFields = classDef.instanceFields
            .filter { it.type == "J" && (it.accessFlags and 0x0080) == 0 } // 0x0080 = ACC_TRANSIENT
            .mapTo(mutableSetOf()) { "${classDef.type}->${it.name}" }
        if (nonTransientLongFields.isEmpty()) return

        val finalizeMethod = classDef.methods.firstOrNull {
            it.name == "finalize" && it.parameterTypes.isEmpty()
        } ?: return
        val impl = finalizeMethod.implementation ?: return
        val ctx = methodContexts[MethodContext.keyFor(finalizeMethod)]
        val instructions = ctx?.instructions ?: impl.instructions.toList()
        if (instructions.isEmpty()) return

        val nativeMethods = classDef.methods
            .filter { (it.accessFlags and 0x0100) != 0 } // 0x0100 = ACC_NATIVE
            .mapTo(mutableSetOf()) { "${it.name}(${it.parameterTypes.joinToString("")})" }
        if (nativeMethods.isEmpty()) return

        val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
        val longTaint = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)

        for ((i, ins) in instructions.withIndex()) {
            if (ins.opcode == Opcode.IGET_WIDE && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                val fRef = ins.reference as? FieldReference ?: continue
                if ("${fRef.definingClass}->${fRef.name}" in nonTransientLongFields) {
                    for (s in cfg.successors[i]) mergeIntSet(longTaint, wl, inWl, s, setOf(ins.registerA))
                }
            }
        }
        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            val pre = longTaint[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            if ((op == Opcode.MOVE_WIDE || op == Opcode.MOVE_WIDE_FROM16 || op == Opcode.MOVE_WIDE_16) &&
                ins is TwoRegisterInstruction
            ) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
            } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                val sig = "${ref.name}(${ref.parameterTypes.joinToString("")})"
                if (ref.definingClass == classDef.type && sig in nativeMethods && hasAnyRegIn(ins, pre, 0)) {
                    addPattern(
                        category = "UNSAFE_DESERIALIZATION",
                        detail = "Serializable class ${shortClass(classDef.type)} passes non-transient long field in finalize() to native ${ref.name}()",
                        sourceClass = classDef.type,
                        sourceMethod = "finalize"
                    )
                    return
                }
            }
            if (DexUtils.writesNewValue(op) && ins is OneRegisterInstruction &&
                op != Opcode.MOVE_WIDE && op != Opcode.MOVE_WIDE_FROM16 && op != Opcode.MOVE_WIDE_16
            ) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) mergeIntSet(longTaint, wl, inWl, s, post)
        }
    }

    // ==================== 6. Credential Logging ====================

    private fun detectCredentialLogLeak(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        // Seed registers carrying explicit credential objects/values (LoginData, getPassword(), edtPassword.getText())
        val credAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)

        for ((i, ins) in instructions.withIndex()) {
            when {
                ins.opcode == Opcode.NEW_INSTANCE && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val t = (ins.reference as? TypeReference)?.type ?: continue
                    if (isCredentialTypeName(t)) {
                        for (s in cfg.successors[i]) mergeIntSet(credAt, wl, inWl, s, setOf(ins.registerA))
                    }
                }
                ins.opcode == Opcode.IGET_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val fRef = ins.reference as? FieldReference ?: continue
                    if (isPasswordValueField(fRef)) {
                        for (s in cfg.successors[i]) mergeIntSet(credAt, wl, inWl, s, setOf(ins.registerA))
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val mn = ref.name.lowercase()
                    val isCredGetter = ((mn == "getpassword" || mn == "getpasswd") &&
                        (ref.returnType == "Ljava/lang/String;" || ref.returnType == "[C")) ||
                        mn == "getlogindata" || mn == "getcredentials" ||
                        isCredentialTypeName(ref.returnType)
                    if (isCredGetter) {
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                        if (i + 2 < instructions.size) mergeIntSet(credAt, wl, inWl, i + 2, setOf(res))
                    }
                }
            }
        }

        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            val pre = credAt[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
            } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                val dc = ref.definingClass
                val mn = ref.name
                if ((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "append") {
                    val recv = DexUtils.getArgReg(ins, 0)
                    if (recv != null && hasAnyRegIn(ins, pre, 0)) {
                        post.add(recv)
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (res != null && idx + 2 < instructions.size) {
                            mergeIntSet(credAt, wl, inWl, idx + 2, post + res)
                        }
                    }
                } else if ((((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "toString") ||
                        mn == "getText" || mn == "toString") &&
                    DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                ) {
                    val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                    if (res != null && idx + 2 < instructions.size) {
                        mergeIntSet(credAt, wl, inWl, idx + 2, post + res)
                    }
                } else if (dc == "Ljava/lang/String;" && (mn == "valueOf" || mn == "concat") &&
                    hasAnyRegIn(ins, pre, 0)
                ) {
                    val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                    if (res != null && idx + 2 < instructions.size) {
                        mergeIntSet(credAt, wl, inWl, idx + 2, post + res)
                    }
                }
            }
            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) mergeIntSet(credAt, wl, inWl, s, post)
        }

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/util/Log;" || ref.name !in LOG_METHODS) continue
            if (ref.parameterTypes.size < 2) continue
            val tagReg = DexUtils.getArgReg(ins, 0) ?: continue
            val msgReg = DexUtils.getArgReg(ins, 1) ?: continue
            // Never flag constant string messages like Log.d(TAG, "Password is empty")
            if (cfgStrings[i]?.get(msgReg) != null) continue

            val tag = DexUtils.resolveStringOrStaticField(
                instructions, cfg, cfgStrings, i, tagReg, ::resolveStaticStringField
            )?.lowercase()
            val tagIsCred = tag in CREDENTIAL_LOG_TAGS
            val msgIsCred = credAt[i]?.contains(msgReg) == true
            if (tagIsCred || msgIsCred) {
                val reason = if (msgIsCred) "credential object/password value" else "dynamic value under tag \"$tag\""
                addPattern(
                    category = "CREDENTIAL_LOG_LEAK",
                    detail = "Log.${ref.name}() logs $reason to logcat",
                    sourceClass = classType,
                    sourceMethod = methodName
                )
                return
            }
        }
    }

    // ==================== 7. Hardcoded Authentication Credentials ====================

    private fun detectHardcodedAuthCredentials(
        classType: String,
        method: DexBackedMethod,
        impl: com.android.tools.smali.dexlib2.iface.MethodImplementation,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        // Check 1-hop constant credential map helpers (e.g. Util.getUserCreds() -> Map.put("shopuser", "!ns3csh0p"))
        for (ins in instructions) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (DexUtils.isFrameworkClass(ref.definingClass)) continue
            if (!ref.returnType.contains("Map;")) continue
            val pairs = findConstantStringMapHelper(ref)
            if (pairs.isNotEmpty()) {
                val sample = pairs.first()
                addPattern(
                    category = "HARDCODED_AUTH_CREDENTIALS",
                    detail = "${method.name}() verifies credentials against hardcoded map entry (\"${sample.first}\") from ${shortClass(ref.definingClass)}.${ref.name}()",
                    sourceClass = classType,
                    sourceMethod = method.name
                )
                return
            }
        }

        // Direct string comparison of a String parameter against a non-empty constant literal
        val isStatic = (method.accessFlags and 0x0008) != 0
        var totalWords = if (isStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            totalWords += if (s == "J" || s == "D") 2 else 1
        }
        val firstParamReg = impl.registerCount - totalWords
        if (firstParamReg < 0) return
        val strParamRegs = mutableSetOf<Int>()
        var word = if (isStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            if (s == "Ljava/lang/String;") strParamRegs.add(firstParamReg + word)
            word += if (s == "J" || s == "D") 2 else 1
        }
        if (strParamRegs.isEmpty()) return

        val paramTaint = computeTaintFromSeedRegs(instructions, cfg, strParamRegs)
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val isEq = (ref.definingClass == "Ljava/lang/String;" && ref.name == "equals") ||
                (ref.definingClass == "Lkotlin/jvm/internal/Intrinsics;" && ref.name == "areEqual")
            if (!isEq) continue
            val a0 = DexUtils.getArgReg(ins, 0) ?: continue
            val a1 = DexUtils.getArgReg(ins, 1) ?: continue
            val pHere = paramTaint[i] ?: continue
            val constCompared = when {
                a0 in pHere -> cfgStrings[i]?.get(a1)
                a1 in pHere -> cfgStrings[i]?.get(a0)
                else -> null
            }
            if (!constCompared.isNullOrEmpty() && constCompared.length >= 4) {
                addPattern(
                    category = "HARDCODED_AUTH_CREDENTIALS",
                    detail = "${method.name}() compares credential input directly against a hardcoded string constant",
                    sourceClass = classType,
                    sourceMethod = method.name
                )
                return
            }
        }
    }

    private fun findConstantStringMapHelper(ref: MethodReference): List<Pair<String, String>> {
        val key = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})"
        constCredMapCache[key]?.let { return it }

        val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
            ?: return emptyList<Pair<String, String>>().also { constCredMapCache[key] = it }
        val impl = method.implementation ?: return emptyList<Pair<String, String>>().also { constCredMapCache[key] = it }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty() || instrs.size > 80) {
            return emptyList<Pair<String, String>>().also { constCredMapCache[key] = it }
        }
        val cfg = MethodCFG(instrs, impl.tryBlocks)
        val cfgStrings = cfg.computeStringRegisters()
        val pairs = mutableListOf<Pair<String, String>>()
        for ((i, ins) in instrs.withIndex()) {
            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if ((mRef.definingClass == "Ljava/util/Map;" || mRef.definingClass == "Ljava/util/HashMap;") &&
                mRef.name == "put" && mRef.parameterTypes.size == 2
            ) {
                val kReg = DexUtils.getArgReg(ins, 1) ?: continue
                val vReg = DexUtils.getArgReg(ins, 2) ?: continue
                val k = cfgStrings[i]?.get(kReg) ?: continue
                val v = cfgStrings[i]?.get(vReg) ?: continue
                if (k.isNotEmpty() && v.isNotEmpty()) pairs.add(k to v)
            }
        }
        return pairs.also { constCredMapCache[key] = it }
    }

    // ==================== 8. SharedPreferences-Bridged Tainted Network URL ====================

    private fun recordTaintedPrefWrites(
        classType: String,
        method: DexBackedMethod,
        impl: com.android.tools.smali.dexlib2.iface.MethodImplementation,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val taint = computeTaintFromMethodCalls(instructions, cfg) { ref ->
            (ref.definingClass == "Landroid/net/Uri;" && ref.name in URI_INCOMING_SOURCES) ||
                (ref.definingClass == "Landroid/content/Intent;" && ref.name in INTENT_DATA_SOURCES)
        }

        for ((i, ins) in instructions.withIndex()) {
            val pre = taint[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE

            // Direct SharedPreferences.Editor.putString(key, taintedVal)
            if (ref.definingClass == "Landroid/content/SharedPreferences\$Editor;" && ref.name == "putString") {
                val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                val valReg = DexUtils.getArgReg(ins, 2) ?: continue
                val prefKey = DexUtils.resolveStringOrStaticField(
                    instructions, cfg, cfgStrings, i, keyReg, ::resolveStaticStringField
                ) ?: continue
                if (valReg in pre) {
                    taintedPrefWrites.getOrPut(prefKey) { mutableListOf() }
                        .add(PrefTaintSource(classType, method.name))
                }
                continue
            }

            // 1-hop setter helper (e.g. LoginUtils.setLoginUrl(String))
            if (!DexUtils.isFrameworkClass(ref.definingClass) &&
                ref.parameterTypes.any { it.toString() == "Ljava/lang/String;" }
            ) {
                val setter = summarizePrefSetterHelper(ref, isSt) ?: continue
                val valReg = DexUtils.getArgReg(ins, setter.first) ?: continue
                if (valReg in pre) {
                    taintedPrefWrites.getOrPut(setter.second) { mutableListOf() }
                        .add(PrefTaintSource(classType, method.name))
                }
            }
        }
    }

    private fun recordPrefNetworkUrlReads(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        // Map reg -> set of SharedPreferences keys flowing into it
        val prefKeysAt = arrayOfNulls<MutableMap<Int, MutableSet<String>>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)

        fun mergePref(target: Int, reg: Int, keys: Set<String>) {
            if (target !in prefKeysAt.indices || keys.isEmpty()) return
            val map = prefKeysAt[target] ?: mutableMapOf<Int, MutableSet<String>>().also { prefKeysAt[target] = it }
            val set = map.getOrPut(reg) { mutableSetOf() }
            if (set.addAll(keys) && !inWl[target]) {
                wl.add(target)
                inWl[target] = true
            }
        }

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/content/SharedPreferences;" && ref.name == "getString") {
                val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                val prefKey = DexUtils.resolveStringOrStaticField(
                    instructions, cfg, cfgStrings, i, keyReg, ::resolveStaticStringField
                ) ?: continue
                val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) mergePref(i + 2, res, setOf(prefKey))
            } else if (!DexUtils.isFrameworkClass(ref.definingClass) && ref.returnType == "Ljava/lang/String;") {
                val prefKey = summarizePrefGetterHelper(ref) ?: continue
                val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) mergePref(i + 2, res, setOf(prefKey))
            }
        }

        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            val pre = prefKeysAt[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.mapValues { (_, v) -> v.toMutableSet() }.toMutableMap()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                val src = pre[ins.registerB]
                if (src != null) post[ins.registerA] = src.toMutableSet() else post.remove(ins.registerA)
            } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                val dc = ref.definingClass
                val mn = ref.name

                // Check network URL sinks: Retrofit @Url param, OkHttp Request.Builder.url, Retrofit.Builder.baseUrl, URL.<init>
                val urlParamWords = findRetrofitUrlParamWords(ref)
                if (urlParamWords.isNotEmpty()) {
                    for (w in urlParamWords) {
                        val argReg = DexUtils.getArgReg(ins, w) ?: continue
                        val keys = pre[argReg] ?: continue
                        for (k in keys) {
                            prefNetworkUrlReads.getOrPut(k) { mutableListOf() }
                                .add(PrefUrlSink(classType, methodName, "${shortClass(dc)}.$mn(@Url)"))
                        }
                    }
                } else if ((dc == "Lokhttp3/Request\$Builder;" && mn == "url") ||
                    (dc == "Lretrofit2/Retrofit\$Builder;" && mn == "baseUrl") ||
                    (dc == "Ljava/net/URL;" && mn == "<init>")
                ) {
                    val argReg = DexUtils.getArgReg(ins, 1)
                    val keys = argReg?.let { pre[it] }
                    if (!keys.isNullOrEmpty()) {
                        for (k in keys) {
                            prefNetworkUrlReads.getOrPut(k) { mutableListOf() }
                                .add(PrefUrlSink(classType, methodName, "${shortClass(dc)}.$mn()"))
                        }
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) {
                for ((r, ks) in post) mergePref(s, r, ks)
            }
        }
    }

    private fun summarizePrefSetterHelper(ref: MethodReference, isStatic: Boolean): Pair<Int, String>? {
        val key = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})|$isStatic"
        if (key in prefSetterCache) return prefSetterCache[key]

        val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
            ?: return null.also { prefSetterCache[key] = null }
        val impl = method.implementation ?: return null.also { prefSetterCache[key] = null }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty() || instrs.size > 40) return null.also { prefSetterCache[key] = null }

        val mStatic = (method.accessFlags and 0x0008) != 0
        var totalWords = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            totalWords += if (s == "J" || s == "D") 2 else 1
        }
        val firstParamReg = impl.registerCount - totalWords
        if (firstParamReg < 0) return null.also { prefSetterCache[key] = null }

        val initParams = mutableMapOf<Int, Int>()
        var word = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            if (s == "Ljava/lang/String;") initParams[firstParamReg + word] = word
            word += if (s == "J" || s == "D") 2 else 1
        }
        if (initParams.isEmpty()) return null.also { prefSetterCache[key] = null }

        val cfg = MethodCFG(instrs, impl.tryBlocks)
        val paramsAt = cfg.computeParamRegisters(initParams)
        val cfgStrings = cfg.computeStringRegisters()
        for ((i, ins) in instrs.withIndex()) {
            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (mRef.definingClass == "Landroid/content/SharedPreferences\$Editor;" && mRef.name == "putString") {
                val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                val valReg = DexUtils.getArgReg(ins, 2) ?: continue
                val prefKey = DexUtils.resolveStringOrStaticField(
                    instrs, cfg, cfgStrings, i, keyReg, ::resolveStaticStringField
                ) ?: continue
                val pWord = paramsAt[i]?.get(valReg) ?: continue
                return (pWord to prefKey).also { prefSetterCache[key] = it }
            }
        }
        return null.also { prefSetterCache[key] = null }
    }

    private fun summarizePrefGetterHelper(ref: MethodReference): String? {
        val key = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})"
        if (key in prefGetterCache) return prefGetterCache[key]

        val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
            ?: return null.also { prefGetterCache[key] = null }
        val impl = method.implementation ?: return null.also { prefGetterCache[key] = null }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty() || instrs.size > 50) return null.also { prefGetterCache[key] = null }

        val hasGetString = instrs.any { ins ->
            val r = (ins as? ReferenceInstruction)?.reference as? MethodReference
            r?.definingClass == "Landroid/content/SharedPreferences;" && r.name == "getString"
        }
        if (!hasGetString) return null.also { prefGetterCache[key] = null }

        val cfg = MethodCFG(instrs, impl.tryBlocks)
        val cfgStrings = cfg.computeStringRegisters()
        for ((i, ins) in instrs.withIndex()) {
            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (mRef.definingClass == "Landroid/content/SharedPreferences;" && mRef.name == "getString") {
                val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                val prefKey = DexUtils.resolveStringOrStaticField(
                    instrs, cfg, cfgStrings, i, keyReg, ::resolveStaticStringField
                )
                if (!prefKey.isNullOrEmpty()) {
                    return prefKey.also { prefGetterCache[key] = it }
                }
            }
        }
        return null.also { prefGetterCache[key] = null }
    }

    private fun findRetrofitUrlParamWords(ref: MethodReference): Set<Int> {
        val key = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})"
        retrofitUrlParamsCache[key]?.let { return it }

        val cls = classIndex[ref.definingClass] ?: return emptySet<Int>().also { retrofitUrlParamsCache[key] = it }
        val method = cls.methods.firstOrNull { m ->
            m.name == ref.name && m.parameterTypes.size == ref.parameterTypes.size &&
                m.parameterTypes.zip(ref.parameterTypes).all { (a, b) -> a.toString() == b.toString() }
        } ?: return emptySet<Int>().also { retrofitUrlParamsCache[key] = it }

        val words = linkedSetOf<Int>()
        var word = 1 // interface invoke has `this` at word 0
        for (p in method.parameters) {
            if (p.annotations.any { it.type == "Lretrofit2/http/Url;" }) {
                words.add(word)
            }
            val s = p.type.toString()
            word += if (s == "J" || s == "D") 2 else 1
        }
        return words.also { retrofitUrlParamsCache[key] = it }
    }

    // ==================== 9. ContentProvider SQL Injection ====================

    /**
     * Detects untrusted `Uri` path/query segments concatenated directly into `SQLiteQueryBuilder.appendWhere`
     * or `SQLiteDatabase.(query|delete|update|rawQuery|execSQL)` SQL/selection clauses inside a
     * `ContentProvider` (not parameterized `selectionArgs`, and killed by numeric parsing or SQL escaping).
     */
    private fun detectContentProviderSqlInjection(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG
    ) {
        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/net/Uri;" && ref.name in URI_INCOMING_SOURCES) {
                val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) mergeIntSet(taintedAt, wl, inWl, i + 2, setOf(res))
            }
        }

        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            val pre = taintedAt[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
            } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                val dc = ref.definingClass
                val mn = ref.name

                // Sanitization kills: parsing as integer/long or SQL escaping breaks SQLi
                val isSanitizer = (dc == "Ljava/lang/Long;" && (mn == "parseLong" || mn == "valueOf")) ||
                    (dc == "Ljava/lang/Integer;" && (mn == "parseInt" || mn == "valueOf")) ||
                    (dc == "Landroid/content/ContentUris;" && mn == "parseId") ||
                    (dc == "Landroid/database/DatabaseUtils;" && mn == "sqlEscapeString")
                if (isSanitizer) {
                    val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                    if (res != null) post.remove(res)
                } else {
                    // Check SQL sinks (selection/SQL clause argument ONLY, never selectionArgs)
                    val sqlArgWord: Int? = when {
                        dc == "Landroid/database/sqlite/SQLiteQueryBuilder;" && mn == "appendWhere" -> 1
                        dc == "Landroid/database/sqlite/SQLiteDatabase;" && mn in setOf("rawQuery", "execSQL") -> 1
                        dc == "Landroid/database/sqlite/SQLiteDatabase;" && mn == "delete" -> 2
                        dc == "Landroid/database/sqlite/SQLiteDatabase;" && mn == "update" -> 3
                        dc == "Landroid/database/sqlite/SQLiteDatabase;" && mn == "query" -> {
                            // query(table, cols, selection, ...) or query(distinct, table, cols, selection, ...)
                            if (ref.parameterTypes.firstOrNull()?.toString() == "Z") 4 else 3
                        }
                        else -> null
                    }
                    if (sqlArgWord != null) {
                        val argReg = DexUtils.getArgReg(ins, sqlArgWord)
                        if (argReg != null && argReg in pre) {
                            addPattern(
                                category = "CONTENT_PROVIDER_SQL_INJECTION",
                                detail = "Untrusted ContentProvider Uri segment concatenated into ${shortClass(dc)}.$mn() SQL clause",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                            return
                        }
                    }

                    // Propagate through StringBuilder / StringBuffer / String concat
                    if ((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") &&
                        (mn == "append" || mn == "<init>")
                    ) {
                        val recv = DexUtils.getArgReg(ins, 0)
                        if (recv != null && hasAnyRegIn(ins, pre, 0)) {
                            post.add(recv)
                            if (mn == "append") {
                                val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                                if (res != null && idx + 2 < instructions.size) {
                                    mergeIntSet(taintedAt, wl, inWl, idx + 2, post + res)
                                }
                            }
                        }
                    } else if ((((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "toString") &&
                            DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) ||
                        (dc == "Ljava/lang/String;" && mn in setOf("concat", "trim", "replace", "format", "valueOf") &&
                            hasAnyRegIn(ins, pre, 0))
                    ) {
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                        if (res != null && idx + 2 < instructions.size) {
                            mergeIntSet(taintedAt, wl, inWl, idx + 2, post + res)
                        }
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) mergeIntSet(taintedAt, wl, inWl, s, post)
        }
    }

    // ==================== 10. Sensitive Data in Implicit Unprotected Intents ====================

    private data class ImplicitIntentAcc(
        val actions: MutableSet<String> = linkedSetOf(),
        var directSource: String? = null,
        var fromResultData: Boolean = false,
        val fromFields: MutableSet<String> = linkedSetOf()
    )

    /**
     * Tracks CFG taint from sensitive device/location/credential APIs (and 1-hop getters, ordered
     * broadcast `setResultData`->`getResultData`, class fields, and ContentProvider `insert`->`query`
     * channels) into locally constructed **implicit** Intents launched without target package/component
     * or broadcast permission protection.
     */
    private fun analyzeSensitiveImplicitIntentsAndChannels(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        // Stage 1: Forward taint of direct sensitive sources (and 1-hop sensitive getters)
        val directTaint = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)
        val directSourceLabelAtReg = mutableMapOf<Int, String>()

        // Track registers holding BroadcastReceiver.getResultData()
        val resultDataRegs = computeTaintFromMethodCalls(instructions, cfg) { ref ->
            ref.name == "getResultData" && ref.parameterTypes.isEmpty()
        }

        // Track ContentResolver.query(uri, ...) -> Cursor -> Cursor.getString() -> field writes
        val cursorUriMap = arrayOfNulls<MutableMap<Int, MutableSet<String>>>(instructions.size)
        val cursorWl = ArrayDeque<Int>()
        val cursorInWl = BooleanArray(instructions.size)
        fun mergeCursorUri(target: Int, reg: Int, uris: Set<String>) {
            if (target !in cursorUriMap.indices || uris.isEmpty()) return
            val map = cursorUriMap[target] ?: mutableMapOf<Int, MutableSet<String>>().also { cursorUriMap[target] = it }
            val set = map.getOrPut(reg) { mutableSetOf() }
            if (set.addAll(uris) && !cursorInWl[target]) {
                cursorWl.add(target)
                cursorInWl[target] = true
            }
        }

        for ((i, ins) in instructions.withIndex()) {
            when {
                ins.opcode == Opcode.NEW_INSTANCE && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val t = (ins.reference as? TypeReference)?.type ?: continue
                    if (isCredentialTypeName(t)) {
                        directSourceLabelAtReg[ins.registerA] = shortClass(t)
                        for (s in cfg.successors[i]) mergeIntSet(directTaint, wl, inWl, s, setOf(ins.registerA))
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val dc = ref.definingClass
                    val mn = ref.name
                    val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE

                    val directHit: String? = when {
                        dc == "Landroid/provider/Settings\$Secure;" && mn == "getString" -> {
                            val keyReg = DexUtils.getArgReg(ins, 1)
                            val keyStr = keyReg?.let {
                                DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                            }
                            if (keyStr == "android_id") "Settings.Secure.ANDROID_ID" else null
                        }
                        isDirectSensitiveSourceCall(dc, mn) -> "${shortClass(dc)}.$mn()"
                        !DexUtils.isFrameworkClass(dc) &&
                            (ref.returnType == "Ljava/lang/String;" || isCredentialTypeName(ref.returnType)) &&
                            summarizeSensitiveGetterHelper(ref, isSt) -> "${shortClass(dc)}.$mn()"
                        else -> null
                    }
                    if (directHit != null) {
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                        directSourceLabelAtReg[res] = directHit
                        if (i + 2 < instructions.size) mergeIntSet(directTaint, wl, inWl, i + 2, setOf(res))
                    }

                    // ContentResolver.query(uri, ...)
                    if (dc == "Landroid/content/ContentResolver;" && mn == "query") {
                        val uriReg = DexUtils.getArgReg(ins, 1)
                        val resolvedUri = uriReg?.let { resolveContentUriAt(instructions, cfg, cfgStrings, i, it) }
                        val res = ForwardValueScanner.getMoveResultRegister(instructions, i)
                        if (resolvedUri != null && res != null && i + 2 < instructions.size) {
                            mergeCursorUri(i + 2, res, setOf(resolvedUri))
                        }
                    }
                }
            }
        }

        // Propagate cursor -> Cursor.getString() -> IPUT_OBJECT/SPUT_OBJECT
        while (cursorWl.isNotEmpty()) {
            val idx = cursorWl.removeFirst()
            cursorInWl[idx] = false
            val pre = cursorUriMap[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.mapValues { (_, v) -> v.toMutableSet() }.toMutableMap()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                val src = pre[ins.registerB]
                if (src != null) post[ins.registerA] = src.toMutableSet() else post.remove(ins.registerA)
            } else if ((op == Opcode.IPUT_OBJECT || op == Opcode.SPUT_OBJECT) &&
                ins is OneRegisterInstruction && ins is ReferenceInstruction
            ) {
                val uris = pre[ins.registerA]
                val fRef = ins.reference as? FieldReference
                if (!uris.isNullOrEmpty() && fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                    val fKey = "${fRef.definingClass}->${fRef.name}"
                    for (u in uris) cursorFieldWrites.add(CursorFieldWrite(u, fKey))
                }
            } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                if (ref.definingClass == "Landroid/database/Cursor;" && ref.name == "getString") {
                    val uris = DexUtils.getArgReg(ins, 0)?.let { pre[it] }
                    val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                    if (!uris.isNullOrEmpty() && res != null && idx + 2 < instructions.size) {
                        mergeCursorUri(idx + 2, res, uris)
                    }
                }
            }
            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) {
                for ((r, uris) in post) mergeCursorUri(s, r, uris)
            }
        }

        // Propagate direct sensitive taint through strings, Location getters, ContentValues, and intra-method fields
        val localSensitiveFields = mutableSetOf<String>()
        val taintedContentValues = mutableSetOf<Int>()
        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            val pre = directTaint[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
            } else if ((op == Opcode.IPUT_OBJECT || op == Opcode.SPUT_OBJECT) &&
                ins is OneRegisterInstruction && ins is ReferenceInstruction
            ) {
                val fRef = ins.reference as? FieldReference
                if (fRef != null && ins.registerA in pre && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                    val fKey = "${fRef.definingClass}->${fRef.name}"
                    sensitiveFields.add(fKey)
                    if (localSensitiveFields.add(fKey)) {
                        for ((j, otherIns) in instructions.withIndex()) {
                            if ((otherIns.opcode == Opcode.IGET_OBJECT || otherIns.opcode == Opcode.SGET_OBJECT) &&
                                otherIns is OneRegisterInstruction && otherIns is ReferenceInstruction
                            ) {
                                val readRef = otherIns.reference as? FieldReference ?: continue
                                if ("${readRef.definingClass}->${readRef.name}" == fKey) {
                                    for (succ in cfg.successors[j]) {
                                        mergeIntSet(directTaint, wl, inWl, succ, setOf(otherIns.registerA))
                                    }
                                }
                            }
                        }
                    }
                }
            } else if ((op == Opcode.IGET_OBJECT || op == Opcode.SGET_OBJECT) &&
                ins is OneRegisterInstruction && ins is ReferenceInstruction
            ) {
                val fRef = ins.reference as? FieldReference
                if (fRef != null && "${fRef.definingClass}->${fRef.name}" in localSensitiveFields) {
                    post.add(ins.registerA)
                }
            } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                val dc = ref.definingClass
                val mn = ref.name

                // BroadcastReceiver.setResultData(sensitive)
                if (mn == "setResultData" && ref.parameterTypes.size == 1 &&
                    DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                ) {
                    hasSensitiveOrderedBroadcastResult = true
                }

                // ContentValues.put(key, sensitive) -> ContentResolver.insert(uri, cv)
                if (dc == "Landroid/content/ContentValues;" && mn == "put") {
                    val cvReg = DexUtils.getArgReg(ins, 0)
                    val valReg = DexUtils.getArgReg(ins, 2)
                    if (cvReg != null && valReg != null && valReg in pre) {
                        post.add(cvReg)
                        taintedContentValues.add(cvReg)
                    }
                } else if (dc == "Landroid/content/ContentResolver;" && (mn == "insert" || mn == "update")) {
                    val uriReg = DexUtils.getArgReg(ins, 1)
                    val cvReg = DexUtils.getArgReg(ins, 2)
                    if (uriReg != null && cvReg != null && (cvReg in pre || cvReg in taintedContentValues)) {
                        resolveContentUriAt(instructions, cfg, cfgStrings, idx, uriReg)?.let { uri ->
                            sensitiveInsertedUris.add(uri)
                            extractUriAuthority(uri)?.let { sensitiveInsertedUris.add(it) }
                        }
                    }
                }

                // String / Location / StringBuilder propagation
                if ((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") &&
                    (mn == "append" || mn == "<init>")
                ) {
                    val recv = DexUtils.getArgReg(ins, 0)
                    if (recv != null && hasAnyRegIn(ins, pre, 0)) {
                        post.add(recv)
                        if (mn == "append") {
                            val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                            if (res != null && idx + 2 < instructions.size) {
                                mergeIntSet(directTaint, wl, inWl, idx + 2, post + res)
                            }
                        }
                    }
                } else if ((((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") && mn == "toString") ||
                        (dc == "Landroid/location/Location;" && (mn == "getLatitude" || mn == "getLongitude" || mn == "toString")) ||
                        mn == "toString") &&
                    DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                ) {
                    val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                    if (res != null && idx + 2 < instructions.size) {
                        mergeIntSet(directTaint, wl, inWl, idx + 2, post + res)
                    }
                } else if (dc == "Ljava/lang/String;" &&
                    mn in setOf("concat", "valueOf", "format", "trim", "replace", "substring") &&
                    hasAnyRegIn(ins, pre, 0)
                ) {
                    val res = ForwardValueScanner.getMoveResultRegister(instructions, idx)
                    if (res != null && idx + 2 < instructions.size) {
                        mergeIntSet(directTaint, wl, inWl, idx + 2, post + res)
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction &&
                op != Opcode.IGET_OBJECT && op != Opcode.SGET_OBJECT
            ) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) mergeIntSet(directTaint, wl, inWl, s, post)
        }

        // Stage 2: Check locally constructed implicit Intents launched in this method
        val localIntentIds = mutableSetOf<Int>()
        for ((i, ins) in instructions.withIndex()) {
            if (ins.opcode == Opcode.NEW_INSTANCE && ins is ReferenceInstruction &&
                (ins.reference as? TypeReference)?.type == "Landroid/content/Intent;"
            ) {
                localIntentIds.add(i)
            }
        }
        if (localIntentIds.isEmpty()) return

        val regObjs = cfg.computeObjectIds(allocateUnknownCallResults = true) { _, prev, prevRef, pre ->
            if (prevRef.definingClass == "Landroid/content/Intent;" && prevRef.returnType == "Landroid/content/Intent;") {
                DexUtils.getArgReg(prev, 0)?.let { pre[it] }
            } else null
        }

        val explicitIds = mutableSetOf<Int>()
        val accByObj = mutableMapOf<Int, ImplicitIntentAcc>()

        for ((i, ins) in instructions.withIndex()) {
            val pre = regObjs[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/content/Intent;") continue
            val ids = DexUtils.getArgReg(ins, 0)?.let { pre[it] } ?: continue

            when (ref.name) {
                "<init>" -> {
                    val params = ref.parameterTypes.map { it.toString() }
                    if (params.contains("Ljava/lang/Class;")) {
                        explicitIds.addAll(ids)
                    } else if (params.firstOrNull() == "Ljava/lang/String;") {
                        val act = DexUtils.getArgReg(ins, 1)?.let {
                            DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                        }
                        if (!act.isNullOrEmpty()) {
                            for (id in ids) accByObj.getOrPut(id) { ImplicitIntentAcc() }.actions.add(act)
                        }
                    }
                }
                "setAction" -> {
                    val act = DexUtils.getArgReg(ins, 1)?.let {
                        DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                    }
                    if (!act.isNullOrEmpty()) {
                        for (id in ids) accByObj.getOrPut(id) { ImplicitIntentAcc() }.actions.add(act)
                    }
                }
                "setClass", "setClassName", "setComponent", "setPackage", "setSelector" -> {
                    explicitIds.addAll(ids)
                }
                "putExtra", "setData", "setDataAndType" -> {
                    val valWord = if (ref.name == "putExtra") 2 else 1
                    val valReg = DexUtils.getArgReg(ins, valWord) ?: continue
                    val isDirect = directTaint[i]?.contains(valReg) == true
                    val isResData = resultDataRegs[i]?.contains(valReg) == true
                    val fieldKeys = if (!isDirect && !isResData) {
                        resolveFieldReadsAt(instructions, cfg, i, valReg)
                    } else emptySet()

                    if (isDirect || isResData || fieldKeys.isNotEmpty()) {
                        for (id in ids) {
                            val acc = accByObj.getOrPut(id) { ImplicitIntentAcc() }
                            if (isDirect && acc.directSource == null) {
                                acc.directSource = directSourceLabelAtReg[valReg] ?: "sensitive data"
                            }
                            if (isResData) acc.fromResultData = true
                            acc.fromFields.addAll(fieldKeys)
                        }
                    }
                }
            }
        }

        for ((i, ins) in instructions.withIndex()) {
            val pre = regObjs[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name !in LAUNCH_METHODS) continue

            val isStatic = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
            val intentParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Landroid/content/Intent;" }
            if (intentParamIdx < 0) continue
            val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, intentParamIdx)
            val intentReg = DexUtils.getArgReg(ins, wordPos) ?: continue
            val ids = pre[intentReg] ?: continue

            // If sendBroadcast / sendOrderedBroadcast specifies a non-null receiverPermission string, it's guarded
            if (ref.name == "sendBroadcast" || ref.name == "sendOrderedBroadcast") {
                val permParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Ljava/lang/String;" }
                if (permParamIdx >= 0) {
                    val permWord = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, permParamIdx)
                    val permReg = DexUtils.getArgReg(ins, permWord)
                    val permStr = permReg?.let {
                        DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                    }
                    if (!permStr.isNullOrEmpty()) continue
                }
            }

            for (id in ids) {
                if (id !in localIntentIds || id in explicitIds) continue
                val acc = accByObj[id] ?: continue
                val action = acc.actions.firstOrNull()
                if (acc.directSource != null) {
                    val actNote = action?.let { " [$it]" } ?: ""
                    addPattern(
                        category = "SENSITIVE_DATA_IN_IMPLICIT_INTENT",
                        detail = "${ref.name}() sends ${acc.directSource} in an implicit unprotected Intent$actNote",
                        sourceClass = classType,
                        sourceMethod = methodName
                    )
                } else {
                    if (acc.fromResultData) {
                        deferredImplicitSends.add(
                            DeferredImplicitSensitiveSend(
                                sourceClass = classType,
                                sourceMethod = methodName,
                                launchMethod = ref.name,
                                action = action,
                                kind = "RESULT_DATA"
                            )
                        )
                    }
                    for (fKey in acc.fromFields) {
                        deferredImplicitSends.add(
                            DeferredImplicitSensitiveSend(
                                sourceClass = classType,
                                sourceMethod = methodName,
                                launchMethod = ref.name,
                                action = action,
                                kind = "FIELD",
                                fieldKey = fKey
                            )
                        )
                    }
                }
            }
        }
    }

    private fun summarizeSensitiveGetterHelper(ref: MethodReference, isStatic: Boolean): Boolean {
        val key = "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}|$isStatic"
        sensitiveGetterCache[key]?.let { return it }

        val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
            ?: return false.also { sensitiveGetterCache[key] = false }
        val impl = method.implementation ?: return false.also { sensitiveGetterCache[key] = false }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty() || instrs.size > 80) return false.also { sensitiveGetterCache[key] = false }

        val hasDirect = instrs.any { ins ->
            val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: return@any false
            isDirectSensitiveSourceCall(r.definingClass, r.name) ||
                (r.definingClass == "Landroid/provider/Settings\$Secure;" && r.name == "getString")
        }
        return hasDirect.also { sensitiveGetterCache[key] = it }
    }

    private fun resolveContentUriAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        useIdx: Int,
        reg: Int
    ): String? {
        for (defIdx in cfg.findReachingDefs(useIdx, reg)) {
            val def = instructions[defIdx]
            if (def.opcode == Opcode.SGET_OBJECT && def is ReferenceInstruction) {
                val fRef = def.reference as? FieldReference ?: continue
                staticUriFields["${fRef.definingClass}->${fRef.name}"]?.let { return it }
            } else if (def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                val prev = instructions[defIdx - 1]
                val ref = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.definingClass == "Landroid/net/Uri;" && ref.name == "parse") {
                    val strReg = DexUtils.getArgReg(prev, 0) ?: continue
                    DexUtils.resolveStringOrStaticField(
                        instructions, cfg, cfgStrings, defIdx - 1, strReg, ::resolveStaticStringField
                    )?.let { return it }
                }
            }
        }
        return null
    }

    private fun resolveFieldReadsAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        useIdx: Int,
        reg: Int
    ): Set<String> {
        val result = linkedSetOf<String>()
        for (defIdx in cfg.findReachingDefs(useIdx, reg)) {
            val def = instructions[defIdx]
            if ((def.opcode == Opcode.IGET_OBJECT || def.opcode == Opcode.SGET_OBJECT) && def is ReferenceInstruction) {
                val fRef = def.reference as? FieldReference ?: continue
                if (!DexUtils.isFrameworkClass(fRef.definingClass)) {
                    result.add("${fRef.definingClass}->${fRef.name}")
                }
            }
        }
        return result
    }

    // ==================== Shared CFG Helpers ====================

    private fun resolveStaticStringField(fRef: FieldReference): String? {
        val key = "${fRef.definingClass}->${fRef.name}"
        if (key in staticStringFieldCache) return staticStringFieldCache[key]

        val cls = classIndex[fRef.definingClass] ?: return null.also { staticStringFieldCache[key] = null }
        for (field in cls.staticFields) {
            if (field.name == fRef.name) {
                val init = (field.initialValue as? com.android.tools.smali.dexlib2.iface.value.StringEncodedValue)?.value
                if (init != null) return init.also { staticStringFieldCache[key] = it }
            }
        }
        val clinit = cls.methods.firstOrNull { it.name == "<clinit>" }
        val impl = clinit?.implementation
        if (impl != null) {
            val instrs = impl.instructions.toList()
            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val cfgStrings = cfg.computeStringRegisters()
            for ((i, ins) in instrs.withIndex()) {
                if (ins.opcode == Opcode.SPUT_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                    val ref = ins.reference as? FieldReference ?: continue
                    if (ref.definingClass == fRef.definingClass && ref.name == fRef.name) {
                        val v = cfgStrings[i]?.get(ins.registerA)
                        if (v != null) return v.also { staticStringFieldCache[key] = it }
                    }
                }
            }
        }
        return null.also { staticStringFieldCache[key] = null }
    }

    private fun computeTaintFromMethodCalls(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        isSourceCall: (MethodReference) -> Boolean
    ): Array<Set<Int>?> {
        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (isSourceCall(ref)) {
                val res = ForwardValueScanner.getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) mergeIntSet(taintedAt, wl, inWl, i + 2, setOf(res))
            }
        }
        propagateSimpleMoves(instructions, cfg, taintedAt, wl, inWl)
        return Array(instructions.size) { taintedAt[it] }
    }

    private fun computeTaintFromSeedRegs(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        seeds: Set<Int>
    ): Array<Set<Int>?> {
        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)
        if (instructions.isNotEmpty()) mergeIntSet(taintedAt, wl, inWl, 0, seeds)
        propagateSimpleMoves(instructions, cfg, taintedAt, wl, inWl)
        return Array(instructions.size) { taintedAt[it] }
    }

    private fun propagateSimpleMoves(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        taintedAt: Array<MutableSet<Int>?>,
        wl: ArrayDeque<Int>,
        inWl: BooleanArray
    ) {
        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            val pre = taintedAt[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()
            if (DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
            } else if (DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) mergeIntSet(taintedAt, wl, inWl, s, post)
        }
    }

    private fun mergeIntSet(
        arr: Array<MutableSet<Int>?>,
        wl: ArrayDeque<Int>,
        inWl: BooleanArray,
        target: Int,
        incoming: Set<Int>
    ) {
        if (target !in arr.indices) return
        val existing = arr[target]
        if (existing == null) {
            arr[target] = incoming.toMutableSet()
            if (!inWl[target]) {
                wl.add(target)
                inWl[target] = true
            }
        } else if (existing.addAll(incoming) && !inWl[target]) {
            wl.add(target)
            inWl[target] = true
        }
    }

    private fun hasAnyRegIn(instr: Instruction, set: Set<Int>, startPos: Int): Boolean {
        val count = DexUtils.getArgCount(instr)
        for (pos in startPos until count) {
            val r = DexUtils.getArgReg(instr, pos) ?: break
            if (r in set) return true
        }
        return false
    }

    private fun resolveMethod(
        definingClass: String,
        name: String,
        paramTypes: List<CharSequence>
    ): DexBackedMethod? {
        var cur: String? = definingClass
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            val cls = classIndex[cur]
            if (cls != null) {
                val match = cls.methods.firstOrNull { m ->
                    m.name == name &&
                        m.parameterTypes.size == paramTypes.size &&
                        m.parameterTypes.zip(paramTypes).all { (a, b) -> a.toString() == b.toString() }
                }
                if (match != null) return match
            }
            cur = classHierarchy[cur]
        }
        return null
    }

    private fun isSubclassOf(className: String, ancestor: String): Boolean {
        var cur: String? = className
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            if (cur == ancestor) return true
            cur = classHierarchy[cur]
        }
        return false
    }

    private fun implementsSerializable(classDef: DexBackedClassDef): Boolean {
        if ("Ljava/io/Serializable;" in classDef.interfaces) return true
        var cur: String? = classDef.superclass
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            val sup = classIndex[cur]
            if (sup != null && "Ljava/io/Serializable;" in sup.interfaces) return true
            cur = classHierarchy[cur]
        }
        return false
    }

    private fun isExternalStoragePathLiteral(s: String): Boolean =
        s.startsWith("/sdcard/") || s == "/sdcard" ||
            s.startsWith("/storage/emulated/") ||
            s.startsWith("/mnt/sdcard/")

    private fun isExternalStorageApi(definingClass: String, methodName: String): Boolean =
        (definingClass == "Landroid/os/Environment;" &&
            (methodName == "getExternalStorageDirectory" || methodName == "getExternalStoragePublicDirectory")) ||
            (methodName == "getExternalCacheDir" || methodName == "getExternalFilesDir" ||
                methodName == "getExternalMediaDirs")

    private fun isCredentialTypeName(type: String): Boolean {
        val simple = shortClass(type).lowercase()
        if (simple.contains("manager") || simple.contains("provider") || simple.contains("helper") ||
            simple.contains("exception") || simple.contains("transformation")
        ) return false
        return simple == "logindata" || simple == "credentials" || simple == "usercredentials" ||
            simple == "authcredentials"
    }

    private fun isPasswordValueField(fRef: FieldReference): Boolean {
        if (isCredentialTypeName(fRef.type)) return true
        val isValueType = fRef.type == "Ljava/lang/String;" || fRef.type == "[C" ||
            fRef.type.contains("EditText;")
        if (!isValueType) return false
        val fn = fRef.name.lowercase()
        if (NON_SECRET_PASSWORD_FIELD_TOKENS.any { fn.contains(it) }) return false
        return fn == "password" || fn == "passwd" || fn == "pwd" ||
            fn.endsWith("password") || fn.endsWith("passwd")
    }

    private fun isDirectSensitiveSourceCall(definingClass: String, methodName: String): Boolean =
        (definingClass == "Landroid/telephony/TelephonyManager;" && methodName in TELEPHONY_SENSITIVE_METHODS) ||
            (definingClass == "Landroid/location/LocationManager;" && methodName == "getLastKnownLocation") ||
            methodName.equals("getLoginData", ignoreCase = true) ||
            methodName.equals("getPassword", ignoreCase = true) ||
            methodName.equals("getCredentials", ignoreCase = true)

    private fun extractUriAuthority(uri: String): String? {
        if (!uri.startsWith("content://")) return null
        return uri.removePrefix("content://").substringBefore('/').substringBefore('?').ifEmpty { null }
    }

    private fun isAuthVerifyMethodName(name: String): Boolean {
        val low = name.lowercase()
        val hasAction = low.contains("verify") || low.contains("check") ||
            low.contains("validate") || low.contains("auth") || low.contains("login")
        val hasTarget = low.contains("password") || low.contains("passwd") ||
            low.contains("cred") || low.contains("username")
        return hasAction && hasTarget
    }

    private fun shortClass(smali: String): String =
        smali.removePrefix("L").removeSuffix(";").substringAfterLast('/')

    private fun addPattern(category: String, detail: String, sourceClass: String, sourceMethod: String?) {
        val key = "$category|$sourceClass|${sourceMethod.orEmpty()}|$detail"
        if (seen.add(key)) {
            patterns.add(
                SecurityPatternDetector.DetectedPattern(
                    category = category,
                    detail = detail,
                    sourceClass = sourceClass,
                    sourceMethod = sourceMethod
                )
            )
        }
    }

    companion object {
        private val DEX_CLASSLOADER_TYPES = setOf(
            "Ldalvik/system/DexClassLoader;",
            "Ldalvik/system/PathClassLoader;",
            "Ldalvik/system/BaseDexClassLoader;",
            "Ldalvik/system/DelegateLastClassLoader;"
        )

        private val FILE_WRITE_SINK_CLASSES = setOf(
            "Ljava/io/FileWriter;",
            "Ljava/io/FileOutputStream;",
            "Ljava/io/RandomAccessFile;",
            "Ljava/io/File;"
        )

        private val SQL_SINK_METHODS = setOf("query", "delete", "update", "rawQuery", "execSQL")

        private val LAUNCH_METHODS = setOf(
            "startActivity", "startActivityForResult", "startActivities",
            "startService", "startForegroundService", "bindService",
            "sendBroadcast", "sendOrderedBroadcast", "sendStickyBroadcast"
        )

        private val TELEPHONY_SENSITIVE_METHODS = setOf(
            "getDeviceId", "getImei", "getMeid", "getSubscriberId",
            "getSimSerialNumber", "getLine1Number"
        )

        private val NON_SECRET_PASSWORD_FIELD_TOKENS = listOf(
            "error", "hint", "label", "title", "prompt", "summary", "type", "mode",
            "status", "state", "toggle", "button", "visible", "valid", "empty",
            "length", "policy", "rule", "requirement", "strength", "placeholder", "key"
        )

        private val SYMMETRIC_BLOCK_CIPHERS = setOf(
            "AES", "DES", "DESEDE", "BLOWFISH", "RC2", "CAST5",
            "CAMELLIA", "SEED", "SM4", "ARIA", "TWOFISH", "IDEA"
        )

        private val LOG_METHODS = setOf("d", "v", "i", "w", "e")

        private val CREDENTIAL_LOG_TAGS = setOf("password", "passwd", "credentials", "secret")

        private val INTENT_DATA_SOURCES = setOf(
            "getData", "getDataString", "getStringExtra", "getCharSequenceExtra"
        )

        private val URI_INCOMING_SOURCES = setOf(
            "getQueryParameter", "getQueryParameters", "getPath",
            "getLastPathSegment", "getEncodedPath", "getFragment"
        )
    }
}
