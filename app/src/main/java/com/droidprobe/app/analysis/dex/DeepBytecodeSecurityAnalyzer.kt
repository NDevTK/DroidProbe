package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.INTENT_DATA_SOURCES
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.LOG_METHODS
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.URI_INCOMING_SOURCES
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.getMoveResultAnyRegister
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.hasAnyRegIn
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isExternalStorageApi
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isExternalStoragePathLiteral
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isFrameworkSensitiveSourceCall
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isPlausibleHardcodedSecretLiteral
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isSignatureVerificationCall
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isSmsSendCall
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isStreamWriteCall
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isStrictlySensitiveDirectLeakSource
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isStringEqualsCall
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.shortClass
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.TaintConfig

/**
 * Inter-procedural and inter-component DEX bytecode security analyzer built on
 * [InterproceduralTaintEngine] and [LayoutInputAnalyzer].
 *
 * Performs genuine CFG dataflow and multi-hop method summarization with zero identifier-name
 * heuristics, zero bag-of-calls presence scans, and zero arbitrary method-size cutoffs:
 * - `INTENT_RESULT_PROXY`: Activity echoing `getIntent()` (directly or via field) or an implicit
 *   `startActivityForResult()` result back via `setResult()`.
 * - `UNTRUSTED_PACKAGE_CODE_LOAD`: `createPackageContext(pkg, CONTEXT_INCLUDE_CODE)` where
 *   `CONTEXT_IGNORE_SECURITY` is set or the returned `Context` reaches `getClassLoader()`/`loadClass()`,
 *   and `pkg` is not verified via signature-check APIs (directly or across multi-hop callees).
 * - `EXTERNAL_DEX_LOAD`: CFG taint from external storage or incoming `Intent`/`Uri` into
 *   `DexClassLoader`/`PathClassLoader`/`BaseDexClassLoader`/`DelegateLastClassLoader`/`System.load`.
 * - `ARBITRARY_FILE_WRITE` & `UNTRUSTED_URI_EXTERNAL_COPY`: multi-hop CFG source/sink helpers
 *   from incoming `Intent`/`Uri`/`Cursor` into writable file sinks (killed by canonical-path
 *   prefix checks or `File.getName()`, ignoring `MODE_READ_ONLY`), or `onActivityResult` `Uri`
 *   copied via `openInputStream` into external storage without scheme/authority validation.
 * - `CONTENT_PROVIDER_SQL_INJECTION`: CFG taint from `ContentProvider` `Uri` into SQL/selection
 *   clauses (excluding `selectionArgs`, killed by numeric parsing or `DatabaseUtils.sqlEscapeString`).
 * - `WEAK_CRYPTO_ECB` & `HARDCODED_CRYPTO_KEY`: symmetric block ciphers in ECB/default mode, and
 *   `SecretKeySpec` fed from constant strings, Base64 constants, `FILL_ARRAY_DATA`, `APUT_BYTE`,
 *   static `byte[]` fields, or constant `byte[]` getters.
 * - `UNSAFE_DESERIALIZATION`: `Parcel.readString() -> Class.forName()` reaching reflection/deserializer
 *   sinks, `ObjectInputStream.read*()` reaching file delete/exec sinks, and `Serializable` `finalize()`
 *   passing non-transient `long` fields to `native` methods.
 * - `HARDCODED_AUTH_CREDENTIALS`: proven password inputs (layout XML / DataBinding / ViewBinding /
 *   `setInputType`) compared against constant literals, or constant-`Map` `(key, value)` verification
 *   methods proven via CFG dataflow (immune to R8 renaming).
 * - `TAINTED_PREF_NETWORK_URL`: incoming `Intent`/`Uri` -> `SharedPreferences` key -> Retrofit `@Url` /
 *   OkHttp / `URL` sink across methods and multi-hop wrappers.
 * - `CREDENTIAL_LOG_LEAK`, `SENSITIVE_DATA_IN_IMPLICIT_INTENT`, & `SENSITIVE_DATA_LEAK`: CFG taint
 *   from proven password inputs, Telephony IDs, Location (including wide `getLatitude`/`getLongitude`),
 *   and `ANDROID_ID` across fields, arrays/collections, `SharedPreferences`, `ContentProvider` insert/query,
 *   action-scoped ordered broadcast results, and intra-app `Intent` extras into `Log.*`, `SmsManager`,
 *   external storage, or unprotected implicit `Intent`s.
 */
class DeepBytecodeSecurityAnalyzer(
    private val engine: InterproceduralTaintEngine,
    /** Receiver smali class -> broadcast actions registered in manifest or dynamically. */
    private val receiverActionsByClass: Map<String, Set<String>> = emptyMap(),
    /** Broadcast/Intent action -> manifest component smali classes declaring an intent-filter for it. */
    private val manifestComponentsByAction: Map<String, Set<String>> = emptyMap(),
    /** Intent data scheme -> manifest component smali classes declaring an intent-filter for it. */
    private val manifestComponentsByScheme: Map<String, Set<String>> = emptyMap(),
    /** Intent MIME type -> manifest component smali classes declaring an intent-filter for it. */
    private val manifestComponentsByMimeType: Map<String, Set<String>> = emptyMap()
) {
    private val patterns = mutableListOf<SecurityPatternDetector.DetectedPattern>()
    private val seen = mutableSetOf<String>()

    // 1. Intent result proxy & external copy tracking
    private val getIntentFieldsByActivity = mutableMapOf<String, MutableSet<String>>()
    private val implicitResultActivities = mutableSetOf<String>()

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

    // 2. SharedPreferences-bridged URL hijacking
    private data class PrefTaintSource(val sourceClass: String, val sourceMethod: String)
    private data class PrefUrlSink(val sinkClass: String, val sinkMethod: String, val sinkApi: String)
    private val taintedPrefWrites = mutableMapOf<String, MutableList<PrefTaintSource>>()
    private val prefNetworkUrlReads = mutableMapOf<String, MutableList<PrefUrlSink>>()

    // 3. Cross-method & inter-component sensitive / credential channels
    private enum class SensitivityTier { CREDENTIAL, DEVICE_ID, LOCATION }

    private val sensitiveFields = mutableMapOf<String, SensitivityTier>() // "Lcls;->fld" -> tier
    private val sensitivePrefKeys = mutableMapOf<String, SensitivityTier>() // prefKey -> tier
    private val sensitiveAppFiles = mutableMapOf<String, SensitivityTier>() // openFileOutput filename -> tier
    private val sensitiveInsertedUris = mutableMapOf<String, SensitivityTier>() // uri/authority -> tier
    private data class CursorFieldWrite(val uri: String, val fieldKey: String)
    private val cursorFieldWrites = mutableListOf<CursorFieldWrite>()
    // Action-scoped ordered broadcast result data (instead of an app-wide boolean)
    private val sensitiveOrderedBroadcastActions = mutableMapOf<String, SensitivityTier>()
    // Intra-app Intent extra channel: (targetComponentSmali, extraKeyOrWildcard) -> tier
    private val sensitiveIntraAppExtras = mutableMapOf<Pair<String, String>, SensitivityTier>()
    // Deferred channel propagation into intra-app Intents & setResult() (FIELD/PREF/INTRA_INTENT_EXTRA -> extra)
    private data class DeferredChannelExtra(
        val isActivityResult: Boolean,
        val targetComponents: Set<String>,
        val toExtraKey: String,
        val sourceKind: String, // "FIELD", "PREF", "INTRA_INTENT_EXTRA"
        val sourceComponent: String,
        val sourceKey: String
    )
    private val deferredChannelExtras = mutableListOf<DeferredChannelExtra>()
    // Explicit startActivityForResult -> setResult -> onActivityResult channel
    private val startActivityForResultTargets = mutableMapOf<String, MutableSet<String>>() // callerSmali -> targetSmali set
    private val activityResultExtras = mutableMapOf<Pair<String, String>, SensitivityTier>() // (calleeActivitySmali, extraKey) -> tier
    // Scoped Messenger IPC channel (Activity bindService(Service) + Messenger.send(msg) -> Service's Handler.handleMessage(msg))
    private val boundServicesByClass = mutableMapOf<String, MutableSet<String>>() // callerSmali -> serviceSmali set
    private val messengerServiceHandlers = mutableMapOf<String, MutableSet<String>>() // serviceSmali -> handlerSmali set
    private val messengerSentTiers = mutableMapOf<String, SensitivityTier>() // callerSmali -> tier

    private data class DeferredSensitiveSink(
        val sourceClass: String,
        val sourceMethod: String,
        val sinkKind: String, // "IMPLICIT_INTENT", "LOG", "SMS", "EXT_STORAGE", "HARDCODED_COMPARE"
        val sinkDetail: String,
        val channelKind: String, // "FIELD", "PREF", "APP_FILE", "RESULT_DATA", "INTRA_INTENT_EXTRA", "ACTIVITY_RESULT_EXTRA", "MESSENGER"
        val channelKey: String,
        val receiverActions: Set<String> = emptySet()
    )
    private val deferredSensitiveSinks = mutableListOf<DeferredSensitiveSink>()

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val classType = classDef.type
        val isActivity = engine.isSubclassOf(classType, "Landroid/app/Activity;")
        val isProvider = engine.isSubclassOf(classType, "Landroid/content/ContentProvider;") ||
            engine.isSubclassOf(classType, "Landroid/provider/DocumentsProvider;")
        val isSerializable = engine.implementsSerializable(classDef)

        if (isSerializable) {
            detectSerializableNativeFinalize(classDef, methodContexts)
        }

        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue

            var hasSetResult = false
            var hasGetIntent = false
            var hasStartActForResult = false
            var hasCreatePkgCtx = false
            var hasDexOrLibLoad = false
            var hasCipher = false
            var hasSecretKeySpec = false
            var hasClassForName = false
            var hasLogCall = false
            var hasSmsCall = false
            var hasIncomingOrUri = false
            var hasPrefOp = false
            var hasNetUrlSink = false
            var hasFileOrCopyCall = false
            var hasAppHelperCall = false
            var hasSqlSink = false
            var hasLaunchCall = false
            var hasSensitiveOrChannelOp = false
            var hasStringEquals = false
            var hasMapReturnHelper = false
            var hasPasswordViewTouch = false
            var hasAppFileOp = false
            var hasMessengerOp = false

            val isOnActivityResult = method.name == "onActivityResult" &&
                method.parameterTypes.map { it.toString() } == listOf("I", "I", "Landroid/content/Intent;")
            val isReadObject = method.name == "readObject" &&
                method.parameterTypes.map { it.toString() } == listOf("Ljava/io/ObjectInputStream;")
            val isParcelMethod = method.parameterTypes.any { it.toString() == "Landroid/os/Parcel;" }
            val isHandleMessage = method.name == "handleMessage" &&
                method.parameterTypes.map { it.toString() } == listOf("Landroid/os/Message;")
            val isIntentEntryMethod = method.name == "onHandleIntent" ||
                method.name == "onStartCommand" ||
                method.name == "onReceive"
            val isBoolTwoStringMethod = method.returnType == "Z" &&
                method.parameterTypes.count { it.toString() == "Ljava/lang/String;" } >= 2

            for (ins in instructions) {
                val ref = (ins as? ReferenceInstruction)?.reference
                when (ref) {
                    is MethodReference -> {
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
                            isSmsSendCall(dc, mn) -> hasSmsCall = true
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
                            mn == "openFileOutput" || mn == "openFileInput" -> hasAppFileOp = true
                            dc == "Landroid/os/Messenger;" && (mn == "<init>" || mn == "send") -> hasMessengerOp = true
                        }
                        if (mn in LAUNCH_METHODS) hasLaunchCall = true
                        if (isStringEqualsCall(dc, mn)) hasStringEquals = true
                        if (mn == "findViewById" || mn == "requireViewById" || mn == "findChildViewById" || mn == "setInputType") {
                            hasPasswordViewTouch = true
                        }
                        if (isFrameworkSensitiveSourceCall(dc, mn) ||
                            (dc == "Landroid/provider/Settings\$Secure;" && mn == "getString") ||
                            mn == "setResultData" || mn == "getResultData" ||
                            (dc == "Landroid/content/ContentResolver;" && (mn == "insert" || mn == "update" || mn == "query")) ||
                            (dc == "Ljava/lang/Class;" && mn == "forName") ||
                            ((dc == "Ljava/lang/ClassLoader;" || dc in DEX_CLASSLOADER_TYPES) && mn == "loadClass")
                        ) {
                            hasSensitiveOrChannelOp = true
                        }
                        if (!DexUtils.isFrameworkClass(dc)) {
                            hasAppHelperCall = true
                            if (ref.returnType.contains("Map;")) hasMapReturnHelper = true
                            if (engine.findRetrofitUrlParamWords(ref).isNotEmpty()) hasNetUrlSink = true
                        }
                    }
                    is FieldReference -> {
                        if ("${ref.definingClass}->${ref.name}" in engine.passwordViewFields) {
                            hasPasswordViewTouch = true
                        }
                    }
                }
            }

            if (!hasSetResult && !hasGetIntent && !hasStartActForResult && !hasCreatePkgCtx &&
                !hasDexOrLibLoad && !hasCipher && !hasSecretKeySpec && !hasClassForName &&
                !hasLogCall && !hasSmsCall && !hasIncomingOrUri && !hasPrefOp && !hasNetUrlSink &&
                !hasSqlSink && !hasLaunchCall && !hasSensitiveOrChannelOp && !hasPasswordViewTouch &&
                !hasAppFileOp && !hasMessengerOp && !isHandleMessage &&
                !isOnActivityResult && !isReadObject && !isIntentEntryMethod &&
                !(isBoolTwoStringMethod && hasStringEquals && hasMapReturnHelper)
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
                detectUntrustedPackageCodeLoad(classType, method.name, instructions, cfg, cfgInts)
            }
            if (hasDexOrLibLoad) {
                detectExternalDexLoad(classType, method.name, instructions, cfg, cfgStrings)
            }
            if (hasCipher) {
                detectWeakCipherMode(classType, method.name, instructions, cfg, cfgStrings)
            }
            if (hasSecretKeySpec) {
                detectHardcodedCryptoKey(classType, method.name, instructions, cfg, cfgStrings, cfgInts)
            }
            if (isParcelMethod && hasClassForName) {
                detectParcelUnsafeReflection(classType, method.name, instructions, cfg)
            }
            if (isReadObject) {
                detectUnsafeReadObject(classType, method.name, instructions, cfg)
            }
            if (isBoolTwoStringMethod && hasStringEquals && hasMapReturnHelper) {
                detectConstantMapAuthCheck(classType, method, impl, instructions, cfg)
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
                recordTaintedPrefWrites(classType, method.name, instructions, cfg, cfgStrings)
            }
            if (hasNetUrlSink && (hasPrefOp || hasAppHelperCall)) {
                recordPrefNetworkUrlReads(classType, method.name, instructions, cfg, cfgStrings)
            }
            if (hasLaunchCall || hasSensitiveOrChannelOp || hasLogCall || hasSmsCall ||
                hasPasswordViewTouch || hasPrefOp || hasFileOrCopyCall || hasIncomingOrUri ||
                hasAppFileOp || hasMessengerOp || isHandleMessage || isOnActivityResult || hasSetResult
            ) {
                analyzeSensitiveAndCredentialFlows(classType, method, impl, instructions, cfg, cfgStrings, cfgInts)
            }
        }
    }

    /**
     * Resolve all deferred cross-method and cross-component flows after Pass 2 completes.
     */
    fun finalizeAndGetResults(): List<SecurityPatternDetector.DetectedPattern> {
        // 1. Deferred setResult proxies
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

        // 2. Deferred external URI copies in onActivityResult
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

        // 3. SharedPreferences-bridged network URL hijacking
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

        // 4. Propagate ContentProvider URI insert -> query -> Cursor.getString() field writes
        if (sensitiveInsertedUris.isNotEmpty() && cursorFieldWrites.isNotEmpty()) {
            for (cw in cursorFieldWrites) {
                val tier = sensitiveInsertedUris[cw.uri]
                    ?: extractUriAuthority(cw.uri)?.let { sensitiveInsertedUris[it] }
                    ?: continue
                promoteTier(sensitiveFields, cw.fieldKey, tier)
            }
        }

        // 4b. Multi-hop intra-app Intent & setResult() extra propagation fixed point
        // (handles FIELD/PREF -> Intent/setResult AND multi-hop MainActivity -> FooActivity -> HookActivity)
        if (deferredChannelExtras.isNotEmpty()) {
            var changed = true
            var rounds = 0
            while (changed && rounds < 8) {
                changed = false
                rounds++
                for (d in deferredChannelExtras) {
                    val tier: SensitivityTier? = when (d.sourceKind) {
                        "FIELD" -> sensitiveFields[d.sourceKey]
                        "PREF" -> sensitivePrefKeys[d.sourceKey]
                        "INTRA_INTENT_EXTRA" -> sensitiveIntraAppExtras[d.sourceComponent to d.sourceKey]
                            ?: sensitiveIntraAppExtras[d.sourceComponent to "*"]
                        else -> null
                    }
                    if (tier == null) continue
                    val targetMap = if (d.isActivityResult) activityResultExtras else sensitiveIntraAppExtras
                    for (tCls in d.targetComponents) {
                        val key = tCls to d.toExtraKey
                        val prev = targetMap[key]
                        if (prev == null || tier.ordinal < prev.ordinal) {
                            targetMap[key] = tier
                            changed = true
                        }
                    }
                }
            }
        }

        // 4c. Resolve Messenger IPC channel: caller binds Service & sends tainted Message -> Service's Handler
        val sensitiveMessengerHandlers = mutableMapOf<String, SensitivityTier>()
        for ((callerClass, tier) in messengerSentTiers) {
            val services = boundServicesByClass[callerClass]
                ?: outerClassOf(callerClass)?.let { boundServicesByClass[it] }
                ?: continue
            for (svc in services) {
                val handlers = messengerServiceHandlers[svc] ?: continue
                for (h in handlers) {
                    promoteTier(sensitiveMessengerHandlers, h, tier)
                }
            }
        }

        // 5. Resolve deferred cross-method / inter-component sensitive sinks
        for (s in deferredSensitiveSinks) {
            val tier: SensitivityTier? = when (s.channelKind) {
                "FIELD" -> sensitiveFields[s.channelKey]
                "PREF" -> sensitivePrefKeys[s.channelKey]
                "APP_FILE" -> sensitiveAppFiles[s.channelKey]
                "RESULT_DATA" -> {
                    // Action-scoped ordered broadcast matching (never an unscoped app-wide boolean)
                    s.receiverActions.mapNotNull { sensitiveOrderedBroadcastActions[it] }
                        .minByOrNull { it.ordinal }
                }
                "INTRA_INTENT_EXTRA" -> {
                    val comp = s.sourceClass
                    sensitiveIntraAppExtras[comp to s.channelKey]
                        ?: sensitiveIntraAppExtras[comp to "*"]
                }
                "ACTIVITY_RESULT_EXTRA" -> {
                    val targets = startActivityForResultTargets[s.sourceClass]
                        ?: outerClassOf(s.sourceClass)?.let { startActivityForResultTargets[it] }
                    targets?.mapNotNull { t ->
                        activityResultExtras[t to s.channelKey] ?: activityResultExtras[t to "*"]
                    }?.minByOrNull { it.ordinal }
                }
                "MESSENGER" -> sensitiveMessengerHandlers[s.channelKey]
                else -> null
            }
            if (tier == null) continue
            emitSensitiveSinkFinding(
                tier = tier,
                sinkKind = s.sinkKind,
                sinkDetail = s.sinkDetail,
                sourceClass = s.sourceClass,
                sourceMethod = s.sourceMethod
            )
        }

        return patterns.toList()
    }

    private fun outerClassOf(smali: String): String? =
        if ('$' in smali) smali.substringBefore('$') + ";" else null

    // ==================== 1. URI-Permission Grant / Intent Result Proxy ====================

    private fun recordGetIntentFieldWrites(
        activitySmali: String,
        instructions: List<Instruction>,
        cfg: MethodCFG
    ) {
        val getIntentRegs = engine.computeCallResultTaint(instructions, cfg) { ref ->
            ref.name == "getIntent" && ref.parameterTypes.isEmpty()
        }
        for ((i, ins) in instructions.withIndex()) {
            if (ins.opcode == Opcode.IPUT_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                val fRef = ins.reference as? FieldReference ?: continue
                if (fRef.type != "Landroid/content/Intent;") continue
                if (getIntentRegs[i]?.contains(ins.registerA) == true) {
                    val fKey = "${fRef.definingClass}->${fRef.name}"
                    getIntentFieldsByActivity.getOrPut(fRef.definingClass) { mutableSetOf() }.add(fKey)
                    getIntentFieldsByActivity.getOrPut(activitySmali) { mutableSetOf() }.add(fKey)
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
                ref.name in EXPLICIT_INTENT_SETTERS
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
                if (engine.isSubclassOf(ref.definingClass, "Landroid/app/Activity;")) {
                    implicitResultActivities.add(ref.definingClass)
                }
                if (engine.isSubclassOf(classType, "Landroid/app/Activity;")) {
                    implicitResultActivities.add(classType)
                } else {
                    var outer = classType
                    while (outer.contains('$')) {
                        outer = outer.substring(0, outer.lastIndexOf('$')) + ";"
                        if (engine.isSubclassOf(outer, "Landroid/app/Activity;")) {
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
        impl: MethodImplementation,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        isOnActivityResult: Boolean
    ) {
        val getIntentRegs = engine.computeCallResultTaint(instructions, cfg) { ref ->
            ref.name == "getIntent" && ref.parameterTypes.isEmpty()
        }
        val onActivityResultDataRegs = if (isOnActivityResult) {
            val wordToReg = engine.parameterWordToReg(method, impl)
            val dataReg = wordToReg[3]
            if (dataReg != null) engine.computeSimpleMoveTaint(instructions, cfg, setOf(dataReg)) else null
        } else null

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name != "setResult" || ref.parameterTypes.size != 2 ||
                ref.parameterTypes[1].toString() != "Landroid/content/Intent;"
            ) continue
            val isStatic = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
            if (isStatic) continue
            val intentReg = DexUtils.getArgReg(ins, 2) ?: continue

            if (getIntentRegs[i]?.contains(intentReg) == true) {
                addPattern(
                    category = "INTENT_RESULT_PROXY",
                    detail = "Activity echoes incoming getIntent() directly into setResult(), exposing private ContentProvider URI grants",
                    sourceClass = classType,
                    sourceMethod = method.name
                )
                continue
            }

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

    /**
     * CFG-verified `createPackageContext(pkg, flags)` analysis:
     * - Requires `CONTEXT_INCLUDE_CODE (0x1)` AND either `CONTEXT_IGNORE_SECURITY (0x2)` or CFG flow
     *   from the returned `Context` register into `getClassLoader()`/`loadClass()`.
     * - Checks via CFG dataflow whether the `pkg` argument (or its reaching-def value) flows into
     *   a signature verification API directly or via a multi-hop callee.
     */
    private fun detectUntrustedPackageCodeLoad(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgInts: Array<Map<Int, Int>?>
    ) {
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name != "createPackageContext" || ref.parameterTypes.size != 2) continue
            val pkgReg = DexUtils.getArgReg(ins, 1) ?: continue
            val flagsReg = DexUtils.getArgReg(ins, 2) ?: continue
            val flags = engine.resolveIntAt(instructions, cfg, cfgInts, i, flagsReg) ?: continue
            val includesCode = (flags and 0x1) != 0
            val ignoresSecurity = (flags and 0x2) != 0
            if (!includesCode) continue

            // If CONTEXT_IGNORE_SECURITY isn't set, prove the returned Context actually reaches ClassLoader
            if (!ignoresSecurity) {
                val ctxReg = getMoveResultAnyRegister(instructions, i) ?: continue
                var ctxReachesClassLoader = false
                if (i + 2 < instructions.size) {
                    engine.propagateTaint(
                        instructions = instructions,
                        cfg = cfg,
                        initialSeeds = listOf((i + 2) to ctxReg),
                        config = TaintConfig(
                            propagateStringsAndBuilders = false,
                            propagateNumericToString = false,
                            propagateArraysAndCollections = false,
                            onInstruction = { _, i2, pre, _, _ ->
                                val r2 = (i2 as? ReferenceInstruction)?.reference as? MethodReference
                                    ?: return@TaintConfig false
                                if ((r2.name == "getClassLoader" || r2.name == "loadClass") &&
                                    DexUtils.getArgReg(i2, 0)?.let { it in pre } == true
                                ) {
                                    ctxReachesClassLoader = true
                                    true
                                } else false
                            }
                        )
                    )
                }
                if (!ctxReachesClassLoader) continue
            }

            if (!isPackageVerifiedBySignatureCheck(instructions, cfg, i, pkgReg)) {
                addPattern(
                    category = "UNTRUSTED_PACKAGE_CODE_LOAD",
                    detail = "createPackageContext(..., 0x${flags.toString(16)}) loads executable code from another package without signature verification",
                    sourceClass = classType,
                    sourceMethod = methodName
                )
            }
        }
    }

    /**
     * Proves via CFG dataflow whether [pkgReg] at [callIdx] (seeded from its reaching definitions or
     * from entry if it's a method parameter) flows into a signature verification API directly or
     * across multi-hop callees (`engine.summarizeSignatureVerificationParams`).
     */
    private fun isPackageVerifiedBySignatureCheck(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        callIdx: Int,
        pkgReg: Int
    ): Boolean {
        val defs = cfg.findReachingDefs(callIdx, pkgReg)
        val seeds = mutableListOf<Pair<Int, Int>>()
        if (defs.isEmpty()) {
            // Parameter register: seed at method entry
            seeds.add(0 to pkgReg)
        } else {
            for (dIdx in defs) {
                val d = instructions[dIdx]
                if (d is OneRegisterInstruction) {
                    for (s in cfg.successors[dIdx]) seeds.add(s to d.registerA)
                }
                // Also if pkg came from PackageInfo/ApplicationInfo field (pkgInfo.packageName), seed that PackageInfo too
                if (d.opcode == Opcode.IGET_OBJECT && d is TwoRegisterInstruction && d is ReferenceInstruction) {
                    val fRef = d.reference as? FieldReference
                    if (fRef?.name == "packageName") {
                        for (pDef in cfg.findReachingDefs(dIdx, d.registerB)) {
                            val pi = instructions[pDef] as? OneRegisterInstruction ?: continue
                            for (s in cfg.successors[pDef]) seeds.add(s to pi.registerA)
                        }
                    }
                }
            }
        }
        if (seeds.isEmpty()) return false

        var verified = false
        engine.propagateTaint(
            instructions = instructions,
            cfg = cfg,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateStringsAndBuilders = false,
                propagateNumericToString = false,
                propagateArraysAndCollections = true,
                onInstruction = { _, ins, pre, post, taintMoveResult ->
                    if (ins !is ReferenceInstruction) return@TaintConfig false
                    when (val r = ins.reference) {
                        is MethodReference -> {
                            val dc = r.definingClass
                            val mn = r.name
                            if (dc == "Landroid/content/pm/PackageManager;" &&
                                (mn == "getPackageInfo" || mn == "getApplicationInfo") &&
                                DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                            ) {
                                taintMoveResult()
                                return@TaintConfig false
                            }
                            if (isSignatureVerificationCall(dc, mn) && hasAnyRegIn(ins, pre, 0)) {
                                verified = true
                                return@TaintConfig true
                            }
                            if (!DexUtils.isFrameworkClass(dc)) {
                                val sub = engine.summarizeSignatureVerificationParams(r)
                                if (sub.any { w -> DexUtils.getArgReg(ins, w)?.let { it in pre } == true }) {
                                    verified = true
                                    return@TaintConfig true
                                }
                            }
                        }
                        is FieldReference -> {
                            if (r.definingClass == "Landroid/content/pm/PackageInfo;" &&
                                (r.name == "signingInfo" || r.name == "signatures") &&
                                ins is TwoRegisterInstruction && ins.registerB in pre
                            ) {
                                verified = true
                                return@TaintConfig true
                            }
                            if (r.definingClass == "Landroid/content/pm/PackageInfo;" &&
                                r.name == "applicationInfo" &&
                                ins is TwoRegisterInstruction && ins.registerB in pre
                            ) {
                                post.add(ins.registerA)
                            }
                            if (r.definingClass == "Landroid/content/pm/ApplicationInfo;" &&
                                r.name == "uid" &&
                                ins is TwoRegisterInstruction && ins.registerB in pre
                            ) {
                                post.add(ins.registerA)
                            }
                        }
                    }
                    false
                }
            )
        )
        return verified
    }

    private fun detectExternalDexLoad(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            when {
                (ins.opcode == Opcode.CONST_STRING || ins.opcode == Opcode.CONST_STRING_JUMBO) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val s = (ins.reference as? StringReference)?.string ?: continue
                    if (isExternalStoragePathLiteral(s)) {
                        for (succ in cfg.successors[i]) seeds.add(succ to ins.registerA)
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val isUntrustedPathSource = isExternalStorageApi(ref.definingClass, ref.name) ||
                        (ref.definingClass == "Landroid/content/Intent;" && ref.name in INTENT_DATA_SOURCES) ||
                        (ref.definingClass == "Landroid/net/Uri;" && ref.name in URI_INCOMING_SOURCES)
                    if (isUntrustedPathSource) {
                        val res = getMoveResultAnyRegister(instructions, i) ?: continue
                        if (i + 2 < instructions.size) seeds.add((i + 2) to res)
                    }
                }
            }
        }
        if (seeds.isEmpty()) return

        engine.propagateTaint(
            instructions = instructions,
            cfg = cfg,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateFilesAndUris = true,
                onInstruction = { idx, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val dc = ref.definingClass
                    val mn = ref.name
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
                            return@TaintConfig true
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
                            return@TaintConfig true
                        }
                    }
                    false
                }
            )
        )
    }

    // ==================== 3. Inter-Procedural Arbitrary File Write & External URI Copy ====================

    private fun detectInterproceduralFileFlows(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgInts: Array<Map<Int, Int>?>,
        isOnActivityResult: Boolean
    ) {
        val wordToReg = engine.parameterWordToReg(method, impl)
        val mStatic = (method.accessFlags and 0x0008) != 0
        val incomingIntentParamRegs = mutableSetOf<Int>()
        val incomingUriSeeds = mutableListOf<Pair<Int, Int>>()

        var w = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            if (s == "Landroid/content/Intent;") wordToReg[w]?.let { incomingIntentParamRegs.add(it) }
            else if (s == "Landroid/net/Uri;") wordToReg[w]?.let { incomingUriSeeds.add(0 to it) }
            w += if (s == "J" || s == "D") 2 else 1
        }

        val intentParamTaint = if (incomingIntentParamRegs.isNotEmpty()) {
            engine.computeSimpleMoveTaint(instructions, cfg, incomingIntentParamRegs)
        } else null
        val getIntentTaint = engine.computeCallResultTaint(instructions, cfg) { ref ->
            ref.name == "getIntent" && ref.parameterTypes.isEmpty()
        }
        fun isIntentRegAt(idx: Int, reg: Int): Boolean =
            intentParamTaint?.get(idx)?.contains(reg) == true || getIntentTaint[idx]?.contains(reg) == true

        val extrasBundleRegs = engine.computeCallResultTaint(instructions, cfg) { ref ->
            ref.definingClass == "Landroid/content/Intent;" && ref.name == "getExtras"
        }

        // Seed incoming Uri registers from Intent.getData(), getParcelableExtra(), extras Bundle, or ClipData.Item
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            val isIncomingUriCall = (dc == "Landroid/content/Intent;" && (mn == "getData" || mn == "getParcelableExtra")) ||
                (dc == "Landroidx/core/content/IntentCompat;" && mn == "getParcelableExtra") ||
                ((dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") && mn == "getParcelable" &&
                    DexUtils.getArgReg(ins, 0)?.let { extrasBundleRegs[i]?.contains(it) } == true) ||
                (dc == "Landroidx/core/os/BundleCompat;" && mn == "getParcelable" &&
                    DexUtils.getArgReg(ins, 0)?.let { extrasBundleRegs[i]?.contains(it) } == true) ||
                (dc == "Landroid/content/ClipData\$Item;" && mn == "getUri")
            if (isIncomingUriCall) {
                val res = getMoveResultAnyRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) incomingUriSeeds.add((i + 2) to res)
            }
        }
        val incomingUriAt = if (incomingUriSeeds.isNotEmpty()) {
            engine.propagateTaint(
                instructions = instructions,
                cfg = cfg,
                initialSeeds = incomingUriSeeds,
                config = TaintConfig(
                    propagateStringsAndBuilders = false,
                    propagateNumericToString = false,
                    propagateArraysAndCollections = true,
                    propagateFilesAndUris = true,
                    killOnCanonicalPathCheck = true,
                    propagateMultiHopHelpers = true
                )
            )
        } else arrayOfNulls(instructions.size)

        // Check UNTRUSTED_URI_EXTERNAL_COPY in onActivityResult (direct OR multi-hop CFG helper)
        if (isOnActivityResult && incomingUriSeeds.isNotEmpty()) {
            val extStreams by lazy(LazyThreadSafetyMode.NONE) { engine.computeExternalStorageStreams(instructions, cfg) }
            var directCopyFound = false
            engine.propagateTaint(
                instructions = instructions,
                cfg = cfg,
                initialSeeds = incomingUriSeeds,
                config = TaintConfig(
                    propagateStringsAndBuilders = false,
                    propagateNumericToString = false,
                    propagateFilesAndUris = true,
                    onInstruction = { idx, ins, pre, post, _ ->
                        val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                            ?: return@TaintConfig false
                        val dc = ref.definingClass
                        val mn = ref.name
                        if (dc == "Landroid/net/Uri;" && (mn == "getScheme" || mn == "getAuthority") &&
                            DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                        ) {
                            post.clear()
                            return@TaintConfig false
                        }
                        if (dc == "Landroid/content/ContentResolver;" && mn == "openInputStream" &&
                            DexUtils.getArgReg(ins, 1)?.let { it in pre } == true &&
                            extStreams.any { !it.isNullOrEmpty() }
                        ) {
                            directCopyFound = true
                            deferredExternalCopies.add(
                                DeferredExternalCopy(classType, method.name, "ContentResolver.openInputStream()")
                            )
                            return@TaintConfig true
                        }
                        if (!DexUtils.isFrameworkClass(dc)) {
                            val uriWord = engine.summarizeExternalCopyHelper(ref)
                            if (uriWord != null && DexUtils.getArgReg(ins, uriWord)?.let { it in pre } == true) {
                                deferredExternalCopies.add(
                                    DeferredExternalCopy(classType, method.name, "${shortClass(dc)}.$mn()")
                                )
                                return@TaintConfig true
                            }
                        }
                        false
                    }
                )
            )
            if (directCopyFound) { /* deferred check handles implicitResultActivities */ }
        }

        // Seed file/path taint from direct Intent/Uri reads AND multi-hop source helpers
        val pathSeeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name

            val directSource = (dc == "Landroid/content/Intent;" && mn in setOf("getStringExtra", "getCharSequenceExtra", "getDataString")) ||
                ((dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                    mn in setOf("getString", "get", "getSerializable", "getParcelable") &&
                    DexUtils.getArgReg(ins, 0)?.let { extrasBundleRegs[i]?.contains(it) } == true) ||
                (dc == "Landroid/net/Uri;" &&
                    mn in setOf("getLastPathSegment", "getPath", "getEncodedPath", "getQueryParameter") &&
                    DexUtils.getArgReg(ins, 0)?.let { incomingUriAt[i]?.contains(it) } == true)

            if (directSource) {
                val res = getMoveResultAnyRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) pathSeeds.add((i + 2) to res)
                continue
            }

            if (!DexUtils.isFrameworkClass(dc) &&
                (ref.returnType == "Ljava/lang/String;" || ref.returnType == "Ljava/io/File;")
            ) {
                val summary = engine.summarizeSourceHelper(ref) ?: continue
                val argReg = DexUtils.getArgReg(ins, summary.first) ?: continue
                val argTainted = isIntentRegAt(i, argReg) ||
                    incomingUriAt[i]?.contains(argReg) == true ||
                    extrasBundleRegs[i]?.contains(argReg) == true
                if (argTainted) {
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) pathSeeds.add((i + 2) to res)
                }
            }
        }
        if (pathSeeds.isEmpty()) return

        engine.propagateTaint(
            instructions = instructions,
            cfg = cfg,
            initialSeeds = pathSeeds,
            config = TaintConfig(
                propagateNumericToString = false,
                propagateFilesAndUris = true,
                killOnCanonicalPathCheck = true,
                onInstruction = { idx, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val dc = ref.definingClass
                    val mn = ref.name
                    val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE

                    val directSink = engine.checkDirectFileWriteSink(ins, ref, isSt, pre, cfgInts[idx])
                    if (directSink != null) {
                        addPattern(
                            category = "ARBITRARY_FILE_WRITE",
                            detail = "Incoming Intent/Uri data flows unsanitized into $directSink",
                            sourceClass = classType,
                            sourceMethod = method.name
                        )
                        return@TaintConfig true
                    }

                    if (!DexUtils.isFrameworkClass(dc)) {
                        val sinkSummary = engine.summarizeFileSinkHelper(ref)
                        if (sinkSummary != null && DexUtils.getArgReg(ins, sinkSummary.first)?.let { it in pre } == true) {
                            addPattern(
                                category = "ARBITRARY_FILE_WRITE",
                                detail = "Incoming Intent/Uri data flows unsanitized via ${shortClass(dc)}.$mn() into ${sinkSummary.second}",
                                sourceClass = classType,
                                sourceMethod = method.name
                            )
                            return@TaintConfig true
                        }
                    }
                    false
                }
            )
        )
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
                instructions, cfg, cfgStrings, i, modeReg, engine::resolveStaticStringField
            ) ?: continue
            val upper = mode.uppercase()
            val algo = upper.substringBefore('/')
            if (algo in SYMMETRIC_BLOCK_CIPHERS && (upper == algo || upper.contains("/ECB/"))) {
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
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>
    ) {
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Ljavax/crypto/spec/SecretKeySpec;" || ref.name != "<init>") continue
            val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
            if (engine.isConstantByteArray(instructions, cfg, cfgStrings, cfgInts, i, keyReg)) {
                val alg = ref.parameterTypes.indexOfLast { it.toString() == "Ljava/lang/String;" }
                    .takeIf { it >= 0 }
                    ?.let { pIdx ->
                        val word = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic = false, paramIndex = pIdx)
                        DexUtils.getArgReg(ins, word)?.let {
                            DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, engine::resolveStaticStringField)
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

    // ==================== 5. Unsafe Deserialization & Parcelable Reflection ====================

    private fun detectParcelUnsafeReflection(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG
    ) {
        val parcelStrings = engine.computeCallResultTaint(instructions, cfg) { ref ->
            ref.definingClass == "Landroid/os/Parcel;" && ref.name == "readString"
        }
        val classSeeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Ljava/lang/Class;" && ref.name == "forName") {
                val clsNameReg = DexUtils.getArgReg(ins, 0) ?: continue
                if (parcelStrings[i]?.contains(clsNameReg) == true) {
                    val resReg = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) classSeeds.add((i + 2) to resReg)
                }
            }
        }
        if (classSeeds.isEmpty()) return

        val taintedClassAt = engine.computeSimpleMoveTaint(instructions, cfg, emptySet(), classSeeds)
        for ((i, ins) in instructions.withIndex()) {
            val clsRegs = taintedClassAt[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            val dangerousUse = when {
                dc == "Lcom/google/gson/Gson;" && mn == "fromJson" -> hasAnyRegIn(ins, clsRegs, 1)
                dc == "Lcom/fasterxml/jackson/databind/ObjectMapper;" && mn == "readValue" -> hasAnyRegIn(ins, clsRegs, 1)
                dc == "Lcom/squareup/moshi/Moshi;" && mn == "adapter" -> hasAnyRegIn(ins, clsRegs, 1)
                dc == "Ljava/lang/Class;" && mn in DANGEROUS_REFLECTION_METHODS ->
                    DexUtils.getArgReg(ins, 0)?.let { it in clsRegs } == true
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
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Ljava/io/ObjectInputStream;" &&
                (ref.name == "readUTF" || ref.name == "readObject" || ref.name == "readLine")
            ) {
                val res = getMoveResultAnyRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seeds.add((i + 2) to res)
            }
        }
        if (seeds.isEmpty()) return

        engine.propagateTaint(
            instructions = instructions,
            cfg = cfg,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateFilesAndUris = true,
                onInstruction = { _, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val dc = ref.definingClass
                    val mn = ref.name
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
                        return@TaintConfig true
                    }
                    if (!DexUtils.isFrameworkClass(dc)) {
                        val sink = engine.summarizeFileSinkHelper(ref)
                        if (sink != null && DexUtils.getArgReg(ins, sink.first)?.let { it in pre } == true) {
                            addPattern(
                                category = "UNSAFE_DESERIALIZATION",
                                detail = "Serializable.readObject() passes deserialized data via ${shortClass(dc)}.$mn() into ${sink.second}",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                            return@TaintConfig true
                        }
                    }
                    false
                }
            )
        )
    }

    private fun detectSerializableNativeFinalize(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val nonTransientLongFields = classDef.instanceFields
            .filter { it.type == "J" && (it.accessFlags and 0x0080) == 0 }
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
            .filter { (it.accessFlags and 0x0100) != 0 }
            .mapTo(mutableSetOf()) { "${it.name}(${it.parameterTypes.joinToString("")})" }
        if (nativeMethods.isEmpty()) return

        val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            if (ins.opcode == Opcode.IGET_WIDE && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                val fRef = ins.reference as? FieldReference ?: continue
                if ("${fRef.definingClass}->${fRef.name}" in nonTransientLongFields) {
                    for (s in cfg.successors[i]) seeds.add(s to ins.registerA)
                }
            }
        }
        if (seeds.isEmpty()) return

        engine.propagateTaint(
            instructions = instructions,
            cfg = cfg,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateStringsAndBuilders = false,
                propagateNumericToString = false,
                propagateArraysAndCollections = false,
                propagateMultiHopHelpers = false,
                onInstruction = { _, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val sig = "${ref.name}(${ref.parameterTypes.joinToString("")})"
                    if (ref.definingClass == classDef.type && sig in nativeMethods && hasAnyRegIn(ins, pre, 0)) {
                        addPattern(
                            category = "UNSAFE_DESERIALIZATION",
                            detail = "Serializable class ${shortClass(classDef.type)} passes non-transient long field in finalize() to native ${ref.name}()",
                            sourceClass = classDef.type,
                            sourceMethod = "finalize"
                        )
                        return@TaintConfig true
                    }
                    false
                }
            )
        )
    }

    // ==================== 6. Constant-Map Credential Check (Zero Method-Name Heuristic!) ====================

    /**
     * Pure bytecode detection of credential verification against a hardcoded constant `Map<String, String>`:
     * in ANY boolean method taking ≥ 2 `String` parameters (`pKey`, `pVal`), proves via CFG that:
     * 1. A constant-populated `Map<String, String>` is obtained (via multi-hop `summarizeConstantStringMap`),
     * 2. `Map.get(pKey)` is called with one `String` parameter, AND
     * 3. The returned map value is compared via `String.equals`/`equalsIgnoreCase`/`Intrinsics.areEqual`
     *    against a *different* `String` parameter `pVal`.
     *
     * Survives 100% R8/ProGuard obfuscation (no method-name matching whatsoever).
     */
    private fun detectConstantMapAuthCheck(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        instructions: List<Instruction>,
        cfg: MethodCFG
    ) {
        val wordToReg = engine.parameterWordToReg(method, impl)
        val mStatic = (method.accessFlags and 0x0008) != 0
        val stringParamRegs = mutableListOf<Int>()
        var w = if (mStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            if (s == "Ljava/lang/String;") wordToReg[w]?.let { stringParamRegs.add(it) }
            w += if (s == "J" || s == "D") 2 else 1
        }
        if (stringParamRegs.size < 2) return

        // Find constant-populated Map calls in this method
        val mapSeeds = mutableListOf<Pair<Int, Int>>()
        var sampleHelper: Pair<String, String>? = null // (helperDesc, sampleKey)
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (!DexUtils.isFrameworkClass(ref.definingClass) && ref.returnType.contains("Map;")) {
                val pairs = engine.summarizeConstantStringMap(ref)
                if (pairs.isNotEmpty()) {
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) {
                        mapSeeds.add((i + 2) to res)
                        if (sampleHelper == null) {
                            sampleHelper = "${shortClass(ref.definingClass)}.${ref.name}()" to pairs.first().first
                        }
                    }
                }
            }
        }
        if (mapSeeds.isEmpty() || sampleHelper == null) return

        val mapAt = engine.computeSimpleMoveTaint(instructions, cfg, emptySet(), mapSeeds)
        val paramTaints = stringParamRegs.map { r -> r to engine.computeSimpleMoveTaint(instructions, cfg, setOf(r)) }

        // Check if Map.get(paramA) result is compared via equals/areEqual against paramB (paramA != paramB)
        val mapValSeedsByKeyParam = mutableMapOf<Int, MutableList<Pair<Int, Int>>>()
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name == "get" && ref.definingClass.contains("Map;") &&
                DexUtils.getArgReg(ins, 0)?.let { mapAt[i]?.contains(it) } == true
            ) {
                val keyArg = DexUtils.getArgReg(ins, 1) ?: continue
                val res = getMoveResultAnyRegister(instructions, i) ?: continue
                if (i + 2 >= instructions.size) continue
                for ((pReg, pAt) in paramTaints) {
                    if (pAt[i]?.contains(keyArg) == true) {
                        mapValSeedsByKeyParam.getOrPut(pReg) { mutableListOf() }.add((i + 2) to res)
                    }
                }
            }
        }

        for ((keyParamReg, valSeeds) in mapValSeedsByKeyParam) {
            val valAt = engine.computeSimpleMoveTaint(instructions, cfg, emptySet(), valSeeds)
            for ((i, ins) in instructions.withIndex()) {
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (!isStringEqualsCall(ref.definingClass, ref.name)) continue
                val a0 = DexUtils.getArgReg(ins, 0) ?: continue
                val a1 = DexUtils.getArgReg(ins, 1) ?: continue
                val vHere = valAt[i] ?: continue
                val comparedReg = when {
                    a0 in vHere -> a1
                    a1 in vHere -> a0
                    else -> null
                } ?: continue
                val matchedOtherParam = paramTaints.any { (otherReg, otherAt) ->
                    otherReg != keyParamReg && otherAt[i]?.contains(comparedReg) == true
                }
                if (matchedOtherParam) {
                    addPattern(
                        category = "HARDCODED_AUTH_CREDENTIALS",
                        detail = "${method.name}() verifies credentials against hardcoded map entry (\"${sampleHelper.second}\") from ${sampleHelper.first}",
                        sourceClass = classType,
                        sourceMethod = method.name
                    )
                    return
                }
            }
        }
    }

    // ==================== 7. ContentProvider SQL Injection ====================

    private fun detectContentProviderSqlInjection(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG
    ) {
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/net/Uri;" && ref.name in URI_INCOMING_SOURCES) {
                val res = getMoveResultAnyRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seeds.add((i + 2) to res)
            }
        }
        if (seeds.isEmpty()) return

        engine.propagateTaint(
            instructions = instructions,
            cfg = cfg,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateNumericToString = false,
                onInstruction = { _, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val dc = ref.definingClass
                    val mn = ref.name

                    val sqlArgWord: Int? = when {
                        dc == "Landroid/database/sqlite/SQLiteQueryBuilder;" && mn == "appendWhere" -> 1
                        dc == "Landroid/database/sqlite/SQLiteDatabase;" && mn in setOf("rawQuery", "execSQL") -> 1
                        dc == "Landroid/database/sqlite/SQLiteDatabase;" && mn == "delete" -> 2
                        dc == "Landroid/database/sqlite/SQLiteDatabase;" && mn == "update" -> 3
                        dc == "Landroid/database/sqlite/SQLiteDatabase;" && mn == "query" ->
                            if (ref.parameterTypes.firstOrNull()?.toString() == "Z") 4 else 3
                        else -> null
                    }
                    if (sqlArgWord != null && DexUtils.getArgReg(ins, sqlArgWord)?.let { it in pre } == true) {
                        addPattern(
                            category = "CONTENT_PROVIDER_SQL_INJECTION",
                            detail = "Untrusted ContentProvider Uri segment concatenated into ${shortClass(dc)}.$mn() SQL clause",
                            sourceClass = classType,
                            sourceMethod = methodName
                        )
                        return@TaintConfig true
                    }
                    false
                }
            )
        )
    }

    // ==================== 8. SharedPreferences-Bridged Tainted Network URL ====================

    private fun recordTaintedPrefWrites(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if ((ref.definingClass == "Landroid/net/Uri;" && ref.name in URI_INCOMING_SOURCES) ||
                (ref.definingClass == "Landroid/content/Intent;" && ref.name in INTENT_DATA_SOURCES)
            ) {
                val res = getMoveResultAnyRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seeds.add((i + 2) to res)
            }
        }
        if (seeds.isEmpty()) return

        engine.propagateTaint(
            instructions = instructions,
            cfg = cfg,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateNumericToString = false,
                onInstruction = { idx, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    if (ref.definingClass == "Landroid/content/SharedPreferences\$Editor;" && ref.name == "putString") {
                        val keyReg = DexUtils.getArgReg(ins, 1)
                        val valReg = DexUtils.getArgReg(ins, 2)
                        if (keyReg != null && valReg != null && valReg in pre) {
                            val prefKey = DexUtils.resolveStringOrStaticField(
                                instructions, cfg, cfgStrings, idx, keyReg, engine::resolveStaticStringField
                            )
                            if (!prefKey.isNullOrEmpty()) {
                                taintedPrefWrites.getOrPut(prefKey) { mutableListOf() }
                                    .add(PrefTaintSource(classType, methodName))
                            }
                        }
                    } else if (!DexUtils.isFrameworkClass(ref.definingClass)) {
                        val setter = engine.summarizePrefSetter(ref)
                        for ((pWord, keys) in setter) {
                            if (DexUtils.getArgReg(ins, pWord)?.let { it in pre } == true) {
                                for (k in keys) {
                                    taintedPrefWrites.getOrPut(k) { mutableListOf() }
                                        .add(PrefTaintSource(classType, methodName))
                                }
                            }
                        }
                    }
                    false
                }
            )
        )
    }

    private fun recordPrefNetworkUrlReads(
        classType: String,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val seedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/content/SharedPreferences;" && ref.name == "getString") {
                val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                val prefKey = DexUtils.resolveStringOrStaticField(
                    instructions, cfg, cfgStrings, i, keyReg, engine::resolveStaticStringField
                ) ?: continue
                val res = getMoveResultAnyRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seedsByKey.getOrPut(prefKey) { mutableListOf() }.add((i + 2) to res)
            } else if (!DexUtils.isFrameworkClass(ref.definingClass) && ref.returnType == "Ljava/lang/String;") {
                val keys = engine.summarizePrefGetter(ref)
                if (keys.isNotEmpty()) {
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) {
                        for (k in keys) seedsByKey.getOrPut(k) { mutableListOf() }.add((i + 2) to res)
                    }
                }
            }
        }
        if (seedsByKey.isEmpty()) return

        for ((prefKey, seeds) in seedsByKey) {
            engine.propagateTaint(
                instructions = instructions,
                cfg = cfg,
                initialSeeds = seeds,
                config = TaintConfig(
                    propagateNumericToString = false,
                    onInstruction = { _, ins, pre, _, _ ->
                        val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                            ?: return@TaintConfig false
                        val dc = ref.definingClass
                        val mn = ref.name
                        val urlParamWords = engine.findRetrofitUrlParamWords(ref)
                        if (urlParamWords.isNotEmpty()) {
                            for (w in urlParamWords) {
                                if (DexUtils.getArgReg(ins, w)?.let { it in pre } == true) {
                                    prefNetworkUrlReads.getOrPut(prefKey) { mutableListOf() }
                                        .add(PrefUrlSink(classType, methodName, "${shortClass(dc)}.$mn(@Url)"))
                                }
                            }
                        } else if ((dc == "Lokhttp3/Request\$Builder;" && mn == "url") ||
                            (dc == "Lretrofit2/Retrofit\$Builder;" && mn == "baseUrl") ||
                            (dc == "Ljava/net/URL;" && mn == "<init>")
                        ) {
                            if (DexUtils.getArgReg(ins, 1)?.let { it in pre } == true) {
                                prefNetworkUrlReads.getOrPut(prefKey) { mutableListOf() }
                                    .add(PrefUrlSink(classType, methodName, "${shortClass(dc)}.$mn()"))
                            }
                        }
                        false
                    }
                )
            )
        }
    }

    // ==================== 9. Unified Sensitive-Data & Proven Credential Flow Analysis ====================

    private data class LocalIntentAcc(
        val actions: MutableSet<String> = linkedSetOf(),
        val schemes: MutableSet<String> = linkedSetOf(),
        val mimeTypes: MutableSet<String> = linkedSetOf(),
        val targetClasses: MutableSet<String> = linkedSetOf(),
        var directTier: SensitivityTier? = null,
        var directSourceLabel: String? = null,
        val directExtraKeys: MutableMap<String, SensitivityTier> = linkedMapOf(),
        val forwardedExtraKeys: MutableList<Pair<String, String>> = mutableListOf(), // (fromExtraKey, toExtraKey)
        var fromResultData: Boolean = false,
        val fromFields: MutableSet<String> = linkedSetOf(),
        val fromPrefs: MutableSet<String> = linkedSetOf(),
        val fromFieldExtras: MutableList<Pair<String, String>> = mutableListOf(), // (fieldKey, toExtraKey)
        val fromPrefExtras: MutableList<Pair<String, String>> = mutableListOf() // (prefKey, toExtraKey)
    )

    private fun analyzeSensitiveAndCredentialFlows(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>
    ) {
        val methodName = method.name
        val concreteTypes by lazy(LazyThreadSafetyMode.NONE) {
            engine.computeConcreteReceiverTypes(instructions, cfg, cfgStrings)
        }
        fun receiverConcreteClassAt(idx: Int, ins: Instruction, ref: MethodReference): String? {
            val op = ins.opcode
            if (op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE) return null
            val recvReg = DexUtils.getArgReg(ins, 0) ?: return null
            val concrete = concreteTypes.instanceTypes[idx]?.get(recvReg) ?: return null
            return if (concrete != ref.definingClass && concrete in engine.classIndex) concrete else null
        }

        // Record Service -> Handler wiring for Messenger IPC (`new Messenger(new IncomingHandler())`)
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/os/Messenger;" && ref.name == "<init>" &&
                ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "Landroid/os/Handler;"
            ) {
                val handlerReg = DexUtils.getArgReg(ins, 1) ?: continue
                val handlerType = concreteTypes.instanceTypes[i]?.get(handlerReg) ?: continue
                if (!DexUtils.isFrameworkClass(handlerType)) {
                    messengerServiceHandlers.getOrPut(classType) { linkedSetOf() }.add(handlerType)
                    outerClassOf(classType)?.let { messengerServiceHandlers.getOrPut(it) { linkedSetOf() }.add(handlerType) }
                }
            }
        }

        // Stage 1: Seed proven credentials (layout XML / DataBinding / ViewBinding / setInputType / AccountManager)
        val (pwViewSeeds, pwTextSeeds) = engine.collectPasswordViewSeeds(instructions, cfg, cfgInts)
        val credSeeds = mutableListOf<Pair<Int, Int>>()
        credSeeds.addAll(pwTextSeeds)
        if (pwViewSeeds.isNotEmpty()) {
            val viewAt = engine.propagateTaint(
                instructions = instructions,
                cfg = cfg,
                initialSeeds = pwViewSeeds,
                config = TaintConfig(
                    propagateStringsAndBuilders = false,
                    propagateNumericToString = false,
                    propagateArraysAndCollections = false
                )
            )
            for ((i, ins) in instructions.withIndex()) {
                val vPre = viewAt[i] ?: continue
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = ref.definingClass
                val mn = ref.name
                if (mn == "getText" && DexUtils.getArgReg(ins, 0)?.let { it in vPre } == true) {
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) credSeeds.add((i + 2) to res)
                } else if (!DexUtils.isFrameworkClass(dc) && mn != "<init>") {
                    // Track proven password View passed into D8 synthetic lambda / helper methods
                    // whose body calls EditText.getText() -> Log / SMS / ExternalStorage / Prefs / hardcoded compare
                    val conc = receiverConcreteClassAt(i, ins, ref)
                    for ((pw, desc) in engine.summarizeLogSinkParams(ref, concreteReceiverClass = conc)) {
                        if (DexUtils.getArgReg(ins, pw)?.let { it in vPre } == true) {
                            emitSensitiveSinkFinding(
                                tier = SensitivityTier.CREDENTIAL,
                                sinkKind = "LOG",
                                sinkDetail = "$desc (via ${shortClass(dc)}.$mn()) logs proven password input to logcat",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        }
                    }
                    for ((pw, desc) in engine.summarizeSmsSinkParams(ref, concreteReceiverClass = conc)) {
                        if (DexUtils.getArgReg(ins, pw)?.let { it in vPre } == true) {
                            emitSensitiveSinkFinding(
                                tier = SensitivityTier.CREDENTIAL,
                                sinkKind = "SMS",
                                sinkDetail = "$desc (via ${shortClass(dc)}.$mn()) transmits proven password input via SMS",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        }
                    }
                    for ((pw, desc) in engine.summarizeExternalStorageWriteParams(ref, concreteReceiverClass = conc)) {
                        if (DexUtils.getArgReg(ins, pw)?.let { it in vPre } == true) {
                            emitSensitiveSinkFinding(
                                tier = SensitivityTier.CREDENTIAL,
                                sinkKind = "EXT_STORAGE",
                                sinkDetail = "$desc (via ${shortClass(dc)}.$mn()) writes proven password input in plaintext",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        }
                    }
                    for ((pw, desc) in engine.summarizeHardcodedStringCompareParams(ref)) {
                        if (DexUtils.getArgReg(ins, pw)?.let { it in vPre } == true) {
                            addPattern(
                                category = "HARDCODED_AUTH_CREDENTIALS",
                                detail = desc,
                                sourceClass = dc,
                                sourceMethod = mn
                            )
                        }
                    }
                    for ((pw, keys) in engine.summarizePrefSetter(ref)) {
                        if (DexUtils.getArgReg(ins, pw)?.let { it in vPre } == true) {
                            for (pk in keys) promoteTier(sensitivePrefKeys, pk, SensitivityTier.CREDENTIAL)
                        }
                    }
                }
            }
        }

        // Stage 2: Seed strictly sensitive framework sources (Telephony / ANDROID_ID) and Location sources
        val deviceIdSeeds = mutableListOf<Pair<Int, Int>>()
        val locationSeeds = mutableListOf<Pair<Int, Int>>()
        val directSourceLabelAtReg = mutableMapOf<Int, String>()

        // Also seed SharedPreferences reads, app-private files, field getters, ContentResolver.query(), and Intent extras
        val prefReadSeedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
        val appFileOutSeedsByName = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
        val appFileInSeedsByName = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
        val fieldGetterSeedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
        val extraReadSeedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
        val activityResultExtraSeedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
        val cursorUriSeeds = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
        val isOnActivityResult = methodName == "onActivityResult" &&
            method.parameterTypes.map { it.toString() } == listOf("I", "I", "Landroid/content/Intent;")
        val isHandleMessage = methodName == "handleMessage" &&
            method.parameterTypes.map { it.toString() } == listOf("Landroid/os/Message;")
        val onActivityResultDataRegs = if (isOnActivityResult) {
            val dataReg = engine.parameterWordToReg(method, impl)[3]
            if (dataReg != null) engine.computeSimpleMoveTaint(instructions, cfg, setOf(dataReg)) else null
        } else null
        val resultDataRegs = engine.computeCallResultTaint(instructions, cfg) { ref ->
            ref.name == "getResultData" && ref.parameterTypes.isEmpty()
        }
        val extrasBundleRegs = engine.computeCallResultTaint(instructions, cfg) { ref ->
            ref.definingClass == "Landroid/content/Intent;" && ref.name == "getExtras"
        }

        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name

            // Framework sensitive sources
            when {
                dc == "Landroid/provider/Settings\$Secure;" && mn == "getString" -> {
                    val keyReg = DexUtils.getArgReg(ins, 1)
                    val keyStr = keyReg?.let {
                        DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, engine::resolveStaticStringField)
                    }
                    if (keyStr == "android_id") {
                        val res = getMoveResultAnyRegister(instructions, i) ?: continue
                        directSourceLabelAtReg[res] = "Settings.Secure.ANDROID_ID"
                        if (i + 2 < instructions.size) deviceIdSeeds.add((i + 2) to res)
                    }
                }
                isStrictlySensitiveDirectLeakSource(dc, mn) -> {
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    val label = "${shortClass(dc)}.$mn()"
                    directSourceLabelAtReg[res] = label
                    if (dc == "Landroid/accounts/AccountManager;" || dc == "Ljava/net/PasswordAuthentication;") {
                        if (i + 2 < instructions.size) credSeeds.add((i + 2) to res)
                    } else {
                        if (i + 2 < instructions.size) deviceIdSeeds.add((i + 2) to res)
                    }
                }
                (dc == "Landroid/location/LocationManager;" && mn == "getLastKnownLocation") ||
                    (dc == "Landroid/location/Location;" && (mn == "getLatitude" || mn == "getLongitude")) -> {
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    directSourceLabelAtReg[res] = "${shortClass(dc)}.$mn()"
                    if (i + 2 < instructions.size) locationSeeds.add((i + 2) to res)
                }
                dc == "Landroid/content/SharedPreferences;" && mn == "getString" -> {
                    val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val pk = DexUtils.resolveStringOrStaticField(
                        instructions, cfg, cfgStrings, i, keyReg, engine::resolveStaticStringField
                    ) ?: continue
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) prefReadSeedsByKey.getOrPut(pk) { mutableListOf() }.add((i + 2) to res)
                }
                mn == "openFileOutput" && ref.parameterTypes.size >= 1 &&
                    ref.parameterTypes[0].toString() == "Ljava/lang/String;" -> {
                    val nameReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val fname = DexUtils.resolveStringOrStaticField(
                        instructions, cfg, cfgStrings, i, nameReg, engine::resolveStaticStringField
                    ) ?: continue
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) appFileOutSeedsByName.getOrPut(fname) { mutableListOf() }.add((i + 2) to res)
                }
                mn == "openFileInput" && ref.parameterTypes.size == 1 &&
                    ref.parameterTypes[0].toString() == "Ljava/lang/String;" -> {
                    val nameReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val fname = DexUtils.resolveStringOrStaticField(
                        instructions, cfg, cfgStrings, i, nameReg, engine::resolveStaticStringField
                    ) ?: continue
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) appFileInSeedsByName.getOrPut(fname) { mutableListOf() }.add((i + 2) to res)
                }
                dc == "Landroid/content/ContentResolver;" && mn == "query" -> {
                    val uriReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val uri = engine.resolveContentUriAt(instructions, cfg, cfgStrings, i, uriReg) ?: continue
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) cursorUriSeeds.getOrPut(uri) { mutableListOf() }.add((i + 2) to res)
                }
                dc == "Landroid/content/Intent;" && (mn == "getStringExtra" || mn == "getCharSequenceExtra") -> {
                    val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val ek = DexUtils.resolveStringOrStaticField(
                        instructions, cfg, cfgStrings, i, keyReg, engine::resolveStaticStringField
                    ) ?: "*"
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) {
                        val recvReg = DexUtils.getArgReg(ins, 0)
                        if (recvReg != null && onActivityResultDataRegs?.get(i)?.contains(recvReg) == true) {
                            activityResultExtraSeedsByKey.getOrPut(ek) { mutableListOf() }.add((i + 2) to res)
                        } else {
                            extraReadSeedsByKey.getOrPut(ek) { mutableListOf() }.add((i + 2) to res)
                        }
                    }
                }
                (dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                    (mn == "getString" || mn == "get" || mn == "getCharSequence") &&
                    DexUtils.getArgReg(ins, 0)?.let { extrasBundleRegs[i]?.contains(it) } == true -> {
                    val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val ek = DexUtils.resolveStringOrStaticField(
                        instructions, cfg, cfgStrings, i, keyReg, engine::resolveStaticStringField
                    ) ?: "*"
                    val res = getMoveResultAnyRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) extraReadSeedsByKey.getOrPut(ek) { mutableListOf() }.add((i + 2) to res)
                }
                !DexUtils.isFrameworkClass(dc) && ref.returnType != "V" -> {
                    val conc = receiverConcreteClassAt(i, ins, ref)
                    // Multi-hop sensitive getter (CFG-verified, reflection/dynamic-loading aware!)
                    val sensLabel = engine.summarizeSensitiveGetter(ref, concreteReceiverClass = conc)
                    if (sensLabel != null) {
                        val res = getMoveResultAnyRegister(instructions, i) ?: continue
                        directSourceLabelAtReg[res] = "${shortClass(conc ?: dc)}.$mn()"
                        if (i + 2 < instructions.size) {
                            when {
                                sensLabel.contains("password", ignoreCase = true) -> credSeeds.add((i + 2) to res)
                                sensLabel.contains("Location") -> locationSeeds.add((i + 2) to res)
                                else -> deviceIdSeeds.add((i + 2) to res)
                            }
                        }
                    }
                    // Multi-hop SharedPreferences getter (CFG-verified!)
                    val prefKeys = engine.summarizePrefGetter(ref)
                    if (prefKeys.isNotEmpty()) {
                        val res = getMoveResultAnyRegister(instructions, i) ?: continue
                        if (i + 2 < instructions.size) {
                            for (pk in prefKeys) prefReadSeedsByKey.getOrPut(pk) { mutableListOf() }.add((i + 2) to res)
                        }
                    }
                    // Multi-hop OOP field getter (e.g. getPassword() -> user.getPwd().getPassword())
                    if (sensLabel == null && prefKeys.isEmpty() && ref.parameterTypes.isEmpty()) {
                        val fKeys = engine.summarizeFieldGetter(ref)
                        if (fKeys.isNotEmpty()) {
                            val res = getMoveResultAnyRegister(instructions, i) ?: continue
                            if (i + 2 < instructions.size) {
                                for (fk in fKeys) fieldGetterSeedsByKey.getOrPut(fk) { mutableListOf() }.add((i + 2) to res)
                            }
                        }
                    }
                }
            }
        }

        // Propagate Cursor -> Cursor.getString() -> field writes for ContentProvider channel
        for ((uri, seeds) in cursorUriSeeds) {
            engine.propagateTaint(
                instructions = instructions,
                cfg = cfg,
                initialSeeds = seeds,
                config = TaintConfig(
                    propagateStringsAndBuilders = false,
                    propagateNumericToString = false,
                    onInstruction = { _, ins, pre, _, taintMoveResult ->
                        if ((ins.opcode == Opcode.IPUT_OBJECT || ins.opcode == Opcode.SPUT_OBJECT) &&
                            ins is OneRegisterInstruction && ins is ReferenceInstruction
                        ) {
                            val fRef = ins.reference as? FieldReference
                            if (fRef != null && ins.registerA in pre && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                                cursorFieldWrites.add(CursorFieldWrite(uri, "${fRef.definingClass}->${fRef.name}"))
                            }
                        } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                            val ref = ins.reference as MethodReference
                            if (ref.definingClass == "Landroid/database/Cursor;" && ref.name == "getString" &&
                                DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                            ) {
                                taintMoveResult()
                            }
                        }
                        false
                    }
                )
            )
        }

        val appFileOutStreamsByName: Map<String, Array<Set<Int>?>> = if (appFileOutSeedsByName.isNotEmpty()) {
            appFileOutSeedsByName.mapValues { (_, seeds) ->
                engine.propagateTaint(
                    instructions = instructions,
                    cfg = cfg,
                    initialSeeds = seeds,
                    config = TaintConfig(
                        propagateStringsAndBuilders = false,
                        propagateNumericToString = false,
                        propagateArraysAndCollections = false,
                        propagateJsonSerialization = false,
                        propagateMultiHopHelpers = false,
                        onInstruction = { _, ins, pre, post, _ ->
                            val r = (ins as? ReferenceInstruction)?.reference as? MethodReference
                            if (r != null && r.name == "<init>" && hasAnyRegIn(ins, pre, 1)) {
                                DexUtils.getArgReg(ins, 0)?.let { post.add(it) }
                            }
                            false
                        }
                    )
                )
            }
        } else emptyMap()

        val extStreams by lazy(LazyThreadSafetyMode.NONE) { engine.computeExternalStorageStreams(instructions, cfg) }
        val recvActions = receiverActionsByClass[classType].orEmpty()

        // Helper to propagate a tier's direct seeds through CFG, writing cross-method channels and checking direct/multi-hop sinks
        fun runTierPropagation(
            tier: SensitivityTier,
            seeds: List<Pair<Int, Int>>
        ): Array<Set<Int>?> {
            if (seeds.isEmpty()) return arrayOfNulls(instructions.size)
            val localTierFields = mutableSetOf<String>()
            val extraFieldReads = mutableListOf<Pair<Int, Int>>()

            // First pass collects any fields written inside this method (including intra-method re-reads)
            fun buildConfig(collectIntraMethodReads: Boolean): TaintConfig = TaintConfig(
                propagateStringsAndBuilders = true,
                propagateNumericToString = true,
                propagateArraysAndCollections = true,
                propagateJsonSerialization = true,
                propagateConstructorsToInstance = true,
                propagateFieldReadsFromTaintedReceiver = true,
                propagateMultiHopHelpers = true,
                onInstruction = { idx, ins, pre, _, _ ->
                    when {
                        // Field writes -> promote global cross-method channel + schedule intra-method reads
                        (InterproceduralTaintEngine.isIputOpcode(ins.opcode) || InterproceduralTaintEngine.isSputOpcode(ins.opcode)) &&
                            ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                            val fRef = ins.reference as? FieldReference
                            if (fRef != null && ins.registerA in pre && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                                val fKey = "${fRef.definingClass}->${fRef.name}"
                                promoteTier(sensitiveFields, fKey, tier)
                                if (collectIntraMethodReads && localTierFields.add(fKey)) {
                                    for ((j, oIns) in instructions.withIndex()) {
                                        if ((InterproceduralTaintEngine.isIgetOpcode(oIns.opcode) || InterproceduralTaintEngine.isSgetOpcode(oIns.opcode)) &&
                                            oIns is OneRegisterInstruction && oIns is ReferenceInstruction
                                        ) {
                                            val rRef = oIns.reference as? FieldReference ?: continue
                                            if ("${rRef.definingClass}->${rRef.name}" == fKey) {
                                                for (succ in cfg.successors[j]) extraFieldReads.add(succ to oIns.registerA)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        ins is ReferenceInstruction && ins.reference is MethodReference -> {
                            val ref = ins.reference as MethodReference
                            val dc = ref.definingClass
                            val mn = ref.name

                            // Field writes via constructors, javac synthetic access$ setters, or app setter helpers
                            // (e.g., new LoginData(email, password), new User(u, pwd), RemoteService.access$002(svc, imei))
                            if (!DexUtils.isFrameworkClass(dc) && hasAnyRegIn(ins, pre, 0)) {
                                val captures = engine.summarizeFieldWrites(ref)
                                for ((pWord, fields) in captures) {
                                    if (DexUtils.getArgReg(ins, pWord)?.let { it in pre } == true) {
                                        for (fKey in fields) promoteTier(sensitiveFields, fKey, tier)
                                    }
                                }
                            }

                            // Action-scoped ordered broadcast result data
                            if (mn == "setResultData" && ref.parameterTypes.size == 1 &&
                                DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                            ) {
                                for (act in recvActions) promoteTier(sensitiveOrderedBroadcastActions, act, tier)
                            }

                            // Messenger.send(taintedMessage) IPC channel
                            if (dc == "Landroid/os/Messenger;" && mn == "send" &&
                                DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                            ) {
                                promoteTier(messengerSentTiers, classType, tier)
                            }

                            // App-private file write channel (openFileOutput(name) -> fos.write(tainted))
                            if (appFileOutStreamsByName.isNotEmpty() && isStreamWriteCall(dc, mn) && hasAnyRegIn(ins, pre, 1)) {
                                val streamReg = DexUtils.getArgReg(ins, 0)
                                if (streamReg != null) {
                                    for ((fname, sAt) in appFileOutStreamsByName) {
                                        if (sAt[idx]?.contains(streamReg) == true) {
                                            promoteTier(sensitiveAppFiles, fname, tier)
                                        }
                                    }
                                }
                            }

                            // SharedPreferences writes (direct + multi-hop)
                            if (dc == "Landroid/content/SharedPreferences\$Editor;" && mn == "putString") {
                                val keyReg = DexUtils.getArgReg(ins, 1)
                                val valReg = DexUtils.getArgReg(ins, 2)
                                if (keyReg != null && valReg != null && valReg in pre) {
                                    DexUtils.resolveStringOrStaticField(
                                        instructions, cfg, cfgStrings, idx, keyReg, engine::resolveStaticStringField
                                    )?.takeIf { it.isNotEmpty() }?.let { pk ->
                                        promoteTier(sensitivePrefKeys, pk, tier)
                                    }
                                }
                            } else if (!DexUtils.isFrameworkClass(dc) && mn != "<init>") {
                                val prefSetter = engine.summarizePrefSetter(ref)
                                for ((pWord, keys) in prefSetter) {
                                    if (DexUtils.getArgReg(ins, pWord)?.let { it in pre } == true) {
                                        for (pk in keys) promoteTier(sensitivePrefKeys, pk, tier)
                                    }
                                }
                            }

                            // ContentResolver.insert/update(uri, taintedContentValues)
                            if (dc == "Landroid/content/ContentResolver;" && (mn == "insert" || mn == "update")) {
                                val uriReg = DexUtils.getArgReg(ins, 1)
                                val cvReg = DexUtils.getArgReg(ins, 2)
                                if (uriReg != null && cvReg != null && cvReg in pre) {
                                    engine.resolveContentUriAt(instructions, cfg, cfgStrings, idx, uriReg)?.let { uri ->
                                        promoteTier(sensitiveInsertedUris, uri, tier)
                                        extractUriAuthority(uri)?.let { promoteTier(sensitiveInsertedUris, it, tier) }
                                    }
                                }
                            }

                            // Direct & multi-hop Log.* sink (CREDENTIAL or DEVICE_ID; never constant messages!)
                            if (tier != SensitivityTier.LOCATION) {
                                if (dc == "Landroid/util/Log;" && mn in LOG_METHODS && ref.parameterTypes.size >= 2) {
                                    val msgReg = DexUtils.getArgReg(ins, 1)
                                    if (msgReg != null && msgReg in pre && cfgStrings[idx]?.get(msgReg) == null) {
                                        emitSensitiveSinkFinding(
                                            tier = tier,
                                            sinkKind = "LOG",
                                            sinkDetail = "Log.$mn() logs ${tierLabel(tier, directSourceLabelAtReg[msgReg])} to logcat",
                                            sourceClass = classType,
                                            sourceMethod = methodName
                                        )
                                    }
                                } else if (!DexUtils.isFrameworkClass(dc) && mn != "<init>") {
                                    val conc = receiverConcreteClassAt(idx, ins, ref)
                                    val logSinks = engine.summarizeLogSinkParams(ref, concreteReceiverClass = conc)
                                    for ((pw, desc) in logSinks) {
                                        val argReg = DexUtils.getArgReg(ins, pw)
                                        if (argReg != null && argReg in pre && cfgStrings[idx]?.get(argReg) == null) {
                                            emitSensitiveSinkFinding(
                                                tier = tier,
                                                sinkKind = "LOG",
                                                sinkDetail = "$desc (via ${shortClass(conc ?: dc)}.$mn()) logs ${tierLabel(tier, directSourceLabelAtReg[argReg])} to logcat",
                                                sourceClass = classType,
                                                sourceMethod = methodName
                                            )
                                        }
                                    }
                                }
                            }

                            // Direct & multi-hop SmsManager sink (all tiers)
                            if (isSmsSendCall(dc, mn) && hasAnyRegIn(ins, pre, 1)) {
                                emitSensitiveSinkFinding(
                                    tier = tier,
                                    sinkKind = "SMS",
                                    sinkDetail = "${shortClass(dc)}.$mn() transmits ${tierLabel(tier, null)} via SMS",
                                    sourceClass = classType,
                                    sourceMethod = methodName
                                )
                            } else if (!DexUtils.isFrameworkClass(dc) && mn != "<init>") {
                                val conc = receiverConcreteClassAt(idx, ins, ref)
                                val smsSinks = engine.summarizeSmsSinkParams(ref, concreteReceiverClass = conc)
                                for ((pw, desc) in smsSinks) {
                                    if (DexUtils.getArgReg(ins, pw)?.let { it in pre } == true) {
                                        emitSensitiveSinkFinding(
                                            tier = tier,
                                            sinkKind = "SMS",
                                            sinkDetail = "$desc (via ${shortClass(conc ?: dc)}.$mn()) transmits ${tierLabel(tier, null)} via SMS",
                                            sourceClass = classType,
                                            sourceMethod = methodName
                                        )
                                    }
                                }
                            }

                            // Direct & multi-hop External Storage write sink (CREDENTIAL or DEVICE_ID)
                            if (tier != SensitivityTier.LOCATION) {
                                if (isStreamWriteCall(dc, mn) &&
                                    DexUtils.getArgReg(ins, 0)?.let { extStreams[idx]?.contains(it) } == true &&
                                    hasAnyRegIn(ins, pre, 1)
                                ) {
                                    emitSensitiveSinkFinding(
                                        tier = tier,
                                        sinkKind = "EXT_STORAGE",
                                        sinkDetail = "${shortClass(dc)}.$mn() writes ${tierLabel(tier, null)} in plaintext to external storage",
                                        sourceClass = classType,
                                        sourceMethod = methodName
                                    )
                                } else if (!DexUtils.isFrameworkClass(dc) && mn != "<init>") {
                                    val conc = receiverConcreteClassAt(idx, ins, ref)
                                    val extSinks = engine.summarizeExternalStorageWriteParams(ref, concreteReceiverClass = conc)
                                    for ((pw, desc) in extSinks) {
                                        if (DexUtils.getArgReg(ins, pw)?.let { it in pre } == true) {
                                            emitSensitiveSinkFinding(
                                                tier = tier,
                                                sinkKind = "EXT_STORAGE",
                                                sinkDetail = "$desc (via ${shortClass(conc ?: dc)}.$mn()) writes ${tierLabel(tier, null)} in plaintext",
                                                sourceClass = classType,
                                                sourceMethod = methodName
                                            )
                                        }
                                    }
                                }
                            }

                            // Hardcoded credential check on proven password input (direct OR multi-hop callee — ZERO method-name check!)
                            if (tier == SensitivityTier.CREDENTIAL) {
                                if (isStringEqualsCall(dc, mn)) {
                                    val a0 = DexUtils.getArgReg(ins, 0)
                                    val a1 = DexUtils.getArgReg(ins, 1)
                                    if (a0 != null && a1 != null) {
                                        val otherReg = when {
                                            a0 in pre -> a1
                                            a1 in pre -> a0
                                            else -> null
                                        }
                                        val lit = otherReg?.let {
                                            DexUtils.resolveStringOrStaticField(
                                                instructions, cfg, cfgStrings, idx, it, engine::resolveStaticStringField
                                            )
                                        }
                                        if (isPlausibleHardcodedSecretLiteral(lit)) {
                                            addPattern(
                                                category = "HARDCODED_AUTH_CREDENTIALS",
                                                detail = "${shortClass(classType)}.$methodName() compares proven password input directly against hardcoded constant",
                                                sourceClass = classType,
                                                sourceMethod = methodName
                                            )
                                        }
                                    }
                                } else if (!DexUtils.isFrameworkClass(dc) && mn != "<init>") {
                                    val cmpParams = engine.summarizeHardcodedStringCompareParams(ref)
                                    for ((pw, desc) in cmpParams) {
                                        if (DexUtils.getArgReg(ins, pw)?.let { it in pre } == true) {
                                            addPattern(
                                                category = "HARDCODED_AUTH_CREDENTIALS",
                                                detail = desc,
                                                sourceClass = dc,
                                                sourceMethod = mn
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                    false
                }
            )

            val firstPass = engine.propagateTaint(instructions, cfg, seeds, buildConfig(collectIntraMethodReads = true))
            if (extraFieldReads.isEmpty()) return firstPass
            return engine.propagateTaint(instructions, cfg, seeds + extraFieldReads, buildConfig(collectIntraMethodReads = false))
        }

        val credAt = runTierPropagation(SensitivityTier.CREDENTIAL, credSeeds)
        val devIdAt = runTierPropagation(SensitivityTier.DEVICE_ID, deviceIdSeeds)
        val locAt = runTierPropagation(SensitivityTier.LOCATION, locationSeeds)

        // Stage 3: Deferred sinks fed from SharedPreferences, app files, field getters, Intent extras, Activity results, or Messenger
        fun trackDeferredChannelToSinks(
            channelKind: String,
            channelKey: String,
            seeds: List<Pair<Int, Int>>
        ): Array<Set<Int>?> {
            if (seeds.isEmpty()) return arrayOfNulls(instructions.size)
            return engine.propagateTaint(
                instructions = instructions,
                cfg = cfg,
                initialSeeds = seeds,
                config = TaintConfig(
                    propagateJsonSerialization = true,
                    propagateConstructorsToInstance = true,
                    propagateFieldReadsFromTaintedReceiver = true,
                    onInstruction = { idx, ins, pre, _, _ ->
                        val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                            ?: return@TaintConfig false
                        val dc = ref.definingClass
                        val mn = ref.name
                        if (dc == "Landroid/util/Log;" && mn in LOG_METHODS && ref.parameterTypes.size >= 2) {
                            val msgReg = DexUtils.getArgReg(ins, 1)
                            if (msgReg != null && msgReg in pre && cfgStrings[idx]?.get(msgReg) == null) {
                                deferredSensitiveSinks.add(
                                    DeferredSensitiveSink(
                                        sourceClass = classType,
                                        sourceMethod = methodName,
                                        sinkKind = "LOG",
                                        sinkDetail = "Log.$mn() logs sensitive data from $channelKind[$channelKey] to logcat",
                                        channelKind = channelKind,
                                        channelKey = channelKey,
                                        receiverActions = recvActions
                                    )
                                )
                            }
                        } else if (isSmsSendCall(dc, mn) && hasAnyRegIn(ins, pre, 1)) {
                            deferredSensitiveSinks.add(
                                DeferredSensitiveSink(
                                    sourceClass = classType,
                                    sourceMethod = methodName,
                                    sinkKind = "SMS",
                                    sinkDetail = "${shortClass(dc)}.$mn() transmits sensitive data from $channelKind[$channelKey] via SMS",
                                    channelKind = channelKind,
                                    channelKey = channelKey,
                                    receiverActions = recvActions
                                )
                            )
                        } else if (isStreamWriteCall(dc, mn) &&
                            DexUtils.getArgReg(ins, 0)?.let { extStreams[idx]?.contains(it) } == true &&
                            hasAnyRegIn(ins, pre, 1)
                        ) {
                            deferredSensitiveSinks.add(
                                DeferredSensitiveSink(
                                    sourceClass = classType,
                                    sourceMethod = methodName,
                                    sinkKind = "EXT_STORAGE",
                                    sinkDetail = "${shortClass(dc)}.$mn() writes sensitive data from $channelKind[$channelKey] to external storage",
                                    channelKind = channelKind,
                                    channelKey = channelKey,
                                    receiverActions = recvActions
                                )
                            )
                        } else if (!DexUtils.isFrameworkClass(dc) && mn != "<init>") {
                            val conc = receiverConcreteClassAt(idx, ins, ref)
                            val logSinks = engine.summarizeLogSinkParams(ref, concreteReceiverClass = conc)
                            for ((pw, desc) in logSinks) {
                                val argReg = DexUtils.getArgReg(ins, pw)
                                if (argReg != null && argReg in pre && cfgStrings[idx]?.get(argReg) == null) {
                                    deferredSensitiveSinks.add(
                                        DeferredSensitiveSink(
                                            sourceClass = classType,
                                            sourceMethod = methodName,
                                            sinkKind = "LOG",
                                            sinkDetail = "$desc logs sensitive data from $channelKind[$channelKey] to logcat",
                                            channelKind = channelKind,
                                            channelKey = channelKey,
                                            receiverActions = recvActions
                                        )
                                    )
                                }
                            }
                            val smsSinks = engine.summarizeSmsSinkParams(ref, concreteReceiverClass = conc)
                            for ((pw, desc) in smsSinks) {
                                if (DexUtils.getArgReg(ins, pw)?.let { it in pre } == true) {
                                    deferredSensitiveSinks.add(
                                        DeferredSensitiveSink(
                                            sourceClass = classType,
                                            sourceMethod = methodName,
                                            sinkKind = "SMS",
                                            sinkDetail = "$desc transmits sensitive data from $channelKind[$channelKey] via SMS",
                                            channelKind = channelKind,
                                            channelKey = channelKey,
                                            receiverActions = recvActions
                                        )
                                    )
                                }
                            }
                        }
                        false
                    }
                )
            )
        }

        val prefAtByKey = mutableMapOf<String, Array<Set<Int>?>>()
        for ((pk, seeds) in prefReadSeedsByKey) {
            prefAtByKey[pk] = trackDeferredChannelToSinks("PREF", pk, seeds)
        }
        val extraAtByKey = mutableMapOf<String, Array<Set<Int>?>>()
        for ((ek, seeds) in extraReadSeedsByKey) {
            extraAtByKey[ek] = trackDeferredChannelToSinks("INTRA_INTENT_EXTRA", ek, seeds)
        }
        for ((ek, seeds) in activityResultExtraSeedsByKey) {
            trackDeferredChannelToSinks("ACTIVITY_RESULT_EXTRA", ek, seeds)
        }
        for ((fname, seeds) in appFileInSeedsByName) {
            trackDeferredChannelToSinks("APP_FILE", fname, seeds)
        }
        for ((fk, seeds) in fieldGetterSeedsByKey) {
            trackDeferredChannelToSinks("FIELD", fk, seeds)
        }
        if (isHandleMessage) {
            val msgReg = engine.parameterWordToReg(method, impl)[1]
            if (msgReg != null) {
                trackDeferredChannelToSinks("MESSENGER", classType, listOf(0 to msgReg))
            }
        }

        // Also check direct Log/SMS/ExternalStorage sinks fed from instance/static fields (e.g., ActivityCommunication1, Singletons1)
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            val checkSinkKind: Pair<String, Int>? = when {
                dc == "Landroid/util/Log;" && mn in LOG_METHODS && ref.parameterTypes.size >= 2 -> "LOG" to 1
                isSmsSendCall(dc, mn) -> "SMS" to 3 // sendTextMessage(dest, sc, text, ...) -> word 3
                else -> null
            }
            if (checkSinkKind != null) {
                val (sk, wordPos) = checkSinkKind
                val argReg = DexUtils.getArgReg(ins, wordPos) ?: continue
                if (sk == "LOG" && cfgStrings[i]?.get(argReg) != null) continue
                if (credAt[i]?.contains(argReg) == true || devIdAt[i]?.contains(argReg) == true) continue
                for (fKey in engine.resolveFieldReadsAt(instructions, cfg, i, argReg)) {
                    deferredSensitiveSinks.add(
                        DeferredSensitiveSink(
                            sourceClass = classType,
                            sourceMethod = methodName,
                            sinkKind = sk,
                            sinkDetail = "${shortClass(dc)}.$mn() leaks stored sensitive field",
                            channelKind = "FIELD",
                            channelKey = fKey
                        )
                    )
                }
            }
        }

        // Stage 4: Local & getIntent() Intents (implicit Intent leaks, intra-app ICC, ComponentName, List<Intent>, setResult, bindService)
        val localIntentIds = mutableSetOf<Int>()
        val getIntentObjIds = mutableSetOf<Int>()
        for ((i, ins) in instructions.withIndex()) {
            if (ins.opcode == Opcode.NEW_INSTANCE && ins is ReferenceInstruction &&
                (ins.reference as? TypeReference)?.type == "Landroid/content/Intent;"
            ) {
                localIntentIds.add(i)
            } else if (ins.opcode == Opcode.MOVE_RESULT_OBJECT && i > 0) {
                val prevRef = (instructions[i - 1] as? ReferenceInstruction)?.reference as? MethodReference
                if (prevRef != null && prevRef.name == "getIntent" && prevRef.parameterTypes.isEmpty()) {
                    getIntentObjIds.add(i)
                }
            }
        }
        if (localIntentIds.isEmpty() && getIntentObjIds.isEmpty()) return

        val regObjs = cfg.computeObjectIds(allocateUnknownCallResults = true) { _, prev, prevRef, pre ->
            if (prevRef.definingClass == "Landroid/content/Intent;" && prevRef.returnType == "Landroid/content/Intent;") {
                DexUtils.getArgReg(prev, 0)?.let { pre[it] }
            } else null
        }

        // Track ComponentName objects (`new ComponentName(ctx, Cls.class)` or `new ComponentName(pkg, clsName)`)
        val componentNameTargetClass = mutableMapOf<Int, String>() // ComponentName objId -> target smali descriptor
        fun resolveClassNameStringAt(idx: Int, reg: Int): String? {
            DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, idx, reg, engine::resolveStaticStringField)
                ?.takeIf { it.isNotEmpty() }
                ?.let { return if (it.startsWith("L") && it.endsWith(";")) it else "L${it.replace('.', '/')};" }
            for (defIdx in cfg.findReachingDefs(idx, reg)) {
                val def = instructions[defIdx]
                if (def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                    val prev = instructions[defIdx - 1]
                    val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (prevRef.definingClass == "Ljava/lang/Class;" &&
                        (prevRef.name == "getName" || prevRef.name == "getCanonicalName")
                    ) {
                        val clsReg = DexUtils.getArgReg(prev, 0) ?: continue
                        concreteTypes.classObjTypes[defIdx - 1]?.get(clsReg)?.let { return it }
                    }
                }
            }
            return null
        }
        for ((i, ins) in instructions.withIndex()) {
            val pre = regObjs[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/content/ComponentName;" && ref.name == "<init>" && ref.parameterTypes.size == 2) {
                val cnIds = DexUtils.getArgReg(ins, 0)?.let { pre[it] } ?: continue
                val p1 = ref.parameterTypes[1].toString()
                val targetCls: String? = when (p1) {
                    "Ljava/lang/Class;" -> DexUtils.getArgReg(ins, 2)?.let { concreteTypes.classObjTypes[i]?.get(it) }
                    "Ljava/lang/String;" -> DexUtils.getArgReg(ins, 2)?.let { resolveClassNameStringAt(i, it) }
                    else -> null
                }
                if (targetCls != null) {
                    for (id in cnIds) componentNameTargetClass[id] = targetCls
                }
            }
        }

        // Track Intent aliasing through List/Collection containers (`iList.add(intent); i2 = iList.get(0);`)
        val listContainedIntentIds = mutableMapOf<Int, MutableSet<Int>>()
        val intentIdAliases = mutableMapOf<Int, MutableSet<Int>>()
        for ((i, ins) in instructions.withIndex()) {
            val pre = regObjs[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass in LIST_COLLECTION_CLASSES && (ref.name == "add" || ref.name == "set" || ref.name == "push")) {
                val listIds = DexUtils.getArgReg(ins, 0)?.let { pre[it] } ?: continue
                val valWord = if (ref.parameterTypes.size == 2 && ref.parameterTypes[0].toString() == "I") 2 else 1
                val elemIds = DexUtils.getArgReg(ins, valWord)?.let { pre[it] } ?: continue
                val matchingIntents = elemIds.filter { it in localIntentIds || it in getIntentObjIds }
                if (matchingIntents.isNotEmpty()) {
                    for (lId in listIds) listContainedIntentIds.getOrPut(lId) { linkedSetOf() }.addAll(matchingIntents)
                }
            } else if (ref.definingClass in LIST_COLLECTION_CLASSES && (ref.name == "get" || ref.name == "remove" || ref.name == "pop" || ref.name == "peek")) {
                val listIds = DexUtils.getArgReg(ins, 0)?.let { pre[it] } ?: continue
                val contained = listIds.flatMap { listContainedIntentIds[it].orEmpty() }
                if (contained.isNotEmpty() && i + 1 < instructions.size && instructions[i + 1].opcode == Opcode.MOVE_RESULT_OBJECT) {
                    intentIdAliases.getOrPut(i + 1) { linkedSetOf() }.addAll(contained)
                }
            }
        }
        fun expandIntentIds(rawIds: Set<Int>): Set<Int> {
            if (intentIdAliases.isEmpty()) return rawIds
            val out = linkedSetOf<Int>()
            for (id in rawIds) {
                out.add(id)
                intentIdAliases[id]?.let { out.addAll(it) }
            }
            return out
        }

        val explicitIds = mutableSetOf<Int>()
        val accByObj = mutableMapOf<Int, LocalIntentAcc>()

        for ((i, ins) in instructions.withIndex()) {
            val pre = regObjs[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/content/Intent;") continue
            val rawIds = DexUtils.getArgReg(ins, 0)?.let { pre[it] } ?: continue
            val ids = expandIntentIds(rawIds)

            when (ref.name) {
                "<init>" -> {
                    val params = ref.parameterTypes.map { it.toString() }
                    val clsIdx = params.indexOf("Ljava/lang/Class;")
                    if (clsIdx >= 0) {
                        explicitIds.addAll(ids)
                        val clsWord = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic = false, paramIndex = clsIdx)
                        val targetCls = DexUtils.getArgReg(ins, clsWord)?.let { concreteTypes.classObjTypes[i]?.get(it) }
                        if (targetCls != null) {
                            for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.targetClasses.add(targetCls)
                        }
                    } else if (params.firstOrNull() == "Ljava/lang/String;") {
                        val act = DexUtils.getArgReg(ins, 1)?.let {
                            DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, engine::resolveStaticStringField)
                        }
                        if (!act.isNullOrEmpty()) {
                            for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.actions.add(act)
                        }
                    }
                }
                "setAction" -> {
                    val act = DexUtils.getArgReg(ins, 1)?.let {
                        DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, engine::resolveStaticStringField)
                    }
                    if (!act.isNullOrEmpty()) {
                        for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.actions.add(act)
                    }
                }
                "setClass" -> {
                    explicitIds.addAll(ids)
                    val targetCls = DexUtils.getArgReg(ins, 2)?.let { concreteTypes.classObjTypes[i]?.get(it) }
                    if (targetCls != null) {
                        for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.targetClasses.add(targetCls)
                    }
                }
                "setClassName" -> {
                    val targetCls = DexUtils.getArgReg(ins, 2)?.let { resolveClassNameStringAt(i, it) }
                    if (targetCls != null) {
                        explicitIds.addAll(ids)
                        for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.targetClasses.add(targetCls)
                    }
                }
                "setComponent" -> {
                    explicitIds.addAll(ids)
                    val cnIds = DexUtils.getArgReg(ins, 1)?.let { pre[it] }.orEmpty()
                    for (cnId in cnIds) {
                        componentNameTargetClass[cnId]?.let { targetCls ->
                            for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.targetClasses.add(targetCls)
                        }
                    }
                }
                "setPackage", "setSelector" -> {
                    explicitIds.addAll(ids)
                }
                "setType" -> {
                    val mime = DexUtils.getArgReg(ins, 1)?.let {
                        DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, engine::resolveStaticStringField)
                    }
                    if (!mime.isNullOrEmpty()) {
                        for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.mimeTypes.add(mime)
                    }
                }
                "putExtra", "setData", "setDataAndType" -> {
                    if (ref.name == "setData" || ref.name == "setDataAndType") {
                        DexUtils.getArgReg(ins, 1)?.let { uriReg ->
                            engine.resolveContentUriAt(instructions, cfg, cfgStrings, i, uriReg)?.let { uriStr ->
                                val scheme = uriStr.substringBefore("://", "").ifEmpty { uriStr.substringBefore(':', "") }
                                if (scheme.isNotEmpty()) {
                                    for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.schemes.add(scheme)
                                }
                            }
                        }
                        if (ref.name == "setDataAndType") {
                            DexUtils.getArgReg(ins, 2)?.let { mimeReg ->
                                DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, mimeReg, engine::resolveStaticStringField)
                                    ?.takeIf { it.isNotEmpty() }
                                    ?.let { mime -> for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.mimeTypes.add(mime) }
                            }
                        }
                    }

                    val valWord = if (ref.name == "putExtra") 2 else 1
                    val valReg = DexUtils.getArgReg(ins, valWord) ?: continue
                    val extraKey = if (ref.name == "putExtra") {
                        DexUtils.getArgReg(ins, 1)?.let {
                            DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, engine::resolveStaticStringField)
                        } ?: "*"
                    } else "*"

                    val directTier: SensitivityTier? = when {
                        credAt[i]?.contains(valReg) == true -> SensitivityTier.CREDENTIAL
                        devIdAt[i]?.contains(valReg) == true -> SensitivityTier.DEVICE_ID
                        locAt[i]?.contains(valReg) == true -> SensitivityTier.LOCATION
                        else -> null
                    }
                    val isResData = resultDataRegs[i]?.contains(valReg) == true
                    val prefKeys = prefAtByKey.entries
                        .filter { (_, arr) -> arr[i]?.contains(valReg) == true }
                        .map { it.key }
                    val incomingExtraKeys = extraAtByKey.entries
                        .filter { (_, arr) -> arr[i]?.contains(valReg) == true }
                        .map { it.key }
                    val fieldKeys = if (directTier == null && !isResData && prefKeys.isEmpty() && incomingExtraKeys.isEmpty()) {
                        engine.resolveFieldReadsAt(instructions, cfg, i, valReg)
                    } else emptySet()

                    if (directTier != null || isResData || prefKeys.isNotEmpty() || fieldKeys.isNotEmpty() || incomingExtraKeys.isNotEmpty()) {
                        for (id in ids) {
                            val acc = accByObj.getOrPut(id) { LocalIntentAcc() }
                            if (directTier != null) {
                                if (acc.directTier == null || directTier.ordinal < acc.directTier!!.ordinal) {
                                    acc.directTier = directTier
                                    acc.directSourceLabel = directSourceLabelAtReg[valReg]
                                }
                                promoteTier(acc.directExtraKeys, extraKey, directTier)
                            }
                            if (isResData) acc.fromResultData = true
                            acc.fromPrefs.addAll(prefKeys)
                            acc.fromFields.addAll(fieldKeys)
                            for (pk in prefKeys) acc.fromPrefExtras.add(pk to extraKey)
                            for (fk in fieldKeys) acc.fromFieldExtras.add(fk to extraKey)
                            for (fromEk in incomingExtraKeys) {
                                acc.forwardedExtraKeys.add(fromEk to extraKey)
                            }
                        }
                    }
                }
            }
        }

        // Launch & setResult calls: record intra-app ICC channels, bindService/startActivityForResult targets, AND flag implicit unprotected Intent leaks
        for ((i, ins) in instructions.withIndex()) {
            val pre = regObjs[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val isSetResult = ref.name == "setResult" && ref.parameterTypes.size == 2 &&
                ref.parameterTypes[1].toString() == "Landroid/content/Intent;"
            if (ref.name !in LAUNCH_METHODS && !isSetResult) continue

            val isStatic = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
            val intentParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Landroid/content/Intent;" }
            if (intentParamIdx < 0) continue
            val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, intentParamIdx)
            val intentReg = DexUtils.getArgReg(ins, wordPos) ?: continue
            val ids = expandIntentIds(pre[intentReg] ?: continue)

            if (isSetResult) {
                val selfTarget = setOf(classType)
                for (id in ids) {
                    val acc = accByObj[id] ?: continue
                    for ((ek, tier) in acc.directExtraKeys) {
                        promoteTier(activityResultExtras, classType to ek, tier)
                    }
                    for ((fk, toEk) in acc.fromFieldExtras) {
                        deferredChannelExtras.add(DeferredChannelExtra(true, selfTarget, toEk, "FIELD", classType, fk))
                    }
                    for ((pk, toEk) in acc.fromPrefExtras) {
                        deferredChannelExtras.add(DeferredChannelExtra(true, selfTarget, toEk, "PREF", classType, pk))
                    }
                    for ((fromEk, toEk) in acc.forwardedExtraKeys) {
                        deferredChannelExtras.add(DeferredChannelExtra(true, selfTarget, toEk, "INTRA_INTENT_EXTRA", classType, fromEk))
                    }
                }
                continue
            }

            val hasBroadcastPermGuard = if (ref.name == "sendBroadcast" || ref.name == "sendOrderedBroadcast") {
                val permParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Ljava/lang/String;" }
                if (permParamIdx >= 0) {
                    val permWord = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, permParamIdx)
                    val permStr = DexUtils.getArgReg(ins, permWord)?.let {
                        DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, it, engine::resolveStaticStringField)
                    }
                    !permStr.isNullOrEmpty()
                } else false
            } else false

            for (id in ids) {
                if (id !in localIntentIds) continue
                val acc = accByObj[id] ?: continue

                // Record explicit bindService & startActivityForResult targets for Messenger / ActivityResult channels
                if (ref.name == "bindService" && acc.targetClasses.isNotEmpty()) {
                    boundServicesByClass.getOrPut(classType) { linkedSetOf() }.addAll(acc.targetClasses)
                    outerClassOf(classType)?.let { boundServicesByClass.getOrPut(it) { linkedSetOf() }.addAll(acc.targetClasses) }
                }
                if (ref.name == "startActivityForResult" && acc.targetClasses.isNotEmpty()) {
                    startActivityForResultTargets.getOrPut(classType) { linkedSetOf() }.addAll(acc.targetClasses)
                    outerClassOf(classType)?.let { startActivityForResultTargets.getOrPut(it) { linkedSetOf() }.addAll(acc.targetClasses) }
                }

                // Resolve intra-app target components (explicit class, manifest action, data scheme, or MIME type)
                val targets = linkedSetOf<String>()
                targets.addAll(acc.targetClasses)
                for (act in acc.actions) {
                    manifestComponentsByAction[act]?.let { targets.addAll(it) }
                }
                for (scheme in acc.schemes) {
                    manifestComponentsByScheme[scheme]?.let { targets.addAll(it) }
                }
                for (mime in acc.mimeTypes) {
                    manifestComponentsByMimeType[mime]?.let { targets.addAll(it) }
                }

                // Record direct & deferred intra-app ICC extra channels
                if (targets.isNotEmpty()) {
                    for (tCls in targets) {
                        for ((ek, tier) in acc.directExtraKeys) {
                            promoteTier(sensitiveIntraAppExtras, tCls to ek, tier)
                        }
                    }
                    for ((fk, toEk) in acc.fromFieldExtras) {
                        deferredChannelExtras.add(DeferredChannelExtra(false, targets, toEk, "FIELD", classType, fk))
                    }
                    for ((pk, toEk) in acc.fromPrefExtras) {
                        deferredChannelExtras.add(DeferredChannelExtra(false, targets, toEk, "PREF", classType, pk))
                    }
                    for ((fromEk, toEk) in acc.forwardedExtraKeys) {
                        deferredChannelExtras.add(DeferredChannelExtra(false, targets, toEk, "INTRA_INTENT_EXTRA", classType, fromEk))
                    }
                }

                // Implicit unprotected Intent leak check
                if (id in explicitIds || hasBroadcastPermGuard) continue
                val action = acc.actions.firstOrNull()
                val actNote = action?.let { " [$it]" } ?: ""
                if (acc.directTier != null) {
                    val srcDesc = tierLabel(acc.directTier!!, acc.directSourceLabel)
                    addPattern(
                        category = "SENSITIVE_DATA_IN_IMPLICIT_INTENT",
                        detail = "${ref.name}() sends $srcDesc in an implicit unprotected Intent$actNote",
                        sourceClass = classType,
                        sourceMethod = methodName
                    )
                } else {
                    if (acc.fromResultData && recvActions.isNotEmpty()) {
                        deferredSensitiveSinks.add(
                            DeferredSensitiveSink(
                                sourceClass = classType,
                                sourceMethod = methodName,
                                sinkKind = "IMPLICIT_INTENT",
                                sinkDetail = "${ref.name}() sends ordered broadcast result data in an implicit unprotected Intent$actNote",
                                channelKind = "RESULT_DATA",
                                channelKey = "resultData",
                                receiverActions = recvActions
                            )
                        )
                    }
                    for (pk in acc.fromPrefs) {
                        deferredSensitiveSinks.add(
                            DeferredSensitiveSink(
                                sourceClass = classType,
                                sourceMethod = methodName,
                                sinkKind = "IMPLICIT_INTENT",
                                sinkDetail = "${ref.name}() sends stored credential/sensitive SharedPreferences[\"$pk\"] in an implicit unprotected Intent$actNote",
                                channelKind = "PREF",
                                channelKey = pk
                            )
                        )
                    }
                    for (fKey in acc.fromFields) {
                        deferredSensitiveSinks.add(
                            DeferredSensitiveSink(
                                sourceClass = classType,
                                sourceMethod = methodName,
                                sinkKind = "IMPLICIT_INTENT",
                                sinkDetail = "${ref.name}() sends stored sensitive field in an implicit unprotected Intent$actNote",
                                channelKind = "FIELD",
                                channelKey = fKey
                            )
                        )
                    }
                }
            }
        }
    }

    // ==================== Emit & Utility Helpers ====================

    private fun emitSensitiveSinkFinding(
        tier: SensitivityTier,
        sinkKind: String,
        sinkDetail: String,
        sourceClass: String,
        sourceMethod: String
    ) {
        when (sinkKind) {
            "IMPLICIT_INTENT" -> addPattern("SENSITIVE_DATA_IN_IMPLICIT_INTENT", sinkDetail, sourceClass, sourceMethod)
            "LOG" -> {
                when (tier) {
                    SensitivityTier.CREDENTIAL -> addPattern("CREDENTIAL_LOG_LEAK", sinkDetail, sourceClass, sourceMethod)
                    SensitivityTier.DEVICE_ID -> addPattern("SENSITIVE_DATA_LEAK", sinkDetail, sourceClass, sourceMethod)
                    SensitivityTier.LOCATION -> Unit // Do not flag benign location debug logs
                }
            }
            "SMS" -> addPattern("SENSITIVE_DATA_LEAK", sinkDetail, sourceClass, sourceMethod)
            "EXT_STORAGE" -> {
                if (tier != SensitivityTier.LOCATION) {
                    addPattern("SENSITIVE_DATA_LEAK", sinkDetail, sourceClass, sourceMethod)
                }
            }
        }
    }

    private fun tierLabel(tier: SensitivityTier, directLabel: String?): String = when {
        !directLabel.isNullOrEmpty() -> directLabel
        tier == SensitivityTier.CREDENTIAL -> "proven password/credential data"
        tier == SensitivityTier.DEVICE_ID -> "sensitive device identifier"
        else -> "location data"
    }

    private fun <K> promoteTier(map: MutableMap<K, SensitivityTier>, key: K, tier: SensitivityTier) {
        val existing = map[key]
        if (existing == null || tier.ordinal < existing.ordinal) {
            map[key] = tier
        }
    }

    private fun extractUriAuthority(uri: String): String? {
        if (!uri.startsWith("content://")) return null
        return uri.removePrefix("content://").substringBefore('/').substringBefore('?').ifEmpty { null }
    }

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

        private val EXPLICIT_INTENT_SETTERS = setOf(
            "setClass", "setClassName", "setComponent", "setPackage", "setSelector"
        )

        private val SYMMETRIC_BLOCK_CIPHERS = setOf(
            "AES", "DES", "DESEDE", "BLOWFISH", "RC2", "CAST5",
            "CAMELLIA", "SEED", "SM4", "ARIA", "TWOFISH", "IDEA"
        )

        private val DANGEROUS_REFLECTION_METHODS = setOf(
            "newInstance", "getConstructor", "getDeclaredConstructor",
            "getMethod", "getDeclaredMethod", "getField", "getDeclaredField"
        )

        private val LIST_COLLECTION_CLASSES = setOf(
            "Ljava/util/List;", "Ljava/util/ArrayList;", "Ljava/util/LinkedList;",
            "Ljava/util/Vector;", "Ljava/util/Stack;", "Ljava/util/ArrayDeque;",
            "Ljava/util/Deque;", "Ljava/util/Queue;", "Ljava/util/Collection;"
        )
    }
}
