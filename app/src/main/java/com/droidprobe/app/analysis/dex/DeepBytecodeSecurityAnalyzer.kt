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
import com.droidprobe.app.analysis.dex.DexUtils.getMoveResultRegister
import com.droidprobe.app.analysis.dex.DexUtils.hasAnyRegIn
import com.droidprobe.app.analysis.dex.DexUtils.isIgetOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isIputOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isSgetOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isSputOpcode
import com.droidprobe.app.analysis.dex.DexUtils.shortClassName
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.INTENT_DATA_SOURCES
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.LOG_METHODS
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.URI_INCOMING_SOURCES
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isExternalStorageApi
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isExternalStoragePathLiteral
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isFrameworkSensitiveSourceCall
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isPlausibleHardcodedSecretLiteral
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isSignatureVerificationCall
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isSmsSendCall
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isStreamWriteCall
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isStrictlySensitiveDirectLeakSource
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.Companion.isStringEqualsCall
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine.SensitivityTier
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
    private val sensitiveFields = mutableMapOf<String, SensitivityTier>() // "Lcls;->fld" -> tier
    private data class FieldWriteLocation(
        val sourceClass: String,
        val methodKey: String,
        val instrIdx: Int,
        val isStatic: Boolean
    )
    private val fieldWriteLocations = mutableMapOf<String, MutableList<FieldWriteLocation>>()

    // Demand-driven cross-method field-copy index (only analyzes methods reading proven-sensitive fields)
    private data class FieldCopyMethodEntry(
        val classType: String,
        val method: DexBackedMethod,
        val isSavedStateWriter: Boolean
    )
    private data class GetterTarget(val definingClass: String, val sig: String)
    private data class GetterCallSite(val calleeClass: String, val entry: FieldCopyMethodEntry)
    private val fieldCopyDirectReaders = mutableMapOf<String, MutableList<FieldCopyMethodEntry>>()
    private val zeroArgFieldGettersByField = mutableMapOf<String, MutableSet<GetterTarget>>()
    private val zeroArgGetterChain = mutableMapOf<String, MutableList<Pair<String, GetterTarget>>>()
    private val zeroArgGetterCallers = mutableMapOf<String, MutableList<GetterCallSite>>()

    private val sensitivePrefKeys = mutableMapOf<String, SensitivityTier>() // prefKey -> tier
    private val sensitiveViewProps = mutableMapOf<String, SensitivityTier>() // "$classType:hint" / "$classType:tag" -> tier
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
    // Scoped Messenger & Handler/Looper IPC channels
    private val boundServicesByClass = mutableMapOf<String, MutableSet<String>>() // callerSmali -> serviceSmali set
    private val messengerServiceHandlers = mutableMapOf<String, MutableSet<String>>() // serviceSmali -> handlerSmali set
    private val messengerSentTiers = mutableMapOf<String, SensitivityTier>() // callerSmali -> tier
    private val handlerSentTiers = mutableMapOf<String, SensitivityTier>() // handlerSmali -> tier
    // AsyncTask execute(params) -> doInBackground(params) channel
    private val asyncTaskParamTiers = mutableMapOf<String, SensitivityTier>() // taskSmali -> tier
    // Activity saved-state Bundle channel: onSaveInstanceState(Bundle) -> onCreate(Bundle)/onRestoreInstanceState(Bundle)
    private val sensitiveSavedStateKeys = mutableMapOf<Pair<String, String>, SensitivityTier>() // (activitySmali, bundleKey) -> tier
    private data class DeferredSavedStateToField(
        val activityClass: String,
        val bundleKey: String,
        val toFieldKey: String,
        val sourceClass: String,
        val methodKey: String,
        val instrIdx: Int,
        val toIsStatic: Boolean
    )
    private val deferredSavedStateToFields = mutableListOf<DeferredSavedStateToField>()
    // SharedPreferences OnSharedPreferenceChangeListener channel (scoped by prefs filename + listener class)
    private val registeredPrefListenersByFile = mutableMapOf<String, MutableSet<String>>() // fileName -> listenerSmali set
    private val sensitivePrefFiles = mutableMapOf<String, SensitivityTier>() // fileName -> tier

    private data class DeferredSensitiveSink(
        val sourceClass: String,
        val sourceMethod: String,
        val sinkKind: String, // "IMPLICIT_INTENT", "LOG", "SMS", "EXT_STORAGE", "PROCESS_EXEC", "NETWORK_LEAK", "HARDCODED_COMPARE"
        val sinkDetail: String,
        val channelKind: String, // "FIELD", "PREF", "VIEW_PROP", "APP_FILE", "RESULT_DATA", "INTRA_INTENT_EXTRA", "ACTIVITY_RESULT_EXTRA", "MESSENGER", "ASYNC_TASK", "SAVED_STATE", "PREF_CHANGE_LISTENER"
        val channelKey: String,
        val receiverActions: Set<String> = emptySet(),
        val methodKey: String = "",
        val readInstrIdx: Int = -1,
        val isSingleShotMethod: Boolean = false
    )
    private val deferredSensitiveSinks = mutableListOf<DeferredSensitiveSink>()

    // 4. Instantiated custom TLS verifier candidates (emitted in finalizeAndGetResults only when instantiated)
    private val instantiatedAppClasses = mutableSetOf<String>()
    private val candidateInsecureTrustManagers = linkedMapOf<String, String>() // classType -> methodName
    private val candidateInsecureHostnameVerifiers = linkedMapOf<String, String>() // classType -> methodName

    // 5. External-storage path fields (for cross-method/lambda ObjectInputStream.readObject() deserialization)
    private val externalStoragePathFields = linkedSetOf<String>()

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val classType = classDef.type
        // Skip listener classes whose sole registration is unconditionally overwritten (e.g. setOnClickListener(null))
        if (engine.isDeadListenerClass(classType)) return

        val isActivity = engine.isSubclassOf(classType, "Landroid/app/Activity;")
        val isAsyncTask = engine.isSubclassOf(classType, "Landroid/os/AsyncTask;")
        val isProvider = engine.isSubclassOf(classType, "Landroid/content/ContentProvider;") ||
            engine.isSubclassOf(classType, "Landroid/provider/DocumentsProvider;")
        val isSerializable = engine.implementsSerializable(classDef)

        if (isSerializable) {
            detectSerializableNativeFinalize(classDef, methodContexts)
        }
        inspectCustomTlsVerifier(classDef, methodContexts)

        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            // Skip non-annotated private methods proven to have zero callers and zero reflective references
            if (engine.isDeadPrivateMethod(classType, method)) continue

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
            var hasIvSpec = false
            var hasPbeSpec = false
            var hasAllowAllVerifierRef = false
            var hasStorageModeCall = false
            var hasExtStorageSource = false
            var hasObjectInputRead = false
            var hasClassForName = false
            var hasLogCall = false
            var hasSmsCall = false
            var hasIncomingOrUri = false
            var hasPrefOp = false
            var hasPrefChangeReg = false
            var hasBundleGet = false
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
            var hasHandlerSend = false
            var hasAsyncExecute = false
            var hasAppFieldWrite = false
            var hasReflectionOp = false
            var hasProcessExec = false
            var hasViewPropOp = false
            var hasNetworkLeakOp = false
            var hasServerSocketAccept = false
            var hasPlainSocket = false
            var hasUrlOpenConn = false
            var hasApkInstallHint = false
            var hasEditTextGetText = false
            var hasWeakDigestOp = false
            var hasInsecureRandomOp = false
            var hasGcmSpec = false
            var hasHttpHeaderWrite = false

            var directAppFieldReads: MutableSet<String>? = null
            var calledZeroArgAppGetters: MutableSet<GetterTarget>? = null

            val isOnActivityResult = method.name == "onActivityResult" &&
                method.parameterTypes.map { it.toString() } == listOf("I", "I", "Landroid/content/Intent;")
            val isReadObject = method.name == "readObject" &&
                method.parameterTypes.map { it.toString() } == listOf("Ljava/io/ObjectInputStream;")
            val isParcelMethod = method.parameterTypes.any { it.toString() == "Landroid/os/Parcel;" }
            val isHandleMessage = method.name == "handleMessage" &&
                method.parameterTypes.map { it.toString() } == listOf("Landroid/os/Message;")
            val isAsyncDoInBackground = isAsyncTask && method.name == "doInBackground" &&
                (method.accessFlags and 0x1000) == 0 &&
                method.parameterTypes.size == 1 &&
                method.parameterTypes[0].toString().startsWith("[")
            val isSavedStateWriter = isActivity && method.name == "onSaveInstanceState" &&
                method.parameterTypes.firstOrNull()?.toString() == "Landroid/os/Bundle;"
            val isSavedStateReader = isActivity &&
                (method.name == "onCreate" || method.name == "onRestoreInstanceState") &&
                method.parameterTypes.firstOrNull()?.toString() == "Landroid/os/Bundle;"
            val isOnSharedPrefChanged = method.name == "onSharedPreferenceChanged" &&
                method.parameterTypes.map { it.toString() } == listOf("Landroid/content/SharedPreferences;", "Ljava/lang/String;")
            val isIntentEntryMethod = method.name == "onHandleIntent" ||
                method.name == "onStartCommand" ||
                method.name == "onReceive"
            val isBoolTwoStringMethod = method.returnType == "Z" &&
                method.parameterTypes.count { it.toString() == "Ljava/lang/String;" } >= 2

            for (ins in instructions) {
                val op = ins.opcode
                val ref = (ins as? ReferenceInstruction)?.reference
                when (ref) {
                    is TypeReference -> {
                        if (op == Opcode.NEW_INSTANCE) {
                            val t = ref.type
                            if (!DexUtils.isFrameworkClass(t)) {
                                // Ignore unused singleton self-instantiation inside a class's own <clinit>
                                if (!(classType == t && method.name == "<clinit>")) {
                                    instantiatedAppClasses.add(t)
                                }
                            } else if (t == "Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;") {
                                hasAllowAllVerifierRef = true
                            }
                        }
                    }
                    is StringReference -> {
                        if (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) {
                            val str = ref.string
                            if (isExternalStoragePathLiteral(str)) {
                                hasExtStorageSource = true
                            }
                            if (str == "application/vnd.android.package-archive" ||
                                str.endsWith(".apk", ignoreCase = true)
                            ) {
                                hasApkInstallHint = true
                            }
                        }
                    }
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
                            dc == "Ljavax/crypto/spec/IvParameterSpec;" && mn == "<init>" -> hasIvSpec = true
                            dc == "Ljavax/crypto/spec/GCMParameterSpec;" && mn == "<init>" -> hasGcmSpec = true
                            (dc == "Ljavax/crypto/spec/PBEKeySpec;" || dc == "Ljavax/crypto/spec/PBEParameterSpec;") &&
                                mn == "<init>" -> hasPbeSpec = true
                            dc == "Ljava/io/ObjectInputStream;" && (mn == "readObject" || mn == "readUnshared") ->
                                hasObjectInputRead = true
                            dc == "Ljava/lang/Class;" && mn == "forName" -> hasClassForName = true
                            dc == "Landroid/util/Log;" && mn in LOG_METHODS -> hasLogCall = true
                            isSmsSendCall(dc, mn) -> hasSmsCall = true
                            (dc == "Landroid/content/Intent;" && (mn in INTENT_DATA_SOURCES || mn == "getExtras" || mn == "getParcelableExtra")) ||
                                (dc == "Landroid/net/Uri;" && mn in URI_INCOMING_SOURCES) -> hasIncomingOrUri = true
                            (dc == "Landroid/content/SharedPreferences\$Editor;" && mn == "putString") ||
                                (dc == "Landroid/content/SharedPreferences;" && mn == "getString") -> hasPrefOp = true
                            dc == "Landroid/content/SharedPreferences;" && mn == "registerOnSharedPreferenceChangeListener" ->
                                hasPrefChangeReg = true
                            (dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                                (mn == "getString" || mn == "get" || mn == "getCharSequence") -> hasBundleGet = true
                            (dc == "Lokhttp3/Request\$Builder;" && mn == "url") ||
                                (dc == "Lretrofit2/Retrofit\$Builder;" && mn == "baseUrl") ||
                                (dc == "Ljava/net/URL;" && mn == "<init>") -> hasNetUrlSink = true
                            (dc in FILE_WRITE_SINK_CLASSES) ||
                                (dc == "Landroid/content/ContentResolver;" && (mn == "openOutputStream" || mn == "openInputStream")) ||
                                (dc == "Landroid/os/ParcelFileDescriptor;" && mn == "open") -> hasFileOrCopyCall = true
                            ((dc == "Landroid/database/sqlite/SQLiteDatabase;" || dc == "Lnet/sqlcipher/database/SQLiteDatabase;") &&
                                mn in SQL_SINK_METHODS) ||
                                (dc == "Landroidx/sqlite/db/SupportSQLiteDatabase;" &&
                                    (mn == "query" || mn == "execSQL" || mn == "compileStatement")) ||
                                (dc == "Landroid/database/sqlite/SQLiteQueryBuilder;" && mn == "appendWhere") -> hasSqlSink = true
                            mn == "openFileOutput" || mn == "openFileInput" -> hasAppFileOp = true
                            dc == "Landroid/os/Messenger;" && (mn == "<init>" || mn == "send") -> hasMessengerOp = true
                            mn in LocalHeapTaintEngine.HANDLER_SEND_METHODS &&
                                (dc == "Landroid/os/Handler;" || engine.isSubclassOf(dc, "Landroid/os/Handler;")) ->
                                hasHandlerSend = true
                            (mn == "execute" || mn == "executeOnExecutor") &&
                                (dc == "Landroid/os/AsyncTask;" || engine.isSubclassOf(dc, "Landroid/os/AsyncTask;")) ->
                                hasAsyncExecute = true
                            (dc == "Ljava/lang/ProcessBuilder;" && mn == "start") ||
                                (dc == "Ljava/lang/Runtime;" && mn == "exec") -> hasProcessExec = true
                            (dc in URL_CONNECTION_CLASSES && mn == "setRequestProperty") ||
                                (dc == "Ljava/net/URL;" && mn == "openConnection") ||
                                (dc in APACHE_HTTP_CLIENT_CLASSES && mn == "execute") -> hasNetworkLeakOp = true
                        }
                        if ((dc in URL_CONNECTION_CLASSES && (mn == "setRequestProperty" || mn == "addRequestProperty")) ||
                            (dc == "Lokhttp3/Request\$Builder;" && (mn == "header" || mn == "addHeader"))
                        ) {
                            hasHttpHeaderWrite = true
                        }
                        if (mn == "getText" && ref.parameterTypes.isEmpty() &&
                            (dc == "Landroid/widget/EditText;" ||
                                dc == "Lcom/google/android/material/textfield/TextInputEditText;" ||
                                dc == "Landroidx/appcompat/widget/AppCompatEditText;" ||
                                engine.isSubclassOf(dc, "Landroid/widget/EditText;"))
                        ) {
                            hasEditTextGetText = true
                        }
                        if ((dc == "Ljava/security/MessageDigest;" && mn == "getInstance") ||
                            (dc == "Lorg/apache/commons/codec/digest/DigestUtils;" &&
                                mn in InterproceduralTaintEngine.WEAK_DIGEST_UTILS_METHODS)
                        ) {
                            hasWeakDigestOp = true
                        }
                        if (dc == "Ljava/util/Random;" ||
                            dc == "Ljava/util/concurrent/ThreadLocalRandom;" ||
                            (dc == "Ljava/lang/Math;" && mn == "random") ||
                            dc == "Lkotlin/random/Random;" ||
                            dc == "Lkotlin/random/Random\$Default;" ||
                            (dc == "Ljava/math/BigInteger;" && mn == "<init>" &&
                                ref.parameterTypes.lastOrNull()?.toString() == "Ljava/util/Random;")
                        ) {
                            hasInsecureRandomOp = true
                        }
                        if (dc == "Ljava/net/ServerSocket;" && mn == "accept") {
                            hasServerSocketAccept = true
                        }
                        if (dc == "Ljava/net/Socket;" && (mn == "<init>" || mn == "connect")) {
                            hasPlainSocket = true
                        }
                        if (dc == "Ljava/net/URL;" && (mn == "openConnection" || mn == "openStream")) {
                            hasUrlOpenConn = true
                        }
                        if (isExternalStorageApi(dc, mn)) {
                            hasExtStorageSource = true
                        }
                        if ((mn == "getSharedPreferences" && ref.parameterTypes.size == 2) ||
                            (mn == "openFileOutput" && ref.parameterTypes.size == 2) ||
                            (mn == "openOrCreateDatabase" && ref.parameterTypes.size >= 2 &&
                                ref.parameterTypes[1].toString() == "I")
                        ) {
                            hasStorageModeCall = true
                        }
                        if ((dc == "Ljava/lang/Class;" && mn in DANGEROUS_REFLECTION_METHODS) ||
                            (dc == "Ljava/lang/reflect/Method;" && mn == "invoke") ||
                            (dc == "Ljava/lang/reflect/Constructor;" && mn == "newInstance") ||
                            ((dc == "Ljava/lang/ClassLoader;" || dc in DEX_CLASSLOADER_TYPES) && mn == "loadClass")
                        ) {
                            hasReflectionOp = true
                        }
                        if (isViewPropSetter(dc, mn, ref) || isViewPropGetter(dc, mn, ref)) {
                            hasViewPropOp = true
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
                            if (mn != "<init>" && ref.parameterTypes.isEmpty() && ref.returnType != "V") {
                                (calledZeroArgAppGetters ?: linkedSetOf<GetterTarget>().also { calledZeroArgAppGetters = it })
                                    .add(GetterTarget(dc, "$mn()${ref.returnType}"))
                            }
                        }
                    }
                    is FieldReference -> {
                        if (ref.definingClass == "Lorg/apache/http/conn/ssl/SSLSocketFactory;" &&
                            ref.name == "ALLOW_ALL_HOSTNAME_VERIFIER"
                        ) {
                            hasAllowAllVerifierRef = true
                        }
                        if (!DexUtils.isFrameworkClass(ref.definingClass)) {
                            if (op == Opcode.SGET_OBJECT && classType != ref.definingClass &&
                                ref.type == ref.definingClass
                            ) {
                                instantiatedAppClasses.add(ref.definingClass)
                            }
                            if (isIgetOpcode(op) || isSgetOpcode(op)) {
                                val fKey = engine.canonicalFieldKey(ref.definingClass, ref.name)
                                (directAppFieldReads ?: linkedSetOf<String>().also { directAppFieldReads = it }).add(fKey)
                                if (fKey in engine.passwordViewFields) {
                                    hasPasswordViewTouch = true
                                }
                            } else if (isIputOpcode(op) || isSputOpcode(op)) {
                                hasAppFieldWrite = true
                                if (engine.canonicalFieldKey(ref.definingClass, ref.name) in engine.passwordViewFields) {
                                    hasPasswordViewTouch = true
                                }
                            }
                        }
                    }
                }
            }

            // Lightweight O(1) indexing for demand-driven cross-method field propagation (resolved in finalizeAndGetResults)
            val effectiveCtx = ctx ?: MethodContext(method, impl, engine, instructions)
            val cfg by lazy(LazyThreadSafetyMode.NONE) { effectiveCtx.cfg }
            val cfgInts by lazy(LazyThreadSafetyMode.NONE) { effectiveCtx.cfgInts }
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { effectiveCtx.resolvedStrings }

            val canWriteFieldChannel = hasAppFieldWrite || hasAppHelperCall || hasViewPropOp || isSavedStateWriter
            val isZeroArgGetter = method.parameterTypes.isEmpty() && method.returnType != "V" && method.name != "<init>"
            if ((canWriteFieldChannel || isZeroArgGetter) && directAppFieldReads != null) {
                if (directAppFieldReads!!.any { it.startsWith("$classType->") }) {
                    val discCtx = effectiveCtx.thisDiscriminant
                    if (discCtx != null) {
                        val thisAliases = discCtx.thisAliases
                        val thisTagAt = discCtx.thisTagAtInstr
                        val refined = linkedSetOf<String>()
                        for ((i, ins) in instructions.withIndex()) {
                            val op = ins.opcode
                            if ((isIgetOpcode(op) || isSgetOpcode(op)) &&
                                ins is ReferenceInstruction
                            ) {
                                val fRef = ins.reference as? FieldReference ?: continue
                                if (DexUtils.isFrameworkClass(fRef.definingClass)) continue
                                var fKey = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                                if (isIgetOpcode(op) && ins is TwoRegisterInstruction &&
                                    fRef.definingClass == classType && thisAliases[i]?.contains(ins.registerB) == true
                                ) {
                                    val tag = thisTagAt[i]
                                    if (tag != null) fKey = "$fKey#$tag"
                                }
                                refined.add(fKey)
                            }
                        }
                        directAppFieldReads = refined
                    }
                }
            }
            if (canWriteFieldChannel && (directAppFieldReads != null || calledZeroArgAppGetters != null)) {
                val entry = FieldCopyMethodEntry(classType, method, isSavedStateWriter)
                directAppFieldReads?.forEach { fk ->
                    fieldCopyDirectReaders.getOrPut(fk) { mutableListOf() }.add(entry)
                }
                calledZeroArgAppGetters?.forEach { target ->
                    zeroArgGetterCallers.getOrPut(target.sig) { mutableListOf() }
                        .add(GetterCallSite(target.definingClass, entry))
                }
            }
            if (isZeroArgGetter) {
                val myTarget = GetterTarget(classType, "${method.name}()${method.returnType}")
                directAppFieldReads?.forEach { fk ->
                    zeroArgFieldGettersByField.getOrPut(fk) { linkedSetOf() }.add(myTarget)
                }
                calledZeroArgAppGetters?.forEach { callee ->
                    if (callee != myTarget) {
                        zeroArgGetterChain.getOrPut(callee.sig) { mutableListOf() }
                            .add(callee.definingClass to myTarget)
                    }
                }
            }

            if (!hasSetResult && !hasGetIntent && !hasStartActForResult && !hasCreatePkgCtx &&
                !hasDexOrLibLoad && !hasCipher && !hasSecretKeySpec && !hasIvSpec && !hasGcmSpec &&
                !hasPbeSpec && !hasAllowAllVerifierRef && !hasStorageModeCall && !hasExtStorageSource &&
                !hasObjectInputRead && !hasClassForName && !hasLogCall && !hasSmsCall &&
                !hasIncomingOrUri && !hasPrefOp && !hasHttpHeaderWrite && !hasPrefChangeReg &&
                !hasNetUrlSink && !hasSqlSink && !hasLaunchCall && !hasSensitiveOrChannelOp &&
                !hasPasswordViewTouch && !hasAppFileOp && !hasMessengerOp && !hasHandlerSend &&
                !hasAsyncExecute && !isHandleMessage && !isAsyncDoInBackground &&
                !isSavedStateWriter && !(isSavedStateReader && hasBundleGet) && !isOnSharedPrefChanged &&
                !hasReflectionOp && !hasProcessExec && !hasViewPropOp && !hasNetworkLeakOp &&
                !hasServerSocketAccept && !hasPlainSocket && !hasUrlOpenConn &&
                !hasEditTextGetText && !hasWeakDigestOp && !hasInsecureRandomOp &&
                !isOnActivityResult && !isReadObject && !isIntentEntryMethod &&
                !(isBoolTwoStringMethod && hasStringEquals && hasMapReturnHelper)
            ) {
                continue
            }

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
                detectHardcodedCryptoKey(classType, method, impl, instructions, cfg, cfgStrings, cfgInts)
            }
            if (hasIvSpec) {
                detectStaticCryptoIv(classType, method, impl, effectiveCtx)
            }
            if (hasPbeSpec) {
                detectConstantPbeSalt(classType, method, impl, effectiveCtx)
            }
            if ((hasSecretKeySpec || hasIvSpec || hasGcmSpec || hasPbeSpec || hasHttpHeaderWrite) &&
                (hasInsecureRandomOp || hasAppHelperCall)
            ) {
                detectInsecureRandom(
                    classType = classType,
                    method = method,
                    impl = impl,
                    ctx = effectiveCtx,
                    hasCryptoSpec = hasSecretKeySpec || hasIvSpec || hasGcmSpec || hasPbeSpec,
                    hasHttpHeaderWrite = hasHttpHeaderWrite,
                    hasInsecureRandomOp = hasInsecureRandomOp
                )
            }
            if (hasAllowAllVerifierRef) {
                detectAllowAllHostnameVerifier(classType, method.name, effectiveCtx)
            }
            if (hasStorageModeCall) {
                detectWorldAccessibleStorage(classType, method.name, effectiveCtx)
            }
            if (hasServerSocketAccept) {
                detectOpenServerSocket(classType, method, impl, effectiveCtx)
            }
            if (hasUrlOpenConn || hasPlainSocket) {
                detectCleartextNetworkConnections(classType, method, effectiveCtx, hasUrlOpenConn, hasPlainSocket)
            }
            if (hasExtStorageSource && hasLaunchCall && hasApkInstallHint) {
                detectExternalStorageApkInstall(classType, method, impl, effectiveCtx)
            }
            if (isParcelMethod && hasClassForName) {
                detectParcelUnsafeReflection(classType, method.name, instructions, cfg)
            }
            if (isReadObject) {
                detectUnsafeReadObject(classType, method.name, instructions, cfg)
            }
            if ((hasExtStorageSource && (hasObjectInputRead || hasAppFieldWrite || hasAppHelperCall)) ||
                (hasIncomingOrUri && hasObjectInputRead)
            ) {
                detectUntrustedObjectDeserialization(classType, method, impl, effectiveCtx, hasExtStorageSource)
            }
            if (isBoolTwoStringMethod && hasStringEquals && hasMapReturnHelper) {
                detectConstantMapAuthCheck(classType, method, impl, instructions, cfg)
            }
            if (isProvider && hasSqlSink && (hasIncomingOrUri || method.name in PROVIDER_SQL_METHODS)) {
                detectContentProviderSqlInjection(classType, method, impl, effectiveCtx)
            }
            if (!isProvider && hasEditTextGetText && (hasSqlSink || hasAppHelperCall)) {
                detectEditTextSqlInjection(classType, method, impl, effectiveCtx)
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
                hasPasswordViewTouch || hasPrefOp || hasPrefChangeReg || hasFileOrCopyCall ||
                hasIncomingOrUri || hasAppFileOp || hasMessengerOp || hasHandlerSend ||
                hasAsyncExecute || isHandleMessage || isAsyncDoInBackground ||
                isSavedStateWriter || (isSavedStateReader && hasBundleGet) || isOnSharedPrefChanged ||
                isOnActivityResult || hasSetResult || hasReflectionOp || hasProcessExec ||
                hasViewPropOp || hasNetworkLeakOp || hasWeakDigestOp
            ) {
                analyzeSensitiveAndCredentialFlows(
                    classType = classType,
                    method = method,
                    impl = impl,
                    ctx = effectiveCtx,
                    isAsyncDoInBackground = isAsyncDoInBackground,
                    isSavedStateWriter = isSavedStateWriter,
                    isSavedStateReader = isSavedStateReader,
                    isOnSharedPrefChanged = isOnSharedPrefChanged,
                    hasPrefChangeReg = hasPrefChangeReg,
                    hasNetworkLeakOp = hasNetworkLeakOp,
                    hasWeakDigestOp = hasWeakDigestOp
                )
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
                    detail = "Incoming Intent/Uri data stored in SharedPreferences[\"$prefKey\"] (${shortClassName(src.sourceClass)}) flows into ${sink.sinkApi}",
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

        // 4a. Demand-driven cross-method field <-> saved-state Bundle <-> View-property fixed point
        // (e.g., ServiceEventSequence1/2/3 `d1 -> d2 -> d3`, ActivityEventSequence3, FragmentLifecycle1, VirtualDispatch1, Button5)
        runDemandDrivenFieldAndSavedStatePropagation()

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
                "FIELD" -> {
                    val t = sensitiveFields[s.channelKey]
                    if (t != null && s.isSingleShotMethod && s.readInstrIdx >= 0) {
                        val writes = fieldWriteLocations[s.channelKey]
                        val allLaterInSameSingleShot = !writes.isNullOrEmpty() && writes.all { fw ->
                            !fw.isStatic && fw.sourceClass == s.sourceClass && fw.methodKey == s.methodKey &&
                                !engine.canInstrReach(s.sourceClass, s.methodKey, fw.instrIdx, s.readInstrIdx)
                        }
                        if (allLaterInSameSingleShot) null else t
                    } else t
                }
                "PREF" -> sensitivePrefKeys[s.channelKey]
                "VIEW_PROP" -> sensitiveViewProps[s.channelKey]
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
                "MESSENGER" -> listOfNotNull(
                    sensitiveMessengerHandlers[s.channelKey],
                    handlerSentTiers[s.channelKey]
                ).minByOrNull { it.ordinal }
                "ASYNC_TASK" -> asyncTaskParamTiers[s.channelKey]
                "SAVED_STATE" -> {
                    val sep = s.channelKey.indexOf('|')
                    if (sep > 0) {
                        val actCls = s.channelKey.substring(0, sep)
                        val bKey = s.channelKey.substring(sep + 1)
                        sensitiveSavedStateKeys[actCls to bKey]
                            ?: sensitiveSavedStateKeys.entries.mapNotNull { (k, t) ->
                                if (k.second == bKey &&
                                    (engine.isSubclassOf(actCls, k.first) || engine.isSubclassOf(k.first, actCls))
                                ) t else null
                            }.minByOrNull { it.ordinal }
                    } else null
                }
                "PREF_CHANGE_LISTENER" -> {
                    val listenerCls = s.channelKey
                    val registeredFiles = registeredPrefListenersByFile.entries
                        .filter { (_, listeners) -> listenerCls in listeners }
                        .map { it.key }
                    if (registeredFiles.isEmpty()) null
                    else if ("*" in registeredFiles) sensitivePrefFiles.values.minByOrNull { it.ordinal }
                    else registeredFiles.mapNotNull { fn ->
                        listOfNotNull(sensitivePrefFiles[fn], sensitivePrefFiles["*"]).minByOrNull { it.ordinal }
                    }.minByOrNull { it.ordinal }
                }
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

        // 6. Emit insecure custom X509TrustManager / HostnameVerifier findings only for instantiated classes
        for ((cls, mName) in candidateInsecureTrustManagers) {
            if (cls in instantiatedAppClasses) {
                addPattern(
                    category = "INSECURE_TRUST_MANAGER",
                    detail = "${shortClassName(cls)}.$mName() accepts all TLS certificates without validation",
                    sourceClass = cls,
                    sourceMethod = mName
                )
            }
        }
        for ((cls, mName) in candidateInsecureHostnameVerifiers) {
            if (cls in instantiatedAppClasses) {
                addPattern(
                    category = "INSECURE_HOSTNAME_VERIFIER",
                    detail = "${shortClassName(cls)}.$mName() unconditionally returns true for all TLS hostnames",
                    sourceClass = cls,
                    sourceMethod = mName
                )
            }
        }

        // 7. Resolve deferred external-storage path fields flowing into ObjectInputStream.readObject()
        resolveDeferredExternalStorageDeserialization()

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
                val ctxReg = getMoveResultRegister(instructions, i) ?: continue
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
                        val res = getMoveResultRegister(instructions, i) ?: continue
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
                                detail = "${shortClassName(dc)} loads executable code from world-writable external storage or untrusted path$lit",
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
                val res = getMoveResultRegister(instructions, i) ?: continue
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
                                    DeferredExternalCopy(classType, method.name, "${shortClassName(dc)}.$mn()")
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
                val res = getMoveResultRegister(instructions, i) ?: continue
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
                    val res = getMoveResultRegister(instructions, i) ?: continue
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
                                detail = "Incoming Intent/Uri data flows unsanitized via ${shortClassName(dc)}.$mn() into ${sinkSummary.second}",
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
        method: DexBackedMethod,
        impl: MethodImplementation,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>
    ) {
        val methodName = method.name
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Ljavax/crypto/spec/SecretKeySpec;" || ref.name != "<init>") continue
            val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
            if (engine.isConstantByteArray(instructions, cfg, cfgStrings, cfgInts, i, keyReg, method = method, impl = impl)) {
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

    private fun detectStaticCryptoIv(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        ctx: MethodContext
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val reachable = ctx.feasibleFlow.reachable
        val resolvedStrings = ctx.resolvedStrings
        val cfgInts = ctx.cfgInts

        // Exclude decryption-only methods where every reachable Cipher.init() is strictly DECRYPT_MODE (2)
        var sawCipherInit = false
        var allDecryptOnly = true
        for ((i, ins) in instructions.withIndex()) {
            if (!reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Ljavax/crypto/Cipher;" && ref.name == "init" && ref.parameterTypes.isNotEmpty()) {
                sawCipherInit = true
                val modeReg = DexUtils.getArgReg(ins, 1)
                val mode = modeReg?.let { ctx.resolveIntAt(i, it) }
                if (mode != 2) {
                    allDecryptOnly = false
                    break
                }
            }
        }
        if (sawCipherInit && allDecryptOnly) return

        for ((i, ins) in instructions.withIndex()) {
            if (!reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Ljavax/crypto/spec/IvParameterSpec;" || ref.name != "<init>") continue
            val ivReg = DexUtils.getArgReg(ins, 1) ?: continue
            if (engine.isConstantByteArray(instructions, cfg, resolvedStrings, cfgInts, i, ivReg, method = method, impl = impl)) {
                addPattern(
                    category = "STATIC_CRYPTO_IV",
                    detail = "IvParameterSpec initialized from static hardcoded IV bytes",
                    sourceClass = classType,
                    sourceMethod = method.name
                )
            }
        }
    }

    private fun detectConstantPbeSalt(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        ctx: MethodContext
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val reachable = ctx.feasibleFlow.reachable
        val resolvedStrings = ctx.resolvedStrings
        val cfgInts = ctx.cfgInts

        for ((i, ins) in instructions.withIndex()) {
            if (!reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name != "<init>") continue
            val saltWord = when (ref.definingClass) {
                "Ljavax/crypto/spec/PBEKeySpec;" -> {
                    if (ref.parameterTypes.size >= 2 && ref.parameterTypes[1].toString() == "[B") 2 else continue
                }
                "Ljavax/crypto/spec/PBEParameterSpec;" -> {
                    if (ref.parameterTypes.isNotEmpty() && ref.parameterTypes[0].toString() == "[B") 1 else continue
                }
                else -> continue
            }
            val saltReg = DexUtils.getArgReg(ins, saltWord) ?: continue
            if (engine.isConstantByteArray(instructions, cfg, resolvedStrings, cfgInts, i, saltReg, method = method, impl = impl)) {
                addPattern(
                    category = "PBE_CONSTANT_SALT",
                    detail = "${shortClassName(ref.definingClass)} uses a hardcoded constant salt",
                    sourceClass = classType,
                    sourceMethod = method.name
                )
            }
        }
    }

    /**
     * Detects non-cryptographic PRNG outputs (`java.util.Random` excluding `SecureRandom`,
     * `ThreadLocalRandom`, `Math.random()`, `kotlin.random.Random`, and multi-hop app helpers
     * returning them) flowing into:
     * 1. Cryptographic key / IV / nonce / PBE salt constructors (`SecretKeySpec`, `IvParameterSpec`,
     *    `GCMParameterSpec`, `PBEKeySpec`, `PBEParameterSpec`), or
     * 2. Standard IETF HTTP authentication/session headers (`Authorization`, `Cookie`,
     *    `X-CSRF-Token`, `X-XSRF-Token`) via `URLConnection` or `okhttp3.Request$Builder`.
     */
    private fun detectInsecureRandom(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        ctx: MethodContext,
        hasCryptoSpec: Boolean,
        hasHttpHeaderWrite: Boolean,
        hasInsecureRandomOp: Boolean
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val reachable = ctx.feasibleFlow.reachable
        val resolvedStrings = ctx.resolvedStrings

        // Fast O(N) sink pre-filter: avoid any interprocedural PRNG summary work unless this method
        // actually constructs a crypto spec OR sets a standard HTTP auth/session header.
        val authHeaderByIdx = if (hasHttpHeaderWrite) {
            val map = HashMap<Int, String>()
            for ((i, ins) in instructions.withIndex()) {
                if (!reachable[i]) continue
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = ref.definingClass
                val mn = ref.name
                val isHeaderSetter = (dc in URL_CONNECTION_CLASSES && (mn == "setRequestProperty" || mn == "addRequestProperty")) ||
                    (dc == "Lokhttp3/Request\$Builder;" && (mn == "header" || mn == "addHeader"))
                if (isHeaderSetter && ref.parameterTypes.size == 2) {
                    val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val headerName = DexUtils.resolveStringOrStaticField(
                        instructions, cfg, resolvedStrings, i, keyReg, engine::resolveStaticStringField
                    )
                    if (headerName != null && headerName.lowercase() in HTTP_AUTH_SESSION_HEADERS) {
                        map[i] = headerName
                    }
                }
            }
            map
        } else emptyMap()

        if (!hasCryptoSpec && authHeaderByIdx.isEmpty()) return

        val seeds = if (hasInsecureRandomOp) {
            engine.collectInsecureRandomSeeds(ctx).toMutableList()
        } else {
            mutableListOf()
        }

        // Also seed 1-hop (and recursively multi-hop) app callees that return non-cryptographic PRNG output
        for ((i, ins) in instructions.withIndex()) {
            if (!reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (!DexUtils.isFrameworkClass(ref.definingClass) && ref.name != "<init>" &&
                ref.returnType in InterproceduralTaintEngine.INSECURE_RANDOM_RETURN_TYPES &&
                engine.summarizeInsecureRandomReturn(ref)
            ) {
                val res = getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seeds.add((i + 2) to res)
            }
        }
        if (seeds.isEmpty()) return

        engine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = resolvedStrings,
            feasibleFlow = ctx.feasibleFlow,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateStringsAndBuilders = true,
                propagateNumericToString = true,
                propagateArraysAndCollections = true,
                propagateJsonSerialization = false,
                onInstruction = { idx, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val dc = ref.definingClass
                    val mn = ref.name

                    if (mn == "<init>") {
                        val cryptoArgWord: Int? = when (dc) {
                            "Ljavax/crypto/spec/SecretKeySpec;" -> 1
                            "Ljavax/crypto/spec/IvParameterSpec;" -> 1
                            "Ljavax/crypto/spec/GCMParameterSpec;" ->
                                if (ref.parameterTypes.size >= 2 && ref.parameterTypes[1].toString() == "[B") 2 else null
                            "Ljavax/crypto/spec/PBEKeySpec;" ->
                                if (ref.parameterTypes.size >= 2 && ref.parameterTypes[1].toString() == "[B") 2 else null
                            "Ljavax/crypto/spec/PBEParameterSpec;" ->
                                if (ref.parameterTypes.isNotEmpty() && ref.parameterTypes[0].toString() == "[B") 1 else null
                            else -> null
                        }
                        if (cryptoArgWord != null && DexUtils.getArgReg(ins, cryptoArgWord)?.let { it in pre } == true) {
                            addPattern(
                                category = "INSECURE_RANDOM",
                                detail = "Non-cryptographic PRNG output flows into ${shortClassName(dc)}()",
                                sourceClass = classType,
                                sourceMethod = method.name
                            )
                            return@TaintConfig true
                        }
                    }

                    val headerName = authHeaderByIdx[idx]
                    if (headerName != null && DexUtils.getArgReg(ins, 2)?.let { it in pre } == true) {
                        addPattern(
                            category = "INSECURE_RANDOM",
                            detail = "Non-cryptographic PRNG output flows into HTTP \"$headerName\" header (${shortClassName(dc)}.$mn())",
                            sourceClass = classType,
                            sourceMethod = method.name
                        )
                        return@TaintConfig true
                    }
                    false
                }
            ),
            reflectionInfo = ctx.reflectionInfo
        )
    }

    // ==================== 4b. Insecure Custom TLS Verifiers & World-Accessible Storage ====================

    private fun classImplementsInterface(classDef: DexBackedClassDef, targetInterface: String): Boolean {
        if (targetInterface in classDef.interfaces) return true
        var cur: String? = classDef.superclass
        val visited = mutableSetOf(classDef.type)
        while (cur != null && visited.add(cur)) {
            if (cur == targetInterface) return true
            val cls = engine.classIndex[cur]
            if (cls != null && targetInterface in cls.interfaces) return true
            cur = engine.classHierarchy[cur]
        }
        return false
    }

    private fun inspectCustomTlsVerifier(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val classType = classDef.type
        val isTrustManager = classImplementsInterface(classDef, "Ljavax/net/ssl/X509TrustManager;") ||
            engine.isSubclassOf(classType, "Ljavax/net/ssl/X509ExtendedTrustManager;")
        val isHostnameVerifier = classImplementsInterface(classDef, "Ljavax/net/ssl/HostnameVerifier;")
        if (!isTrustManager && !isHostnameVerifier) return

        if (isTrustManager) {
            for (m in classDef.methods) {
                if (m.name != "checkServerTrusted" || m.implementation == null) continue
                val params = m.parameterTypes.map { it.toString() }
                if (params.size < 2 || params[0] != "[Ljava/security/cert/X509Certificate;" ||
                    params[1] != "Ljava/lang/String;"
                ) continue
                val mCtx = methodContexts[MethodContext.keyFor(m)] ?: continue
                if (!methodThrowsOrValidatesCertificate(m, mCtx, depth = 0, visited = mutableSetOf())) {
                    candidateInsecureTrustManagers.putIfAbsent(classType, m.name)
                }
            }
        }

        if (isHostnameVerifier) {
            for (m in classDef.methods) {
                if (m.name != "verify" || m.returnType != "Z" || m.implementation == null) continue
                val params = m.parameterTypes.map { it.toString() }
                if (params != listOf("Ljava/lang/String;", "Ljavax/net/ssl/SSLSession;")) continue
                val mCtx = methodContexts[MethodContext.keyFor(m)] ?: continue
                val instrs = mCtx.instructions
                val reachable = mCtx.feasibleFlow.reachable
                var hasThrow = false
                var returnCount = 0
                var allReturnTrue = true
                for ((i, ins) in instrs.withIndex()) {
                    if (!reachable[i]) continue
                    if (ins.opcode == Opcode.THROW) {
                        hasThrow = true
                        break
                    }
                    if (ins.opcode == Opcode.RETURN && ins is OneRegisterInstruction) {
                        returnCount++
                        if (mCtx.resolveIntAt(i, ins.registerA) != 1) {
                            allReturnTrue = false
                            break
                        }
                    }
                }
                if (!hasThrow && returnCount > 0 && allReturnTrue) {
                    candidateInsecureHostnameVerifiers.putIfAbsent(classType, m.name)
                }
            }
        }
    }

    private fun methodThrowsOrValidatesCertificate(
        method: DexBackedMethod,
        ctx: MethodContext,
        depth: Int,
        visited: MutableSet<String>
    ): Boolean {
        val mKey = "${method.definingClass}->${MethodContext.keyFor(method)}"
        if (!visited.add(mKey)) return false
        val instrs = ctx.instructions
        val reachable = ctx.feasibleFlow.reachable
        for ((i, ins) in instrs.withIndex()) {
            if (!reachable[i]) continue
            if (ins.opcode == Opcode.THROW) return true
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            if (mn in CERT_VALIDATION_METHODS ||
                dc == "Ljava/security/cert/CertPathValidator;" ||
                dc == "Landroid/net/http/X509TrustManagerExtensions;"
            ) {
                return true
            }
            if (!DexUtils.isFrameworkClass(dc) && mn != "<init>" && depth < 3) {
                val target = engine.resolveMethod(dc, mn, ref.parameterTypes)
                if (target?.implementation == null) {
                    // Interface / abstract delegate call: conservatively assume it validates
                    return true
                }
                val tCtx = engine.getMethodContext(target) ?: return true
                if (methodThrowsOrValidatesCertificate(target, tCtx, depth + 1, visited)) {
                    return true
                }
            }
        }
        return false
    }

    private fun detectAllowAllHostnameVerifier(
        classType: String,
        methodName: String,
        ctx: MethodContext
    ) {
        val instrs = ctx.instructions
        val cfg = ctx.cfg
        val reachable = ctx.feasibleFlow.reachable
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instrs.withIndex()) {
            if (!reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference ?: continue
            when {
                ins.opcode == Opcode.SGET_OBJECT && ins is OneRegisterInstruction && ref is FieldReference &&
                    ref.definingClass == "Lorg/apache/http/conn/ssl/SSLSocketFactory;" &&
                    ref.name == "ALLOW_ALL_HOSTNAME_VERIFIER" -> {
                    for (s in cfg.successors[i]) seeds.add(s to ins.registerA)
                }
                ins.opcode == Opcode.NEW_INSTANCE && ins is OneRegisterInstruction && ref is TypeReference &&
                    ref.type == "Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;" -> {
                    for (s in cfg.successors[i]) seeds.add(s to ins.registerA)
                }
            }
        }
        if (seeds.isEmpty()) return

        val taintedAt = engine.computeSimpleMoveTaint(instrs, cfg, emptySet(), seeds)
        for ((i, ins) in instrs.withIndex()) {
            if (!reachable[i]) continue
            val pre = taintedAt[i] ?: continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name in HOSTNAME_VERIFIER_SETTERS && hasAnyRegIn(ins, pre, 0)) {
                addPattern(
                    category = "INSECURE_HOSTNAME_VERIFIER",
                    detail = "${shortClassName(ref.definingClass)}.${ref.name}() configured with ALLOW_ALL_HOSTNAME_VERIFIER",
                    sourceClass = classType,
                    sourceMethod = methodName
                )
                return
            }
        }
    }

    private fun detectWorldAccessibleStorage(
        classType: String,
        methodName: String,
        ctx: MethodContext
    ) {
        val instrs = ctx.instructions
        val reachable = ctx.feasibleFlow.reachable
        for ((i, ins) in instrs.withIndex()) {
            if (!reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val mn = ref.name
            val isStorageCall = (mn == "getSharedPreferences" && ref.parameterTypes.size == 2 &&
                ref.parameterTypes[1].toString() == "I") ||
                (mn == "openFileOutput" && ref.parameterTypes.size == 2 &&
                    ref.parameterTypes[1].toString() == "I") ||
                (mn == "openOrCreateDatabase" && ref.parameterTypes.size >= 2 &&
                    ref.parameterTypes[1].toString() == "I")
            if (!isStorageCall) continue
            val isStatic = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
            if (isStatic) continue
            val modeReg = DexUtils.getArgReg(ins, 2) ?: continue
            val mode = ctx.resolveIntAt(i, modeReg) ?: continue
            val worldRead = (mode and 0x1) != 0
            val worldWrite = (mode and 0x2) != 0
            if (!worldRead && !worldWrite) continue
            val modeLabel = buildList {
                if (worldRead) add("MODE_WORLD_READABLE")
                if (worldWrite) add("MODE_WORLD_WRITEABLE")
            }.joinToString(" | ")
            val fileName = DexUtils.getArgReg(ins, 1)?.let { ctx.resolvedStrings[i]?.get(it) }
            val nameNote = fileName?.takeIf { it.isNotEmpty() }?.let { "(\"$it\", $modeLabel)" } ?: "(..., $modeLabel)"
            addPattern(
                category = "WORLD_ACCESSIBLE_STORAGE",
                detail = "$mn$nameNote exposes app storage to other apps",
                sourceClass = classType,
                sourceMethod = methodName
            )
        }
    }

    private fun detectUntrustedObjectDeserialization(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        ctx: MethodContext,
        hasExtStorageSource: Boolean
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val feasibleFlow = ctx.feasibleFlow
        val extSeeds = mutableListOf<Pair<Int, Int>>()
        val ipcSeeds = mutableListOf<Pair<Int, Int>>()

        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            when {
                (ins.opcode == Opcode.CONST_STRING || ins.opcode == Opcode.CONST_STRING_JUMBO) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val s = (ins.reference as? StringReference)?.string ?: continue
                    if (isExternalStoragePathLiteral(s)) {
                        for (succ in feasibleFlow.feasibleNormalSuccessors[i]) extSeeds.add(succ to ins.registerA)
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 >= instructions.size) continue
                    when {
                        isExternalStorageApi(ref.definingClass, ref.name) -> extSeeds.add((i + 2) to res)
                        (ref.definingClass == "Landroid/content/Intent;" && ref.name in INTENT_DATA_SOURCES) ||
                            (ref.definingClass == "Landroid/net/Uri;" && ref.name in URI_INCOMING_SOURCES) ->
                            ipcSeeds.add((i + 2) to res)
                    }
                }
            }
        }

        fun runDeserFlow(seeds: List<Pair<Int, Int>>, sourceDesc: String, recordFields: Boolean) {
            if (seeds.isEmpty()) return
            val heapRes = engine.heapEngine.propagate(
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                cfgStrings = ctx.resolvedStrings,
                feasibleFlow = feasibleFlow,
                initialSeeds = seeds,
                config = TaintConfig(
                    propagateFilesAndUris = true,
                    propagateJsonSerialization = false,
                    propagateNumericToString = false,
                    onInstruction = { _, ins, pre, post, taintMoveResult ->
                        val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                            ?: return@TaintConfig false
                        val dc = ref.definingClass
                        val mn = ref.name
                        if (dc == "Ljava/io/ObjectInputStream;" &&
                            (mn == "readObject" || mn == "readUnshared") &&
                            DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                        ) {
                            addPattern(
                                category = "UNSAFE_DESERIALIZATION",
                                detail = "ObjectInputStream.$mn() deserializes untrusted data from $sourceDesc",
                                sourceClass = classType,
                                sourceMethod = method.name
                            )
                            return@TaintConfig true
                        }
                        if (dc in InterproceduralTaintEngine.INPUT_STREAM_WRAPPER_CLASSES &&
                            mn == "<init>" && hasAnyRegIn(ins, pre, 1)
                        ) {
                            DexUtils.getArgReg(ins, 0)?.let { post.add(it) }
                        } else if (dc == "Landroid/content/ContentResolver;" && mn == "openInputStream" &&
                            DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                        ) {
                            taintMoveResult()
                        } else if (!DexUtils.isFrameworkClass(dc)) {
                            if (mn != "<init>") {
                                val deserParams = engine.summarizeObjectInputReadParams(ref)
                                if (deserParams.any { pw -> DexUtils.getArgReg(ins, pw)?.let { it in pre } == true }) {
                                    addPattern(
                                        category = "UNSAFE_DESERIALIZATION",
                                        detail = "ObjectInputStream.readObject() (via ${shortClassName(dc)}.$mn()) deserializes untrusted data from $sourceDesc",
                                        sourceClass = classType,
                                        sourceMethod = method.name
                                    )
                                    return@TaintConfig true
                                }
                            }
                            if (recordFields) {
                                val writtenByParam = engine.summarizeFieldWrites(ref)
                                for ((pw, fields) in writtenByParam) {
                                    if (DexUtils.getArgReg(ins, pw)?.let { it in pre } == true) {
                                        externalStoragePathFields.addAll(fields)
                                    }
                                }
                            }
                        }
                        false
                    }
                )
            )
            if (recordFields) {
                for (fw in heapRes.fieldWrites) {
                    externalStoragePathFields.add(fw.fieldKey)
                }
            }
        }

        if (hasExtStorageSource) {
            runDeserFlow(extSeeds, "external storage", recordFields = true)
        }
        runDeserFlow(ipcSeeds, "incoming Intent/Uri", recordFields = false)
    }

    private fun resolveDeferredExternalStorageDeserialization() {
        if (externalStoragePathFields.isEmpty()) return
        val fieldsByOwner = mutableMapOf<String, MutableSet<String>>()
        for (fKey in externalStoragePathFields) {
            val baseKey = fKey.substringBefore('#')
            val owner = baseKey.substringBefore("->", "")
            if (owner.isNotEmpty()) {
                fieldsByOwner.getOrPut(owner) { linkedSetOf() }.add(baseKey)
            }
        }
        for ((ownerType, fieldKeys) in fieldsByOwner) {
            val ownerCls = engine.classIndex[ownerType] ?: continue
            for (m in ownerCls.methods) {
                val mImpl = m.implementation ?: continue
                val mCtx = engine.getMethodContext(m) ?: continue
                val instrs = mCtx.instructions
                if (instrs.isEmpty()) continue
                val feasibleFlow = mCtx.feasibleFlow
                val seeds = mutableListOf<Pair<Int, Int>>()
                for ((i, ins) in instrs.withIndex()) {
                    if (!feasibleFlow.reachable[i]) continue
                    val op = ins.opcode
                    if ((op == Opcode.IGET_OBJECT || op == Opcode.SGET_OBJECT) &&
                        ins is OneRegisterInstruction && ins is ReferenceInstruction
                    ) {
                        val fRef = ins.reference as? FieldReference ?: continue
                        val k = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                        if (k in fieldKeys) {
                            for (s in feasibleFlow.feasibleNormalSuccessors[i]) {
                                seeds.add(s to ins.registerA)
                            }
                        }
                    }
                }
                if (seeds.isEmpty()) continue
                engine.heapEngine.propagate(
                    method = m,
                    impl = mImpl,
                    instructions = instrs,
                    cfg = mCtx.cfg,
                    cfgStrings = mCtx.resolvedStrings,
                    feasibleFlow = feasibleFlow,
                    initialSeeds = seeds,
                    config = TaintConfig(
                        propagateFilesAndUris = true,
                        propagateJsonSerialization = false,
                        propagateNumericToString = false,
                        onInstruction = { _, ins, pre, post, taintMoveResult ->
                            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            val dc = ref.definingClass
                            val mn = ref.name
                            if (dc == "Ljava/io/ObjectInputStream;" &&
                                (mn == "readObject" || mn == "readUnshared") &&
                                DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                            ) {
                                addPattern(
                                    category = "UNSAFE_DESERIALIZATION",
                                    detail = "ObjectInputStream.$mn() deserializes untrusted data from external storage",
                                    sourceClass = ownerType,
                                    sourceMethod = m.name
                                )
                                return@TaintConfig true
                            }
                            if (dc in InterproceduralTaintEngine.INPUT_STREAM_WRAPPER_CLASSES &&
                                mn == "<init>" && hasAnyRegIn(ins, pre, 1)
                            ) {
                                DexUtils.getArgReg(ins, 0)?.let { post.add(it) }
                            } else if (dc == "Landroid/content/ContentResolver;" && mn == "openInputStream" &&
                                DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                            ) {
                                taintMoveResult()
                            } else if (!DexUtils.isFrameworkClass(dc) && mn != "<init>") {
                                val deserParams = engine.summarizeObjectInputReadParams(ref)
                                if (deserParams.any { pw -> DexUtils.getArgReg(ins, pw)?.let { it in pre } == true }) {
                                    addPattern(
                                        category = "UNSAFE_DESERIALIZATION",
                                        detail = "ObjectInputStream.readObject() (via ${shortClassName(dc)}.$mn()) deserializes untrusted data from external storage",
                                        sourceClass = ownerType,
                                        sourceMethod = m.name
                                    )
                                    return@TaintConfig true
                                }
                            }
                            false
                        }
                    )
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
                    val resReg = getMoveResultRegister(instructions, i) ?: continue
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
                    detail = "Parcel.readString() -> Class.forName() flows into ${shortClassName(dc)}.$mn() during Parcelable deserialization",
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
                val res = getMoveResultRegister(instructions, i) ?: continue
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
                            detail = "Serializable.readObject() passes deserialized data into ${shortClassName(dc)}.$mn()",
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
                                detail = "Serializable.readObject() passes deserialized data via ${shortClassName(dc)}.$mn() into ${sink.second}",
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
                            detail = "Serializable class ${shortClassName(classDef.type)} passes non-transient long field in finalize() to native ${ref.name}()",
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
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) {
                        mapSeeds.add((i + 2) to res)
                        if (sampleHelper == null) {
                            sampleHelper = "${shortClassName(ref.definingClass)}.${ref.name}()" to pairs.first().first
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
                val res = getMoveResultRegister(instructions, i) ?: continue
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
        method: DexBackedMethod,
        impl: MethodImplementation,
        ctx: MethodContext
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val feasibleFlow = ctx.feasibleFlow
        val methodName = method.name

        val uriSeeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/net/Uri;" && ref.name in URI_INCOMING_SOURCES) {
                val res = getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) uriSeeds.add((i + 2) to res)
            }
        }
        if (uriSeeds.isNotEmpty()) {
            engine.heapEngine.propagate(
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                cfgStrings = ctx.resolvedStrings,
                feasibleFlow = feasibleFlow,
                initialSeeds = uriSeeds,
                config = TaintConfig(
                    propagateNumericToString = false,
                    propagateJsonSerialization = false,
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
                                detail = "Untrusted ContentProvider Uri segment concatenated into ${shortClassName(dc)}.$mn() SQL clause",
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

        // Also detect caller-controlled selection / projection concatenated into raw SQL (rawQuery/execSQL/appendWhere).
        // Standard parameterized SQLiteDatabase.query(table, projection, selection, selectionArgs, ...) is NOT flagged.
        if (methodName in PROVIDER_SQL_METHODS) {
            val wordToReg = engine.parameterWordToReg(method, impl)
            val paramSeeds = mutableListOf<Pair<Int, Int>>()
            when (methodName) {
                "query" -> {
                    wordToReg[2]?.let { paramSeeds.add(0 to it) } // projection: String[]
                    wordToReg[3]?.let { paramSeeds.add(0 to it) } // selection: String
                }
                "delete" -> wordToReg[2]?.let { paramSeeds.add(0 to it) } // selection: String
                "update" -> wordToReg[3]?.let { paramSeeds.add(0 to it) } // selection: String
            }
            if (paramSeeds.isNotEmpty()) {
                engine.heapEngine.propagate(
                    method = method,
                    impl = impl,
                    instructions = instructions,
                    cfg = cfg,
                    cfgStrings = ctx.resolvedStrings,
                    feasibleFlow = feasibleFlow,
                    initialSeeds = paramSeeds,
                    config = TaintConfig(
                        propagateNumericToString = false,
                        propagateJsonSerialization = false,
                        onInstruction = { _, ins, pre, _, _ ->
                            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            val dc = ref.definingClass
                            val mn = ref.name
                            val isRawSqlSink = (dc == "Landroid/database/sqlite/SQLiteDatabase;" &&
                                (mn == "rawQuery" || mn == "execSQL")) ||
                                (dc == "Landroid/database/sqlite/SQLiteQueryBuilder;" && mn == "appendWhere")
                            if (isRawSqlSink && DexUtils.getArgReg(ins, 1)?.let { it in pre } == true) {
                                addPattern(
                                    category = "CONTENT_PROVIDER_SQL_INJECTION",
                                    detail = "Untrusted ContentProvider selection/projection flows into ${shortClassName(dc)}.$mn()",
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
        }
    }

    /**
     * Detects unsanitized `EditText` (including `TextInputEditText`, `AppCompatEditText`, and custom
     * `EditText` subclasses) user input concatenated into raw SQL execution sinks (`rawQuery`,
     * `rawQueryWithFactory`, `execSQL`, `compileStatement`, or `SupportSQLiteDatabase.query(String, ...)`),
     * either directly or through multi-hop app helpers.
     *
     * Parameterized queries where input flows only into `selectionArgs`/`bindArgs`, numeric parsing
     * (`Integer.parseInt`/`Long.parseLong`), and `DatabaseUtils.sqlEscapeString` are never flagged.
     */
    private fun detectEditTextSqlInjection(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        ctx: MethodContext
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val feasibleFlow = ctx.feasibleFlow
        val seeds = mutableListOf<Pair<Int, Int>>()

        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            if (ref.name == "getText" && ref.parameterTypes.isEmpty() &&
                (dc == "Landroid/widget/EditText;" ||
                    dc == "Lcom/google/android/material/textfield/TextInputEditText;" ||
                    dc == "Landroidx/appcompat/widget/AppCompatEditText;" ||
                    engine.isSubclassOf(dc, "Landroid/widget/EditText;"))
            ) {
                val res = getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seeds.add((i + 2) to res)
            }
        }
        if (seeds.isEmpty()) return

        engine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = ctx.resolvedStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = seeds,
            config = TaintConfig(
                propagateStringsAndBuilders = true,
                propagateNumericToString = false,
                propagateArraysAndCollections = false,
                propagateJsonSerialization = false,
                onInstruction = { _, ins, pre, _, _ ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val directSink = engine.checkRawSqlSink(ins, ref, pre)
                    if (directSink != null) {
                        addPattern(
                            category = "SQL_INJECTION",
                            detail = "Unsanitized EditText input flows directly into $directSink SQL string",
                            sourceClass = classType,
                            sourceMethod = method.name
                        )
                        return@TaintConfig true
                    }
                    val dc = ref.definingClass
                    if (!DexUtils.isFrameworkClass(dc) && ref.name != "<init>") {
                        val helperSinks = engine.summarizeRawSqlSinkParams(ref)
                        for ((pw, sinkDesc) in helperSinks) {
                            if (DexUtils.getArgReg(ins, pw)?.let { it in pre } == true) {
                                addPattern(
                                    category = "SQL_INJECTION",
                                    detail = "Unsanitized EditText input flows via ${shortClassName(dc)}.${ref.name}() into $sinkDesc SQL string",
                                    sourceClass = classType,
                                    sourceMethod = method.name
                                )
                                return@TaintConfig true
                            }
                        }
                    }
                    false
                }
            ),
            reflectionInfo = ctx.reflectionInfo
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
                val res = getMoveResultRegister(instructions, i) ?: continue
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
                val res = getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seedsByKey.getOrPut(prefKey) { mutableListOf() }.add((i + 2) to res)
            } else if (!DexUtils.isFrameworkClass(ref.definingClass) && ref.returnType == "Ljava/lang/String;") {
                val keys = engine.summarizePrefGetter(ref)
                if (keys.isNotEmpty()) {
                    val res = getMoveResultRegister(instructions, i) ?: continue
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
                                        .add(PrefUrlSink(classType, methodName, "${shortClassName(dc)}.$mn(@Url)"))
                                }
                            }
                        } else if ((dc == "Lokhttp3/Request\$Builder;" && mn == "url") ||
                            (dc == "Lretrofit2/Retrofit\$Builder;" && mn == "baseUrl") ||
                            (dc == "Ljava/net/URL;" && mn == "<init>")
                        ) {
                            if (DexUtils.getArgReg(ins, 1)?.let { it in pre } == true) {
                                prefNetworkUrlReads.getOrPut(prefKey) { mutableListOf() }
                                    .add(PrefUrlSink(classType, methodName, "${shortClassName(dc)}.$mn()"))
                            }
                        }
                        false
                    }
                )
            )
        }
    }

    // ==================== 8b. Demand-Driven Field / Saved-State / View-Prop Propagation ====================

    private fun runDemandDrivenFieldAndSavedStatePropagation() {
        if (sensitiveFields.isEmpty() && sensitiveSavedStateKeys.isEmpty()) return

        // Provably sound dead-tier elimination: only propagate a tier through cross-method field/saved-state
        // channels if at least one deferred sink in this APK can actually emit a finding for that tier.
        val consumableTiers = HashSet<SensitivityTier>()
        fun registerSinkKindTiers(sinkKind: String) {
            when (sinkKind) {
                "IMPLICIT_INTENT", "SMS", "LOG" -> {
                    consumableTiers.add(SensitivityTier.CREDENTIAL)
                    consumableTiers.add(SensitivityTier.DEVICE_ID)
                    consumableTiers.add(SensitivityTier.LOCATION)
                }
                "EXT_STORAGE", "PROCESS_EXEC" -> {
                    consumableTiers.add(SensitivityTier.CREDENTIAL)
                    consumableTiers.add(SensitivityTier.DEVICE_ID)
                }
                "NETWORK_LEAK" -> {
                    consumableTiers.add(SensitivityTier.DEVICE_ID)
                }
                "WEAK_HASH" -> {
                    consumableTiers.add(SensitivityTier.CREDENTIAL)
                }
            }
        }
        for (s in deferredSensitiveSinks) {
            if (s.channelKind == "FIELD" || s.channelKind == "VIEW_PROP" || s.channelKind == "SAVED_STATE") {
                registerSinkKindTiers(s.sinkKind)
            }
        }
        if (deferredChannelExtras.any { it.sourceKind == "FIELD" }) {
            for (s in deferredSensitiveSinks) {
                if (s.channelKind == "INTRA_INTENT_EXTRA" || s.channelKind == "ACTIVITY_RESULT_EXTRA") {
                    registerSinkKindTiers(s.sinkKind)
                }
            }
        }
        if (consumableTiers.isEmpty()) return

        val fieldWorklist = ArrayDeque<String>()
        for ((fk, t) in sensitiveFields) {
            if (t in consumableTiers) fieldWorklist.add(fk)
        }
        val processedFieldTiers = HashMap<String, SensitivityTier>()
        val savedStateWorklist = ArrayDeque<Pair<String, String>>()
        for ((pk, t) in sensitiveSavedStateKeys) {
            if (t in consumableTiers) savedStateWorklist.add(pk)
        }
        if (fieldWorklist.isEmpty() && savedStateWorklist.isEmpty()) return

        val processedSavedStateTiers = HashMap<Pair<String, String>, SensitivityTier>()
        val methodFlowCache = HashMap<String, Pair<MethodCFG, MethodCFG.FeasibleFlowResult>>()

        fun classesCompatible(a: String, b: String): Boolean =
            a == b || engine.isSubclassOf(a, b) || engine.isSubclassOf(b, a)

        fun enqueueField(fKey: String, tier: SensitivityTier, loc: FieldWriteLocation?) {
            if (loc != null) {
                fieldWriteLocations.getOrPut(fKey) { mutableListOf() }.add(loc)
            }
            val prev = sensitiveFields[fKey]
            if (prev == null || tier.ordinal < prev.ordinal) {
                sensitiveFields[fKey] = tier
                if (tier in consumableTiers) fieldWorklist.add(fKey)
            }
        }

        fun enqueueSavedState(actCls: String, bundleKey: String, tier: SensitivityTier) {
            val pair = actCls to bundleKey
            val prev = sensitiveSavedStateKeys[pair]
            if (prev == null || tier.ordinal < prev.ordinal) {
                sensitiveSavedStateKeys[pair] = tier
                if (tier in consumableTiers) savedStateWorklist.add(pair)
            }
        }

        while (fieldWorklist.isNotEmpty() || savedStateWorklist.isNotEmpty()) {
            while (fieldWorklist.isNotEmpty()) {
                val fromFieldKey = fieldWorklist.removeFirst()
                val tier = sensitiveFields[fromFieldKey] ?: continue
                if (tier !in consumableTiers) continue
                val doneTier = processedFieldTiers[fromFieldKey]
                if (doneTier != null && doneTier.ordinal <= tier.ordinal) continue
                processedFieldTiers[fromFieldKey] = tier

                val candidateMethods = LinkedHashMap<String, FieldCopyMethodEntry>()
                fieldCopyDirectReaders[fromFieldKey]?.forEach { entry ->
                    candidateMethods["${entry.classType}->${MethodContext.keyFor(entry.method)}"] = entry
                }

                // Expand through hierarchy-compatible transitive 0-arg field getters (up to depth 3)
                val initialGetters = zeroArgFieldGettersByField[fromFieldKey]
                if (!initialGetters.isNullOrEmpty()) {
                    val seenGetters = HashSet<GetterTarget>(initialGetters)
                    var frontier: Set<GetterTarget> = initialGetters
                    for (hop in 0 until 3) {
                        if (frontier.isEmpty()) break
                        val nextFrontier = HashSet<GetterTarget>()
                        for (gTarget in frontier) {
                            zeroArgGetterCallers[gTarget.sig]?.forEach { callSite ->
                                if (classesCompatible(callSite.calleeClass, gTarget.definingClass)) {
                                    val entry = callSite.entry
                                    candidateMethods["${entry.classType}->${MethodContext.keyFor(entry.method)}"] = entry
                                }
                            }
                            zeroArgGetterChain[gTarget.sig]?.forEach { (calleeCls, callerTarget) ->
                                if (classesCompatible(calleeCls, gTarget.definingClass) && seenGetters.add(callerTarget)) {
                                    nextFrontier.add(callerTarget)
                                }
                            }
                        }
                        frontier = nextFrontier
                    }
                }

                for ((fullKey, entry) in candidateMethods) {
                    propagateFieldCopiesForField(
                        fullMethodKey = fullKey,
                        entry = entry,
                        fromFieldKey = fromFieldKey,
                        tier = tier,
                        methodFlowCache = methodFlowCache,
                        onFieldWrite = ::enqueueField,
                        onSavedStateWrite = ::enqueueSavedState
                    )
                }
            }

            while (savedStateWorklist.isNotEmpty()) {
                val pair = savedStateWorklist.removeFirst()
                val (actCls, bKey) = pair
                val tier = sensitiveSavedStateKeys[pair] ?: continue
                if (tier !in consumableTiers) continue
                val doneTier = processedSavedStateTiers[pair]
                if (doneTier != null && doneTier.ordinal <= tier.ordinal) continue
                processedSavedStateTiers[pair] = tier

                for (d in deferredSavedStateToFields) {
                    if (d.bundleKey == bKey && classesCompatible(d.activityClass, actCls)) {
                        enqueueField(
                            d.toFieldKey,
                            tier,
                            FieldWriteLocation(d.sourceClass, d.methodKey, d.instrIdx, d.toIsStatic)
                        )
                    }
                }
            }
        }
    }

    private fun propagateFieldCopiesForField(
        fullMethodKey: String,
        entry: FieldCopyMethodEntry,
        fromFieldKey: String,
        tier: SensitivityTier,
        methodFlowCache: MutableMap<String, Pair<MethodCFG, MethodCFG.FeasibleFlowResult>>,
        onFieldWrite: (String, SensitivityTier, FieldWriteLocation) -> Unit,
        onSavedStateWrite: (String, String, SensitivityTier) -> Unit
    ) {
        val classType = entry.classType
        val method = entry.method
        val impl = method.implementation ?: return
        val instructions = impl.instructions.toList()
        if (instructions.isEmpty()) return

        val hashIdx = fromFieldKey.indexOf('#')
        val baseFieldKey = if (hashIdx > 0) fromFieldKey.substring(0, hashIdx) else fromFieldKey
        val requiredTag = if (hashIdx > 0) fromFieldKey.substring(hashIdx + 1).toIntOrNull() else null

        // Cheap pre-scan: locate candidate read sites of baseFieldKey BEFORE building MethodCFG / FeasibleFlow
        val rawDirectReadIndices = mutableListOf<Pair<Int, Int>>() // (instrIdx, destReg)
        val rawGetterSeeds = mutableListOf<Pair<Int, Int>>() // (nextIdx, resultReg)
        for ((i, ins) in instructions.withIndex()) {
            val op = ins.opcode
            when {
                (isIgetOpcode(op) || isSgetOpcode(op)) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val fRef = ins.reference as? FieldReference ?: continue
                    if (!DexUtils.isFrameworkClass(fRef.definingClass) &&
                        engine.canonicalFieldKey(fRef.definingClass, fRef.name) == baseFieldKey
                    ) {
                        rawDirectReadIndices.add(i to ins.registerA)
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val mRef = ins.reference as MethodReference
                    if (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.returnType != "V" &&
                        mRef.parameterTypes.isEmpty() && mRef.name != "<init>"
                    ) {
                        if (baseFieldKey in engine.summarizeFieldGetter(mRef)) {
                            val res = getMoveResultRegister(instructions, i) ?: continue
                            if (i + 2 < instructions.size) {
                                rawGetterSeeds.add((i + 2) to res)
                            }
                        }
                    }
                }
            }
        }
        if (rawDirectReadIndices.isEmpty() && rawGetterSeeds.isEmpty()) return

        val mCtx = engine.getMethodContext(method)
        val discInfo = if (requiredTag != null && baseFieldKey.startsWith("$classType->") &&
            (method.accessFlags and 0x0008) == 0 && method.name != "<init>"
        ) {
            engine.getDiscriminantField(classType)
        } else null
        val thisRegForTag = if (discInfo != null) engine.parameterWordToReg(method, impl)[0] ?: -1 else -1
        val flowCacheKey = if (discInfo != null && requiredTag != null) "$fullMethodKey#$requiredTag" else fullMethodKey

        val (cfg, feasibleFlow) = methodFlowCache.getOrPut(flowCacheKey) {
            val c = mCtx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
            val override = if (discInfo != null && requiredTag != null) discInfo.fieldKey to requiredTag else null
            if (override == null && mCtx != null) {
                c to mCtx.feasibleFlow
            } else {
                c to engine.computeFeasibleFlow(
                    instructions = instructions,
                    cfg = c,
                    thisReg = thisRegForTag,
                    thisTagFieldOverride = override
                )
            }
        }
        val methodKey = MethodContext.keyFor(method)
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, reg) in rawDirectReadIndices) {
            if (!feasibleFlow.reachable[i]) continue
            for (s in feasibleFlow.feasibleNormalSuccessors[i]) {
                seeds.add(s to reg)
            }
        }
        for ((nextIdx, res) in rawGetterSeeds) {
            val callIdx = nextIdx - 2
            if (callIdx in instructions.indices && feasibleFlow.reachable[callIdx]) {
                seeds.add(nextIdx to res)
            }
        }
        if (seeds.isEmpty()) return

        val cfgStrings = mCtx?.resolvedStrings ?: cfg.computeStringRegisters(feasibleFlow)
        val savedStateBundleRegs by lazy(LazyThreadSafetyMode.NONE) {
            if (!entry.isSavedStateWriter) null
            else engine.parameterWordToReg(method, impl)[1]?.let {
                engine.computeSimpleMoveTaint(instructions, cfg, setOf(it))
            }
        }

        val heapRes = engine.heapEngine.propagate(
            method = method,
            impl = impl,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = cfgStrings,
            feasibleFlow = feasibleFlow,
            initialSeeds = seeds,
            thisTagConst = if (discInfo != null) requiredTag else null,
            config = TaintConfig(
                propagateStringsAndBuilders = true,
                propagateNumericToString = true,
                propagateArraysAndCollections = true,
                propagateConstructorsToInstance = false,
                propagateFieldReadsFromTaintedReceiver = false,
                onInstruction = { idx, ins, pre, _, _ ->
                    if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                        val mRef = ins.reference as MethodReference
                        if (isViewPropSetter(mRef.definingClass, mRef.name, mRef) &&
                            DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                        ) {
                            val prop = if (mRef.name == "setHint") "hint" else "tag"
                            promoteTier(sensitiveViewProps, "$classType:$prop", tier)
                        } else if (entry.isSavedStateWriter &&
                            (mRef.definingClass == "Landroid/os/Bundle;" || mRef.definingClass == "Landroid/os/BaseBundle;") &&
                            (mRef.name == "putString" || mRef.name == "putCharSequence") &&
                            DexUtils.getArgReg(ins, 0)?.let { savedStateBundleRegs?.get(idx)?.contains(it) } == true &&
                            DexUtils.getArgReg(ins, 2)?.let { it in pre } == true
                        ) {
                            val keyReg = DexUtils.getArgReg(ins, 1)
                            val bk = keyReg?.let {
                                DexUtils.resolveStringOrStaticField(
                                    instructions, cfg, cfgStrings, idx, it, engine::resolveStaticStringField
                                )
                            }
                            if (!bk.isNullOrEmpty()) {
                                onSavedStateWrite(classType, bk, tier)
                            }
                        }
                    }
                    false
                }
            )
        )
        for (fw in heapRes.fieldWrites) {
            if (fw.fieldKey != fromFieldKey) {
                onFieldWrite(
                    fw.fieldKey,
                    tier,
                    FieldWriteLocation(
                        sourceClass = classType,
                        methodKey = methodKey,
                        instrIdx = fw.instrIdx,
                        isStatic = fw.isStatic
                    )
                )
            }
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
        ctx: MethodContext,
        isAsyncDoInBackground: Boolean = false,
        isSavedStateWriter: Boolean = false,
        isSavedStateReader: Boolean = false,
        isOnSharedPrefChanged: Boolean = false,
        hasPrefChangeReg: Boolean = false,
        hasNetworkLeakOp: Boolean = false,
        hasWeakDigestOp: Boolean = false
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val cfgStrings = ctx.resolvedStrings
        val cfgInts = ctx.cfgInts
        val methodName = method.name
        val methodKey = MethodContext.keyFor(method)
        val weakDigestRegsByAlgo by lazy(LazyThreadSafetyMode.NONE) {
            if (hasWeakDigestOp) engine.resolveWeakDigestRegsByAlgo(ctx) else emptyMap()
        }
        val isSingleShot by lazy(LazyThreadSafetyMode.NONE) { engine.isSingleShotInstanceMethod(classType, method) }
        val feasibleFlow by lazy(LazyThreadSafetyMode.NONE) { ctx.feasibleFlow }
        val discInfo by lazy(LazyThreadSafetyMode.NONE) { ctx.thisDiscriminant?.discInfo }
        val thisAliases by lazy(LazyThreadSafetyMode.NONE) { ctx.thisDiscriminant?.thisAliases }
        val thisTagAtInstr by lazy(LazyThreadSafetyMode.NONE) { ctx.thisDiscriminant?.thisTagAtInstr }
        val reflectionInfo = ctx.reflectionInfo
        val concreteTypes by lazy(LazyThreadSafetyMode.NONE) {
            val initInst = if ((method.accessFlags and 0x0008) == 0) {
                engine.parameterWordToReg(method, impl)[0]?.let { mapOf(it to classType) } ?: emptyMap()
            } else emptyMap()
            engine.computeConcreteReceiverTypes(instructions, cfg, ctx.resolvedStrings, feasibleFlow, initInst)
        }
        fun instanceTypeAt(idx: Int, reg: Int): String? =
            reflectionInfo?.instanceTypes?.getOrNull(idx)?.get(reg)
                ?: concreteTypes.instanceTypes[idx]?.get(reg)
        fun classObjTypeAt(idx: Int, reg: Int): String? =
            reflectionInfo?.classObjTypes?.getOrNull(idx)?.get(reg)
                ?: concreteTypes.classObjTypes[idx]?.get(reg)
        fun resolveStringAt(idx: Int, reg: Int): String? =
            ctx.resolvedStrings.getOrNull(idx)?.get(reg)
                ?: DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, idx, reg, engine::resolveStaticStringField)
        fun receiverConcreteClassAt(idx: Int, ins: Instruction, ref: MethodReference): String? {
            val op = ins.opcode
            if (op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE) return null
            val recvReg = DexUtils.getArgReg(ins, 0) ?: return null
            val concrete = instanceTypeAt(idx, recvReg) ?: return null
            return if (concrete != ref.definingClass && concrete in engine.classIndex) concrete else null
        }
        fun concreteArgTypesAt(idx: Int, ins: Instruction, ref: MethodReference): Map<Int, String> {
            val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
            val out = mutableMapOf<Int, String>()
            var pw = if (isSt) 0 else 1
            for (pt in ref.parameterTypes) {
                val pts = pt.toString()
                if (pts.startsWith("L") && pts.endsWith(";")) {
                    val reg = DexUtils.getArgReg(ins, pw)
                    val cType = reg?.let { instanceTypeAt(idx, it) }
                    if (cType != null && cType != pts && cType in engine.classIndex) {
                        out[pw] = cType
                    }
                }
                pw += if (pts == "J" || pts == "D") 2 else 1
            }
            return out
        }

        // Lazy SharedPreferences object-to-filename map for scoping OnSharedPreferenceChangeListener
        val prefObjIds by lazy(LazyThreadSafetyMode.NONE) {
            cfg.computeObjectIds(allocateUnknownCallResults = true) { _, prev, prevRef, pre ->
                val pdc = prevRef.definingClass
                val pmn = prevRef.name
                when {
                    (pdc == "Landroid/content/SharedPreferences;" && pmn == "edit") ||
                        (pdc == "Landroid/content/SharedPreferences\$Editor;" &&
                            prevRef.returnType == "Landroid/content/SharedPreferences\$Editor;") ->
                        DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                    else -> null
                }
            }
        }
        val prefFileNameByObjId by lazy(LazyThreadSafetyMode.NONE) {
            val map = mutableMapOf<Int, String>()
            for ((i, ins) in instructions.withIndex()) {
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val mn = ref.name
                val resIdx = if (i + 1 < instructions.size && instructions[i + 1].opcode == Opcode.MOVE_RESULT_OBJECT) i + 1 else continue
                when {
                    mn == "getSharedPreferences" && ref.parameterTypes.size == 2 &&
                        ref.parameterTypes[0].toString() == "Ljava/lang/String;" -> {
                        val name = DexUtils.getArgReg(ins, 1)?.let { resolveStringAt(i, it) }
                        map[resIdx] = name?.takeIf { it.isNotEmpty() } ?: "*"
                    }
                    mn == "getDefaultSharedPreferences" -> map[resIdx] = "<default>"
                    mn == "getPreferences" && ref.parameterTypes.size == 1 -> map[resIdx] = "activity:$classType"
                }
            }
            map
        }
        fun resolvePrefFilesAt(idx: Int, reg: Int): Set<String> {
            val ids = prefObjIds[idx]?.get(reg).orEmpty()
            val names = ids.mapNotNull { prefFileNameByObjId[it] }.toSet()
            return if (names.isEmpty()) setOf("*") else names
        }

        // Record Service -> Handler wiring for Messenger IPC (`new Messenger(new IncomingHandler())`)
        // and SharedPreferences.registerOnSharedPreferenceChangeListener(listener) registrations
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/os/Messenger;" && ref.name == "<init>" &&
                ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "Landroid/os/Handler;"
            ) {
                if (!feasibleFlow.reachable[i]) continue
                val handlerReg = DexUtils.getArgReg(ins, 1) ?: continue
                val handlerType = instanceTypeAt(i, handlerReg) ?: continue
                if (!DexUtils.isFrameworkClass(handlerType)) {
                    messengerServiceHandlers.getOrPut(classType) { linkedSetOf() }.add(handlerType)
                    outerClassOf(classType)?.let { messengerServiceHandlers.getOrPut(it) { linkedSetOf() }.add(handlerType) }
                }
            } else if (hasPrefChangeReg &&
                ref.definingClass == "Landroid/content/SharedPreferences;" &&
                ref.name == "registerOnSharedPreferenceChangeListener" &&
                ref.parameterTypes.size == 1
            ) {
                if (!feasibleFlow.reachable[i]) continue
                val prefsReg = DexUtils.getArgReg(ins, 0) ?: continue
                val listenerReg = DexUtils.getArgReg(ins, 1) ?: continue
                val listenerType = instanceTypeAt(i, listenerReg) ?: continue
                if (!DexUtils.isFrameworkClass(listenerType)) {
                    for (fn in resolvePrefFilesAt(i, prefsReg)) {
                        registeredPrefListenersByFile.getOrPut(fn) { linkedSetOf() }.add(listenerType)
                    }
                }
            }
        }

        // Stage 1: Seed proven credentials (layout XML / DataBinding / ViewBinding / setInputType / AccountManager)
        val (pwViewSeedsRaw, pwTextSeedsRaw) = engine.collectPasswordViewSeeds(instructions, cfg, cfgInts)
        val pwViewSeeds = if (pwViewSeedsRaw.isEmpty()) emptyList()
        else pwViewSeedsRaw.filter { (idx, _) -> idx in instructions.indices && feasibleFlow.reachable[idx] }
        val credSeeds = mutableListOf<Pair<Int, Int>>()
        if (pwTextSeedsRaw.isNotEmpty()) {
            credSeeds.addAll(pwTextSeedsRaw.filter { (idx, _) -> idx in instructions.indices && feasibleFlow.reachable[idx] })
        }
        if (pwViewSeeds.isNotEmpty()) {
            val viewAt = engine.propagateTaint(
                instructions = instructions,
                cfg = cfg,
                initialSeeds = pwViewSeeds,
                config = TaintConfig(
                    propagateStringsAndBuilders = false,
                    propagateNumericToString = false,
                    propagateArraysAndCollections = false
                ),
                feasibleFlow = feasibleFlow
            )
            for ((i, ins) in instructions.withIndex()) {
                val vPre = viewAt[i] ?: continue
                if (!feasibleFlow.reachable[i]) continue
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = ref.definingClass
                val mn = ref.name
                if (mn == "getText" && DexUtils.getArgReg(ins, 0)?.let { it in vPre } == true) {
                    val res = getMoveResultRegister(instructions, i) ?: continue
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
                                sinkDetail = "$desc (via ${shortClassName(dc)}.$mn()) logs proven password input to logcat",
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
                                sinkDetail = "$desc (via ${shortClassName(dc)}.$mn()) transmits proven password input via SMS",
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
                                sinkDetail = "$desc (via ${shortClassName(dc)}.$mn()) writes proven password input in plaintext",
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
                    for ((pw, algo) in engine.summarizeWeakHashSinkParams(ref)) {
                        if (DexUtils.getArgReg(ins, pw)?.let { it in vPre } == true) {
                            addPattern(
                                category = "WEAK_PASSWORD_HASH",
                                detail = "${shortClassName(dc)}.$mn() hashes proven password input with weak $algo",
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

        // Also seed SharedPreferences reads, View properties, app-private files, field getters, ContentResolver.query(),
        // saved-state Bundle reads, OnSharedPreferenceChangeListener dynamic reads, and Intent extras
        val prefReadSeedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
        val prefChangeListenerReadSeeds = mutableListOf<Pair<Int, Int>>()
        val savedStateReadSeedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
        val viewPropReadSeedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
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
        val onActivityResultDataRegs by lazy(LazyThreadSafetyMode.NONE) {
            if (!isOnActivityResult) null
            else engine.parameterWordToReg(method, impl)[3]?.let {
                engine.computeSimpleMoveTaint(instructions, cfg, setOf(it))
            }
        }
        val savedStateBundleRegs by lazy(LazyThreadSafetyMode.NONE) {
            if (!isSavedStateWriter && !isSavedStateReader) null
            else engine.parameterWordToReg(method, impl)[1]?.let {
                engine.computeSimpleMoveTaint(instructions, cfg, setOf(it))
            }
        }
        val prefChangeKeyParamRegs by lazy(LazyThreadSafetyMode.NONE) {
            if (!isOnSharedPrefChanged) null
            else engine.parameterWordToReg(method, impl)[2]?.let {
                engine.computeSimpleMoveTaint(instructions, cfg, setOf(it))
            }
        }
        val resultDataRegs by lazy(LazyThreadSafetyMode.NONE) {
            engine.computeCallResultTaint(instructions, cfg) { ref ->
                ref.name == "getResultData" && ref.parameterTypes.isEmpty()
            }
        }
        val extrasBundleRegs by lazy(LazyThreadSafetyMode.NONE) {
            engine.computeCallResultTaint(instructions, cfg) { ref ->
                ref.definingClass == "Landroid/content/Intent;" && ref.name == "getExtras"
            }
        }
        val getIntentRegs by lazy(LazyThreadSafetyMode.NONE) {
            engine.computeCallResultTaint(instructions, cfg) { ref ->
                ref.name == "getIntent" && ref.parameterTypes.isEmpty()
            }
        }

        fun seedThrownExceptionAtCall(callIdx: Int, info: InterproceduralTaintEngine.SensitiveSourceInfo) {
            for (hIdx in feasibleFlow.feasibleSuccessors[callIdx]) {
                if (hIdx !in feasibleFlow.feasibleNormalSuccessors[callIdx] &&
                    hIdx in instructions.indices &&
                    instructions[hIdx].opcode == Opcode.MOVE_EXCEPTION &&
                    instructions[hIdx] is OneRegisterInstruction
                ) {
                    val exReg = (instructions[hIdx] as OneRegisterInstruction).registerA
                    directSourceLabelAtReg[exReg] = info.label
                    for (after in feasibleFlow.feasibleSuccessors[hIdx]) {
                        when (info.tier) {
                            SensitivityTier.CREDENTIAL -> credSeeds.add(after to exReg)
                            SensitivityTier.LOCATION -> locationSeeds.add(after to exReg)
                            SensitivityTier.DEVICE_ID -> deviceIdSeeds.add(after to exReg)
                        }
                    }
                }
            }
        }

        for ((i, ins) in instructions.withIndex()) {
            val op = ins.opcode
            // When this method contains URL.openConnection() or URLConnection.setRequestProperty(),
            // seed direct app String/URL field reads so stored DEVICE_ID fields (e.g. ActivityLifecycle1) flow into them
            if (hasNetworkLeakOp &&
                (op == Opcode.SGET_OBJECT || op == Opcode.IGET_OBJECT) &&
                ins is OneRegisterInstruction && ins is ReferenceInstruction
            ) {
                val fRef = ins.reference as? FieldReference
                if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass) &&
                    (fRef.type == "Ljava/lang/String;" || fRef.type == "Ljava/net/URL;" ||
                        fRef.type == "Ljava/lang/CharSequence;" || fRef.type == "Ljava/lang/Object;") &&
                    feasibleFlow.reachable[i]
                ) {
                    var fKey = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                    if (op == Opcode.IGET_OBJECT && ins is TwoRegisterInstruction &&
                        fRef.definingClass == classType && thisAliases?.get(i)?.contains(ins.registerB) == true
                    ) {
                        thisTagAtInstr?.get(i)?.let { tag -> fKey = "$fKey#$tag" }
                    }
                    for (s in feasibleFlow.feasibleNormalSuccessors[i]) {
                        fieldGetterSeedsByKey.getOrPut(fKey) { mutableListOf() }.add(s to ins.registerA)
                    }
                }
                continue
            }

            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name

            // Resolved reflective Method.invoke sources (e.g. TelephonyManager.getDeviceId, Reflection6/7, SharedPreferences1, OnlyIntentReceive)
            val rSite = reflectionInfo?.invokeSites?.get(i)
            if (rSite != null) {
                if (!feasibleFlow.reachable[i]) continue
                val rRes = rSite.moveResultReg
                val rNextIdx = i + 2
                when {
                    rSite.ownerClass == "Landroid/provider/Settings\$Secure;" && rSite.methodName == "getString" &&
                        rSite.argSlots.getOrNull(1)?.constStr == "android_id" -> {
                        if (rRes != null && rNextIdx < instructions.size) {
                            directSourceLabelAtReg[rRes] = "Settings.Secure.ANDROID_ID"
                            deviceIdSeeds.add(rNextIdx to rRes)
                        }
                    }
                    isStrictlySensitiveDirectLeakSource(rSite.ownerClass, rSite.methodName) -> {
                        if (rRes != null && rNextIdx < instructions.size) {
                            directSourceLabelAtReg[rRes] = "${shortClassName(rSite.ownerClass)}.${rSite.methodName}()"
                            if (rSite.ownerClass == "Landroid/accounts/AccountManager;" ||
                                rSite.ownerClass == "Ljava/net/PasswordAuthentication;"
                            ) {
                                credSeeds.add(rNextIdx to rRes)
                            } else {
                                deviceIdSeeds.add(rNextIdx to rRes)
                            }
                        }
                    }
                    (rSite.ownerClass == "Landroid/location/LocationManager;" && rSite.methodName == "getLastKnownLocation") ||
                        (rSite.ownerClass == "Landroid/location/Location;" &&
                            (rSite.methodName == "getLatitude" || rSite.methodName == "getLongitude")) -> {
                        if (rRes != null && rNextIdx < instructions.size) {
                            directSourceLabelAtReg[rRes] = "${shortClassName(rSite.ownerClass)}.${rSite.methodName}()"
                            locationSeeds.add(rNextIdx to rRes)
                        }
                    }
                    !DexUtils.isFrameworkClass(rSite.ownerClass) -> {
                        val targets = engine.reflectionResolver.resolveTargetMethods(
                            rSite.ownerClass, rSite.methodName, rSite.paramTypes, rSite.argCount
                        )
                        for (tm in targets) {
                            if (cfg.handlersAtInstruction[i].isNotEmpty()) {
                                engine.summarizeThrownSensitiveException(tm)?.let { seedThrownExceptionAtCall(i, it) }
                            }
                            if (rRes == null || rNextIdx >= instructions.size || tm.returnType == "V") continue
                            val sensInfo = engine.summarizeSensitiveGetter(tm)
                            if (sensInfo != null) {
                                directSourceLabelAtReg[rRes] = "${shortClassName(tm.definingClass)}.${tm.name}()"
                                when (sensInfo.tier) {
                                    SensitivityTier.CREDENTIAL -> credSeeds.add(rNextIdx to rRes)
                                    SensitivityTier.LOCATION -> locationSeeds.add(rNextIdx to rRes)
                                    SensitivityTier.DEVICE_ID -> deviceIdSeeds.add(rNextIdx to rRes)
                                }
                            }
                            val prefKeys = engine.summarizePrefGetter(tm)
                            for (pk in prefKeys) {
                                prefReadSeedsByKey.getOrPut(pk) { mutableListOf() }.add(rNextIdx to rRes)
                            }
                            val extraGetters = engine.summarizeIntentExtraGetter(tm)
                            if (extraGetters.isNotEmpty()) {
                                val tmStatic = (tm.accessFlags and 0x0008) != 0
                                val offset = if (tmStatic) 0 else 1
                                for ((pw, keys) in extraGetters) {
                                    val argIdx = pw - offset
                                    val slot = rSite.argSlots.getOrNull(argIdx) ?: continue
                                    val isFromGetIntent = slot.srcReg != null && slot.writeIdx >= 0 &&
                                        getIntentRegs[slot.writeIdx]?.contains(slot.srcReg) == true
                                    if (isFromGetIntent) {
                                        for (ek in keys) {
                                            extraReadSeedsByKey.getOrPut(ek) { mutableListOf() }.add(rNextIdx to rRes)
                                        }
                                    }
                                }
                            }
                            if (sensInfo == null && prefKeys.isEmpty() && extraGetters.isEmpty() && rSite.argCount == 0) {
                                for (fk in engine.summarizeFieldGetter(tm)) {
                                    fieldGetterSeedsByKey.getOrPut(fk) { mutableListOf() }.add(rNextIdx to rRes)
                                }
                            }
                        }
                    }
                }
                continue
            }

            // Framework & app direct sensitive sources
            when {
                dc == "Landroid/provider/Settings\$Secure;" && mn == "getString" -> {
                    val keyReg = DexUtils.getArgReg(ins, 1)
                    val keyStr = keyReg?.let { resolveStringAt(i, it) }
                    if (keyStr == "android_id" && feasibleFlow.reachable[i]) {
                        val res = getMoveResultRegister(instructions, i) ?: continue
                        directSourceLabelAtReg[res] = "Settings.Secure.ANDROID_ID"
                        if (i + 2 < instructions.size) deviceIdSeeds.add((i + 2) to res)
                    }
                }
                isStrictlySensitiveDirectLeakSource(dc, mn) -> {
                    if (!feasibleFlow.reachable[i]) continue
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    val label = "${shortClassName(dc)}.$mn()"
                    directSourceLabelAtReg[res] = label
                    if (dc == "Landroid/accounts/AccountManager;" || dc == "Ljava/net/PasswordAuthentication;") {
                        if (i + 2 < instructions.size) credSeeds.add((i + 2) to res)
                    } else {
                        if (i + 2 < instructions.size) deviceIdSeeds.add((i + 2) to res)
                    }
                }
                (dc == "Landroid/location/LocationManager;" && mn == "getLastKnownLocation") ||
                    (dc == "Landroid/location/Location;" && (mn == "getLatitude" || mn == "getLongitude")) -> {
                    if (!feasibleFlow.reachable[i]) continue
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    directSourceLabelAtReg[res] = "${shortClassName(dc)}.$mn()"
                    if (i + 2 < instructions.size) locationSeeds.add((i + 2) to res)
                }
                isViewPropGetter(dc, mn, ref) -> {
                    if (!feasibleFlow.reachable[i]) continue
                    val prop = if (mn == "getHint") "hint" else "tag"
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) {
                        viewPropReadSeedsByKey.getOrPut("$classType:$prop") { mutableListOf() }.add((i + 2) to res)
                    }
                }
                dc == "Landroid/content/SharedPreferences;" && mn == "getString" -> {
                    if (!feasibleFlow.reachable[i]) continue
                    val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val pk = resolveStringAt(i, keyReg)
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) {
                        if (pk != null) {
                            prefReadSeedsByKey.getOrPut(pk) { mutableListOf() }.add((i + 2) to res)
                        } else if (isOnSharedPrefChanged && prefChangeKeyParamRegs?.get(i)?.contains(keyReg) == true) {
                            prefChangeListenerReadSeeds.add((i + 2) to res)
                        }
                    }
                }
                mn == "openFileOutput" && ref.parameterTypes.size >= 1 &&
                    ref.parameterTypes[0].toString() == "Ljava/lang/String;" -> {
                    if (!feasibleFlow.reachable[i]) continue
                    val nameReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val fname = resolveStringAt(i, nameReg) ?: continue
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) appFileOutSeedsByName.getOrPut(fname) { mutableListOf() }.add((i + 2) to res)
                }
                mn == "openFileInput" && ref.parameterTypes.size == 1 &&
                    ref.parameterTypes[0].toString() == "Ljava/lang/String;" -> {
                    if (!feasibleFlow.reachable[i]) continue
                    val nameReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val fname = resolveStringAt(i, nameReg) ?: continue
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) appFileInSeedsByName.getOrPut(fname) { mutableListOf() }.add((i + 2) to res)
                }
                dc == "Landroid/content/ContentResolver;" && mn == "query" -> {
                    if (!feasibleFlow.reachable[i]) continue
                    val uriReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val uri = engine.resolveContentUriAt(instructions, cfg, cfgStrings, i, uriReg) ?: continue
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) cursorUriSeeds.getOrPut(uri) { mutableListOf() }.add((i + 2) to res)
                }
                dc == "Landroid/content/Intent;" && (mn == "getStringExtra" || mn == "getCharSequenceExtra") -> {
                    if (!feasibleFlow.reachable[i]) continue
                    val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val ek = resolveStringAt(i, keyReg) ?: "*"
                    val res = getMoveResultRegister(instructions, i) ?: continue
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
                    (mn == "getString" || mn == "get" || mn == "getCharSequence") -> {
                    val recvReg = DexUtils.getArgReg(ins, 0) ?: continue
                    val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    if (i + 2 < instructions.size) {
                        if (extrasBundleRegs[i]?.contains(recvReg) == true) {
                            if (feasibleFlow.reachable[i]) {
                                val ek = resolveStringAt(i, keyReg) ?: "*"
                                extraReadSeedsByKey.getOrPut(ek) { mutableListOf() }.add((i + 2) to res)
                            }
                        } else if (isSavedStateReader && savedStateBundleRegs?.get(i)?.contains(recvReg) == true) {
                            if (feasibleFlow.reachable[i]) {
                                val bk = resolveStringAt(i, keyReg)
                                if (!bk.isNullOrEmpty()) {
                                    savedStateReadSeedsByKey.getOrPut(bk) { mutableListOf() }.add((i + 2) to res)
                                }
                            }
                        }
                    }
                }
                !DexUtils.isFrameworkClass(dc) -> {
                    val hasTryHandler = cfg.handlersAtInstruction[i].isNotEmpty()
                    if (!hasTryHandler && ref.returnType == "V") continue
                    if (!feasibleFlow.reachable[i]) continue
                    val conc = receiverConcreteClassAt(i, ins, ref)
                    // Interprocedural thrown sensitive exception inside a try block (Exceptions5)
                    if (hasTryHandler) {
                        engine.summarizeThrownSensitiveException(ref, concreteReceiverClass = conc)?.let {
                            seedThrownExceptionAtCall(i, it)
                        }
                    }
                    if (ref.returnType != "V") {
                        // Multi-hop sensitive getter (CFG-verified, 1-CFA virtual-dispatch & reflection aware!)
                        val argTypes = concreteArgTypesAt(i, ins, ref)
                        val sensInfo = engine.summarizeSensitiveGetter(
                            ref, concreteReceiverClass = conc, concreteArgTypes = argTypes
                        )
                        if (sensInfo != null) {
                            val res = getMoveResultRegister(instructions, i) ?: continue
                            directSourceLabelAtReg[res] = "${shortClassName(conc ?: dc)}.$mn()"
                            if (i + 2 < instructions.size) {
                                when (sensInfo.tier) {
                                    SensitivityTier.CREDENTIAL -> credSeeds.add((i + 2) to res)
                                    SensitivityTier.LOCATION -> locationSeeds.add((i + 2) to res)
                                    SensitivityTier.DEVICE_ID -> deviceIdSeeds.add((i + 2) to res)
                                }
                            }
                        }
                        // Multi-hop SharedPreferences getter (CFG-verified!)
                        val prefKeys = engine.summarizePrefGetter(ref)
                        if (prefKeys.isNotEmpty()) {
                            val res = getMoveResultRegister(instructions, i) ?: continue
                            if (i + 2 < instructions.size) {
                                for (pk in prefKeys) prefReadSeedsByKey.getOrPut(pk) { mutableListOf() }.add((i + 2) to res)
                            }
                        }
                        // Multi-hop Intent extra getter (e.g. helper.take(getIntent()))
                        val extraGetters = engine.summarizeIntentExtraGetter(ref)
                        if (extraGetters.isNotEmpty()) {
                            val res = getMoveResultRegister(instructions, i)
                            if (res != null && i + 2 < instructions.size) {
                                for ((pw, keys) in extraGetters) {
                                    val argReg = DexUtils.getArgReg(ins, pw)
                                    if (argReg != null && getIntentRegs[i]?.contains(argReg) == true) {
                                        for (ek in keys) extraReadSeedsByKey.getOrPut(ek) { mutableListOf() }.add((i + 2) to res)
                                    }
                                }
                            }
                        }
                        // Multi-hop OOP field getter (e.g. getPassword() -> user.getPwd().getPassword())
                        if (sensInfo == null && prefKeys.isEmpty() && extraGetters.isEmpty() && ref.parameterTypes.isEmpty()) {
                            val fKeys = engine.summarizeFieldGetter(ref)
                            if (fKeys.isNotEmpty()) {
                                val res = getMoveResultRegister(instructions, i) ?: continue
                                if (i + 2 < instructions.size) {
                                    for (fk in fKeys) fieldGetterSeedsByKey.getOrPut(fk) { mutableListOf() }.add((i + 2) to res)
                                }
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
                                cursorFieldWrites.add(CursorFieldWrite(uri, engine.canonicalFieldKey(fRef.definingClass, fRef.name)))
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
                ),
                feasibleFlow = feasibleFlow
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
                    ),
                    feasibleFlow = feasibleFlow
                )
            }
        } else emptyMap()

        val extStreams by lazy(LazyThreadSafetyMode.NONE) { engine.computeExternalStorageStreams(instructions, cfg) }
        val recvActions = receiverActionsByClass[classType].orEmpty()

        // Helper to propagate a tier's direct seeds through the flow-/object-/field-/index-/key-sensitive
        // local heap engine on the pruned feasible CFG, recording escaping field writes & checking sinks.
        fun runTierPropagation(
            tier: SensitivityTier,
            seeds: List<Pair<Int, Int>>
        ): LocalHeapTaintEngine.HeapTaintResult {
            if (seeds.isEmpty()) return LocalHeapTaintEngine.HeapTaintResult(arrayOfNulls(instructions.size), emptyList())

            val config = TaintConfig(
                propagateStringsAndBuilders = true,
                propagateNumericToString = true,
                propagateArraysAndCollections = true,
                propagateJsonSerialization = true,
                propagateConstructorsToInstance = true,
                propagateFieldReadsFromTaintedReceiver = true,
                propagateMultiHopHelpers = true,
                onInstruction = { idx, ins, pre, _, _ ->
                    if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                        val ref = ins.reference as MethodReference
                        val dc = ref.definingClass
                        val mn = ref.name

                        // Action-scoped ordered broadcast result data
                        if (mn == "setResultData" && ref.parameterTypes.size == 1 &&
                            DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                        ) {
                            for (act in recvActions) promoteTier(sensitiveOrderedBroadcastActions, act, tier)
                        }

                        // View property channel (e.g. Button.setHint(imei) -> getHint())
                        if (isViewPropSetter(dc, mn, ref) && DexUtils.getArgReg(ins, 1)?.let { it in pre } == true) {
                            val prop = if (mn == "setHint") "hint" else "tag"
                            promoteTier(sensitiveViewProps, "$classType:$prop", tier)
                        }

                        // Messenger.send(taintedMessage) IPC channel
                        if (dc == "Landroid/os/Messenger;" && mn == "send" &&
                            DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                        ) {
                            promoteTier(messengerSentTiers, classType, tier)
                        }

                        // Handler.dispatchMessage / sendMessage*(taintedMessage) -> Handler.handleMessage(msg)
                        if (mn in LocalHeapTaintEngine.HANDLER_SEND_METHODS &&
                            (dc == "Landroid/os/Handler;" || engine.isSubclassOf(dc, "Landroid/os/Handler;")) &&
                            DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                        ) {
                            val handlerCls = receiverConcreteClassAt(idx, ins, ref) ?: dc
                            if (!DexUtils.isFrameworkClass(handlerCls)) {
                                promoteTier(handlerSentTiers, handlerCls, tier)
                            }
                        }

                        // AsyncTask.execute(params) / executeOnExecutor(exec, params) -> doInBackground(params)
                        if ((mn == "execute" && ref.parameterTypes.size == 1 &&
                                ref.parameterTypes[0].toString().startsWith("[") &&
                                (dc == "Landroid/os/AsyncTask;" || engine.isSubclassOf(dc, "Landroid/os/AsyncTask;")) &&
                                DexUtils.getArgReg(ins, 1)?.let { it in pre } == true) ||
                            (mn == "executeOnExecutor" && ref.parameterTypes.size == 2 &&
                                ref.parameterTypes[1].toString().startsWith("[") &&
                                (dc == "Landroid/os/AsyncTask;" || engine.isSubclassOf(dc, "Landroid/os/AsyncTask;")) &&
                                DexUtils.getArgReg(ins, 2)?.let { it in pre } == true)
                        ) {
                            val taskCls = receiverConcreteClassAt(idx, ins, ref) ?: dc
                            if (!DexUtils.isFrameworkClass(taskCls)) {
                                promoteTier(asyncTaskParamTiers, taskCls, tier)
                            }
                        }

                        // Activity.onSaveInstanceState(Bundle) saved-state write channel
                        if (isSavedStateWriter &&
                            (dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                            (mn == "putString" || mn == "putCharSequence") &&
                            DexUtils.getArgReg(ins, 0)?.let { savedStateBundleRegs?.get(idx)?.contains(it) } == true &&
                            DexUtils.getArgReg(ins, 2)?.let { it in pre } == true
                        ) {
                            val keyReg = DexUtils.getArgReg(ins, 1)
                            keyReg?.let { resolveStringAt(idx, it) }?.takeIf { it.isNotEmpty() }?.let { bk ->
                                promoteTier(sensitiveSavedStateKeys, classType to bk, tier)
                            }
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

                        // SharedPreferences writes (direct + multi-hop + file-scoped for OnSharedPreferenceChangeListener)
                        if (dc == "Landroid/content/SharedPreferences\$Editor;" && mn == "putString") {
                            val editorReg = DexUtils.getArgReg(ins, 0)
                            val keyReg = DexUtils.getArgReg(ins, 1)
                            val valReg = DexUtils.getArgReg(ins, 2)
                            if (keyReg != null && valReg != null && valReg in pre) {
                                resolveStringAt(idx, keyReg)?.takeIf { it.isNotEmpty() }?.let { pk ->
                                    promoteTier(sensitivePrefKeys, pk, tier)
                                }
                                if (editorReg != null) {
                                    for (fn in resolvePrefFilesAt(idx, editorReg)) {
                                        promoteTier(sensitivePrefFiles, fn, tier)
                                    }
                                }
                            }
                        } else if (!DexUtils.isFrameworkClass(dc) && mn != "<init>") {
                            val prefSetter = engine.summarizePrefSetter(ref)
                            for ((pWord, keys) in prefSetter) {
                                if (DexUtils.getArgReg(ins, pWord)?.let { it in pre } == true) {
                                    for (pk in keys) promoteTier(sensitivePrefKeys, pk, tier)
                                    promoteTier(sensitivePrefFiles, "*", tier)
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

                        // ProcessBuilder.start() / Runtime.exec(...) sink (CREDENTIAL or DEVICE_ID)
                        if (tier != SensitivityTier.LOCATION) {
                            if ((dc == "Ljava/lang/ProcessBuilder;" && mn == "start" &&
                                    DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) ||
                                (dc == "Ljava/lang/Runtime;" && mn == "exec" && hasAnyRegIn(ins, pre, 1))
                            ) {
                                emitSensitiveSinkFinding(
                                    tier = tier,
                                    sinkKind = "PROCESS_EXEC",
                                    sinkDetail = "${shortClassName(dc)}.$mn() passes ${tierLabel(tier, null)} to external process",
                                    sourceClass = classType,
                                    sourceMethod = methodName
                                )
                            }
                        }

                        // URLConnection.setRequestProperty / URL.openConnection / Apache HttpClient.execute sink (strictly DEVICE_ID)
                        if (tier == SensitivityTier.DEVICE_ID && isNetworkLeakSink(ins, ref, pre)) {
                            emitSensitiveSinkFinding(
                                tier = tier,
                                sinkKind = "NETWORK_LEAK",
                                sinkDetail = "${shortClassName(dc)}.$mn() transmits ${tierLabel(tier, null)} over network",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        }

                        // Direct & multi-hop Log.* sink (never constant messages!)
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
                                        sinkDetail = "$desc (via ${shortClassName(conc ?: dc)}.$mn()) logs ${tierLabel(tier, directSourceLabelAtReg[argReg])} to logcat",
                                        sourceClass = classType,
                                        sourceMethod = methodName
                                    )
                                }
                            }
                        }

                        // Direct & multi-hop SmsManager sink (all tiers)
                        if (isSmsSendCall(dc, mn) && hasAnyRegIn(ins, pre, 1)) {
                            emitSensitiveSinkFinding(
                                tier = tier,
                                sinkKind = "SMS",
                                sinkDetail = "${shortClassName(dc)}.$mn() transmits ${tierLabel(tier, null)} via SMS",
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
                                        sinkDetail = "$desc (via ${shortClassName(conc ?: dc)}.$mn()) transmits ${tierLabel(tier, null)} via SMS",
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
                                    sinkDetail = "${shortClassName(dc)}.$mn() writes ${tierLabel(tier, null)} in plaintext to external storage",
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
                                            sinkDetail = "$desc (via ${shortClassName(conc ?: dc)}.$mn()) writes ${tierLabel(tier, null)} in plaintext",
                                            sourceClass = classType,
                                            sourceMethod = methodName
                                        )
                                    }
                                }
                            }
                        }

                        // Direct helper that constructs and launches an Intent with tainted payload
                        if (!DexUtils.isFrameworkClass(dc) && mn != "<init>") {
                            val launchInfos = engine.summarizeImplicitIntentLaunchParams(ref)
                            for (info in launchInfos) {
                                if (DexUtils.getArgReg(ins, info.payloadParamWord)?.let { it in pre } == true) {
                                    val act = info.constAction ?: info.actionParamWord?.let { aw ->
                                        DexUtils.getArgReg(ins, aw)?.let { resolveStringAt(idx, it) }
                                    }
                                    if (!act.isNullOrEmpty()) {
                                        manifestComponentsByAction[act]?.forEach { tCls ->
                                            promoteTier(sensitiveIntraAppExtras, tCls to info.extraKey, tier)
                                        }
                                    }
                                    if (!info.isExplicit) {
                                        val actNote = act?.let { " [$it]" } ?: ""
                                        addPattern(
                                            category = "SENSITIVE_DATA_IN_IMPLICIT_INTENT",
                                            detail = "${shortClassName(dc)}.$mn() sends ${tierLabel(tier, null)} in an implicit unprotected Intent$actNote",
                                            sourceClass = classType,
                                            sourceMethod = methodName
                                        )
                                    }
                                }
                            }
                        }

                        // Hardcoded credential check & weak password hashing on proven password input
                        if (tier == SensitivityTier.CREDENTIAL) {
                            if (hasWeakDigestOp) {
                                val directAlgo = engine.checkWeakDigestSinkCall(ins, ref, idx, pre, weakDigestRegsByAlgo)
                                if (directAlgo != null) {
                                    addPattern(
                                        category = "WEAK_PASSWORD_HASH",
                                        detail = "${shortClassName(classType)}.$methodName() hashes proven password input with weak $directAlgo (${shortClassName(dc)}.$mn())",
                                        sourceClass = classType,
                                        sourceMethod = methodName
                                    )
                                }
                            }
                            if (isStringEqualsCall(dc, mn)) {
                                val a0 = DexUtils.getArgReg(ins, 0)
                                val a1 = DexUtils.getArgReg(ins, 1)
                                if (a0 != null && a1 != null) {
                                    val otherReg = when {
                                        a0 in pre -> a1
                                        a1 in pre -> a0
                                        else -> null
                                    }
                                    val lit = otherReg?.let { resolveStringAt(idx, it) }
                                    if (isPlausibleHardcodedSecretLiteral(lit)) {
                                        addPattern(
                                            category = "HARDCODED_AUTH_CREDENTIALS",
                                            detail = "${shortClassName(classType)}.$methodName() compares proven password input directly against hardcoded constant",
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
                                val weakHashParams = engine.summarizeWeakHashSinkParams(ref)
                                for ((pw, algo) in weakHashParams) {
                                    if (DexUtils.getArgReg(ins, pw)?.let { it in pre } == true) {
                                        addPattern(
                                            category = "WEAK_PASSWORD_HASH",
                                            detail = "${shortClassName(classType)}.$methodName() hashes proven password input with weak $algo via ${shortClassName(dc)}.$mn()",
                                            sourceClass = classType,
                                            sourceMethod = methodName
                                        )
                                    }
                                }
                            }
                        }
                    }
                    false
                }
            )

            val heapRes = engine.heapEngine.propagate(
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                cfgStrings = cfgStrings,
                feasibleFlow = feasibleFlow,
                initialSeeds = seeds,
                config = config,
                reflectionInfo = reflectionInfo,
                thisTagAtInstr = thisTagAtInstr
            )
            for (fw in heapRes.fieldWrites) {
                promoteTier(sensitiveFields, fw.fieldKey, tier)
                fieldWriteLocations.getOrPut(fw.fieldKey) { mutableListOf() }
                    .add(FieldWriteLocation(classType, methodKey, fw.instrIdx, fw.isStatic))
            }

            // Check sensitive sinks strictly inside explicit ArrayIndexOutOfBoundsException handlers
            // control-dependent on tainted array lengths or indices (post-dominator CDG).
            if (heapRes.taintedExceptionControlInstrs.isNotEmpty()) {
                for (cIdx in heapRes.taintedExceptionControlInstrs) {
                    val cIns = instructions[cIdx]
                    val cRef = (cIns as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    val cDc = cRef.definingClass
                    val cMn = cRef.name
                    when {
                        isSmsSendCall(cDc, cMn) -> {
                            emitSensitiveSinkFinding(
                                tier = tier,
                                sinkKind = "SMS",
                                sinkDetail = "${shortClassName(cDc)}.$cMn() executes inside ArrayIndexOutOfBoundsException handler control-dependent on ${tierLabel(tier, null)}",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        }
                        cDc == "Landroid/util/Log;" && cMn in LOG_METHODS && cRef.parameterTypes.size >= 2 -> {
                            emitSensitiveSinkFinding(
                                tier = tier,
                                sinkKind = "LOG",
                                sinkDetail = "Log.$cMn() executes inside ArrayIndexOutOfBoundsException handler control-dependent on ${tierLabel(tier, null)}",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        }
                        tier == SensitivityTier.DEVICE_ID &&
                            ((cDc in URL_CONNECTION_CLASSES && (cMn == "setRequestProperty" || cMn == "addRequestProperty")) ||
                                (cDc == "Ljava/net/URL;" && cMn == "openConnection")) -> {
                            emitSensitiveSinkFinding(
                                tier = tier,
                                sinkKind = "NETWORK_LEAK",
                                sinkDetail = "${shortClassName(cDc)}.$cMn() executes inside ArrayIndexOutOfBoundsException handler control-dependent on ${tierLabel(tier, null)}",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        }
                    }
                }
            }

            // Check resolved reflective Method.invoke sinks & channels using exact heap-tainted Object[] arg indices
            if (reflectionInfo != null && heapRes.taintedReflectedArgs.isNotEmpty()) {
                for ((rIdx, taintedArgs) in heapRes.taintedReflectedArgs) {
                    val rSite = reflectionInfo.invokeSites[rIdx] ?: continue
                    val rDc = rSite.ownerClass
                    val rMn = rSite.methodName
                    when {
                        rDc == "Landroid/util/Log;" && rMn in LOG_METHODS && 1 in taintedArgs -> {
                            emitSensitiveSinkFinding(
                                tier = tier,
                                sinkKind = "LOG",
                                sinkDetail = "Log.$rMn() (via reflection) logs ${tierLabel(tier, null)} to logcat",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        }
                        isSmsSendCall(rDc, rMn) && taintedArgs.isNotEmpty() -> {
                            emitSensitiveSinkFinding(
                                tier = tier,
                                sinkKind = "SMS",
                                sinkDetail = "${shortClassName(rDc)}.$rMn() (via reflection) transmits ${tierLabel(tier, null)} via SMS",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        }
                        tier == SensitivityTier.DEVICE_ID && rDc in URL_CONNECTION_CLASSES &&
                            rMn == "setRequestProperty" && 1 in taintedArgs -> {
                            emitSensitiveSinkFinding(
                                tier = tier,
                                sinkKind = "NETWORK_LEAK",
                                sinkDetail = "${shortClassName(rDc)}.setRequestProperty() (via reflection) transmits ${tierLabel(tier, null)} in HTTP request header",
                                sourceClass = classType,
                                sourceMethod = methodName
                            )
                        }
                        rDc == "Landroid/content/SharedPreferences\$Editor;" && rMn == "putString" && 1 in taintedArgs -> {
                            rSite.argSlots.getOrNull(0)?.constStr?.takeIf { it.isNotEmpty() }?.let { pk ->
                                promoteTier(sensitivePrefKeys, pk, tier)
                            }
                        }
                        !DexUtils.isFrameworkClass(rDc) -> {
                            val targets = engine.reflectionResolver.resolveTargetMethods(rDc, rMn, rSite.paramTypes, rSite.argCount)
                            for (tm in targets) {
                                val tmStatic = (tm.accessFlags and 0x0008) != 0
                                val offset = if (tmStatic) 0 else 1
                                for ((pw, desc) in engine.summarizeLogSinkParams(tm)) {
                                    if ((pw - offset) in taintedArgs) {
                                        emitSensitiveSinkFinding(
                                            tier = tier,
                                            sinkKind = "LOG",
                                            sinkDetail = "$desc (via reflection -> ${shortClassName(tm.definingClass)}.${tm.name}()) logs ${tierLabel(tier, null)} to logcat",
                                            sourceClass = classType,
                                            sourceMethod = methodName
                                        )
                                    }
                                }
                                if (tier != SensitivityTier.LOCATION) {
                                    for ((pw, desc) in engine.summarizeExternalStorageWriteParams(tm)) {
                                        if ((pw - offset) in taintedArgs) {
                                            emitSensitiveSinkFinding(
                                                tier = tier,
                                                sinkKind = "EXT_STORAGE",
                                                sinkDetail = "$desc (via reflection -> ${shortClassName(tm.definingClass)}.${tm.name}()) writes ${tierLabel(tier, null)} in plaintext",
                                                sourceClass = classType,
                                                sourceMethod = methodName
                                            )
                                        }
                                    }
                                }
                                for ((pw, desc) in engine.summarizeSmsSinkParams(tm)) {
                                    if ((pw - offset) in taintedArgs) {
                                        emitSensitiveSinkFinding(
                                            tier = tier,
                                            sinkKind = "SMS",
                                            sinkDetail = "$desc (via reflection -> ${shortClassName(tm.definingClass)}.${tm.name}()) transmits ${tierLabel(tier, null)} via SMS",
                                            sourceClass = classType,
                                            sourceMethod = methodName
                                        )
                                    }
                                }
                                for ((pw, keys) in engine.summarizePrefSetter(tm)) {
                                    if ((pw - offset) in taintedArgs) {
                                        for (pk in keys) promoteTier(sensitivePrefKeys, pk, tier)
                                    }
                                }
                                for (info in engine.summarizeImplicitIntentLaunchParams(tm)) {
                                    if ((info.payloadParamWord - offset) in taintedArgs) {
                                        val act = info.constAction ?: info.actionParamWord?.let { aw ->
                                            rSite.argSlots.getOrNull(aw - offset)?.constStr
                                        }
                                        if (!act.isNullOrEmpty()) {
                                            manifestComponentsByAction[act]?.forEach { tCls ->
                                                promoteTier(sensitiveIntraAppExtras, tCls to info.extraKey, tier)
                                            }
                                        }
                                        if (!info.isExplicit) {
                                            val actNote = act?.let { " [$it]" } ?: ""
                                            addPattern(
                                                category = "SENSITIVE_DATA_IN_IMPLICIT_INTENT",
                                                detail = "${shortClassName(tm.definingClass)}.${tm.name}() (via reflection) sends ${tierLabel(tier, null)} in an implicit unprotected Intent$actNote",
                                                sourceClass = classType,
                                                sourceMethod = methodName
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return heapRes
        }

        val credRes = runTierPropagation(SensitivityTier.CREDENTIAL, credSeeds)
        val devIdRes = runTierPropagation(SensitivityTier.DEVICE_ID, deviceIdSeeds)
        val locRes = runTierPropagation(SensitivityTier.LOCATION, locationSeeds)
        val credAt = credRes.taintedRegsAt
        val devIdAt = devIdRes.taintedRegsAt
        val locAt = locRes.taintedRegsAt

        // Stage 3: Deferred sinks fed from SharedPreferences, View props, app files, field getters, Intent extras, Activity results, or Messenger
        fun trackDeferredChannelToSinks(
            channelKind: String,
            channelKey: String,
            seeds: List<Pair<Int, Int>>
        ): LocalHeapTaintEngine.HeapTaintResult {
            if (seeds.isEmpty()) return LocalHeapTaintEngine.HeapTaintResult(arrayOfNulls(instructions.size), emptyList())
            val firstSeedIdx = seeds.minOf { it.first }
            val heapRes = engine.heapEngine.propagate(
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                cfgStrings = cfgStrings,
                feasibleFlow = feasibleFlow,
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
                                        receiverActions = recvActions,
                                        methodKey = methodKey,
                                        readInstrIdx = firstSeedIdx,
                                        isSingleShotMethod = isSingleShot
                                    )
                                )
                            }
                        } else if (isSmsSendCall(dc, mn) && hasAnyRegIn(ins, pre, 1)) {
                            deferredSensitiveSinks.add(
                                DeferredSensitiveSink(
                                    sourceClass = classType,
                                    sourceMethod = methodName,
                                    sinkKind = "SMS",
                                    sinkDetail = "${shortClassName(dc)}.$mn() transmits sensitive data from $channelKind[$channelKey] via SMS",
                                    channelKind = channelKind,
                                    channelKey = channelKey,
                                    receiverActions = recvActions,
                                    methodKey = methodKey,
                                    readInstrIdx = firstSeedIdx,
                                    isSingleShotMethod = isSingleShot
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
                                    sinkDetail = "${shortClassName(dc)}.$mn() writes sensitive data from $channelKind[$channelKey] to external storage",
                                    channelKind = channelKind,
                                    channelKey = channelKey,
                                    receiverActions = recvActions,
                                    methodKey = methodKey,
                                    readInstrIdx = firstSeedIdx,
                                    isSingleShotMethod = isSingleShot
                                )
                            )
                        } else if ((dc == "Ljava/lang/ProcessBuilder;" && mn == "start" &&
                                DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) ||
                            (dc == "Ljava/lang/Runtime;" && mn == "exec" && hasAnyRegIn(ins, pre, 1))
                        ) {
                            deferredSensitiveSinks.add(
                                DeferredSensitiveSink(
                                    sourceClass = classType,
                                    sourceMethod = methodName,
                                    sinkKind = "PROCESS_EXEC",
                                    sinkDetail = "${shortClassName(dc)}.$mn() passes sensitive data from $channelKind[$channelKey] to external process",
                                    channelKind = channelKind,
                                    channelKey = channelKey,
                                    receiverActions = recvActions,
                                    methodKey = methodKey,
                                    readInstrIdx = firstSeedIdx,
                                    isSingleShotMethod = isSingleShot
                                )
                            )
                        } else if (isNetworkLeakSink(ins, ref, pre)) {
                            deferredSensitiveSinks.add(
                                DeferredSensitiveSink(
                                    sourceClass = classType,
                                    sourceMethod = methodName,
                                    sinkKind = "NETWORK_LEAK",
                                    sinkDetail = "${shortClassName(dc)}.$mn() transmits sensitive data from $channelKind[$channelKey]",
                                    channelKind = channelKind,
                                    channelKey = channelKey,
                                    receiverActions = recvActions,
                                    methodKey = methodKey,
                                    readInstrIdx = firstSeedIdx,
                                    isSingleShotMethod = isSingleShot
                                )
                            )
                        } else if (hasWeakDigestOp &&
                            engine.checkWeakDigestSinkCall(ins, ref, idx, pre, weakDigestRegsByAlgo) != null
                        ) {
                            val algo = engine.checkWeakDigestSinkCall(ins, ref, idx, pre, weakDigestRegsByAlgo)!!
                            deferredSensitiveSinks.add(
                                DeferredSensitiveSink(
                                    sourceClass = classType,
                                    sourceMethod = methodName,
                                    sinkKind = "WEAK_HASH",
                                    sinkDetail = "${shortClassName(dc)}.$mn() hashes credential data from $channelKind[$channelKey] with weak $algo",
                                    channelKind = channelKind,
                                    channelKey = channelKey,
                                    receiverActions = recvActions,
                                    methodKey = methodKey,
                                    readInstrIdx = firstSeedIdx,
                                    isSingleShotMethod = isSingleShot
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
                                            receiverActions = recvActions,
                                            methodKey = methodKey,
                                            readInstrIdx = firstSeedIdx,
                                            isSingleShotMethod = isSingleShot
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
                                            receiverActions = recvActions,
                                            methodKey = methodKey,
                                            readInstrIdx = firstSeedIdx,
                                            isSingleShotMethod = isSingleShot
                                        )
                                    )
                                }
                            }
                            val weakHashSinks = engine.summarizeWeakHashSinkParams(ref)
                            for ((pw, algo) in weakHashSinks) {
                                if (DexUtils.getArgReg(ins, pw)?.let { it in pre } == true) {
                                    deferredSensitiveSinks.add(
                                        DeferredSensitiveSink(
                                            sourceClass = classType,
                                            sourceMethod = methodName,
                                            sinkKind = "WEAK_HASH",
                                            sinkDetail = "${shortClassName(dc)}.$mn() hashes credential data from $channelKind[$channelKey] with weak $algo",
                                            channelKind = channelKind,
                                            channelKey = channelKey,
                                            receiverActions = recvActions,
                                            methodKey = methodKey,
                                            readInstrIdx = firstSeedIdx,
                                            isSingleShotMethod = isSingleShot
                                        )
                                    )
                                }
                            }
                        }
                        false
                    }
                ),
                reflectionInfo = reflectionInfo,
                thisTagAtInstr = thisTagAtInstr
            )
            if (reflectionInfo != null && heapRes.taintedReflectedArgs.isNotEmpty()) {
                for ((rIdx, taintedArgs) in heapRes.taintedReflectedArgs) {
                    val rSite = reflectionInfo.invokeSites[rIdx] ?: continue
                    val rDc = rSite.ownerClass
                    val rMn = rSite.methodName
                    when {
                        rDc == "Landroid/util/Log;" && rMn in LOG_METHODS && 1 in taintedArgs -> {
                            deferredSensitiveSinks.add(
                                DeferredSensitiveSink(
                                    sourceClass = classType,
                                    sourceMethod = methodName,
                                    sinkKind = "LOG",
                                    sinkDetail = "Log.$rMn() (via reflection) logs sensitive data from $channelKind[$channelKey] to logcat",
                                    channelKind = channelKind,
                                    channelKey = channelKey,
                                    receiverActions = recvActions,
                                    methodKey = methodKey,
                                    readInstrIdx = firstSeedIdx,
                                    isSingleShotMethod = isSingleShot
                                )
                            )
                        }
                        isSmsSendCall(rDc, rMn) && taintedArgs.isNotEmpty() -> {
                            deferredSensitiveSinks.add(
                                DeferredSensitiveSink(
                                    sourceClass = classType,
                                    sourceMethod = methodName,
                                    sinkKind = "SMS",
                                    sinkDetail = "${shortClassName(rDc)}.$rMn() (via reflection) transmits sensitive data from $channelKind[$channelKey] via SMS",
                                    channelKind = channelKind,
                                    channelKey = channelKey,
                                    receiverActions = recvActions,
                                    methodKey = methodKey,
                                    readInstrIdx = firstSeedIdx,
                                    isSingleShotMethod = isSingleShot
                                )
                            )
                        }
                        rDc in URL_CONNECTION_CLASSES && rMn == "setRequestProperty" && 1 in taintedArgs -> {
                            deferredSensitiveSinks.add(
                                DeferredSensitiveSink(
                                    sourceClass = classType,
                                    sourceMethod = methodName,
                                    sinkKind = "NETWORK_LEAK",
                                    sinkDetail = "${shortClassName(rDc)}.setRequestProperty() (via reflection) transmits sensitive data from $channelKind[$channelKey]",
                                    channelKind = channelKind,
                                    channelKey = channelKey,
                                    receiverActions = recvActions,
                                    methodKey = methodKey,
                                    readInstrIdx = firstSeedIdx,
                                    isSingleShotMethod = isSingleShot
                                )
                            )
                        }
                        !DexUtils.isFrameworkClass(rDc) -> {
                            val targets = engine.reflectionResolver.resolveTargetMethods(rDc, rMn, rSite.paramTypes, rSite.argCount)
                            for (tm in targets) {
                                val tmStatic = (tm.accessFlags and 0x0008) != 0
                                val offset = if (tmStatic) 0 else 1
                                for ((pw, desc) in engine.summarizeLogSinkParams(tm)) {
                                    if ((pw - offset) in taintedArgs) {
                                        deferredSensitiveSinks.add(
                                            DeferredSensitiveSink(
                                                sourceClass = classType,
                                                sourceMethod = methodName,
                                                sinkKind = "LOG",
                                                sinkDetail = "$desc (via reflection) logs sensitive data from $channelKind[$channelKey] to logcat",
                                                channelKind = channelKind,
                                                channelKey = channelKey,
                                                receiverActions = recvActions,
                                                methodKey = methodKey,
                                                readInstrIdx = firstSeedIdx,
                                                isSingleShotMethod = isSingleShot
                                            )
                                        )
                                    }
                                }
                                for ((pw, desc) in engine.summarizeSmsSinkParams(tm)) {
                                    if ((pw - offset) in taintedArgs) {
                                        deferredSensitiveSinks.add(
                                            DeferredSensitiveSink(
                                                sourceClass = classType,
                                                sourceMethod = methodName,
                                                sinkKind = "SMS",
                                                sinkDetail = "$desc (via reflection) transmits sensitive data from $channelKind[$channelKey] via SMS",
                                                channelKind = channelKind,
                                                channelKey = channelKey,
                                                receiverActions = recvActions,
                                                methodKey = methodKey,
                                                readInstrIdx = firstSeedIdx,
                                                isSingleShotMethod = isSingleShot
                                            )
                                        )
                                    }
                                }
                                for ((pw, desc) in engine.summarizeExternalStorageWriteParams(tm)) {
                                    if ((pw - offset) in taintedArgs) {
                                        deferredSensitiveSinks.add(
                                            DeferredSensitiveSink(
                                                sourceClass = classType,
                                                sourceMethod = methodName,
                                                sinkKind = "EXT_STORAGE",
                                                sinkDetail = "$desc (via reflection) writes sensitive data from $channelKind[$channelKey] to external storage",
                                                channelKind = channelKind,
                                                channelKey = channelKey,
                                                receiverActions = recvActions,
                                                methodKey = methodKey,
                                                readInstrIdx = firstSeedIdx,
                                                isSingleShotMethod = isSingleShot
                                            )
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return heapRes
        }

        val prefResByKey = mutableMapOf<String, LocalHeapTaintEngine.HeapTaintResult>()
        val prefAtByKey = mutableMapOf<String, Array<Set<Int>?>>()
        for ((pk, seeds) in prefReadSeedsByKey) {
            val r = trackDeferredChannelToSinks("PREF", pk, seeds)
            prefResByKey[pk] = r
            prefAtByKey[pk] = r.taintedRegsAt
        }
        if (prefChangeListenerReadSeeds.isNotEmpty()) {
            trackDeferredChannelToSinks("PREF_CHANGE_LISTENER", classType, prefChangeListenerReadSeeds)
        }
        for ((bk, seeds) in savedStateReadSeedsByKey) {
            val r = trackDeferredChannelToSinks("SAVED_STATE", "$classType|$bk", seeds)
            for (fw in r.fieldWrites) {
                deferredSavedStateToFields.add(
                    DeferredSavedStateToField(
                        activityClass = classType,
                        bundleKey = bk,
                        toFieldKey = fw.fieldKey,
                        sourceClass = classType,
                        methodKey = methodKey,
                        instrIdx = fw.instrIdx,
                        toIsStatic = fw.isStatic
                    )
                )
            }
        }
        for ((vpKey, seeds) in viewPropReadSeedsByKey) {
            trackDeferredChannelToSinks("VIEW_PROP", vpKey, seeds)
        }
        val extraResByKey = mutableMapOf<String, LocalHeapTaintEngine.HeapTaintResult>()
        val extraAtByKey = mutableMapOf<String, Array<Set<Int>?>>()
        for ((ek, seeds) in extraReadSeedsByKey) {
            val r = trackDeferredChannelToSinks("INTRA_INTENT_EXTRA", ek, seeds)
            extraResByKey[ek] = r
            extraAtByKey[ek] = r.taintedRegsAt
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
        if (isAsyncDoInBackground) {
            val paramsReg = engine.parameterWordToReg(method, impl)[1]
            if (paramsReg != null) {
                trackDeferredChannelToSinks("ASYNC_TASK", classType, listOf(0 to paramsReg))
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
                if (credAt[i]?.contains(argReg) == true || devIdAt[i]?.contains(argReg) == true ||
                    locAt[i]?.contains(argReg) == true
                ) continue
                if (!feasibleFlow.reachable[i]) continue
                for (fKey in engine.resolveFieldReadsAt(instructions, cfg, i, argReg, thisAliases, thisTagAtInstr)) {
                    deferredSensitiveSinks.add(
                        DeferredSensitiveSink(
                            sourceClass = classType,
                            sourceMethod = methodName,
                            sinkKind = sk,
                            sinkDetail = "${shortClassName(dc)}.$mn() leaks stored sensitive field",
                            channelKind = "FIELD",
                            channelKey = fKey,
                            methodKey = methodKey,
                            readInstrIdx = i,
                            isSingleShotMethod = isSingleShot
                        )
                    )
                }
            }
        }

        // Stage 4: Local & getIntent() Intents (implicit Intent leaks, intra-app ICC, ComponentName, List<Intent>, setResult, bindService, reflection)
        val localIntentIds = mutableSetOf<Int>()
        val getIntentObjIds = mutableSetOf<Int>()
        for ((i, ins) in instructions.withIndex()) {
            if (ins.opcode == Opcode.NEW_INSTANCE && ins is ReferenceInstruction &&
                (ins.reference as? TypeReference)?.type == "Landroid/content/Intent;"
            ) {
                if (feasibleFlow.reachable[i]) localIntentIds.add(i)
            } else if (ins.opcode == Opcode.MOVE_RESULT_OBJECT && i > 0) {
                val prevRef = (instructions[i - 1] as? ReferenceInstruction)?.reference as? MethodReference
                if (prevRef != null && prevRef.name == "getIntent" && prevRef.parameterTypes.isEmpty()) {
                    if (feasibleFlow.reachable[i]) getIntentObjIds.add(i)
                }
            }
        }
        if (reflectionInfo != null) {
            for (ctorSite in reflectionInfo.ctorSites.values) {
                if (ctorSite.ownerClass == "Landroid/content/Intent;" && ctorSite.moveResultReg != null) {
                    localIntentIds.add(ctorSite.moveResultIdx)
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
            resolveStringAt(idx, reg)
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
                        classObjTypeAt(defIdx - 1, clsReg)?.let { return it }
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
                    "Ljava/lang/Class;" -> DexUtils.getArgReg(ins, 2)?.let { classObjTypeAt(i, it) }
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

        // Populate reflective Intent constructor metadata (e.g. ctor.newInstance(context, Activity2.class))
        if (reflectionInfo != null) {
            for (ctorSite in reflectionInfo.ctorSites.values) {
                if (ctorSite.ownerClass != "Landroid/content/Intent;" || ctorSite.moveResultReg == null) continue
                val id = ctorSite.moveResultIdx
                val targetCls = ctorSite.argSlots.firstNotNullOfOrNull { it.clsType }
                if (targetCls != null) {
                    explicitIds.add(id)
                    accByObj.getOrPut(id) { LocalIntentAcc() }.targetClasses.add(targetCls)
                } else if (ctorSite.paramTypes?.any { it == "Ljava/lang/Class;" } == true) {
                    explicitIds.add(id)
                } else {
                    ctorSite.argSlots.firstOrNull()?.constStr?.takeIf { it.isNotEmpty() }?.let { act ->
                        accByObj.getOrPut(id) { LocalIntentAcc() }.actions.add(act)
                    }
                }
            }
        }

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
                        val targetCls = DexUtils.getArgReg(ins, clsWord)?.let { classObjTypeAt(i, it) }
                        if (targetCls != null) {
                            for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.targetClasses.add(targetCls)
                        }
                    } else if (params.firstOrNull() == "Ljava/lang/String;") {
                        val act = DexUtils.getArgReg(ins, 1)?.let { resolveStringAt(i, it) }
                        if (!act.isNullOrEmpty()) {
                            for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.actions.add(act)
                        }
                    }
                }
                "setAction" -> {
                    val act = DexUtils.getArgReg(ins, 1)?.let { resolveStringAt(i, it) }
                    if (!act.isNullOrEmpty()) {
                        for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.actions.add(act)
                    }
                }
                "setClass" -> {
                    explicitIds.addAll(ids)
                    val targetCls = DexUtils.getArgReg(ins, 2)?.let { classObjTypeAt(i, it) }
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
                    val mime = DexUtils.getArgReg(ins, 1)?.let { resolveStringAt(i, it) }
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
                                resolveStringAt(i, mimeReg)
                                    ?.takeIf { it.isNotEmpty() }
                                    ?.let { mime -> for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.mimeTypes.add(mime) }
                            }
                        }
                    }

                    val valWord = if (ref.name == "putExtra") 2 else 1
                    val valReg = DexUtils.getArgReg(ins, valWord) ?: continue
                    val extraKey = if (ref.name == "putExtra") {
                        DexUtils.getArgReg(ins, 1)?.let { resolveStringAt(i, it) } ?: "*"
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
                        engine.resolveFieldReadsAt(instructions, cfg, i, valReg, thisAliases, thisTagAtInstr)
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

        // Populate reflective Intent method invocations (e.g. method.invoke(intentObj, new Object[]{"imeino", id}))
        if (reflectionInfo != null) {
            for (rSite in reflectionInfo.invokeSites.values) {
                if (rSite.ownerClass != "Landroid/content/Intent;") continue
                val recvReg = rSite.receiverReg ?: continue
                val rawIds = regObjs[rSite.invokeIdx]?.get(recvReg) ?: continue
                val ids = expandIntentIds(rawIds)
                when (rSite.methodName) {
                    "setAction" -> {
                        val act = rSite.argSlots.getOrNull(0)?.constStr
                        if (!act.isNullOrEmpty()) {
                            for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.actions.add(act)
                        }
                    }
                    "setClass" -> {
                        explicitIds.addAll(ids)
                        val targetCls = rSite.argSlots.getOrNull(1)?.clsType
                        if (targetCls != null) {
                            for (id in ids) accByObj.getOrPut(id) { LocalIntentAcc() }.targetClasses.add(targetCls)
                        }
                    }
                    "setPackage", "setSelector", "setComponent", "setClassName" -> explicitIds.addAll(ids)
                    "putExtra" -> {
                        val extraKey = rSite.argSlots.getOrNull(0)?.constStr ?: "*"
                        val rIdx = rSite.invokeIdx
                        val directTier: SensitivityTier? = when {
                            credRes.taintedReflectedArgs[rIdx]?.contains(1) == true -> SensitivityTier.CREDENTIAL
                            devIdRes.taintedReflectedArgs[rIdx]?.contains(1) == true -> SensitivityTier.DEVICE_ID
                            locRes.taintedReflectedArgs[rIdx]?.contains(1) == true -> SensitivityTier.LOCATION
                            else -> null
                        }
                        val prefKeys = prefResByKey.entries
                            .filter { (_, r) -> r.taintedReflectedArgs[rIdx]?.contains(1) == true }
                            .map { it.key }
                        val incomingExtraKeys = extraResByKey.entries
                            .filter { (_, r) -> r.taintedReflectedArgs[rIdx]?.contains(1) == true }
                            .map { it.key }
                        val slot1 = rSite.argSlots.getOrNull(1)
                        val fieldKeys = if (directTier == null && prefKeys.isEmpty() && incomingExtraKeys.isEmpty() &&
                            slot1?.srcReg != null && slot1.writeIdx >= 0
                        ) {
                            engine.resolveFieldReadsAt(instructions, cfg, slot1.writeIdx, slot1.srcReg, thisAliases, thisTagAtInstr)
                        } else emptySet()

                        if (directTier != null || prefKeys.isNotEmpty() || fieldKeys.isNotEmpty() || incomingExtraKeys.isNotEmpty()) {
                            for (id in ids) {
                                val acc = accByObj.getOrPut(id) { LocalIntentAcc() }
                                if (directTier != null) {
                                    if (acc.directTier == null || directTier.ordinal < acc.directTier!!.ordinal) {
                                        acc.directTier = directTier
                                    }
                                    promoteTier(acc.directExtraKeys, extraKey, directTier)
                                }
                                acc.fromPrefs.addAll(prefKeys)
                                acc.fromFields.addAll(fieldKeys)
                                for (pk in prefKeys) acc.fromPrefExtras.add(pk to extraKey)
                                for (fk in fieldKeys) acc.fromFieldExtras.add(fk to extraKey)
                                for (fromEk in incomingExtraKeys) acc.forwardedExtraKeys.add(fromEk to extraKey)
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
                    val permStr = DexUtils.getArgReg(ins, permWord)?.let { resolveStringAt(i, it) }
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

    // ==================== 12. Open ServerSocket, Cleartext HTTP/Socket, & External APK Install ====================

    /**
     * Detects non-SSL `ServerSocket.accept()` calls on sockets not bound to loopback that perform
     * socket I/O (`getInputStream`/`getOutputStream`) without checking the remote peer address
     * (`Socket.getInetAddress()` / `Socket.getRemoteSocketAddress()`).
     */
    private fun detectOpenServerSocket(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        ctx: MethodContext
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val feasibleFlow = ctx.feasibleFlow
        val resolvedStrings = ctx.resolvedStrings
        val objIdsAt = cfg.computeObjectIds(allocateUnknownCallResults = true, feasibleFlow = feasibleFlow)

        // Track InetAddress / InetSocketAddress object IDs bound strictly to loopback, plus field-backed ServerSockets
        val loopbackAddrIds = mutableSetOf<Int>()
        val sslServerSocketIds = mutableSetOf<Int>()
        val loopbackServerSocketIds = mutableSetOf<Int>()
        val sslServerSocketFields = mutableSetOf<String>()
        val loopbackServerSocketFields = mutableSetOf<String>()

        fun serverSocketFieldKeys(idx: Int, reg: Int, depth: Int = 0): Set<String> {
            if (depth > 4) return emptySet()
            val out = linkedSetOf<String>()
            for (defIdx in cfg.findReachingDefs(idx, reg)) {
                val defIns = instructions[defIdx]
                when (defIns.opcode) {
                    Opcode.MOVE_OBJECT, Opcode.MOVE_OBJECT_FROM16, Opcode.MOVE_OBJECT_16 -> {
                        val src = (defIns as? TwoRegisterInstruction)?.registerB ?: continue
                        out.addAll(serverSocketFieldKeys(defIdx, src, depth + 1))
                    }
                    Opcode.CHECK_CAST -> {
                        val src = (defIns as? OneRegisterInstruction)?.registerA ?: continue
                        out.addAll(serverSocketFieldKeys(defIdx, src, depth + 1))
                    }
                    Opcode.IGET_OBJECT, Opcode.SGET_OBJECT -> {
                        val fRef = (defIns as? ReferenceInstruction)?.reference as? FieldReference ?: continue
                        val fk = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                        out.add(fk)
                        if (fRef.type == "Ljavax/net/ssl/SSLServerSocket;") {
                            sslServerSocketFields.add(fk)
                        }
                    }
                    else -> {}
                }
            }
            return out
        }

        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val op = ins.opcode
            if ((op == Opcode.IPUT_OBJECT || op == Opcode.SPUT_OBJECT) &&
                ins is OneRegisterInstruction && ins is ReferenceInstruction
            ) {
                val fRef = ins.reference as? FieldReference ?: continue
                val valIds = objIdsAt[i]?.get(ins.registerA).orEmpty()
                if (valIds.isNotEmpty()) {
                    val fk = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                    if (valIds.all { it in sslServerSocketIds }) sslServerSocketFields.add(fk)
                    if (valIds.all { it in loopbackServerSocketIds }) loopbackServerSocketFields.add(fk)
                }
                continue
            }
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            val pre = objIdsAt[i]

            when {
                dc == "Ljava/net/InetAddress;" && mn == "getLoopbackAddress" -> {
                    val res = getMoveResultRegister(instructions, i) ?: continue
                    objIdsAt.getOrNull(i + 2)?.get(res)?.let { loopbackAddrIds.addAll(it) }
                }
                dc == "Ljava/net/InetAddress;" && mn == "getByName" -> {
                    val host = DexUtils.getArgReg(ins, 0)?.let {
                        DexUtils.resolveStringOrStaticField(instructions, cfg, resolvedStrings, i, it, engine::resolveStaticStringField)
                    }
                    if (host != null && isLoopbackHost(host)) {
                        val res = getMoveResultRegister(instructions, i) ?: continue
                        objIdsAt.getOrNull(i + 2)?.get(res)?.let { loopbackAddrIds.addAll(it) }
                    }
                }
                dc == "Ljava/net/InetSocketAddress;" && mn == "<init>" -> {
                    val recvIds = pre?.let { p -> DexUtils.getArgReg(ins, 0)?.let { p[it] } }.orEmpty()
                    if (recvIds.isEmpty()) continue
                    val p0 = ref.parameterTypes.firstOrNull()?.toString()
                    val isLoopback = when (p0) {
                        "Ljava/lang/String;" -> {
                            val host = DexUtils.getArgReg(ins, 1)?.let {
                                DexUtils.resolveStringOrStaticField(instructions, cfg, resolvedStrings, i, it, engine::resolveStaticStringField)
                            }
                            host != null && isLoopbackHost(host)
                        }
                        "Ljava/net/InetAddress;" -> {
                            val aIds = pre?.let { p -> DexUtils.getArgReg(ins, 1)?.let { p[it] } }.orEmpty()
                            aIds.isNotEmpty() && aIds.all { it in loopbackAddrIds }
                        }
                        else -> false
                    }
                    if (isLoopback) loopbackAddrIds.addAll(recvIds)
                }
                dc == "Ljavax/net/ssl/SSLServerSocketFactory;" || dc == "Ljavax/net/ServerSocketFactory;" -> {
                    if (dc == "Ljavax/net/ssl/SSLServerSocketFactory;" && mn == "createServerSocket") {
                        val res = getMoveResultRegister(instructions, i) ?: continue
                        objIdsAt.getOrNull(i + 2)?.get(res)?.let { sslServerSocketIds.addAll(it) }
                    }
                }
                dc == "Ljava/net/ServerSocket;" && mn == "<init>" -> {
                    val srvIds = pre?.let { p -> DexUtils.getArgReg(ins, 0)?.let { p[it] } }.orEmpty()
                    val addrParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Ljava/net/InetAddress;" }
                    if (addrParamIdx >= 0 && srvIds.isNotEmpty()) {
                        val word = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic = false, paramIndex = addrParamIdx)
                        val aIds = pre?.let { p -> DexUtils.getArgReg(ins, word)?.let { p[it] } }.orEmpty()
                        if (aIds.isNotEmpty() && aIds.all { it in loopbackAddrIds }) {
                            loopbackServerSocketIds.addAll(srvIds)
                        }
                    }
                }
                dc == "Ljava/net/ServerSocket;" && mn == "bind" -> {
                    val srvReg = DexUtils.getArgReg(ins, 0)
                    val srvIds = pre?.let { p -> srvReg?.let { p[it] } }.orEmpty()
                    val aIds = pre?.let { p -> DexUtils.getArgReg(ins, 1)?.let { p[it] } }.orEmpty()
                    if (aIds.isNotEmpty() && aIds.all { it in loopbackAddrIds }) {
                        loopbackServerSocketIds.addAll(srvIds)
                        srvReg?.let { loopbackServerSocketFields.addAll(serverSocketFieldKeys(i, it)) }
                    }
                }
            }
        }

        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Ljava/net/ServerSocket;" || ref.name != "accept") continue
            val srvReg = DexUtils.getArgReg(ins, 0)
            val srvIds = srvReg?.let { objIdsAt[i]?.get(it) }.orEmpty()
            if (srvIds.isNotEmpty() && srvIds.all { it in sslServerSocketIds || it in loopbackServerSocketIds }) continue
            val srvFields = srvReg?.let { serverSocketFieldKeys(i, it) }.orEmpty()
            if (srvFields.isNotEmpty() && srvFields.all { it in sslServerSocketFields || it in loopbackServerSocketFields }) continue

            val sockReg = getMoveResultRegister(instructions, i) ?: continue
            val startIdx = i + 2
            if (startIdx >= instructions.size || !feasibleFlow.reachable[startIdx]) continue

            var performsIo = false
            var checksPeer = false
            val appCallees = mutableListOf<MethodReference>()

            engine.heapEngine.propagate(
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                cfgStrings = resolvedStrings,
                feasibleFlow = feasibleFlow,
                initialSeeds = listOf(startIdx to sockReg),
                config = TaintConfig(
                    propagateStringsAndBuilders = false,
                    propagateNumericToString = false,
                    propagateJsonSerialization = false,
                    onInstruction = { _, cIns, pre, _, _ ->
                        val cRef = (cIns as? ReferenceInstruction)?.reference as? MethodReference
                            ?: return@TaintConfig false
                        val dc = cRef.definingClass
                        val mn = cRef.name
                        if (dc == "Ljava/net/Socket;") {
                            val recv = DexUtils.getArgReg(cIns, 0)
                            if (recv != null && recv in pre) {
                                when (mn) {
                                    "getInputStream", "getOutputStream", "getChannel" -> performsIo = true
                                    "getInetAddress", "getRemoteSocketAddress" -> checksPeer = true
                                }
                            }
                        } else if (!DexUtils.isFrameworkClass(dc) && hasAnyRegIn(cIns, pre, 0)) {
                            appCallees.add(cRef)
                        }
                        false
                    }
                ),
                reflectionInfo = ctx.reflectionInfo
            )

            // Inspect 1-hop app callees that receive the accepted Socket
            for (calleeRef in appCallees) {
                val target = engine.resolveMethod(calleeRef.definingClass, calleeRef.name, calleeRef.parameterTypes)
                    ?: continue
                val tCtx = engine.getMethodContext(target) ?: continue
                for ((ti, tIns) in tCtx.instructions.withIndex()) {
                    if (!tCtx.feasibleFlow.reachable[ti]) continue
                    val tRef = (tIns as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (tRef.definingClass == "Ljava/net/Socket;") {
                        when (tRef.name) {
                            "getInputStream", "getOutputStream", "getChannel" -> performsIo = true
                            "getInetAddress", "getRemoteSocketAddress" -> checksPeer = true
                        }
                    }
                }
            }

            if (performsIo && !checksPeer) {
                addPattern(
                    category = "OPEN_SERVER_SOCKET",
                    detail = "ServerSocket.accept() performs socket I/O without verifying remote peer address or binding to loopback",
                    sourceClass = classType,
                    sourceMethod = method.name
                )
                return
            }
        }
    }

    /**
     * Detects cleartext network connections to **hardcoded constant non-loopback endpoints**:
     * 1. `URL("http://<host>...")` / `URL("http", "<host>", ...)` flowing into `URL.openConnection()` / `openStream()`.
     * 2. Locally constructed plain `java.net.Socket` (not upgraded via `SSLSocketFactory`) connecting to a
     *    hardcoded non-loopback IP/host (`new Socket(constHost, port)` or `connect(new InetSocketAddress(constHost, port))`)
     *    and performing socket I/O.
     */
    private fun detectCleartextNetworkConnections(
        classType: String,
        method: DexBackedMethod,
        ctx: MethodContext,
        hasUrlOpenConn: Boolean,
        hasPlainSocket: Boolean
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val feasibleFlow = ctx.feasibleFlow
        val resolvedStrings = ctx.resolvedStrings

        if (hasUrlOpenConn) {
            val objIdsAt = cfg.computeObjectIds(allocateUnknownCallResults = true, feasibleFlow = feasibleFlow)
            val cleartextUrlByObj = mutableMapOf<Int, String>()
            for ((i, ins) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.definingClass != "Ljava/net/URL;" || ref.name != "<init>") continue
                val urlIds = DexUtils.getArgReg(ins, 0)?.let { objIdsAt[i]?.get(it) }.orEmpty()
                if (urlIds.isEmpty()) continue
                val params = ref.parameterTypes.map { it.toString() }
                val cleartextDesc: String? = when {
                    params == listOf("Ljava/lang/String;") -> {
                        val spec = DexUtils.getArgReg(ins, 1)?.let {
                            DexUtils.resolveStringOrStaticField(instructions, cfg, resolvedStrings, i, it, engine::resolveStaticStringField)
                        }
                        if (spec != null && isHardcodedCleartextNonLoopbackUrl(spec)) spec else null
                    }
                    params.size >= 3 && params[0] == "Ljava/lang/String;" && params[1] == "Ljava/lang/String;" -> {
                        val proto = DexUtils.getArgReg(ins, 1)?.let {
                            DexUtils.resolveStringOrStaticField(instructions, cfg, resolvedStrings, i, it, engine::resolveStaticStringField)
                        }
                        val host = DexUtils.getArgReg(ins, 2)?.let {
                            DexUtils.resolveStringOrStaticField(instructions, cfg, resolvedStrings, i, it, engine::resolveStaticStringField)
                        }
                        if (proto.equals("http", ignoreCase = true) && host != null &&
                            host.isNotEmpty() && !isLoopbackHost(host) && !isXmlNamespaceHost(host)
                        ) {
                            "http://$host"
                        } else null
                    }
                    else -> null
                }
                if (cleartextDesc != null) {
                    for (uid in urlIds) cleartextUrlByObj[uid] = cleartextDesc
                }
            }
            if (cleartextUrlByObj.isNotEmpty()) {
                for ((i, ins) in instructions.withIndex()) {
                    if (!feasibleFlow.reachable[i]) continue
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (ref.definingClass == "Ljava/net/URL;" && (ref.name == "openConnection" || ref.name == "openStream")) {
                        val urlIds = DexUtils.getArgReg(ins, 0)?.let { objIdsAt[i]?.get(it) }.orEmpty()
                        val hitUrl = urlIds.firstNotNullOfOrNull { cleartextUrlByObj[it] } ?: continue
                        addPattern(
                            category = "CLEARTEXT_NETWORK_CONNECTION",
                            detail = "URL.${ref.name}() connects over cleartext HTTP to hardcoded endpoint $hitUrl",
                            sourceClass = classType,
                            sourceMethod = method.name
                        )
                        break
                    }
                }
            }
        }

        if (hasPlainSocket) {
            // Skip methods that upgrade a plain Socket to TLS via SSLSocketFactory (e.g. STARTTLS)
            val upgradesToTls = instructions.withIndex().any { (i, ins) ->
                if (!feasibleFlow.reachable[i]) return@any false
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: return@any false
                (ref.definingClass == "Ljavax/net/ssl/SSLSocketFactory;" ||
                    ref.definingClass == "Ljavax/net/SocketFactory;" && ref.returnType == "Ljavax/net/ssl/SSLSocket;") &&
                    ref.name == "createSocket"
            }
            if (upgradesToTls) return

            val localPlainSocketIds = mutableSetOf<Int>()
            for ((i, ins) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                if (ins.opcode == Opcode.NEW_INSTANCE && ins is ReferenceInstruction &&
                    (ins.reference as? TypeReference)?.type == "Ljava/net/Socket;"
                ) {
                    localPlainSocketIds.add(i)
                }
            }
            if (localPlainSocketIds.isEmpty()) return

            val objIdsAt = cfg.computeObjectIds(allocateUnknownCallResults = true, feasibleFlow = feasibleFlow)
            val constAddrHostByObj = mutableMapOf<Int, String>()
            val connectedHostBySocketObj = mutableMapOf<Int, String>()
            val ioSocketObjs = mutableSetOf<Int>()

            for ((i, ins) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = ref.definingClass
                val mn = ref.name
                val pre = objIdsAt[i] ?: continue

                when {
                    dc == "Ljava/net/InetSocketAddress;" && mn == "<init>" &&
                        ref.parameterTypes.firstOrNull()?.toString() == "Ljava/lang/String;" -> {
                        val addrIds = DexUtils.getArgReg(ins, 0)?.let { pre[it] }.orEmpty()
                        val host = DexUtils.getArgReg(ins, 1)?.let {
                            DexUtils.resolveStringOrStaticField(instructions, cfg, resolvedStrings, i, it, engine::resolveStaticStringField)
                        }
                        if (host != null && host.isNotEmpty() && !isLoopbackHost(host)) {
                            for (aid in addrIds) constAddrHostByObj[aid] = host
                        }
                    }
                    dc == "Ljava/net/Socket;" && mn == "<init>" &&
                        ref.parameterTypes.firstOrNull()?.toString() == "Ljava/lang/String;" -> {
                        val sockIds = DexUtils.getArgReg(ins, 0)?.let { pre[it] }.orEmpty()
                        val host = DexUtils.getArgReg(ins, 1)?.let {
                            DexUtils.resolveStringOrStaticField(instructions, cfg, resolvedStrings, i, it, engine::resolveStaticStringField)
                        }
                        if (host != null && host.isNotEmpty() && !isLoopbackHost(host)) {
                            for (sid in sockIds) {
                                if (sid in localPlainSocketIds) connectedHostBySocketObj[sid] = host
                            }
                        }
                    }
                    dc == "Ljava/net/Socket;" && mn == "connect" -> {
                        val sockIds = DexUtils.getArgReg(ins, 0)?.let { pre[it] }.orEmpty()
                        val addrIds = DexUtils.getArgReg(ins, 1)?.let { pre[it] }.orEmpty()
                        val host = addrIds.firstNotNullOfOrNull { constAddrHostByObj[it] }
                        if (host != null) {
                            for (sid in sockIds) {
                                if (sid in localPlainSocketIds) connectedHostBySocketObj[sid] = host
                            }
                        }
                    }
                    dc == "Ljava/net/Socket;" && (mn == "getInputStream" || mn == "getOutputStream" || mn == "getChannel") -> {
                        val sockIds = DexUtils.getArgReg(ins, 0)?.let { pre[it] }.orEmpty()
                        ioSocketObjs.addAll(sockIds)
                    }
                }
            }

            for ((sid, host) in connectedHostBySocketObj) {
                if (sid in ioSocketObjs) {
                    addPattern(
                        category = "CLEARTEXT_NETWORK_CONNECTION",
                        detail = "Plain java.net.Socket connects to hardcoded cleartext endpoint $host without TLS",
                        sourceClass = classType,
                        sourceMethod = method.name
                    )
                    return
                }
            }
        }
    }

    /**
     * Detects launching an APK package installation `Intent` (`application/vnd.android.package-archive`)
     * pointing to a `File`/`Uri` sourced from world-writable external storage.
     */
    private fun detectExternalStorageApkInstall(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        ctx: MethodContext
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val feasibleFlow = ctx.feasibleFlow
        val resolvedStrings = ctx.resolvedStrings

        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            when {
                (ins.opcode == Opcode.CONST_STRING || ins.opcode == Opcode.CONST_STRING_JUMBO) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val str = (ins.reference as? StringReference)?.string ?: continue
                    if (isExternalStoragePathLiteral(str)) {
                        for (succ in feasibleFlow.feasibleNormalSuccessors[i]) seeds.add(succ to ins.registerA)
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    if (isExternalStorageApi(ref.definingClass, ref.name)) {
                        val res = getMoveResultRegister(instructions, i) ?: continue
                        if (i + 2 < instructions.size) seeds.add((i + 2) to res)
                    }
                }
            }
        }
        if (seeds.isEmpty()) return

        // Pre-identify Intent object IDs whose MIME type is set to application/vnd.android.package-archive
        val objIdsAt = cfg.computeObjectIds(allocateUnknownCallResults = true, feasibleFlow = feasibleFlow) { _, prev, prevRef, pre ->
            if (prevRef.definingClass == "Landroid/content/Intent;" && prevRef.returnType == "Landroid/content/Intent;") {
                DexUtils.getArgReg(prev, 0)?.let { pre[it] }
            } else null
        }
        val apkMimeIntentIds = mutableSetOf<Int>()
        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/content/Intent;") continue
            val mimeWord = when (ref.name) {
                "setType" -> 1
                "setDataAndType", "setDataAndTypeAndNormalize" -> 2
                else -> -1
            }
            if (mimeWord < 0) continue
            val mime = DexUtils.getArgReg(ins, mimeWord)?.let {
                DexUtils.resolveStringOrStaticField(instructions, cfg, resolvedStrings, i, it, engine::resolveStaticStringField)
            }
            if (mime.equals("application/vnd.android.package-archive", ignoreCase = true)) {
                DexUtils.getArgReg(ins, 0)?.let { objIdsAt[i]?.get(it) }?.let { apkMimeIntentIds.addAll(it) }
            }
        }
        if (apkMimeIntentIds.isEmpty()) return

        var hitLaunch: String? = null
        engine.heapEngine.propagate(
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
                    if (ref.name == "startActivity" || ref.name == "startActivityForResult") {
                        val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
                        val pIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Landroid/content/Intent;" }
                        if (pIdx >= 0) {
                            val word = DexUtils.paramIndexToWordPos(ref.parameterTypes, isSt, pIdx)
                            val intentReg = DexUtils.getArgReg(ins, word)
                            if (intentReg != null && intentReg in pre &&
                                objIdsAt[idx]?.get(intentReg)?.any { it in apkMimeIntentIds } == true
                            ) {
                                hitLaunch = ref.name
                                return@TaintConfig true
                            }
                        }
                    }
                    false
                }
            ),
            reflectionInfo = ctx.reflectionInfo
        )

        hitLaunch?.let { launch ->
            addPattern(
                category = "EXTERNAL_STORAGE_APK_INSTALL",
                detail = "External-storage APK Uri flows into $launch() with application/vnd.android.package-archive",
                sourceClass = classType,
                sourceMethod = method.name
            )
        }
    }

    private fun isLoopbackHost(host: String): Boolean {
        val h = host.trim().lowercase().removePrefix("[").removeSuffix("]")
        return h == "localhost" || h == "127.0.0.1" || h.startsWith("127.") || h == "::1" || h == "0.0.0.0"
    }

    private fun isXmlNamespaceHost(host: String): Boolean {
        val h = host.trim().lowercase()
        return h == "schemas.android.com" || h == "www.w3.org" || h == "w3.org" ||
            h == "xml.org" || h == "www.xml.org" || h == "ns.adobe.com" ||
            h == "purl.org" || h == "xmlpull.org" || h == "apache.org" || h == "www.apache.org"
    }

    private fun isHardcodedCleartextNonLoopbackUrl(url: String): Boolean {
        val low = url.trim().lowercase()
        if (!low.startsWith("http://")) return false
        val after = low.removePrefix("http://")
        val authority = after.substringBefore('/').substringBefore('?').substringBefore('#')
        val host = if (authority.startsWith("[")) {
            authority.substringAfter('[').substringBefore(']')
        } else {
            authority.substringAfterLast('@').substringBefore(':')
        }
        if (host.isEmpty() || !host.any { it.isLetterOrDigit() }) return false
        if (isLoopbackHost(host) || isXmlNamespaceHost(host)) return false
        return '.' in host || ':' in host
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
                    SensitivityTier.DEVICE_ID, SensitivityTier.LOCATION ->
                        addPattern("SENSITIVE_DATA_LEAK", sinkDetail, sourceClass, sourceMethod)
                }
            }
            "SMS" -> addPattern("SENSITIVE_DATA_LEAK", sinkDetail, sourceClass, sourceMethod)
            "EXT_STORAGE", "PROCESS_EXEC" -> {
                if (tier != SensitivityTier.LOCATION) {
                    addPattern("SENSITIVE_DATA_LEAK", sinkDetail, sourceClass, sourceMethod)
                }
            }
            "NETWORK_LEAK" -> {
                if (tier == SensitivityTier.DEVICE_ID) {
                    addPattern("SENSITIVE_DATA_LEAK", sinkDetail, sourceClass, sourceMethod)
                }
            }
            "WEAK_HASH" -> {
                if (tier == SensitivityTier.CREDENTIAL) {
                    addPattern("WEAK_PASSWORD_HASH", sinkDetail, sourceClass, sourceMethod)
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
        private val HTTP_AUTH_SESSION_HEADERS = setOf(
            "authorization",
            "cookie",
            "x-csrf-token",
            "x-xsrf-token"
        )

        private fun isViewPropSetter(dc: String, mn: String, ref: MethodReference): Boolean {
            if (!DexUtils.isFrameworkClass(dc)) return false
            return (mn == "setHint" && ref.parameterTypes.size == 1 &&
                ref.parameterTypes[0].toString() == "Ljava/lang/CharSequence;") ||
                (mn == "setTag" && ref.parameterTypes.size == 1 &&
                    ref.parameterTypes[0].toString() == "Ljava/lang/Object;")
        }

        private fun isViewPropGetter(dc: String, mn: String, ref: MethodReference): Boolean {
            if (!DexUtils.isFrameworkClass(dc)) return false
            return (mn == "getHint" && ref.parameterTypes.isEmpty() &&
                ref.returnType == "Ljava/lang/CharSequence;") ||
                (mn == "getTag" && ref.parameterTypes.isEmpty() &&
                    ref.returnType == "Ljava/lang/Object;")
        }

        private val URL_CONNECTION_CLASSES = setOf(
            "Ljava/net/URLConnection;",
            "Ljava/net/HttpURLConnection;",
            "Ljavax/net/ssl/HttpsURLConnection;"
        )

        private val APACHE_HTTP_CLIENT_CLASSES = setOf(
            "Lorg/apache/http/client/HttpClient;",
            "Lorg/apache/http/impl/client/AbstractHttpClient;",
            "Lorg/apache/http/impl/client/DefaultHttpClient;",
            "Landroid/net/http/AndroidHttpClient;"
        )

        private fun isNetworkLeakSink(
            ins: Instruction,
            ref: MethodReference,
            pre: Set<Int>
        ): Boolean {
            val dc = ref.definingClass
            val mn = ref.name
            return (dc in URL_CONNECTION_CLASSES && mn == "setRequestProperty" &&
                DexUtils.getArgReg(ins, 2)?.let { it in pre } == true) ||
                (dc == "Ljava/net/URL;" && mn == "openConnection" &&
                    DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) ||
                (dc in APACHE_HTTP_CLIENT_CLASSES && mn == "execute" &&
                    hasAnyRegIn(ins, pre, 1))
        }

        private val PROVIDER_SQL_METHODS = setOf("query", "delete", "update")

        private val CERT_VALIDATION_METHODS = setOf(
            "checkServerTrusted", "checkClientTrusted", "checkValidity",
            "verify", "validate", "getEncoded", "getPublicKey",
            "getSubjectDN", "getSubjectX500Principal", "getIssuerDN", "getIssuerX500Principal",
            "digest"
        )

        private val HOSTNAME_VERIFIER_SETTERS = setOf(
            "setHostnameVerifier", "setDefaultHostnameVerifier", "hostnameVerifier"
        )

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

        private val SQL_SINK_METHODS = setOf(
            "query", "delete", "update", "rawQuery", "rawQueryWithFactory", "execSQL", "compileStatement"
        )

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
