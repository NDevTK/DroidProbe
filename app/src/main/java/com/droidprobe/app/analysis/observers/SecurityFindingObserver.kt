package com.droidprobe.app.analysis.observers

import com.droidprobe.app.analysis.engine.ChannelStore
import com.droidprobe.app.analysis.engine.DomainOps
import com.droidprobe.app.analysis.engine.HeapObj
import com.droidprobe.app.analysis.engine.ObjFlags
import com.droidprobe.app.analysis.engine.PathCipherSite
import com.droidprobe.app.analysis.engine.PathIvSite
import com.droidprobe.app.analysis.engine.PersistentIntMap
import com.droidprobe.app.analysis.engine.SymVal
import com.droidprobe.app.analysis.engine.TaintBits
import com.droidprobe.app.analysis.ir.DexBytecodeSource

/**
 * Structured security finding emitted by [SecurityFindingObserver] from unified fair-BFS execution,
 * ready for grading and exploitability contextualization in [com.droidprobe.app.analysis.SecurityAnalyzer].
 */
data class DetectedFinding(
    val category: String,
    val title: String,
    val description: String,
    val sourceClass: String,
    val sourceMethod: String,
    val componentName: String? = null,
    val evidence: String,
    val isHighConfidence: Boolean = true,
    val sensitivityTier: Int = -1
)

/** Resolved `MessageDigest.getInstance(algo)` observation for weak-hash capability checks. */
data class ResolvedDigestCall(
    val classDescriptor: String,
    val methodName: String,
    val algorithm: String,
    val isUsed: Boolean
)

/**
 * Thin declarative security observer subscribing to [ObserverEvent]s from
 * [com.droidprobe.app.analysis.engine.UnifiedEngine].
 *
 * Streams path-existential findings (taint flows, weak/ECB ciphers, encrypt-mode static IVs,
 * hardcoded keys, SQLi, path traversal, Intent redirection, WebView injection) live as soon as
 * any exact BFS path witnesses them, and aggregates universal properties (`X509TrustManager`,
 * `HostnameVerifier`, decrypt-only IV suppression) cleanly across paths until `allPathsForRootDone`.
 */
class SecurityFindingObserver(
    private val source: DexBytecodeSource,
    private val resources: ApkResourceContext,
    private val channels: ChannelStore
) : AnalysisObserver {

    private class TrustManagerStats {
        var sawNormalReturn = false
        var sawThrow = false
        var sawCertValidationCall = false
        var emitted = false
    }

    private class HostnameVerifierStats {
        var sawReturnTrue = false
        var sawReturnNonTrue = false
        var sawThrow = false
        var emitted = false
    }

    private class IvAggregation(var site: PathIvSite) {
        var sawEncryptOrOther = false
        var sawDecryptOnly = false
        var sawUnused = false
        var emitted = false
    }

    private val findings = LinkedHashMap<String, DetectedFinding>()
    private val digestCalls = LinkedHashSet<ResolvedDigestCall>()
    private val trustManagerStats = HashMap<Int, TrustManagerStats>()
    private val hostnameVerifierStats = HashMap<Int, HostnameVerifierStats>()
    private val ivAggByRoot = HashMap<Int, LinkedHashMap<Int, IvAggregation>>()

    fun snapshotFindings(): List<DetectedFinding> = findings.values.toList()
    fun snapshotResolvedDigestCalls(): List<ResolvedDigestCall> = digestCalls.toList()

    override fun onEvent(event: ObserverEvent) {
        when (event) {
            is ObserverEvent.InvokeEvent -> onInvoke(event)
            is ObserverEvent.PathFinishedEvent -> onPathFinished(event)
            else -> Unit
        }
    }

    // ==================== Path-End Crypto & Universal TLS Aggregation ====================

    private fun onPathFinished(ev: ObserverEvent.PathFinishedEvent) {
        // 1. Live streaming for used/escaped weak ciphers & ECB mode + MessageDigest observations
        if (ev.emitSinks) {
            ev.cryptoState.ciphers.forEach { _, site ->
                if (site.used || site.escaped) emitCipherFinding(site)
            }
            ev.cryptoState.digests.forEach { _, dig ->
                val clsDesc = source.classDescriptor(dig.classId)
                digestCalls.add(ResolvedDigestCall(clsDesc, dig.methodName, dig.algo, dig.used || dig.escaped))
            }

            // 2. IV sites: emit immediately when used in encrypt/other mode; defer unused IVs until
            // allPathsForRootDone so exception paths don't defeat decrypt-only suppression.
            val rootIvs = if (!ev.cryptoState.ivs.isEmpty()) {
                ivAggByRoot.getOrPut(ev.rootMethodId) { LinkedHashMap() }
            } else {
                ivAggByRoot[ev.rootMethodId]
            }
            ev.cryptoState.ivs.forEach { ivId, ivSite ->
                val agg = rootIvs!!.getOrPut(ivId) { IvAggregation(ivSite) }
                if (ivSite.usedInEncryptOrOther) {
                    agg.sawEncryptOrOther = true
                    if (!agg.emitted) {
                        agg.emitted = true
                        emitIvFinding(ivSite)
                    }
                } else if (ivSite.usedInDecryptOnly) {
                    agg.sawDecryptOnly = true
                } else if (!ev.threwException) {
                    agg.sawUnused = true
                }
            }
            if (ev.allPathsForRootDone && rootIvs != null) {
                for (agg in rootIvs.values) {
                    if (!agg.emitted && agg.sawUnused && !agg.sawDecryptOnly && !agg.sawEncryptOrOther) {
                        agg.emitted = true
                        emitIvFinding(agg.site)
                    }
                }
                ivAggByRoot.remove(ev.rootMethodId)
            }
        }

        // 3. Universal TLS properties: aggregate across all paths of checkServerTrusted / verify
        val mm = source.methodMeta(ev.rootMethodId)
        val clsDesc = source.classDescriptor(ev.rootClassId)

        if (mm.name == "checkServerTrusted" &&
            source.isSubclassOf(ev.rootClassId, "Ljavax/net/ssl/X509TrustManager;")
        ) {
            val st = trustManagerStats.getOrPut(ev.rootMethodId) { TrustManagerStats() }
            if (ev.threwException) st.sawThrow = true
            if (ev.reachedReturn) st.sawNormalReturn = true
            if (ev.allPathsForRootDone && !st.emitted &&
                st.sawNormalReturn && !st.sawThrow && !st.sawCertValidationCall
            ) {
                st.emitted = true
                recordFinding(
                    DetectedFinding(
                        category = "INSECURE_TRUST_MANAGER",
                        title = "Empty / Trust-All X509TrustManager",
                        description = "X509TrustManager.checkServerTrusted() returns normally without validating the server certificate chain or throwing CertificateException.",
                        sourceClass = clsDesc,
                        sourceMethod = mm.name,
                        componentName = resolveComponentName(ev.rootClassId),
                        evidence = "${DexBytecodeSource.shortClassName(clsDesc)}.checkServerTrusted() returns without throwing"
                    )
                )
            }
        }

        if (mm.name == "verify" &&
            mm.paramDescriptors.size == 2 &&
            mm.paramDescriptors[0] == "Ljava/lang/String;" &&
            mm.paramDescriptors[1] == "Ljavax/net/ssl/SSLSession;" &&
            source.isSubclassOf(ev.rootClassId, "Ljavax/net/ssl/HostnameVerifier;")
        ) {
            val st = hostnameVerifierStats.getOrPut(ev.rootMethodId) { HostnameVerifierStats() }
            if (ev.threwException) {
                st.sawThrow = true
            } else if (ev.reachedReturn) {
                if (ev.returnVal.intVal == 1L) st.sawReturnTrue = true else st.sawReturnNonTrue = true
            }
            if (ev.allPathsForRootDone && !st.emitted &&
                st.sawReturnTrue && !st.sawReturnNonTrue && !st.sawThrow
            ) {
                st.emitted = true
                recordFinding(
                    DetectedFinding(
                        category = "INSECURE_HOSTNAME_VERIFIER",
                        title = "Trust-All HostnameVerifier",
                        description = "HostnameVerifier.verify() unconditionally returns true, bypassing TLS hostname verification.",
                        sourceClass = clsDesc,
                        sourceMethod = mm.name,
                        componentName = resolveComponentName(ev.rootClassId),
                        evidence = "${DexBytecodeSource.shortClassName(clsDesc)}.verify() always returns true"
                    )
                )
            }
        }
    }

    private fun emitCipherFinding(site: PathCipherSite) {
        val clsDesc = source.classDescriptor(site.classId)
        val comp = resolveComponentName(site.classId)
        val algo = site.algo
        val upper = algo.uppercase().trim()
        val baseAlgo = upper.substringBefore('/')
        val parts = upper.split('/')
        val mode = parts.getOrNull(1)
        when {
            baseAlgo in BROKEN_CIPHERS -> recordFinding(
                DetectedFinding(
                    category = "WEAK_CRYPTO_ALGORITHM",
                    title = "Weak Symmetric Cipher ($algo)",
                    description = "Cipher.getInstance(\"$algo\") uses a cryptographically broken algorithm.",
                    sourceClass = clsDesc,
                    sourceMethod = site.methodName,
                    componentName = comp,
                    evidence = "Cipher.getInstance(\"$algo\") in ${DexBytecodeSource.shortClassName(clsDesc)}.${site.methodName}()"
                )
            )
            (mode == "ECB" && baseAlgo != "RSA") || (parts.size == 1 && baseAlgo in DEFAULT_ECB_BLOCK_CIPHERS) -> recordFinding(
                DetectedFinding(
                    category = "ECB_CIPHER_MODE",
                    title = "Insecure ECB Cipher Mode ($algo)",
                    description = "Cipher.getInstance(\"$algo\") uses deterministic ECB mode (explicit or Android JCA default), leaking plaintext block patterns.",
                    sourceClass = clsDesc,
                    sourceMethod = site.methodName,
                    componentName = comp,
                    evidence = "Cipher.getInstance(\"$algo\") in ${DexBytecodeSource.shortClassName(clsDesc)}.${site.methodName}()"
                )
            )
        }
    }

    private fun emitIvFinding(iv: PathIvSite) {
        val clsDesc = source.classDescriptor(iv.classId)
        val comp = resolveComponentName(iv.classId)
        val origin = iv.originBits
        val hasSecure = (origin and TaintBits.BYTE_SECURE_RANDOM) != 0L
        when {
            (origin and TaintBits.BYTE_PREDICTABLE_SEED) != 0L -> recordFinding(
                DetectedFinding(
                    category = "PREDICTABLE_PRNG_SEED",
                    title = "Predictable PRNG Seed Used for IV",
                    description = "${iv.apiName} receives bytes from a SecureRandom seeded with a constant/predictable value.",
                    sourceClass = clsDesc,
                    sourceMethod = iv.methodName,
                    componentName = comp,
                    evidence = "${iv.apiName}(<predictable-prng>) in ${DexBytecodeSource.shortClassName(clsDesc)}.${iv.methodName}()"
                )
            )
            (origin and TaintBits.BYTE_INSECURE_RANDOM) != 0L && !hasSecure -> recordFinding(
                DetectedFinding(
                    category = "INSECURE_RANDOM",
                    title = "Non-Cryptographic PRNG Used for IV",
                    description = "${iv.apiName} receives bytes generated by java.util.Random instead of SecureRandom.",
                    sourceClass = clsDesc,
                    sourceMethod = iv.methodName,
                    componentName = comp,
                    evidence = "${iv.apiName}(<java.util.Random>) in ${DexBytecodeSource.shortClassName(clsDesc)}.${iv.methodName}()"
                )
            )
            (origin and (TaintBits.BYTE_CONSTANT or TaintBits.BYTE_ZERO_INIT)) != 0L && !hasSecure -> recordFinding(
                DetectedFinding(
                    category = "STATIC_IV",
                    title = "Static / Hardcoded Initialization Vector",
                    description = "${iv.apiName} is initialized with a constant or zero-filled byte array instead of cryptographically random bytes.",
                    sourceClass = clsDesc,
                    sourceMethod = iv.methodName,
                    componentName = comp,
                    evidence = "${iv.apiName}(<static-bytes>) in ${DexBytecodeSource.shortClassName(clsDesc)}.${iv.methodName}()"
                )
            )
        }
    }

    // ==================== Immediate Sink Checks ====================

    private fun onInvoke(ev: ObserverEvent.InvokeEvent) {
        val dc = ev.calleeOwner
        val mn = ev.calleeName

        // Track bootclasspath certificate validation calls inside X509TrustManager.checkServerTrusted
        if (isCertValidationApi(dc, mn) &&
            source.isSubclassOf(ev.rootClassId, "Ljavax/net/ssl/X509TrustManager;") &&
            source.methodMeta(ev.rootMethodId).name == "checkServerTrusted"
        ) {
            trustManagerStats.getOrPut(ev.rootMethodId) { TrustManagerStats() }.sawCertValidationCall = true
        }

        if (!ev.emitSinks) return

        val clsDesc = source.classDescriptor(ev.callerClassId)
        val mName = source.methodMeta(ev.callerMethodId).name
        val comp = resolveComponentName(ev.rootClassId) ?: resolveComponentName(ev.callerClassId)

        // 1. Cryptographic & PRNG immediate sinks
        when (dc) {
            "Ljavax/crypto/spec/SecretKeySpec;" -> if (mn == "<init>" && ev.args.size >= 2) {
                val keyOrigin = TaintBits.byteOriginOf(DomainOps.combinedTaint(ev.args[1], ev.heap))
                val hasSec = (keyOrigin and TaintBits.BYTE_SECURE_RANDOM) != 0L
                when {
                    (keyOrigin and TaintBits.BYTE_PREDICTABLE_SEED) != 0L -> recordFinding(
                        DetectedFinding("PREDICTABLE_PRNG_SEED", "Predictable PRNG Seed Used for Key", "SecretKeySpec initialized from a predictably seeded SecureRandom.", clsDesc, mName, comp, "SecretKeySpec(<predictable-prng>)")
                    )
                    (keyOrigin and TaintBits.BYTE_INSECURE_RANDOM) != 0L && !hasSec -> recordFinding(
                        DetectedFinding("INSECURE_RANDOM", "Non-Cryptographic PRNG Used for Key", "SecretKeySpec initialized from java.util.Random.", clsDesc, mName, comp, "SecretKeySpec(<java.util.Random>)")
                    )
                    (keyOrigin and (TaintBits.BYTE_CONSTANT or TaintBits.BYTE_ZERO_INIT)) != 0L && !hasSec -> recordFinding(
                        DetectedFinding("HARDCODED_CRYPTO_KEY", "Hardcoded Cryptographic Key", "SecretKeySpec is constructed from constant or hardcoded bytes.", clsDesc, mName, comp, "SecretKeySpec(<constant-bytes>) in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()")
                    )
                }
                return
            }
            "Ljavax/crypto/spec/PBEParameterSpec;" -> if (mn == "<init>" && ev.args.size >= 3) {
                checkPbeParams(clsDesc, mName, comp, ev.args[1], ev.args[2], ev.heap)
                return
            }
            "Ljavax/crypto/spec/PBEKeySpec;" -> if (mn == "<init>") {
                val pwdOrigin = TaintBits.byteOriginOf(DomainOps.combinedTaint(ev.args.getOrNull(1), ev.heap))
                if ((pwdOrigin and TaintBits.BYTE_CONSTANT) != 0L && (pwdOrigin and TaintBits.BYTE_SECURE_RANDOM) == 0L) {
                    recordFinding(
                        DetectedFinding("HARDCODED_CRYPTO_KEY", "Hardcoded PBE Password", "PBEKeySpec is constructed with a hardcoded password.", clsDesc, mName, comp, "PBEKeySpec(<constant-password>)")
                    )
                }
                if (ev.args.size >= 4) {
                    checkPbeParams(clsDesc, mName, comp, ev.args[2], ev.args[3], ev.heap)
                }
                return
            }
            "Ljava/security/KeyPairGenerator;", "Ljavax/crypto/KeyGenerator;" -> if (mn == "initialize" || mn == "init") {
                val bits = ev.args.getOrNull(1)?.intVal
                val algo = ev.args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ev.heap[it]?.cryptoAlgo }
                if (bits != null && bits > 0 && algo != null) {
                    val u = algo.uppercase()
                    val weak = (u in setOf("RSA", "DSA", "DH", "DIFFIEHELLMAN") && bits < 2048) ||
                        (u == "EC" && bits < 224) ||
                        (u == "AES" && bits < 128)
                    if (weak) {
                        recordFinding(
                            DetectedFinding("WEAK_KEY_SIZE", "Insufficient Key Size ($algo $bits-bit)", "$dc.$mn($bits) configures an insufficient key size for $algo.", clsDesc, mName, comp, "$algo keySize=$bits in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()")
                        )
                    }
                }
                return
            }
            "Ljavax/crypto/Mac;" -> if (mn == "getInstance") {
                val a = DomainOps.stringOf(ev.args.getOrNull(0), ev.heap)
                if (a != null) {
                    val u = a.uppercase().replace("-", "")
                    if (u == "HMACMD5" || u == "HMACSHA1") {
                        recordFinding(
                            DetectedFinding("WEAK_MAC_ALGORITHM", "Weak MAC Algorithm ($a)", "Mac.getInstance(\"$a\") uses a weak underlying hash function.", clsDesc, mName, comp, "Mac.getInstance(\"$a\")")
                        )
                    }
                }
                return
            }
            "Ljava/security/KeyStore;" -> if (mn == "load" && ev.args.size >= 3) {
                val pwdArg = ev.args[2]
                if (!pwdArg.isDefNull) {
                    val origin = TaintBits.byteOriginOf(DomainOps.combinedTaint(pwdArg, ev.heap))
                    if ((origin and TaintBits.BYTE_CONSTANT) != 0L) {
                        recordFinding(
                            DetectedFinding("HARDCODED_KEYSTORE_PASSWORD", "Hardcoded KeyStore Password", "KeyStore.load() uses a hardcoded constant password.", clsDesc, mName, comp, "KeyStore.load(..., <constant-password>)")
                        )
                    }
                }
                return
            }
            "Ljava/security/SecureRandom;" -> if ((mn == "<init>" || mn == "setSeed") && ev.args.size >= 2) {
                val seedArg = ev.args[1]
                val isConst = seedArg.intVal != null ||
                    (TaintBits.byteOriginOf(DomainOps.combinedTaint(seedArg, ev.heap)) and TaintBits.BYTE_CONSTANT) != 0L
                if (isConst) {
                    recordFinding(
                        DetectedFinding("PREDICTABLE_PRNG_SEED", "Predictable SecureRandom Seed", "SecureRandom.$mn() is seeded with a constant/predictable value.", clsDesc, mName, comp, "SecureRandom.$mn(<constant-seed>) in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()")
                    )
                }
                return
            }
        }

        // 2. Logging sinks (sensitive data & credential leaks)
        if (dc == "Landroid/util/Log;" && mn in LOG_METHODS) {
            for (k in 0 until ev.args.size) {
                val t = DomainOps.combinedTaint(ev.args[k], ev.heap)
                if (TaintBits.hasSensitiveData(t)) {
                    val tags = DomainOps.combinedSourceTags(ev.args[k], ev.heap).joinToString(", ")
                    val tier = TaintBits.highestSensitivityTier(t)
                    val isCred = (t and TaintBits.SENSITIVE_CREDENTIAL) != 0L
                    recordFinding(
                        DetectedFinding(
                            category = if (isCred) "CREDENTIAL_LOG_LEAK" else "SENSITIVE_DATA_LEAK",
                            title = if (isCred) "Credential Logged to Logcat" else "Sensitive Data Logged to Logcat",
                            description = "Sensitive data ($tags) flows into android.util.Log.$mn().",
                            sourceClass = clsDesc,
                            sourceMethod = mName,
                            componentName = comp,
                            evidence = "Log.$mn($tags) in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()",
                            sensitivityTier = tier
                        )
                    )
                    return
                }
            }
            return
        }

        // 3. SMS sinks
        if ((dc == "Landroid/telephony/SmsManager;" || dc == "Landroid/telephony/gsm/SmsManager;") &&
            (mn == "sendTextMessage" || mn == "sendMultipartTextMessage" || mn == "sendDataMessage")
        ) {
            val msgArg = ev.args.getOrNull(3) ?: ev.args.getOrNull(4)
            val t = DomainOps.combinedTaint(msgArg, ev.heap)
            if (TaintBits.hasSensitiveData(t)) {
                val tags = DomainOps.combinedSourceTags(msgArg, ev.heap).joinToString(", ")
                recordFinding(
                    DetectedFinding(
                        category = "SENSITIVE_DATA_LEAK",
                        title = "Sensitive Data Exfiltrated via SMS",
                        description = "Sensitive data ($tags) flows into SmsManager.$mn().",
                        sourceClass = clsDesc,
                        sourceMethod = mName,
                        componentName = comp,
                        evidence = "SmsManager.$mn($tags)",
                        sensitivityTier = TaintBits.highestSensitivityTier(t)
                    )
                )
            }
            return
        }

        // 4. Network sinks (sensitive data leak & cleartext HTTP leak)
        if ((dc == "Ljava/net/URL;" && mn == "<init>") ||
            (dc == "Lokhttp3/Request\$Builder;" && mn == "url") ||
            (dc.startsWith("Lorg/apache/http/") && mn == "execute") ||
            ((dc == "Ljava/net/HttpURLConnection;" || dc == "Ljava/net/URLConnection;" || dc == "Ljavax/net/ssl/HttpsURLConnection;") &&
                (mn == "connect" || mn == "getInputStream" || mn == "getResponseCode"))
        ) {
            val arg = if (mn == "connect" || mn == "getInputStream" || mn == "getResponseCode") ev.args.firstOrNull() else ev.args.getOrNull(1)
            val t = DomainOps.combinedTaint(arg, ev.heap)
            val url = DomainOps.stringOf(arg, ev.heap)
            if (TaintBits.hasSensitiveData(t)) {
                val tags = DomainOps.combinedSourceTags(arg, ev.heap).joinToString(", ")
                val isCleartext = url?.startsWith("http://") == true
                recordFinding(
                    DetectedFinding(
                        category = if (isCleartext) "CLEARTEXT_HTTP_DATA_LEAK" else "SENSITIVE_DATA_LEAK",
                        title = if (isCleartext) "Sensitive Data Sent Over Cleartext HTTP" else "Sensitive Data Sent Over Network",
                        description = "Sensitive data ($tags) flows into network request ($dc.$mn).",
                        sourceClass = clsDesc,
                        sourceMethod = mName,
                        componentName = comp,
                        evidence = "$dc.$mn($tags)",
                        sensitivityTier = TaintBits.highestSensitivityTier(t)
                    )
                )
            }
            return
        }

        // 5. File read/write / ParcelFileDescriptor / path traversal / external storage & network stream leak
        val isFileStreamInit = (dc == "Ljava/io/FileOutputStream;" || dc == "Ljava/io/FileWriter;" || dc == "Ljava/io/FileInputStream;") &&
            mn == "<init>" && ev.args.size >= 2
        val isPfdOpen = dc == "Landroid/os/ParcelFileDescriptor;" && mn == "open" && ev.args.isNotEmpty()
        if (isFileStreamInit || isPfdOpen) {
            val target = if (isPfdOpen) ev.args[0] else ev.args[1]
            val t = DomainOps.combinedTaint(target, ev.heap)
            if (TaintBits.hasAttackerInput(t) && (t and TaintBits.CANONICAL_PATH_CHECKED) == 0L) {
                val tags = DomainOps.combinedSourceTags(target, ev.heap).joinToString(", ")
                val apiLabel = if (isPfdOpen) "ParcelFileDescriptor.open" else "$dc.<init>"
                recordFinding(
                    DetectedFinding(
                        category = "PATH_TRAVERSAL",
                        title = if (isPfdOpen) "Arbitrary File Access via ParcelFileDescriptor.open" else "Untrusted Path in File Access",
                        description = "Attacker-controlled path ($tags) flows into $apiLabel() without canonical path validation.",
                        sourceClass = clsDesc,
                        sourceMethod = mName,
                        componentName = comp,
                        evidence = "$apiLabel(<$tags>)"
                    )
                )
            }
        }
        if ((dc == "Ljava/io/OutputStream;" || dc == "Ljava/io/FileOutputStream;" || dc == "Ljava/io/FileWriter;" ||
                dc == "Ljava/io/BufferedWriter;" || dc == "Ljava/io/OutputStreamWriter;" || dc == "Ljava/io/PrintWriter;" ||
                dc == "Ljava/io/DataOutputStream;" || dc == "Ljava/io/BufferedOutputStream;") &&
            (mn == "write" || mn == "writeBytes" || mn == "writeUTF" || mn == "writeChars" || mn == "print" || mn == "println") && ev.args.size >= 2
        ) {
            val recvObj = if (ev.args[0].objId >= 0) ev.heap[ev.args[0].objId] else null
            val dataTaint = DomainOps.combinedTaint(ev.args[1], ev.heap)
            if (TaintBits.hasSensitiveData(dataTaint) && ((recvObj?.flags ?: 0) and ObjFlags.FILE_EXTERNAL) != 0) {
                val tags = DomainOps.combinedSourceTags(ev.args[1], ev.heap).joinToString(", ")
                val isHttp = recvObj?.stringContent?.startsWith("http://") == true
                recordFinding(
                    DetectedFinding(
                        category = if (isHttp) "CLEARTEXT_HTTP_DATA_LEAK" else "SENSITIVE_DATA_LEAK",
                        title = if (isHttp) "Sensitive Data Written to Cleartext HTTP Stream" else "Sensitive Data Written to External Storage",
                        description = "Sensitive data ($tags) flows into external/network output stream.",
                        sourceClass = clsDesc,
                        sourceMethod = mName,
                        componentName = comp,
                        evidence = "$dc.$mn($tags)",
                        sensitivityTier = TaintBits.highestSensitivityTier(dataTaint)
                    )
                )
            }
        }

        // 6. SQL Injection
        if ((dc == "Landroid/database/sqlite/SQLiteDatabase;" && (mn == "rawQuery" || mn == "execSQL" || mn == "query" || mn == "update" || mn == "delete")) ||
            (dc == "Landroid/database/sqlite/SQLiteQueryBuilder;" && mn == "query")
        ) {
            val sqlArgIdx = when (mn) {
                "rawQuery", "execSQL" -> 1
                "query" -> 3
                "update" -> 3
                "delete" -> 2
                else -> -1
            }
            val sqlArg = if (sqlArgIdx >= 0) ev.args.getOrNull(sqlArgIdx) else null
            val t = DomainOps.combinedTaint(sqlArg, ev.heap)
            if (TaintBits.hasAttackerInput(t) && (t and TaintBits.SQL_PARAMETERIZED) == 0L) {
                val isProv = source.isSubclassOf(ev.callerClassId, "Landroid/content/ContentProvider;")
                val tags = DomainOps.combinedSourceTags(sqlArg, ev.heap).joinToString(", ")
                recordFinding(
                    DetectedFinding(
                        category = if (isProv) "CONTENT_PROVIDER_SQL_INJECTION" else "SQL_INJECTION",
                        title = if (isProv) "ContentProvider SQL Injection" else "SQL Injection",
                        description = "Untrusted input ($tags) flows into SQL query string in $dc.$mn().",
                        sourceClass = clsDesc,
                        sourceMethod = mName,
                        componentName = comp,
                        evidence = "$dc.$mn($tags)"
                    )
                )
            }
            return
        }

        // 7. Intent Redirection, Result Proxy, URI Permission Grant Proxy, Implicit Intent Leak
        if (mn in INTENT_SINK_METHODS && isContextLike(dc)) {
            val intentVal = if (mn == "setResult") ev.args.lastOrNull() else ev.args.getOrNull(1)
            val intentObj = intentVal?.let { if (it.objId >= 0) ev.heap[it.objId] else null }
            val intentTaint = DomainOps.combinedTaint(intentVal, ev.heap)
            val compField = intentObj?.fields?.get("\$compClass")
            val pkgField = intentObj?.fields?.get("\$pkg")
            val compTaint = DomainOps.combinedTaint(compField, ev.heap)
            val pkgTaint = DomainOps.combinedTaint(pkgField, ev.heap)
            val compTainted = TaintBits.hasAttackerInput(compTaint)
            val pkgTainted = TaintBits.hasAttackerInput(pkgTaint)
            val compDynamic = compTainted || (compTaint and TaintBits.EDIT_TEXT_INPUT) != 0L
            val pkgDynamic = pkgTainted || (pkgTaint and TaintBits.EDIT_TEXT_INPUT) != 0L
            val compClassKnown = compField != null && !compDynamic && (compField.classId >= 0 || DomainOps.stringOf(compField, ev.heap) != null)
            val pkgKnown = pkgField != null && !pkgDynamic && (pkgField.classId >= 0 || DomainOps.stringOf(pkgField, ev.heap) != null)
            val isExplicitPinned = intentObj != null && (
                compClassKnown ||
                    (compField == null && pkgKnown) ||
                    (compField == null && pkgField == null && (intentObj.flags and ObjFlags.INTENT_EXPLICIT) != 0)
                )

            if (mn != "setResult" && !isExplicitPinned && TaintBits.hasSensitiveData(intentTaint)) {
                val tags = DomainOps.combinedSourceTags(intentVal, ev.heap).joinToString(", ")
                recordFinding(
                    DetectedFinding(
                        category = "SENSITIVE_DATA_IN_IMPLICIT_INTENT",
                        title = "Sensitive Data Sent via Implicit Intent",
                        description = "Sensitive data ($tags) is broadcast/sent in an implicit or dynamically-targeted Intent via $mn().",
                        sourceClass = clsDesc,
                        sourceMethod = mName,
                        componentName = comp,
                        evidence = "$mn(<implicit-intent: $tags>)",
                        sensitivityTier = TaintBits.highestSensitivityTier(intentTaint)
                    )
                )
            }

            val isIncomingIntentObj = intentObj != null && (intentObj.flags and ObjFlags.INTENT_INCOMING) != 0
            val flags = intentObj?.fields?.get("\$flags")?.intVal ?: 0L
            val grantsUri = (flags and 0x3L) != 0L
            val dataTainted = TaintBits.hasAttackerInput(DomainOps.combinedTaint(intentObj?.fields?.get("\$data"), ev.heap))
            val actionTainted = TaintBits.hasAttackerInput(DomainOps.combinedTaint(intentObj?.fields?.get("\$action"), ev.heap))
            val hasSanitizedComponent = compField != null && !compField.isDefNull && !compTainted && !pkgTainted
            val hasAttackerTarget = intentObj != null && (
                compTainted ||
                    pkgTainted ||
                    (!hasSanitizedComponent && actionTainted) ||
                    (grantsUri && dataTainted)
                )
            if (isIncomingIntentObj || hasAttackerTarget) {
                val tags = DomainOps.combinedSourceTags(intentVal, ev.heap).joinToString(", ")
                if (mn == "setResult") {
                    if (grantsUri && (dataTainted || isIncomingIntentObj)) {
                        recordFinding(
                            DetectedFinding("URI_PERMISSION_GRANT_PROXY", "Arbitrary URI Permission Grant via setResult", "Incoming attacker-controlled Intent/URI returned via setResult() with FLAG_GRANT_READ/WRITE_URI_PERMISSION.", clsDesc, mName, comp, "setResult(flags=0x${flags.toString(16)}, $tags)")
                        )
                    } else if (isIncomingIntentObj) {
                        recordFinding(
                            DetectedFinding("INTENT_RESULT_PROXY", "Attacker-Controlled Intent Returned via setResult", "Incoming Intent flows directly into setResult().", clsDesc, mName, comp, "setResult($tags)")
                        )
                    }
                } else if (hasAttackerTarget || !hasSanitizedComponent) {
                    recordFinding(
                        DetectedFinding("INTENT_REDIRECTION", "Intent Redirection via $mn", "Attacker-controlled Intent ($tags) flows into $mn(), allowing launch of arbitrary internal components.", clsDesc, mName, comp, "$mn($tags)")
                    )
                }
            }
            return
        }

        // 8. WebView URL injection & universal file access
        if (dc == "Landroid/webkit/WebView;" && (mn == "loadUrl" || mn == "loadDataWithBaseURL")) {
            val urlArg = ev.args.getOrNull(1)
            val t = DomainOps.combinedTaint(urlArg, ev.heap)
            if (TaintBits.hasAttackerInput(t) && (t and TaintBits.URL_HOST_VALIDATED) == 0L) {
                val tags = DomainOps.combinedSourceTags(urlArg, ev.heap).joinToString(", ")
                recordFinding(
                    DetectedFinding("WEBVIEW_URL_INJECTION", "WebView URL Injection", "Attacker-controlled URL ($tags) flows into WebView.$mn().", clsDesc, mName, comp, "WebView.$mn($tags)")
                )
            }
            return
        }
        if (dc == "Landroid/webkit/WebSettings;" &&
            (mn == "setAllowUniversalAccessFromFileURLs" || mn == "setAllowFileAccessFromFileURLs") &&
            ev.args.getOrNull(1)?.intVal == 1L
        ) {
            recordFinding(
                DetectedFinding("WEBVIEW_UNIVERSAL_FILE_ACCESS", "WebView Universal File Access Enabled", "WebSettings.$mn(true) permits file:// pages to read arbitrary app files.", clsDesc, mName, comp, "WebSettings.$mn(true)")
            )
            return
        }

        // 9. Command Injection & Sensitive Data Passed to OS Process
        if ((dc == "Ljava/lang/Runtime;" && mn == "exec") ||
            (dc == "Ljava/lang/ProcessBuilder;" && (mn == "<init>" || mn == "command"))
        ) {
            val cmdArg = ev.args.getOrNull(1)
            val t = DomainOps.combinedTaint(cmdArg, ev.heap)
            val tags = DomainOps.combinedSourceTags(cmdArg, ev.heap).joinToString(", ")
            if (TaintBits.hasAttackerInput(t)) {
                recordFinding(
                    DetectedFinding("COMMAND_INJECTION", "OS Command Injection", "Untrusted input ($tags) flows into $dc.$mn().", clsDesc, mName, comp, "$dc.$mn($tags)")
                )
            } else if (TaintBits.hasSensitiveData(t)) {
                recordFinding(
                    DetectedFinding("SENSITIVE_DATA_LEAK", "Sensitive Data Passed to OS Command", "Sensitive data ($tags) flows into $dc.$mn().", clsDesc, mName, comp, "$dc.$mn($tags)", sensitivityTier = TaintBits.highestSensitivityTier(t))
                )
            }
            return
        }

        // 10. Unsafe Deserialization
        if (dc == "Ljava/io/ObjectInputStream;" && mn == "readObject") {
            val t = DomainOps.combinedTaint(ev.args.firstOrNull(), ev.heap)
            if (TaintBits.hasAttackerInput(t)) {
                val tags = DomainOps.combinedSourceTags(ev.args.firstOrNull(), ev.heap).joinToString(", ")
                recordFinding(
                    DetectedFinding("UNSAFE_DESERIALIZATION", "Untrusted Java Deserialization", "ObjectInputStream.readObject() deserializes attacker-controlled stream ($tags).", clsDesc, mName, comp, "ObjectInputStream.readObject($tags)")
                )
            }
            return
        }

        // 11. Unsafe Reflection / Dynamic Class Loading
        if ((dc == "Ljava/lang/Class;" && mn == "forName") ||
            ((dc == "Ljava/lang/ClassLoader;" || dc == "Ldalvik/system/DexClassLoader;" || dc == "Ldalvik/system/PathClassLoader;") &&
                (mn == "loadClass" || mn == "<init>"))
        ) {
            val nameArg = ev.args.getOrNull(if (dc == "Ljava/lang/Class;") 0 else 1)
            val t = DomainOps.combinedTaint(nameArg, ev.heap)
            if (TaintBits.hasAttackerInput(t)) {
                val tags = DomainOps.combinedSourceTags(nameArg, ev.heap).joinToString(", ")
                recordFinding(
                    DetectedFinding("UNSAFE_REFLECTION", "Untrusted Reflective Class Loading", "Attacker-controlled class/DEX path ($tags) flows into $dc.$mn().", clsDesc, mName, comp, "$dc.$mn($tags)")
                )
            }
        }
    }

    private fun checkPbeParams(
        clsDesc: String,
        mName: String,
        comp: String?,
        saltArg: SymVal,
        iterArg: SymVal,
        heap: PersistentIntMap<HeapObj>
    ) {
        val saltOrigin = TaintBits.byteOriginOf(DomainOps.combinedTaint(saltArg, heap))
        val hasSec = (saltOrigin and TaintBits.BYTE_SECURE_RANDOM) != 0L
        if ((saltOrigin and (TaintBits.BYTE_CONSTANT or TaintBits.BYTE_ZERO_INIT)) != 0L && !hasSec) {
            recordFinding(
                DetectedFinding("WEAK_PBE_PARAMETERS", "Static PBE Salt", "PBE uses a hardcoded/constant salt.", clsDesc, mName, comp, "PBE(<static-salt>) in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()")
            )
        }
        val iters = iterArg.intVal
        if (iters != null && iters <= 1000L) {
            recordFinding(
                DetectedFinding("WEAK_PBE_PARAMETERS", "Low PBE Iteration Count ($iters)", "PBE iteration count ($iters) is too low (<= 1000).", clsDesc, mName, comp, "PBE(iterations=$iters) in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()")
            )
        }
    }

    private fun recordFinding(f: DetectedFinding) {
        val key = "${f.category}|${f.sourceClass}|${f.sourceMethod}|${f.title}"
        findings.putIfAbsent(key, f)
    }

    private fun resolveComponentName(classId: Int): String? {
        resources.componentNameByClassId[classId]?.let { return it }
        var desc = source.classDescriptor(classId)
        while (desc.contains('$')) {
            desc = desc.substring(0, desc.lastIndexOf('$')) + ";"
            val outerId = source.classIdOf(desc)
            if (outerId >= 0) resources.componentNameByClassId[outerId]?.let { return it }
        }
        return null
    }

    private fun isCertValidationApi(dc: String, mn: String): Boolean = when (dc) {
        "Ljavax/net/ssl/X509TrustManager;",
        "Ljavax/net/ssl/X509ExtendedTrustManager;",
        "Landroid/net/http/X509TrustManagerExtensions;" -> mn == "checkServerTrusted"
        "Ljava/security/cert/X509Certificate;",
        "Ljava/security/cert/Certificate;" -> mn == "checkValidity" || mn == "verify"
        "Ljava/security/cert/CertPathValidator;" -> mn == "validate"
        else -> false
    }

    private fun isContextLike(dc: String): Boolean =
        dc == "Landroid/content/Context;" ||
            dc == "Landroid/content/ContextWrapper;" ||
            dc == "Landroid/app/Activity;" ||
            dc == "Landroid/app/Service;" ||
            dc == "Landroid/app/Application;" ||
            dc == "Landroid/app/Fragment;" ||
            dc == "Landroidx/fragment/app/Fragment;"

    companion object {
        private val BROKEN_CIPHERS = setOf(
            "DES", "DESEDE", "3DES", "TRIPLEDES", "RC2", "RC4", "RC5", "ARCFOUR", "BLOWFISH", "IDEA",
            "PBEWITHMD5ANDDES", "PBEWITHSHA1ANDDESEDE", "PBEWITHSHA1ANDRC2_40",
            "PBEWITHSHA1ANDRC2_128", "PBEWITHMD5ANDRC2"
        )
        private val DEFAULT_ECB_BLOCK_CIPHERS = setOf("AES", "DES", "DESEDE", "BLOWFISH", "RC2", "IDEA")
        private val LOG_METHODS = setOf("v", "d", "i", "w", "e", "wtf", "println")
        private val INTENT_SINK_METHODS = setOf(
            "startActivity", "startActivityForResult", "startService", "startForegroundService",
            "sendBroadcast", "sendOrderedBroadcast", "bindService", "setResult"
        )
    }
}
