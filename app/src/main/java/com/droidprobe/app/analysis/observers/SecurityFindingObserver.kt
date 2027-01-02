package com.droidprobe.app.analysis.observers

import com.droidprobe.app.analysis.engine.ChannelStore
import com.droidprobe.app.analysis.engine.DomainOps
import com.droidprobe.app.analysis.engine.HeapObj
import com.droidprobe.app.analysis.engine.ObjFlags
import com.droidprobe.app.analysis.engine.PathCipherSite
import com.droidprobe.app.analysis.engine.PathIvSite
import com.droidprobe.app.analysis.engine.PathSslSocketSite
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

    private class SslSocketAggregation(var site: PathSslSocketSite) {
        var sawVerified = false
        var sawUnverifiedIoUsed = false
        var sawUnverifiedNonEscaped = false
        var emitted = false
    }

    private val findings = LinkedHashMap<String, DetectedFinding>()
    private val digestCalls = LinkedHashSet<ResolvedDigestCall>()
    private val trustManagerStats = HashMap<Int, TrustManagerStats>()
    private val hostnameVerifierStats = HashMap<Int, HostnameVerifierStats>()
    private val ivAggByRoot = HashMap<Int, LinkedHashMap<Int, IvAggregation>>()
    private val sslAggByRoot = HashMap<Int, LinkedHashMap<Int, SslSocketAggregation>>()

    val findingCount: Int get() = findings.size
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

    private fun emitUnverifiedSslSocketFinding(ssl: PathSslSocketSite) {
        val clsDesc = source.classDescriptor(ssl.classId)
        recordFinding(
            DetectedFinding(
                category = "UNVERIFIED_SSL_SOCKET",
                title = "SSLSocket Without Hostname Verification",
                description = "SSLSocketFactory.createSocket() in ${DexBytecodeSource.shortClassName(clsDesc)}.${ssl.methodName}() does not verify the server hostname via HostnameVerifier.verify() or SSLParameters.setEndpointIdentificationAlgorithm(\"HTTPS\"), enabling MitM attacks with any valid CA-signed certificate.",
                sourceClass = clsDesc,
                sourceMethod = ssl.methodName,
                componentName = resolveComponentName(ssl.classId),
                evidence = "SSLSocketFactory.createSocket() without HostnameVerifier.verify() in ${DexBytecodeSource.shortClassName(clsDesc)}.${ssl.methodName}()"
            )
        )
    }

    private fun onPathFinished(ev: ObserverEvent.PathFinishedEvent) {
        // 1. Live streaming for used/escaped weak ciphers & ECB mode, MessageDigest, unverified SSLSockets, and WebSettings
        if (ev.emitSinks) {
            ev.cryptoState.ciphers.forEach { _, site ->
                if (site.used || site.escaped) emitCipherFinding(site)
            }
            ev.cryptoState.digests.forEach { _, dig ->
                val clsDesc = source.classDescriptor(dig.classId)
                digestCalls.add(ResolvedDigestCall(clsDesc, dig.methodName, dig.algo, dig.used || dig.escaped))
            }
            val rootSsls = if (!ev.cryptoState.sslSockets.isEmpty()) {
                sslAggByRoot.getOrPut(ev.rootMethodId) { LinkedHashMap() }
            } else {
                sslAggByRoot[ev.rootMethodId]
            }
            ev.cryptoState.sslSockets.forEach { sslId, ssl ->
                val agg = rootSsls!!.getOrPut(sslId) { SslSocketAggregation(ssl) }
                if (ssl.verified) {
                    agg.sawVerified = true
                } else if (!ev.threwException && !ssl.escaped) {
                    agg.sawUnverifiedNonEscaped = true
                    if (ssl.ioUsed) {
                        agg.sawUnverifiedIoUsed = true
                        if (!agg.emitted) {
                            agg.emitted = true
                            emitUnverifiedSslSocketFinding(ssl)
                        }
                    }
                }
            }
            if (ev.allPathsForRootDone && rootSsls != null) {
                for (agg in rootSsls.values) {
                    if (!agg.emitted && (agg.sawUnverifiedIoUsed || (!agg.sawVerified && agg.sawUnverifiedNonEscaped))) {
                        agg.emitted = true
                        emitUnverifiedSslSocketFinding(agg.site)
                    }
                }
                sslAggByRoot.remove(ev.rootMethodId)
            }
            ev.cryptoState.webSettings.forEach { _, ws ->
                if (!ws.fileAccessDisabled) {
                    val clsDesc = source.classDescriptor(ws.classId)
                    recordFinding(
                        DetectedFinding(
                            category = "WEBVIEW_UNIVERSAL_FILE_ACCESS",
                            title = "WebView Universal File Access Enabled",
                            description = "WebSettings.${ws.apiName}(true) permits file:// pages to read arbitrary app files.",
                            sourceClass = clsDesc,
                            sourceMethod = ws.methodName,
                            componentName = resolveComponentName(ws.classId),
                            evidence = "WebSettings.${ws.apiName}(true)"
                        )
                    )
                }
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

        // 3. Universal TLS properties & @JavascriptInterface sensitive return values
        val mm = source.methodMeta(ev.rootMethodId)
        val clsDesc = source.classDescriptor(ev.rootClassId)

        val isJsBridgeReturn = mm.annotations.any { it.typeDescriptor == "Landroid/webkit/JavascriptInterface;" } ||
            (resources.manifest.targetSdkVersion in 1..16 && mm.isPublic && !mm.isStatic && !mm.isConstructor && channels.isJsBridge(ev.rootClassId))
        if (ev.emitSinks && ev.reachedReturn && !ev.threwException && isJsBridgeReturn) {
            val retTaint = DomainOps.combinedTaint(ev.returnVal, ev.heap)
            if (TaintBits.hasSensitiveData(retTaint)) {
                val tags = DomainOps.combinedSourceTags(ev.returnVal, ev.heap).joinToString(", ")
                recordFinding(
                    DetectedFinding(
                        category = "SENSITIVE_DATA_LEAK",
                        title = "Sensitive Data Exposed via WebView JS Bridge",
                        description = "WebView JS bridge method ${DexBytecodeSource.shortClassName(clsDesc)}.${mm.name}() returns sensitive data ($tags) directly to WebView JavaScript.",
                        sourceClass = clsDesc,
                        sourceMethod = mm.name,
                        componentName = resolveComponentName(ev.rootClassId),
                        evidence = "WebViewJSBridge.${mm.name}() -> addJavascriptInterface($tags)",
                        sensitivityTier = TaintBits.highestSensitivityTier(retTaint)
                    )
                )
            }
        }

        if (mm.name == "checkServerTrusted" &&
            source.isSubclassOf(ev.rootClassId, "Ljavax/net/ssl/X509TrustManager;")
        ) {
            val st = trustManagerStats.getOrPut(ev.rootMethodId) { TrustManagerStats() }
            if (ev.threwException) st.sawThrow = true
            if (ev.reachedReturn) st.sawNormalReturn = true
            if (ev.allPathsForRootDone && !st.emitted &&
                st.sawNormalReturn && !st.sawCertValidationCall
            ) {
                st.emitted = true
                val detail = if (st.sawThrow) {
                    "X509TrustManager.checkServerTrusted() returns normally without validating or inspecting the server certificate chain."
                } else {
                    "X509TrustManager.checkServerTrusted() returns normally without validating the server certificate chain or throwing CertificateException."
                }
                val evText = if (st.sawThrow) {
                    "${DexBytecodeSource.shortClassName(clsDesc)}.checkServerTrusted() returns without certificate validation"
                } else {
                    "${DexBytecodeSource.shortClassName(clsDesc)}.checkServerTrusted() returns without throwing"
                }
                recordFinding(
                    DetectedFinding(
                        category = "INSECURE_TRUST_MANAGER",
                        title = "Empty / Trust-All X509TrustManager",
                        description = detail,
                        sourceClass = clsDesc,
                        sourceMethod = mm.name,
                        componentName = resolveComponentName(ev.rootClassId),
                        evidence = evText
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
            iv.reusedStreamIv -> recordFinding(
                DetectedFinding(
                    category = "STATIC_IV",
                    title = "Reused Nonce/IV in Stream or AEAD Cipher",
                    description = "${iv.apiName} reuses the same unrefreshed IV/nonce byte array across multiple stream/AEAD encryptions, breaking confidentiality.",
                    sourceClass = clsDesc,
                    sourceMethod = iv.methodName,
                    componentName = comp,
                    evidence = "${iv.apiName}(<reused-iv>) in ${DexBytecodeSource.shortClassName(clsDesc)}.${iv.methodName}()"
                )
            )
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

        // Track bootclasspath certificate validation or pinning calls inside X509TrustManager.checkServerTrusted
        if (isCertValidationOrInspectionApi(ev) &&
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
            "Ljavax/crypto/Cipher;" -> {
                if (mn == "init" || mn == "doFinal" || mn == "update" || mn == "wrap" || mn == "unwrap" || mn == "getAlgorithm") {
                    val cid = ev.args.firstOrNull()?.objId ?: -1
                    if (cid >= 0) {
                        ev.cryptoState.ciphers[cid]?.let { emitCipherFinding(it) }
                    }
                    if (mn == "init") {
                        val isStrictlyDecrypt = ev.args.getOrNull(1)?.intVal == 2L
                        if (!isStrictlyDecrypt) {
                            for (k in 2 until ev.args.size) {
                                val pid = ev.args[k].objId
                                if (pid >= 0) {
                                    ev.cryptoState.ivs[pid]?.let { emitIvFinding(it) }
                                }
                            }
                        }
                    }
                }
                return
            }
            "Ljavax/crypto/NullCipher;" -> if (mn == "<init>") {
                recordFinding(
                    DetectedFinding(
                        category = "WEAK_CRYPTO_ALGORITHM",
                        title = "NullCipher Performs No Encryption",
                        description = "javax.crypto.NullCipher is an identity cipher that outputs plaintext unchanged without encryption.",
                        sourceClass = clsDesc,
                        sourceMethod = mName,
                        componentName = comp,
                        evidence = "new NullCipher() in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()"
                    )
                )
                return
            }
            "Ljavax/crypto/SecretKeyFactory;" -> if (mn == "getInstance") {
                val a = DomainOps.stringOf(ev.args.getOrNull(0), ev.heap)?.trim()
                if (a != null) {
                    val u = a.uppercase()
                    val isWeakPbe = u == "PBE" ||
                        (u.startsWith("PBE") && ("DES" in u || "RC2" in u || "RC4" in u || "MD5" in u))
                    if (isWeakPbe) {
                        recordFinding(
                            DetectedFinding(
                                category = "WEAK_CRYPTO_ALGORITHM",
                                title = "Weak PBE Key Derivation Algorithm ($a)",
                                description = "SecretKeyFactory.getInstance(\"$a\") uses a deprecated or broken password-based encryption algorithm.",
                                sourceClass = clsDesc,
                                sourceMethod = mName,
                                componentName = comp,
                                evidence = "SecretKeyFactory.getInstance(\"$a\") in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()"
                            )
                        )
                    }
                }
                return
            }
            "Landroid/security/keystore/KeyGenParameterSpec\$Builder;",
            "Landroid/security/keystore/KeyProtection\$Builder;" -> if (mn == "setBlockModes" && ev.args.size >= 2) {
                val arrVal = ev.args[1]
                val arrObj = if (arrVal.objId >= 0) ev.heap[arrVal.objId] else null
                var hasEcb = false
                if (arrObj != null) {
                    arrObj.arrayElems.forEach { _, elem ->
                        if (DomainOps.stringOf(elem, ev.heap)?.equals("ECB", ignoreCase = true) == true) {
                            hasEcb = true
                        }
                    }
                }
                if (hasEcb) {
                    recordFinding(
                        DetectedFinding(
                            category = "ECB_CIPHER_MODE",
                            title = "Android Keystore Key Configured With ECB Mode",
                            description = "${DexBytecodeSource.shortClassName(dc)}.setBlockModes(\"ECB\") authorizes deterministic ECB block mode on an Android Keystore key.",
                            sourceClass = clsDesc,
                            sourceMethod = mName,
                            componentName = comp,
                            evidence = "${DexBytecodeSource.shortClassName(dc)}.setBlockModes(\"ECB\") in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()"
                        )
                    )
                }
                return
            }
            "Ljava/security/SecureRandom;" -> if ((mn == "setSeed" || mn == "<init>") && ev.args.size >= 2) {
                val seedArg = ev.args[1]
                val seedOrigin = TaintBits.byteOriginOf(DomainOps.combinedTaint(seedArg, ev.heap))
                val hasSec = (seedOrigin and TaintBits.BYTE_SECURE_RANDOM) != 0L
                val isPred = !hasSec && (seedArg.intVal != null ||
                    (seedOrigin and (TaintBits.BYTE_CONSTANT or TaintBits.BYTE_PREDICTABLE_SEED or TaintBits.BYTE_INSECURE_RANDOM)) != 0L)
                if (isPred) {
                    recordFinding(
                        DetectedFinding(
                            category = "PREDICTABLE_PRNG_SEED",
                            title = "Predictable or Low-Entropy SecureRandom Seed",
                            description = "SecureRandom.$mn() is seeded with a constant, static byte array, or non-cryptographic PRNG output.",
                            sourceClass = clsDesc,
                            sourceMethod = mName,
                            componentName = comp,
                            evidence = "SecureRandom.$mn(<predictable-seed>) in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()"
                        )
                    )
                }
                return
            }
            "Ljavax/crypto/spec/SecretKeySpec;" -> if (mn == "<init>" && ev.args.size >= 2) {
                val keyArg = ev.args[1]
                val keyLen = keyArg.objId.takeIf { it >= 0 }?.let { ev.heap[it]?.arrayLength }
                if (keyLen == 0) return
                val keyOrigin = TaintBits.byteOriginOf(DomainOps.combinedTaint(keyArg, ev.heap))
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
            "Ljava/security/KeyPairGenerator;", "Ljavax/crypto/KeyGenerator;", "Ljava/security/AlgorithmParameterGenerator;" -> if (mn == "initialize" || mn == "init") {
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
            "Ljavax/net/ssl/SSLContext;" -> if (mn == "getInstance") {
                val proto = DomainOps.stringOf(ev.args.getOrNull(0), ev.heap)?.trim()
                if (proto != null && proto.uppercase() in WEAK_TLS_PROTOCOLS) {
                    recordFinding(
                        DetectedFinding(
                            category = "WEAK_TLS_PROTOCOL",
                            title = "Deprecated / Insecure SSL/TLS Protocol ($proto)",
                            description = "SSLContext.getInstance(\"$proto\") requests a deprecated, cryptographically weak SSL/TLS protocol.",
                            sourceClass = clsDesc,
                            sourceMethod = mName,
                            componentName = comp,
                            evidence = "SSLContext.getInstance(\"$proto\") in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()"
                        )
                    )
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

        // 3. SMS sinks (sensitive exfiltration & attacker-controlled SMS privilege escalation)
        if ((dc == "Landroid/telephony/SmsManager;" || dc == "Landroid/telephony/gsm/SmsManager;") &&
            (mn == "sendTextMessage" || mn == "sendMultipartTextMessage" || mn == "sendDataMessage")
        ) {
            val destArg = ev.args.getOrNull(1)
            val msgArg = ev.args.getOrNull(3) ?: ev.args.getOrNull(4)
            val destTaint = DomainOps.combinedTaint(destArg, ev.heap)
            val msgTaint = DomainOps.combinedTaint(msgArg, ev.heap)
            if (TaintBits.hasSensitiveData(msgTaint)) {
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
                        sensitivityTier = TaintBits.highestSensitivityTier(msgTaint)
                    )
                )
            }
            if (TaintBits.hasAttackerInput(destTaint) || TaintBits.hasAttackerInput(msgTaint)) {
                val tags = (DomainOps.combinedSourceTags(destArg, ev.heap) + DomainOps.combinedSourceTags(msgArg, ev.heap)).joinToString(", ")
                recordFinding(
                    DetectedFinding(
                        category = "PRIVILEGED_SMS_INJECTION",
                        title = "Attacker-Controlled SMS Dispatch",
                        description = "Untrusted IPC input ($tags) controls destination or message in SmsManager.$mn(), enabling unauthorized SMS sending.",
                        sourceClass = clsDesc,
                        sourceMethod = mName,
                        componentName = comp,
                        evidence = "SmsManager.$mn(<$tags>)"
                    )
                )
            }
            return
        }

        // 4. Network sinks (sensitive data leak & cleartext HTTP leak)
        if ((dc == "Ljava/net/URL;" && mn == "<init>") ||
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
                dc == "Ljava/io/BufferedWriter;" || dc == "Ljava/io/OutputStreamWriter;" || dc == "Ljava/io/Writer;" ||
                dc == "Ljava/io/PrintWriter;" || dc == "Ljava/io/PrintStream;" || dc == "Ljava/io/DataOutputStream;" ||
                dc == "Ljava/io/BufferedOutputStream;") &&
            (mn == "write" || mn == "writeBytes" || mn == "writeUTF" || mn == "writeChars" ||
                mn == "print" || mn == "println" || mn == "append") && ev.args.size >= 2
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
            val isDistinctQuery = dc == "Landroid/database/sqlite/SQLiteDatabase;" && mn == "query" &&
                ev.paramDescriptors.firstOrNull() == "Z"
            val sqlArgIdx = when (mn) {
                "rawQuery", "execSQL" -> 1
                "query" -> if (isDistinctQuery) 4 else 3
                "update" -> 3
                "delete" -> 2
                else -> -1
            }
            val selArgsIdx = when (mn) {
                "query" -> if (isDistinctQuery) 5 else 4
                "update" -> 4
                "delete" -> 3
                else -> -1
            }
            val sqlArg = if (sqlArgIdx >= 0) ev.args.getOrNull(sqlArgIdx) else null
            val t = DomainOps.combinedTaint(sqlArg, ev.heap)
            val selArgs = if (selArgsIdx >= 0) ev.args.getOrNull(selArgsIdx) else null
            val selArgsObj = selArgs?.let { if (it.objId >= 0) ev.heap[it.objId] else null }
            val hasParameterizedArgs = selArgs != null && selArgs.isDefNonNull &&
                (selArgsObj?.arrayLength ?: -1) != 0 &&
                (t and TaintBits.BYTE_CONSTANT) == 0L
            if (TaintBits.hasAttackerInput(t) && (t and TaintBits.SQL_PARAMETERIZED) == 0L && !hasParameterizedArgs) {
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
            } else if ((mn == "rawQuery" || mn == "execSQL") &&
                (t and TaintBits.EDIT_TEXT_INPUT) != 0L &&
                (t and TaintBits.BYTE_CONSTANT) != 0L &&
                (t and TaintBits.SQL_PARAMETERIZED) == 0L
            ) {
                val bindArgs = ev.args.getOrNull(2)
                val bindObj = bindArgs?.let { if (it.objId >= 0) ev.heap[it.objId] else null }
                val hasBindArgs = bindArgs != null && !bindArgs.isDefNull &&
                    (bindObj == null || (bindObj.arrayLength ?: -1) != 0)
                if (!hasBindArgs) {
                    val tags = DomainOps.combinedSourceTags(sqlArg, ev.heap).joinToString(", ")
                    recordFinding(
                        DetectedFinding(
                            category = "RAW_SQL_INJECTION",
                            title = "Unparameterized SQL Query from User Input",
                            description = "User input ($tags) is concatenated directly into raw SQL in $dc.$mn() without bind parameters.",
                            sourceClass = clsDesc,
                            sourceMethod = mName,
                            componentName = comp,
                            evidence = "$dc.$mn($tags)"
                        )
                    )
                }
            }
            return
        }

        // 7. Intent Redirection, Result Proxy, URI Permission Grant Proxy, Implicit Intent Leak, Implicit Service Start, External APK Install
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

            // Implicit custom-action Service start/bind can be hijacked by any third-party Service
            if ((mn == "startService" || mn == "startForegroundService" || mn == "bindService") &&
                !isExplicitPinned && !isIncomingIntentObj
            ) {
                val actionStr = DomainOps.stringOf(intentObj?.fields?.get("\$action"), ev.heap)
                if (actionStr != null &&
                    !actionStr.startsWith("android.") &&
                    !actionStr.startsWith("com.android.") &&
                    !actionStr.startsWith("androidx.")
                ) {
                    recordFinding(
                        DetectedFinding(
                            category = "IMPLICIT_SERVICE_START",
                            title = "Implicit Service Intent ($mn)",
                            description = "$mn() uses an implicit Intent with custom action '$actionStr' without pinning a target package or component, allowing service hijacking.",
                            sourceClass = clsDesc,
                            sourceMethod = mName,
                            componentName = comp,
                            evidence = "$mn(action=$actionStr)"
                        )
                    )
                }
            }

            // Installing an APK from world-writable external storage allows local tampering/hijacking
            if (mn == "startActivity" || mn == "startActivityForResult") {
                val mimeStr = DomainOps.stringOf(intentObj?.fields?.get("\$mime"), ev.heap)
                if (mimeStr.equals("application/vnd.android.package-archive", ignoreCase = true)) {
                    val dataVal = intentObj?.fields?.get("\$data")
                    val dataObj = dataVal?.let { if (it.objId >= 0) ev.heap[it.objId] else null }
                    if (((dataObj?.flags ?: 0) and ObjFlags.FILE_EXTERNAL) != 0) {
                        recordFinding(
                            DetectedFinding(
                                category = "EXTERNAL_STORAGE_APK_INSTALL",
                                title = "APK Installed from External Storage",
                                description = "Activity launches package installer with an APK URI located on world-writable external storage.",
                                sourceClass = clsDesc,
                                sourceMethod = mName,
                                componentName = comp,
                                evidence = "$mn(application/vnd.android.package-archive, external-storage)"
                            )
                        )
                    }
                }
            }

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

        // 8. WebView URL injection, universal file access & SSL error bypass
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
        if (dc == "Landroid/webkit/SslErrorHandler;" && mn == "proceed") {
            recordFinding(
                DetectedFinding(
                    category = "WEBVIEW_SSL_ERROR_PROCEED",
                    title = "WebView Ignores TLS Certificate Errors",
                    description = "SslErrorHandler.proceed() ignores TLS/SSL certificate validation failures, enabling MitM attacks.",
                    sourceClass = clsDesc,
                    sourceMethod = mName,
                    componentName = comp,
                    evidence = "SslErrorHandler.proceed() in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()"
                )
            )
            return
        }

        // 9. Command Injection & Sensitive Data Passed to OS Process
        if ((dc == "Ljava/lang/Runtime;" && mn == "exec") ||
            (dc == "Ljava/lang/ProcessBuilder;" && (mn == "<init>" || mn == "command"))
        ) {
            val cmdArg = ev.args.getOrNull(1)
            val envArg = if (dc == "Ljava/lang/Runtime;" && mn == "exec") ev.args.getOrNull(2) else null
            val t = DomainOps.combinedTaint(cmdArg, ev.heap) or DomainOps.combinedTaint(envArg, ev.heap)
            val tags = (DomainOps.combinedSourceTags(cmdArg, ev.heap) + DomainOps.combinedSourceTags(envArg, ev.heap)).joinToString(", ")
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
            return
        }

        // 12. Mutable Empty / Implicit PendingIntent (privilege escalation & intent hijacking)
        if (dc == "Landroid/app/PendingIntent;" &&
            (mn == "getActivity" || mn == "getService" || mn == "getForegroundService" || mn == "getBroadcast") &&
            ev.args.size >= 4
        ) {
            val flagsVal = ev.args[3].intVal
            val isImmutable = flagsVal != null && (flagsVal and 0x04000000L) != 0L
            val hasExplicitMutable = flagsVal != null && (flagsVal and 0x02000000L) != 0L
            val isMutable = !isImmutable && (
                hasExplicitMutable ||
                    (flagsVal != null && resources.manifest.targetSdkVersion in 0..30)
                )
            if (isMutable) {
                val intentVal = ev.args[2]
                val intentObj = if (intentVal.objId >= 0) ev.heap[intentVal.objId] else null
                if (intentObj != null) {
                    val compField = intentObj.fields["\$compClass"]
                    val pkgField = intentObj.fields["\$pkg"]
                    val isExplicit = compField != null || pkgField != null ||
                        (intentObj.flags and ObjFlags.INTENT_EXPLICIT) != 0
                    if (!isExplicit) {
                        val hasAction = intentObj.fields["\$action"] != null
                        val hasData = intentObj.fields["\$data"] != null
                        val isEmptyIntent = !hasAction && !hasData
                        val hasExtras = intentObj.mapEntries.isNotEmpty() || intentObj.mapUnknown != null
                        if (isEmptyIntent || hasExtras || hasExplicitMutable) {
                            val reason = when {
                                isEmptyIntent -> "empty base Intent"
                                hasExtras -> "implicit base Intent with extras"
                                else -> "implicit base Intent with FLAG_MUTABLE"
                            }
                            recordFinding(
                                DetectedFinding(
                                    category = "UNSAFE_PENDING_INTENT",
                                    title = if (isEmptyIntent) "Mutable PendingIntent Wraps Empty Intent" else "Mutable Implicit PendingIntent",
                                    description = "PendingIntent.$mn() creates a mutable PendingIntent wrapping an $reason, enabling unauthorized component launch or intent hijacking.",
                                    sourceClass = clsDesc,
                                    sourceMethod = mName,
                                    componentName = comp,
                                    evidence = "PendingIntent.$mn($reason, flags=0x${flagsVal.toString(16)})"
                                )
                            )
                        }
                    }
                }
            }
            return
        }

        // 13. Broken Runtime Permission Checks (check/enforce*Permission outside active Binder IPC)
        if (isContextLike(dc) &&
            (mn == "checkCallingOrSelfPermission" || mn == "enforceCallingOrSelfPermission" ||
                mn == "checkPermission" || mn == "enforcePermission")
        ) {
            val rootName = source.methodMeta(ev.rootMethodId).name
            val permStr = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
            val broken = when (mn) {
                "enforceCallingOrSelfPermission" -> rootName in NON_BINDER_CALLBACKS
                "checkCallingOrSelfPermission" -> rootName in NON_BINDER_IPC_CALLBACKS &&
                    resources.isExportedComponent(ev.rootClassId) &&
                    (permStr in resources.manifest.customPermissionProtectionLevels ||
                        (permStr != null && !permStr.startsWith("android.permission.")))
                "checkPermission", "enforcePermission" -> {
                    val pidTags = DomainOps.combinedSourceTags(ev.args.getOrNull(2), ev.heap)
                    val uidTags = DomainOps.combinedSourceTags(ev.args.getOrNull(3), ev.heap)
                    rootName in NON_BINDER_CALLBACKS &&
                        ("Binder.getCallingPid()" in pidTags || "Binder.getCallingUid()" in uidTags)
                }
                else -> false
            }
            if (broken) {
                recordFinding(
                    DetectedFinding(
                        category = "BROKEN_PERMISSION_CHECK",
                        title = "Ineffective Caller Permission Check ($mn)",
                        description = "$mn(${permStr ?: "..."}) is called inside non-Binder callback $rootName(), where caller identity falls back to this app's own PID/UID.",
                        sourceClass = clsDesc,
                        sourceMethod = mName,
                        componentName = comp,
                        evidence = "$mn(${permStr ?: ""}) in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()"
                    )
                )
            }
            return
        }

        // 14. Sticky Broadcasts (deprecated, readable & modifiable by any app)
        if (isContextLike(dc) &&
            (mn == "sendStickyBroadcast" || mn == "sendStickyOrderedBroadcast" || mn == "sendStickyBroadcastAsUser")
        ) {
            recordFinding(
                DetectedFinding(
                    category = "STICKY_BROADCAST",
                    title = "Insecure Sticky Broadcast ($mn)",
                    description = "$mn() sends a sticky broadcast that can be read or forged by any application.",
                    sourceClass = clsDesc,
                    sourceMethod = mName,
                    componentName = comp,
                    evidence = "$mn() in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()"
                )
            )
            return
        }

        // 15. World-readable / world-writable storage modes (MODE_WORLD_READABLE = 1, MODE_WORLD_WRITEABLE = 2)
        if (isContextLike(dc) && (mn == "getSharedPreferences" || mn == "openFileOutput") && ev.args.size >= 3) {
            val mode = ev.args[2].intVal
            if (mode != null && (mode and 0x3L) != 0L) {
                val targetName = DomainOps.stringOf(ev.args[1], ev.heap) ?: "<dynamic>"
                val modeDesc = buildList {
                    if ((mode and 0x1L) != 0L) add("MODE_WORLD_READABLE")
                    if ((mode and 0x2L) != 0L) add("MODE_WORLD_WRITEABLE")
                }.joinToString(" | ")
                recordFinding(
                    DetectedFinding(
                        category = "WORLD_READABLE_WRITABLE_STORAGE",
                        title = "World-Accessible Storage Mode ($modeDesc)",
                        description = "$mn(\"$targetName\", $modeDesc) exposes app-private storage to any installed application.",
                        sourceClass = clsDesc,
                        sourceMethod = mName,
                        componentName = comp,
                        evidence = "$mn(\"$targetName\", $modeDesc) in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()"
                    )
                )
            }
            return
        }

        // 16. Unencrypted private key or credential written to plain SharedPreferences
        if (dc == "Landroid/content/SharedPreferences\$Editor;" &&
            (mn == "putString" || mn == "putStringSet") &&
            ev.args.size >= 3
        ) {
            val editorObj = ev.args[0].objId.takeIf { it >= 0 }?.let { ev.heap[it] }
            if (editorObj != null && (editorObj.flags and ObjFlags.SHARED_PREFS) != 0) {
                val valArg = ev.args[2]
                val prefKey = DomainOps.stringOf(ev.args[1], ev.heap) ?: "<key>"
                val hasPrivateKey = containsPemPrivateKey(valArg, ev.heap)
                val valTaint = DomainOps.combinedTaint(valArg, ev.heap)
                if (hasPrivateKey || (valTaint and TaintBits.SENSITIVE_CREDENTIAL) != 0L) {
                    val detail = if (hasPrivateKey) "PEM private key" else DomainOps.combinedSourceTags(valArg, ev.heap).joinToString(", ")
                    recordFinding(
                        DetectedFinding(
                            category = "SENSITIVE_DATA_LEAK",
                            title = "Unencrypted Secret Stored in SharedPreferences",
                            description = "SharedPreferences.Editor.$mn(\"$prefKey\", ...) stores unencrypted sensitive material ($detail) in plain XML SharedPreferences.",
                            sourceClass = clsDesc,
                            sourceMethod = mName,
                            componentName = comp,
                            evidence = "SharedPreferences.Editor.$mn(\"$prefKey\", $detail) in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()",
                            sensitivityTier = 0
                        )
                    )
                }
            }
            return
        }
    }

    private fun containsPemPrivateKey(v: SymVal?, heap: PersistentIntMap<HeapObj>): Boolean {
        if (v == null) return false
        fun isPem(s: String?): Boolean = s != null && "-----BEGIN " in s && "PRIVATE KEY-----" in s
        if (isPem(DomainOps.stringOf(v, heap))) return true
        val obj = v.objId.takeIf { it >= 0 }?.let { heap[it] } ?: return false
        for (elem in obj.listEntries) {
            if (isPem(DomainOps.stringOf(elem, heap))) return true
        }
        for (elem in obj.mapEntries.values) {
            if (isPem(DomainOps.stringOf(elem, heap))) return true
        }
        return false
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
        val saltLen = saltArg.objId.takeIf { it >= 0 }?.let { heap[it]?.arrayLength }
        if (saltLen != null && saltLen in 0 until 8) {
            recordFinding(
                DetectedFinding("WEAK_PBE_PARAMETERS", "Short PBE Salt ($saltLen bytes)", "PBE salt length ($saltLen bytes) is shorter than the 8-byte (64-bit) minimum.", clsDesc, mName, comp, "PBE(saltLength=$saltLen) in ${DexBytecodeSource.shortClassName(clsDesc)}.$mName()")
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

    private fun isCertValidationOrInspectionApi(ev: ObserverEvent.InvokeEvent): Boolean {
        val dc = ev.calleeOwner
        val mn = ev.calleeName
        when (dc) {
            "Ljavax/net/ssl/X509TrustManager;",
            "Ljavax/net/ssl/X509ExtendedTrustManager;",
            "Landroid/net/http/X509TrustManagerExtensions;" -> if (mn == "checkServerTrusted") return true
            "Ljava/security/cert/X509Certificate;",
            "Ljava/security/cert/Certificate;" -> if (mn in CERT_INSPECTION_METHODS) return true
            "Ljava/security/cert/CertPathValidator;" -> if (mn == "validate") return true
            "Ljava/security/cert/CertPathBuilder;" -> if (mn == "build") return true
            "Ljavax/net/ssl/TrustManagerFactory;" -> if (mn == "getTrustManagers") return true
            "Ljava/security/KeyStore;" ->
                if (mn == "getCertificate" || mn == "getCertificateAlias" || mn == "getCertificateChain" || mn == "aliases") return true
            "Ljava/lang/Object;" -> if (mn == "equals") {
                val recvCls = ev.args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ev.heap[it]?.concreteClassId ?: -1 } ?: -1
                val argCls = ev.args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { ev.heap[it]?.concreteClassId ?: -1 } ?: -1
                if ((recvCls >= 0 && source.isSubclassOf(recvCls, "Ljava/security/cert/Certificate;")) ||
                    (argCls >= 0 && source.isSubclassOf(argCls, "Ljava/security/cert/Certificate;"))
                ) return true
            }
        }
        val calleeCid = source.classIdOf(dc)
        if (calleeCid < 0 || !source.isDefinedInDex(calleeCid)) {
            if (ev.paramDescriptors.any { it.contains("Certificate;") || it.contains("TrustManager;") }) {
                return true
            }
        }
        return false
    }

    private fun isContextLike(dc: String): Boolean {
        if (dc == "Landroid/content/Context;" ||
            dc == "Landroid/content/ContextWrapper;" ||
            dc == "Landroid/app/Activity;" ||
            dc == "Landroid/app/Service;" ||
            dc == "Landroid/app/Application;" ||
            dc == "Landroid/app/Fragment;"
        ) return true
        val cid = source.classIdOf(dc)
        return cid >= 0 && (
            source.isSubclassOf(cid, "Landroid/content/Context;") ||
                source.isSubclassOf(cid, "Landroid/app/Activity;") ||
                source.isSubclassOf(cid, "Landroid/app/Service;") ||
                source.isSubclassOf(cid, "Landroid/app/Application;")
            )
    }

    companion object {
        private val BROKEN_CIPHERS = setOf(
            "DES", "DESEDE", "3DES", "TRIPLEDES", "RC2", "RC4", "RC5", "ARCFOUR", "BLOWFISH", "IDEA",
            "PBEWITHMD5ANDDES", "PBEWITHSHA1ANDDESEDE", "PBEWITHSHA1ANDRC2_40",
            "PBEWITHSHA1ANDRC2_128", "PBEWITHMD5ANDRC2"
        )
        private val DEFAULT_ECB_BLOCK_CIPHERS = setOf("AES", "DES", "DESEDE", "BLOWFISH", "RC2", "IDEA")
        private val WEAK_TLS_PROTOCOLS = setOf(
            "SSL", "SSLV2", "SSLV3", "SSLV2HELLO", "TLSV1", "TLSV1.0", "TLSV1.1"
        )
        private val CERT_INSPECTION_METHODS = setOf(
            "checkValidity", "verify", "getEncoded", "getPublicKey",
            "getSubjectDN", "getSubjectX500Principal", "getIssuerDN", "getIssuerX500Principal",
            "getSerialNumber", "getSignature", "getTBSCertificate", "getSubjectAlternativeNames",
            "getNotBefore", "getNotAfter", "getExtensionValue", "getBasicConstraints",
            "getKeyUsage", "getExtendedKeyUsage", "equals"
        )
        private val LOG_METHODS = setOf("v", "d", "i", "w", "e", "wtf", "println")
        private val INTENT_SINK_METHODS = setOf(
            "startActivity", "startActivityForResult", "startService", "startForegroundService",
            "sendBroadcast", "sendOrderedBroadcast", "bindService", "setResult"
        )
        private val NON_BINDER_IPC_CALLBACKS = setOf(
            "onStartCommand", "onHandleIntent", "onHandleWork", "onReceive"
        )
        private val NON_BINDER_CALLBACKS = NON_BINDER_IPC_CALLBACKS + setOf(
            "onCreate", "onStart", "onResume", "onNewIntent", "onClick"
        )
    }
}
