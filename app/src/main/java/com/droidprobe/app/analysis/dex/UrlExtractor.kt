package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.iface.value.ArrayEncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.droidprobe.app.analysis.dex.DexUtils.firstParamReg
import com.droidprobe.app.analysis.dex.DexUtils.methodSignatureKey
import com.droidprobe.app.analysis.dex.DexUtils.parameterWordToReg
import com.droidprobe.app.data.model.ApiEndpoint
import com.droidprobe.app.data.model.SensitiveString

private val PRINTF_SPECIFIER_REGEX = Regex("""%(?:\d+\$)?(?:[-+# 0,(]*\d*(?:\.\d+)?)?[sdflLx]""")

/**
 * Extracts API endpoints from DEX bytecode using multiple strategies:
 * 1. Retrofit annotations (@GET, @POST, @HTTP, @Url, etc.) — including R8-obfuscated annotations,
 *    builders, 1-hop baseUrl getters, call-site @Url path resolution, and credential-param key extraction
 * 2. OkHttp Request.Builder (url, method/post/put/delete/patch, headers) & HttpUrl.Builder (incl. R8-obfuscated)
 * 3. java.net.URL + HttpURLConnection (setRequestMethod, setRequestProperty/addRequestProperty, String.format/StringBuilder URLs)
 * 4. StringBuilder concatenation & Uri.Builder chains
 * 5. String.format() calls (with CFG Object[] arg substitution) & field URL templates
 * 6. Literal URL strings (fallback via StringConstantCollector)
 */
class UrlExtractor(
    private val taintEngine: InterproceduralTaintEngine
) {
    private val classIndex: Map<String, DexBackedClassDef> get() = taintEngine.classIndex

    private sealed class UriPathSegment {
        data class Literal(val value: String) : UriPathSegment()
        data class MethodCall(val methodRef: MethodReference) : UriPathSegment()
    }

    private data class UriBuilderState(
        val baseUri: String,
        val pathSegments: List<UriPathSegment> = emptyList(),
        val appliedPathSites: Set<Int> = emptySet(),
        val pathConflicted: Boolean = false,
        val queryParams: Set<String> = emptySet(),
        val queryParamValues: Map<String, Set<String>> = emptyMap()
    )

    internal data class HttpUrlBuilderState(
        val schemes: Set<String> = emptySet(),
        val hosts: Set<String> = emptySet(),
        val ports: Set<Int> = emptySet(),
        val pathSegments: List<String> = emptyList(),
        val appliedPathSites: Set<Int> = emptySet(),
        val pathConflicted: Boolean = false,
        val queryParams: Set<String> = emptySet(),
        val queryParamValues: Map<String, Set<String>> = emptyMap()
    )

    private data class RetrofitFactoryWrapper(
        val urlWordOffset: Int,
        val classWordOffset: Int
    )

    private data class RetrofitMethodMeta(
        val interfaceClass: String,
        val methodName: String,
        val httpMethod: String?,
        val declaredPath: String,
        val isDynamicUrl: Boolean,
        val urlParamWordOffset: Int?,
        val credentialParams: List<Pair<Int, String>>, // (wordOffset, header/query param name)
        val endpointTemplate: ApiEndpoint
    )

    private data class DynamicUrlDiscovery(
        val fullUrl: String,
        val baseUrl: String,
        val path: String,
        val queryParams: Set<String> = emptySet(),
        val queryParamExamples: Map<String, Set<String>> = emptyMap()
    )

    private data class SinkKeyEntry(
        val value: String,
        val sourceClass: String,
        val associatedUrls: MutableSet<String> = linkedSetOf()
    )

    // Retrofit base URLs discovered in Pass 1.5 (builder class → baseUrl)
    private val retrofitBaseUrls = mutableMapOf<String, String>()
    // Retrofit interface → baseUrls mapping (from create() / factory wrapper / 1-hop getter analysis)
    private val retrofitInterfaceBaseUrls = mutableMapOf<String, MutableSet<String>>()

    // Pass 1.5 Retrofit interface method metadata keyed by "Liface;->name(params)"
    private val retrofitMethodMeta = mutableMapOf<String, RetrofitMethodMeta>()
    // Retrofit interface method signature -> resolved full URL(s) for flow analysis
    private val retrofitMethodUrls = mutableMapOf<String, MutableSet<String>>()
    // Call-site resolved paths/URLs for @Url Retrofit methods
    private val dynamicUrlDiscoveries = mutableMapOf<String, MutableList<DynamicUrlDiscovery>>()

    // Sink-discovered public API keys (from credential-named HTTP headers/query params/Retrofit args)
    private val sinkDiscoveredKeys = linkedMapOf<String, SinkKeyEntry>()

    // Caches for 1-2 hop String getter & instance field initializer resolution
    private val stringGetterReturnCache = mutableMapOf<String, List<String>>()
    private val instanceStringFieldCache = mutableMapOf<String, List<String>>()

    // All discovered endpoints, keyed by httpMethod|fullUrl|sourceClass for dedup
    private val endpoints = mutableMapOf<String, ApiEndpoint>()
    // Tracks "fullUrl|sourceClass" already emitted by any strategy (for addLiteralUrls dedup)
    private val seenUrlByClass = mutableSetOf<String>()

    // Dynamically populated via R8 structural fingerprinting (seeded with unobfuscated Retrofit 2 types)
    private val retrofitAnnotations = mutableMapOf<String, String?>(
        "Lretrofit2/http/GET;" to "GET",
        "Lretrofit2/http/POST;" to "POST",
        "Lretrofit2/http/PUT;" to "PUT",
        "Lretrofit2/http/DELETE;" to "DELETE",
        "Lretrofit2/http/PATCH;" to "PATCH",
        "Lretrofit2/http/HEAD;" to "HEAD",
        "Lretrofit2/http/OPTIONS;" to "OPTIONS",
        "Lretrofit2/http/HTTP;" to null
    )
    private val httpAnnotationElementNames = mutableMapOf<String, Pair<String, String>>(
        "Lretrofit2/http/HTTP;" to ("method" to "path")
    )
    private val headersAnnotationTypes = mutableSetOf("Lretrofit2/http/Headers;")
    private val retrofitParamAnnotations = mutableMapOf(
        "Lretrofit2/http/Url;" to "url",
        "Lretrofit2/http/Query;" to "query",
        "Lretrofit2/http/Path;" to "path",
        "Lretrofit2/http/Header;" to "header",
        "Lretrofit2/http/HeaderMap;" to "headermap",
        "Lretrofit2/http/Field;" to "field",
        "Lretrofit2/http/Body;" to "body",
        "Lretrofit2/http/Part;" to "part",
        "Lretrofit2/http/PartMap;" to "partmap",
        "Lretrofit2/http/FieldMap;" to "fieldmap",
        "Lretrofit2/http/QueryMap;" to "querymap"
    )

    // Fingerprinted Retrofit Builder / create / factory wrapper signatures
    private val retrofitBaseUrlMethods = mutableSetOf("Lretrofit2/Retrofit\$Builder;->baseUrl")
    private val retrofitCreateMethods = mutableSetOf("Lretrofit2/Retrofit;->create")
    private val retrofitFactoryWrappers = mutableMapOf<String, RetrofitFactoryWrapper>()

    // Fingerprinted OkHttp Request$Builder methods (also exposed to SensitiveStringFlowAnalyzer)
    private val okhttpRequestBuilderClasses = mutableSetOf("Lokhttp3/Request\$Builder;")
    private val okhttpUrlMethods = mutableSetOf("Lokhttp3/Request\$Builder;->url")
    private val okhttpHeaderMethods = mutableSetOf(
        "Lokhttp3/Request\$Builder;->addHeader",
        "Lokhttp3/Request\$Builder;->header"
    )
    private val okhttpMethodMethods = mutableSetOf("Lokhttp3/Request\$Builder;->method")

    private var fingerprinted = false

    // Source type priority for dedup: higher = preferred
    private val sourceTypePriority = mapOf(
        "retrofit" to 5,
        "okhttp" to 4,
        "uri_builder" to 4,
        "http_url_connection" to 3,
        "string_format" to 3,
        "concatenation" to 2,
        "literal" to 1
    )

    private val HTTP_VERBS = setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
    private val PART_ENCODING_DEFAULTS = setOf("binary", "8bit", "7bit", "quoted-printable", "base64")

    fun getDiscoveredOkHttpHeaderMethods(): Set<String> = okhttpHeaderMethods.toSet()
    fun getDiscoveredOkHttpUrlMethods(): Set<String> = okhttpUrlMethods.toSet()
    fun getRetrofitMethodUrls(): Map<String, Set<String>> = retrofitMethodUrls.mapValues { it.value.toSet() }
    fun getSinkDiscoveredKeys(): List<SensitiveString> = sinkDiscoveredKeys.values.map { entry ->
        SensitiveString(
            value = entry.value,
            category = "API Key",
            sourceClass = entry.sourceClass,
            associatedUrls = entry.associatedUrls.sorted()
        )
    }

    /**
     * Pass 1.4: Structurally fingerprint R8-obfuscated Retrofit 2 annotations/builders/factories
     * and OkHttp Request.Builder methods using invariant runtime error strings & method shapes.
     */
    fun fingerprintHttpLibraries() {
        if (fingerprinted) return
        fingerprinted = true

        val retrofitParseMethods = mutableListOf<Pair<DexBackedMethod, MethodImplementation>>()

        // Step A: Find Retrofit Builder.baseUrl, Retrofit.create, RequestFactory parse methods, and OkHttp Request.Builder
        for (classDef in classIndex.values) {
            if (DexUtils.isFrameworkClass(classDef.type)) continue

            for (method in classDef.methods) {
                val impl = method.implementation ?: continue
                var hasBaseUrlNull = false
                var hasBaseUrlEndSlash = false
                var hasApiDeclsInterfaces = false
                var hasProxyNewInstance = false
                var hasRetrofitParseMarker = false
                var hasMethodEmpty = false
                var hasMustNotHaveBody = false

                for (instr in impl.instructions) {
                    if (instr !is ReferenceInstruction) continue
                    when (val ref = instr.reference) {
                        is StringReference -> {
                            when (val s = ref.string) {
                                "baseUrl == null" -> hasBaseUrlNull = true
                                "baseUrl must end in /: " -> hasBaseUrlEndSlash = true
                                "API declarations must be interfaces." -> hasApiDeclsInterfaces = true
                                "method.isEmpty() == true" -> hasMethodEmpty = true
                                " must not have a request body." -> hasMustNotHaveBody = true
                                else -> {
                                    if (s.startsWith("baseUrl must end in /")) hasBaseUrlEndSlash = true
                                    if (s.startsWith("HTTP method annotation is required") ||
                                        s.startsWith("@Headers value must be in the form") ||
                                        s.startsWith("@Path parameter name must match") ||
                                        s == "@Body parameters cannot be used with form or multi-part encoding."
                                    ) {
                                        hasRetrofitParseMarker = true
                                    }
                                }
                            }
                        }
                        is MethodReference -> {
                            if (ref.definingClass == "Ljava/lang/reflect/Proxy;" && ref.name == "newProxyInstance") {
                                hasProxyNewInstance = true
                            }
                        }
                    }
                }

                // Obfuscated Retrofit$Builder.baseUrl(String)
                if (hasBaseUrlNull && hasBaseUrlEndSlash &&
                    method.parameterTypes.size == 1 &&
                    method.parameterTypes[0].toString() == "Ljava/lang/String;"
                ) {
                    retrofitBaseUrlMethods.add("${classDef.type}->${method.name}")
                    DexDebugLog.log("[UrlExtractor] Fingerprinted Retrofit baseUrl: ${classDef.type}->${method.name}")
                }

                // Obfuscated Retrofit.create(Class)
                if ((hasApiDeclsInterfaces || hasProxyNewInstance) &&
                    method.parameterTypes.size == 1 &&
                    method.parameterTypes[0].toString() == "Ljava/lang/Class;"
                ) {
                    retrofitCreateMethods.add("${classDef.type}->${method.name}")
                    DexDebugLog.log("[UrlExtractor] Fingerprinted Retrofit create: ${classDef.type}->${method.name}")
                }

                // Obfuscated Retrofit RequestFactory$Builder parseMethodAnnotation / parseParameterAnnotation
                if (hasRetrofitParseMarker) {
                    retrofitParseMethods.add(method to impl)
                }

                // Obfuscated OkHttp Request$Builder.method(String, RequestBody)
                if (hasMethodEmpty && hasMustNotHaveBody &&
                    method.parameterTypes.size == 2 &&
                    method.parameterTypes[0].toString() == "Ljava/lang/String;"
                ) {
                    okhttpRequestBuilderClasses.add(classDef.type)
                    okhttpMethodMethods.add("${classDef.type}->${method.name}")
                    fingerprintOkHttpBuilderClass(classDef)
                    DexDebugLog.log("[UrlExtractor] Fingerprinted OkHttp Request.Builder: ${classDef.type}")
                }
            }
        }

        // Step B: Analyze fingerprinted Retrofit parse methods to recover obfuscated annotation types
        for ((method, impl) in retrofitParseMethods) {
            fingerprintRetrofitAnnotationsFromMethod(impl, taintEngine.getMethodContext(method))
        }

        // Step C: Detect app-defined Retrofit factory wrappers (e.g. createApi(Builder, String baseUrl, Class iface))
        for (classDef in classIndex.values) {
            if (DexUtils.isFrameworkClass(classDef.type)) continue
            for (method in classDef.methods) {
                val impl = method.implementation ?: continue
                val params = method.parameterTypes
                if (params.size < 2) continue
                val hasString = params.any { it.toString() == "Ljava/lang/String;" }
                val hasClass = params.any { it.toString() == "Ljava/lang/Class;" }
                if (!hasString || !hasClass) continue

                // Fast pre-check before building MethodContext / CFG
                var callsBaseUrl = false
                for (instr in impl.instructions) {
                    val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if ("${ref.definingClass}->${ref.name}" in retrofitBaseUrlMethods) {
                        callsBaseUrl = true
                        break
                    }
                }
                if (!callsBaseUrl) continue

                val firstReg = firstParamReg(method, impl)
                if (firstReg < 0) continue

                val isStatic = (method.accessFlags and 0x0008) != 0
                val initialStringParams = mutableMapOf<Int, Int>()
                val initialClassParams = mutableMapOf<Int, Int>()
                var wordOff = if (isStatic) 0 else 1
                for (pt in params) {
                    val s = pt.toString()
                    val reg = firstReg + wordOff
                    when (s) {
                        "Ljava/lang/String;" -> initialStringParams[reg] = wordOff
                        "Ljava/lang/Class;" -> initialClassParams[reg] = wordOff
                    }
                    wordOff += if (s == "J" || s == "D") 2 else 1
                }

                val ctx = taintEngine.getMethodContext(method) ?: continue
                val instructions = ctx.instructions
                if (instructions.isEmpty()) continue
                val feasibleFlow = ctx.feasibleFlow
                val cfgStringParams = ctx.cfg.computeParamRegisters(initialStringParams)
                val cfgClassParams = ctx.cfg.computeParamRegisters(initialClassParams)

                var matchedUrlWordOff: Int? = null
                var matchedClassWordOff: Int? = null

                for ((i, instr) in instructions.withIndex()) {
                    if (!feasibleFlow.reachable[i]) continue
                    if (instr !is ReferenceInstruction) continue
                    val ref = instr.reference as? MethodReference ?: continue
                    val key = "${ref.definingClass}->${ref.name}"
                    if (key in retrofitBaseUrlMethods) {
                        val argReg = DexUtils.getArgReg(instr, 1)
                        val off = argReg?.let { cfgStringParams[i]?.get(it) }
                        if (off != null) matchedUrlWordOff = off
                    }
                    if (key in retrofitCreateMethods) {
                        val argReg = DexUtils.getArgReg(instr, 1)
                        val off = argReg?.let { cfgClassParams[i]?.get(it) }
                        if (off != null) matchedClassWordOff = off
                    }
                }

                // If wrapper forwards String to baseUrl and takes a Class param (even if create() was inlined)
                if (matchedUrlWordOff != null) {
                    val clsOff = matchedClassWordOff
                        ?: if (initialClassParams.size == 1) initialClassParams.values.first() else null
                    if (clsOff != null) {
                        val sig = methodSignatureKey(classDef.type, method.name, params)
                        retrofitFactoryWrappers[sig] = RetrofitFactoryWrapper(matchedUrlWordOff, clsOff)
                        DexDebugLog.log("[UrlExtractor] Fingerprinted Retrofit factory wrapper: $sig (url=$matchedUrlWordOff, cls=$clsOff)")
                    }
                }
            }
        }
    }

    private fun fingerprintOkHttpBuilderClass(classDef: DexBackedClassDef) {
        for (m in classDef.methods) {
            val params = m.parameterTypes.map { it.toString() }
            if (params == listOf("Ljava/lang/String;")) {
                val impl = m.implementation ?: continue
                var hasWs = false
                var hasHttp = false
                for (instr in impl.instructions) {
                    val s = ((instr as? ReferenceInstruction)?.reference as? StringReference)?.string ?: continue
                    if (s == "ws:" || s == "wss:" || s.startsWith("ws:")) hasWs = true
                    if (s == "http:" || s == "https:" || s.startsWith("http:")) hasHttp = true
                }
                if (hasWs && hasHttp) {
                    okhttpUrlMethods.add("${classDef.type}->${m.name}")
                }
            } else if (params == listOf("Ljava/lang/String;", "Ljava/lang/String;")) {
                okhttpHeaderMethods.add("${classDef.type}->${m.name}")
            }
        }
    }

    /**
     * Recover obfuscated Retrofit annotation types from `RequestFactory$Builder`'s
     * `instance-of` dispatch chains using CFG string tracking and true-branch scoping.
     */
    internal fun getRetrofitAnnotationsSnapshot(): Map<String, String?> = retrofitAnnotations.toMap()

    internal fun fingerprintRetrofitAnnotationsFromMethod(
        impl: MethodImplementation,
        ctx: MethodContext? = null
    ) {
        val instructions = ctx?.instructions ?: impl.instructions.toList()
        if (instructions.isEmpty()) return

        val cfg by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks) }

        // Build code-unit address -> instruction index lookup for branch target resolution
        val addrToIdx = HashMap<Int, Int>(instructions.size)
        val idxToAddr = IntArray(instructions.size)
        var addr = 0
        for (i in instructions.indices) {
            addrToIdx[addr] = i
            idxToAddr[i] = addr
            addr += instructions[i].codeUnits
        }

        // Collect all annotation-type INSTANCE_OF checks and compute their CFG-exclusive branch bodies
        data class AnnoCheck(val idx: Int, val annoType: String, val branchIndices: Set<Int>)
        val annoChecks = mutableListOf<AnnoCheck>()

        for (i in instructions.indices) {
            val instr = instructions[i]
            if (instr.opcode != Opcode.INSTANCE_OF) continue
            if (instr !is ReferenceInstruction || instr !is TwoRegisterInstruction) continue
            val typeRef = instr.reference as? TypeReference ?: continue
            val annoType = typeRef.type
            if (DexUtils.isFrameworkClass(annoType)) continue

            // Filter to interface/annotation types when present in classIndex
            val annoDef = classIndex[annoType]
            if (annoDef != null && (annoDef.accessFlags and 0x2200) == 0) continue // ACC_INTERFACE or ACC_ANNOTATION

            val condReg = instr.registerA
            // Find the conditional branch testing condReg after instance-of (R8/D8 may schedule
            // unrelated const/move instructions between instance-of and if-eqz/if-nez)
            var brIdx = -1
            var trueStart = -1
            var falseStart = -1
            var scanIdx = i + 1
            var trackedCondReg = condReg
            val seenScan = mutableSetOf<Int>()
            while (scanIdx in instructions.indices && seenScan.add(scanIdx)) {
                val cand = instructions[scanIdx]
                if ((cand.opcode == Opcode.IF_EQZ || cand.opcode == Opcode.IF_NEZ) &&
                    cand is OneRegisterInstruction && cand is OffsetInstruction &&
                    cand.registerA == trackedCondReg
                ) {
                    val targetIdx = addrToIdx[idxToAddr[scanIdx] + cand.codeOffset]
                    val fallthrough = if (scanIdx + 1 < instructions.size) scanIdx + 1 else -1
                    if (targetIdx != null) {
                        brIdx = scanIdx
                        if (cand.opcode == Opcode.IF_EQZ) {
                            trueStart = fallthrough
                            falseStart = targetIdx
                        } else {
                            trueStart = targetIdx
                            falseStart = fallthrough
                        }
                    }
                    break
                }
                if (DexUtils.isMoveInt(cand.opcode) && cand is TwoRegisterInstruction) {
                    if (cand.registerB == trackedCondReg) {
                        trackedCondReg = cand.registerA
                    } else if (cand.registerA == trackedCondReg) {
                        break
                    }
                } else if (DexUtils.overwritesRegister(cand, trackedCondReg)) {
                    break
                }
                val succs = cfg.successors[scanIdx]
                if (succs.size != 1) break
                scanIdx = succs[0]
            }
            if (brIdx < 0 || trueStart < 0) continue

            // Walk CFG forward from trueStart, stopping at falseStart and brIdx (prevents loop
            // back-edges from pulling trueStart into falseReach and wiping trueReach - falseReach).
            val trueReach = mutableSetOf<Int>()
            val queue = ArrayDeque<Int>()
            trueReach.add(trueStart)
            queue.add(trueStart)
            while (queue.isNotEmpty()) {
                val cur = queue.removeFirst()
                for (next in cfg.successors[cur]) {
                    if (next == falseStart || next == brIdx) continue
                    if (trueReach.add(next)) queue.add(next)
                }
            }
            val branchIndices = if (falseStart >= 0) {
                val falseReach = mutableSetOf<Int>()
                falseReach.add(falseStart)
                queue.add(falseStart)
                while (queue.isNotEmpty()) {
                    val cur = queue.removeFirst()
                    for (next in cfg.successors[cur]) {
                        if (next == brIdx) continue
                        if (falseReach.add(next)) queue.add(next)
                    }
                }
                trueReach - falseReach
            } else {
                trueReach
            }
            if (branchIndices.isNotEmpty()) {
                annoChecks.add(AnnoCheck(i, annoType, branchIndices))
            }
        }

        val discoveredKinds = mutableMapOf<String, String>() // annoType -> param kind

        for (check in annoChecks) {
            val annoType = check.annoType
            val branchStrings = mutableListOf<String>()
            var matchedVerb: String? = null
            var isHttpDynamic = false
            var httpMethodElem: String? = null
            var httpPathElem: String? = null

            fun resolveAnnoElementName(useIdx: Int, reg: Int): String? =
                cfg.findReachingDefs(useIdx, reg).firstNotNullOfOrNull { defIdx ->
                    val d = instructions[defIdx]
                    if (d.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                        val prevRef = (instructions[defIdx - 1] as? ReferenceInstruction)?.reference as? MethodReference
                        if (prevRef != null && prevRef.definingClass == annoType) prevRef.name else null
                    } else null
                }

            for (j in check.branchIndices.sorted()) {
                val ins = instructions[j]
                if (ins !is ReferenceInstruction) continue
                when (val ref = ins.reference) {
                    is StringReference -> branchStrings.add(ref.string)
                    is MethodReference -> {
                        // Match parseHttpMethodAndPath(String httpMethod, String value, boolean hasBody)
                        val pTypes = ref.parameterTypes.map { it.toString() }
                        if (pTypes == listOf("Ljava/lang/String;", "Ljava/lang/String;", "Z")) {
                            val isStatic = ins.opcode == Opcode.INVOKE_STATIC ||
                                ins.opcode == Opcode.INVOKE_STATIC_RANGE
                            val verbReg = DexUtils.getArgReg(ins, if (isStatic) 0 else 1)
                            val pathReg = DexUtils.getArgReg(ins, if (isStatic) 1 else 2)
                            val verbStr = verbReg?.let { reg ->
                                cfg.findReachingDefs(j, reg).firstNotNullOfOrNull { defIdx ->
                                    val d = instructions[defIdx]
                                    if (d.opcode == Opcode.CONST_STRING || d.opcode == Opcode.CONST_STRING_JUMBO) {
                                        ((d as? ReferenceInstruction)?.reference as? StringReference)?.string
                                    } else null
                                }
                            }
                            if (verbStr != null && verbStr in HTTP_VERBS) {
                                matchedVerb = verbStr
                            } else {
                                // Dynamic verb from @HTTP annotation's methods via CFG reaching defs
                                isHttpDynamic = true
                                httpMethodElem = verbReg?.let { resolveAnnoElementName(j, it) }
                                httpPathElem = pathReg?.let { resolveAnnoElementName(j, it) }
                            }
                        }
                    }
                }
            }

            // 1. HTTP method annotations (@GET, @POST, ..., @HTTP)
            if (matchedVerb != null) {
                retrofitAnnotations[annoType] = matchedVerb
                continue
            }
            if (isHttpDynamic) {
                val annoDef = classIndex[annoType]
                val stringMethods = annoDef?.methods?.filter { it.returnType == "Ljava/lang/String;" }.orEmpty()
                val boolMethods = annoDef?.methods?.filter { it.returnType == "Z" }.orEmpty()
                if (stringMethods.size >= 2 && boolMethods.isNotEmpty()) {
                    retrofitAnnotations[annoType] = null
                    if (httpMethodElem != null && httpPathElem != null) {
                        httpAnnotationElementNames[annoType] = httpMethodElem to httpPathElem
                    }
                    continue
                }
            }

            // Fallback if parseHttpMethodAndPath was inlined: verb literal inside branch + single String method
            val inlineVerb = branchStrings.firstOrNull { it in HTTP_VERBS }
            if (inlineVerb != null) {
                val annoDef = classIndex[annoType]
                val strMethods = annoDef?.methods?.count { it.returnType == "Ljava/lang/String;" } ?: 0
                if (strMethods == 1 && annoDef?.methods?.count() == 1) {
                    retrofitAnnotations[annoType] = inlineVerb
                    continue
                }
            }

            // 2. @Headers
            if (branchStrings.any {
                    it.startsWith("@Headers value must be in the form") ||
                        it == "@Headers annotation is empty."
                }
            ) {
                headersAnnotationTypes.add(annoType)
                continue
            }

            // 3. Parameter annotations identifiable by unique Retrofit validation error messages
            val paramKind = when {
                branchStrings.any {
                    it.startsWith("@Url must be") || it.startsWith("Multiple @Url") || it.startsWith("@Url cannot be used")
                } -> "url"
                branchStrings.any {
                    it.startsWith("@Path parameter name must match") || it.startsWith("@Path can only be used")
                } -> "path"
                branchStrings.any {
                    it.startsWith("@QueryMap parameter type must be") || it.startsWith("@QueryMap keys must be")
                } -> "querymap"
                branchStrings.any {
                    it.startsWith("@HeaderMap parameter type must be") || it.startsWith("@HeaderMap keys must be")
                } -> "headermap"
                branchStrings.any { it.startsWith("@Field parameters can only be used") } -> "field"
                branchStrings.any {
                    it.startsWith("@FieldMap parameter type must be") || it.startsWith("@FieldMap parameters can only")
                } -> "fieldmap"
                branchStrings.any {
                    it.startsWith("@Part annotation must supply") || it.startsWith("@Part parameters can only")
                } -> "part"
                branchStrings.any {
                    it.startsWith("@PartMap parameter type must be") || it.startsWith("@PartMap parameters can only")
                } -> "partmap"
                branchStrings.any {
                    it.startsWith("@Body parameters cannot be used") || it.startsWith("Unable to create @Body converter")
                } -> "body"
                else -> null
            }

            if (paramKind != null) {
                retrofitParamAnnotations[annoType] = paramKind
                discoveredKinds[annoType] = paramKind
            }
        }

        // 4. Structural ParameterHandler recovery for @Query and @Header (which have no unique
        //    validation error strings in parseParameterAnnotation). Inspects the instantiated
        //    ParameterHandler subclass — including R8 horizontal class merges switching on an
        //    int/byte $r8$classId discriminator — and follows its RequestBuilder call 1 hop.
        val cfgInts by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgInts ?: cfg.computeIntRegisters() }
        for (check in annoChecks) {
            val annoType = check.annoType
            if (annoType in retrofitParamAnnotations || annoType in retrofitAnnotations || annoType in headersAnnotationTypes) {
                continue
            }
            val annoDef = classIndex[annoType] ?: continue
            // Both @Query and @Header declare String value(); @QueryName has no String method
            if (annoDef.methods.none { it.returnType == "Ljava/lang/String;" }) continue

            val kind = classifyParameterHandlerFromBranch(instructions, check.branchIndices, cfgInts)
            if (kind == "query" || kind == "header") {
                retrofitParamAnnotations[annoType] = kind
                discoveredKinds[annoType] = kind
            }
        }
    }

    /**
     * Classify an obfuscated Retrofit parameter annotation by inspecting the `ParameterHandler`
     * subclass instantiated inside its `instance-of` branch. Handles both unmerged handlers
     * (`ParameterHandler$Query`, `ParameterHandler$Header`) and R8 horizontally-merged handlers
     * that pass a constant int/byte classId to `<init>` and switch on that field in `apply()`.
     */
    private fun classifyParameterHandlerFromBranch(
        instructions: List<Instruction>,
        branchIndices: Set<Int>,
        cfgInts: Array<Map<Int, Int>?>
    ): String? {
        for (idx in branchIndices.sorted()) {
            val instr = instructions[idx]
            if (instr.opcode != Opcode.INVOKE_DIRECT && instr.opcode != Opcode.INVOKE_DIRECT_RANGE) continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.name != "<init>" || DexUtils.isFrameworkClass(ref.definingClass)) continue

            val handlerClass = classIndex[ref.definingClass] ?: continue

            // Reuse unified R8 horizontal-merge discriminant resolution from InterproceduralTaintEngine
            val discInit = taintEngine.summarizeDiscriminantInit(ref, allowAnyTwoWay = true)
            val tagValue: Int? = when {
                discInit == null -> null
                discInit.constTag != null -> discInit.constTag
                discInit.paramWord != null -> DexUtils.getArgReg(instr, discInit.paramWord)?.let { cfgInts[idx]?.get(it) }
                else -> null
            }

            // Inspect handler's non-constructor apply() method(s)
            for (method in handlerClass.methods) {
                if (method.name == "<init>" || method.name == "<clinit>") continue
                val mCtx = taintEngine.getMethodContext(method) ?: continue
                val mInstrs = mCtx.instructions
                if (mInstrs.isEmpty()) continue

                val targetIndices: Iterable<Int> = if (discInit != null && tagValue != null && (method.accessFlags and 0x0008) == 0) {
                    val thisReg = parameterWordToReg(method, mCtx.implementation)[0] ?: -1
                    val flow = taintEngine.computeFeasibleFlow(
                        instructions = mInstrs,
                        cfg = mCtx.cfg,
                        thisReg = thisReg,
                        thisTagFieldOverride = discInit.fieldInfo.fieldKey to tagValue
                    )
                    mInstrs.indices.filter { flow.reachable[it] }.ifEmpty { mInstrs.indices }
                } else {
                    mInstrs.indices
                }

                val kind = classifyRequestBuilderCalls(mInstrs, targetIndices)
                if (kind != null) return kind
            }
        }
        return null
    }

    /**
     * Classify a `ParameterHandler.apply()` instruction slice by inspecting its inline strings/calls
     * and 1-hop `RequestBuilder` callees (`addQueryParam` vs `addHeader`).
     */
    private fun classifyRequestBuilderCalls(
        instructions: List<Instruction>,
        indices: Iterable<Int>
    ): String? {
        fun classifyStringsAndRefs(instrs: List<Instruction>, idxRange: Iterable<Int>): String? {
            var hasContentType = false
            var hasMalformedContentType = false
            var hasMalformedUrlBase = false
            var hasHttpUrlQuery = false
            var hasHeadersAdd = false

            for (i in idxRange) {
                val ins = instrs[i]
                if (ins !is ReferenceInstruction) continue
                when (val ref = ins.reference) {
                    is StringReference -> when {
                        ref.string.startsWith("Malformed URL. Base:") -> hasMalformedUrlBase = true
                        ref.string.startsWith("Malformed content type:") -> hasMalformedContentType = true
                        ref.string == "Content-Type" -> hasContentType = true
                    }
                    is MethodReference -> {
                        if (ref.definingClass == "Lokhttp3/HttpUrl\$Builder;" &&
                            (ref.name == "addQueryParameter" || ref.name == "addEncodedQueryParameter")
                        ) {
                            hasHttpUrlQuery = true
                        }
                        if (ref.definingClass == "Lokhttp3/Headers\$Builder;" &&
                            (ref.name == "add" || ref.name == "addUnsafeNonAscii")
                        ) {
                            hasHeadersAdd = true
                        }
                    }
                }
            }

            return when {
                hasMalformedUrlBase || hasHttpUrlQuery -> "query"
                hasMalformedContentType || (hasContentType && hasHeadersAdd) -> "header"
                else -> null
            }
        }

        // Check inline first (in case R8 inlined RequestBuilder.addQueryParam / addHeader)
        classifyStringsAndRefs(instructions, indices)?.let { return it }

        // Check 1-hop non-framework callees (e.g. RequestBuilder.addQueryParam / addHeader)
        for (i in indices) {
            val ins = instructions[i]
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (DexUtils.isFrameworkClass(ref.definingClass)) continue
            val callee = taintEngine.resolveMethod(ref.definingClass, ref.name, ref.parameterTypes) ?: continue
            val cCtx = taintEngine.getMethodContext(callee) ?: continue
            val cInstrs = cCtx.instructions
            classifyStringsAndRefs(cInstrs, cInstrs.indices)?.let { return it }
        }
        return null
    }

    /**
     * Pass 1.5: Pre-scan for Retrofit.Builder.baseUrl(), Retrofit.create(Class),
     * and fingerprinted Retrofit factory wrappers to link interfaces to their base URLs.
     */
    fun preScanRetrofitBuilders(classDef: DexBackedClassDef) {
        if (!fingerprinted) fingerprintHttpLibraries()

        val className = classDef.type
        for (method in classDef.methods) {
            val impl = method.implementation ?: continue

            // Fast pre-check: avoid building MethodContext / CFG unless method calls baseUrl/create/wrapper
            var hasTarget = false
            for (instr in impl.instructions) {
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue
                val key = "${ref.definingClass}->${ref.name}"
                if (key in retrofitBaseUrlMethods || key in retrofitCreateMethods) {
                    hasTarget = true
                    break
                }
                if (retrofitFactoryWrappers.isNotEmpty() &&
                    methodSignatureKey(ref.definingClass, ref.name, ref.parameterTypes) in retrofitFactoryWrappers
                ) {
                    hasTarget = true
                    break
                }
            }
            if (!hasTarget) continue

            val ctx = taintEngine.getMethodContext(method) ?: continue
            val instructions = ctx.instructions
            if (instructions.isEmpty()) continue
            val cfg = ctx.cfg
            val feasibleFlow = ctx.feasibleFlow
            val stringRegs = ctx.resolvedStrings
            val classRegs = ctx.resolvedClasses

            val retrofitBuilderClasses = retrofitBaseUrlMethods.mapTo(mutableSetOf()) { it.substringBefore("->") }
            val retrofitClasses = retrofitCreateMethods.mapTo(mutableSetOf()) { it.substringBefore("->") }

            // Forward CFG object-identity tracking for Retrofit.Builder -> build() -> Retrofit -> create()
            val seedRegs = mutableSetOf<Int>()
            for ((i, instr) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                when {
                    DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction -> {
                        seedRegs.add(instr.registerB)
                    }
                    instr is ReferenceInstruction && instr.reference is MethodReference -> {
                        val ref = instr.reference as MethodReference
                        val mKey = "${ref.definingClass}->${ref.name}"
                        if (mKey in retrofitBaseUrlMethods || mKey in retrofitCreateMethods ||
                            ref.definingClass in retrofitBuilderClasses || ref.definingClass in retrofitClasses
                        ) {
                            DexUtils.getArgReg(instr, 0)?.let { seedRegs.add(it) }
                        }
                    }
                }
            }

            val regObjectsAt = cfg.computeObjectIds(
                initialSeedRegs = seedRegs,
                allocateUnknownCallResults = true,
                feasibleFlow = feasibleFlow
            ) { _, prev, prevRef, pre ->
                val isFluentBuilder = prevRef.definingClass in retrofitBuilderClasses &&
                    prevRef.returnType == prevRef.definingClass
                val isBuilderBuild = prevRef.definingClass in retrofitBuilderClasses &&
                    prevRef.parameterTypes.isEmpty() &&
                    (prevRef.returnType in retrofitClasses ||
                        (prevRef.returnType != "V" && prevRef.returnType != prevRef.definingClass))
                if (isFluentBuilder || isBuilderBuild) {
                    DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                } else null
            }

            val urlsByObject = mutableMapOf<Int, MutableSet<String>>()
            for ((i, instr) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                val pre = regObjectsAt[i] ?: continue
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val key = "${ref.definingClass}->${ref.name}"
                if (key in retrofitBaseUrlMethods && ref.parameterTypes.size == 1) {
                    val recvReg = DexUtils.getArgReg(instr, 0)
                    val argReg = DexUtils.getArgReg(instr, 1)
                    val urls = argReg?.let { resolveHttpUrlsAt(instructions, cfg, stringRegs, i, it, feasibleFlow) }.orEmpty()
                    for (url in urls) {
                        retrofitBaseUrls[className] = url
                        val recvIds = recvReg?.let { pre[it] }
                        if (!recvIds.isNullOrEmpty()) {
                            for (id in recvIds) urlsByObject.getOrPut(id) { linkedSetOf() }.add(url)
                        }
                        DexDebugLog.log("[UrlExtractor] Retrofit baseUrl in $className: $url")
                    }
                }
            }

            // Second pass: resolve create(Class) and factory wrapper call sites using CFG object bindings
            val singleMethodBaseUrl = urlsByObject.values.flatten().distinct().singleOrNull()
            for ((i, instr) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue
                val key = "${ref.definingClass}->${ref.name}"

                if (key in retrofitCreateMethods && ref.parameterTypes.size == 1) {
                    val recvReg = DexUtils.getArgReg(instr, 0)
                    val argReg = DexUtils.getArgReg(instr, 1) ?: continue
                    val targetType = classRegs[i]?.get(argReg) ?: continue

                    val objUrls = recvReg?.let { r ->
                        regObjectsAt[i]?.get(r)?.flatMap { id -> urlsByObject[id].orEmpty() }
                    }.orEmpty().distinct()
                    val resolvedUrls = objUrls.ifEmpty {
                        if (urlsByObject.isEmpty()) emptyList() else listOfNotNull(singleMethodBaseUrl)
                    }
                    if (resolvedUrls.isNotEmpty()) {
                        retrofitInterfaceBaseUrls.getOrPut(targetType) { linkedSetOf() }.addAll(resolvedUrls)
                        DexDebugLog.log("[UrlExtractor] Retrofit interface $targetType → $resolvedUrls")
                    }
                    continue
                }

                val wrapper = retrofitFactoryWrappers[methodSignatureKey(ref.definingClass, ref.name, ref.parameterTypes)]
                if (wrapper != null) {
                    val urlReg = DexUtils.getArgReg(instr, wrapper.urlWordOffset)
                    val clsReg = DexUtils.getArgReg(instr, wrapper.classWordOffset)
                    val urls = urlReg?.let { resolveHttpUrlsAt(instructions, cfg, stringRegs, i, it, feasibleFlow) }.orEmpty()
                    val targetType = clsReg?.let { classRegs[i]?.get(it) }
                    if (urls.isNotEmpty() && targetType != null) {
                        retrofitBaseUrls[className] = urls.first()
                        retrofitInterfaceBaseUrls.getOrPut(targetType) { linkedSetOf() }.addAll(urls)
                        DexDebugLog.log("[UrlExtractor] Retrofit wrapper interface $targetType → $urls")
                    }
                }
            }
        }
    }

    /**
     * Pass 1.5b: Pre-scan all Retrofit interface methods (after `preScanRetrofitBuilders`) so
     * `@Url` parameter positions, credential-named `@Header`/`@Query`/`@Field` parameter positions,
     * and resolved endpoint URLs are available before Pass 2 processes any caller class.
     */
    fun preScanRetrofitInterfaces(classDef: DexBackedClassDef) {
        if (!fingerprinted) fingerprintHttpLibraries()
        processRetrofitAnnotations(classDef, classDef.type)
    }

    /**
     * Pass 2: Process a class for API endpoints, Retrofit call-site `@Url` paths, and
     * sink-driven vendor API key discovery.
     */
    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        if (!fingerprinted) fingerprintHttpLibraries()
        val className = classDef.type

        // Strategy 1: Ensure Retrofit annotations are processed even if caller skipped preScanRetrofitInterfaces
        if (classDef.methods.any { m -> m.annotations.any { it.type in retrofitAnnotations } }) {
            processRetrofitAnnotations(classDef, className)
        }

        // Strategies 2-5: OkHttp, HttpURLConnection, StringBuilder, String.format, Uri.Builder, Retrofit call sites
        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue

            // Fast pre-check flags so methods without HTTP/URL APIs skip CFG completely
            var hasOkHttp = false
            var hasHttpUrlBuilder = false
            var hasUrlConn = false
            var hasStringBuilder = false
            var hasStringFormat = false
            var hasUriBuilder = false
            var hasRetrofitCallSite = false

            for (instr in instructions) {
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue
                val cls = ref.definingClass
                when {
                    cls in okhttpRequestBuilderClasses ||
                        cls == "Lokhttp3/HttpUrl;" ||
                        cls == "Lokhttp3/HttpUrl\$Companion;" -> hasOkHttp = true
                    cls == "Lokhttp3/HttpUrl\$Builder;" -> hasHttpUrlBuilder = true
                    cls == "Ljava/net/URL;" ||
                        cls == "Ljava/net/HttpURLConnection;" ||
                        cls == "Ljava/net/URLConnection;" ||
                        cls == "Ljavax/net/ssl/HttpsURLConnection;" -> hasUrlConn = true
                    cls == "Ljava/lang/StringBuilder;" -> hasStringBuilder = true
                    cls == "Ljava/lang/String;" && ref.name == "format" -> hasStringFormat = true
                    cls == "Landroid/net/Uri\$Builder;" -> hasUriBuilder = true
                }
                if (!hasRetrofitCallSite && retrofitMethodMeta.isNotEmpty()) {
                    val mSig = methodSignatureKey(cls, ref.name, ref.parameterTypes)
                    val meta = retrofitMethodMeta[mSig]
                    if (meta != null && (meta.urlParamWordOffset != null || meta.credentialParams.isNotEmpty())) {
                        hasRetrofitCallSite = true
                    }
                }
            }

            if (!hasOkHttp && !hasHttpUrlBuilder && !hasUrlConn &&
                !hasStringBuilder && !hasStringFormat && !hasUriBuilder && !hasRetrofitCallSite
            ) {
                continue
            }

            val effectiveCtx = ctx ?: taintEngine.getMethodContext(method) ?: MethodContext(method, impl, taintEngine, instructions)
            val cfg = effectiveCtx.cfg
            val feasibleFlow = effectiveCtx.feasibleFlow
            val stringRegs = effectiveCtx.resolvedStrings
            val cfgInts by lazy(LazyThreadSafetyMode.NONE) { effectiveCtx.cfgInts }

            val sbTemplates = if (hasStringBuilder) {
                processStringBuilderConcat(
                    instructions, feasibleFlow, stringRegs, className,
                    collectTemplates = hasHttpUrlBuilder || hasUrlConn || hasRetrofitCallSite
                )
            } else {
                emptyMap()
            }
            val formattedUrls = if (hasStringFormat) {
                processStringFormatUrls(instructions, cfg, feasibleFlow, stringRegs, cfgInts, className)
            } else {
                emptyMap()
            }
            val builtHttpUrls = if (hasHttpUrlBuilder) {
                processOkHttpUrlBuilder(instructions, feasibleFlow, stringRegs, cfgInts, className, sbTemplates)
            } else {
                emptyMap()
            }
            if (hasOkHttp) processOkHttpCalls(instructions, cfg, stringRegs, className, feasibleFlow)
            if (hasUrlConn) processHttpUrlConnectionCalls(instructions, cfg, stringRegs, className, formattedUrls, sbTemplates, feasibleFlow)
            if (hasUriBuilder) processUriBuilderCalls(instructions, feasibleFlow, stringRegs, className)
            if (hasRetrofitCallSite) {
                processRetrofitCallSites(instructions, cfg, feasibleFlow, stringRegs, builtHttpUrls, sbTemplates, className)
            }
        }

        // Strategy 5b: Scan class/instance fields for URL format templates
        processFieldUrlTemplates(classDef, className, methodContexts)
    }

    /**
     * Strategy 1: Scan Retrofit interface methods for HTTP annotations (unobfuscated & R8-fingerprinted)
     * and parameter annotations, including `@HTTP` and `@Url` dynamic-URL endpoints.
     */
    private fun processRetrofitAnnotations(classDef: DexBackedClassDef, className: String) {
        for (method in classDef.methods) {
            if (method.annotations.isEmpty()) continue
            val mSig = methodSignatureKey(className, method.name, method.parameterTypes)
            if (mSig in retrofitMethodMeta) continue

            var hasHttpAnnotation = false
            var path: String? = null
            var resolvedMethod: String? = null

            for (annotation in method.annotations) {
                if (annotation.type !in retrofitAnnotations) continue
                hasHttpAnnotation = true
                val mappedVerb = retrofitAnnotations[annotation.type]
                if (mappedVerb != null) {
                    resolvedMethod = mappedVerb
                    val valElem = annotation.elements.firstOrNull { it.name == "value" }
                        ?: annotation.elements.singleOrNull { it.value is StringEncodedValue }
                    val v = valElem?.value
                    if (v is StringEncodedValue) path = v.value
                } else {
                    // @HTTP annotation (method + path + hasBody)
                    val (methodKey, pathKey) = httpAnnotationElementNames[annotation.type] ?: ("method" to "path")
                    for (element in annotation.elements) {
                        val v = element.value
                        if (v is StringEncodedValue) {
                            when (element.name) {
                                methodKey, "method" -> resolvedMethod = v.value
                                pathKey, "path", "value" -> path = v.value
                            }
                        }
                    }
                }
            }

            if (!hasHttpAnnotation) continue

            val queryParams = mutableListOf<String>()
            val pathParams = mutableListOf<String>()
            val headerParams = mutableListOf<String>()
            val headerExamples = mutableMapOf<String, MutableList<String>>()
            var hasBody = false
            var hasUrlParam = false
            var urlParamWordOffset: Int? = null
            val credentialParams = mutableListOf<Pair<Int, String>>()

            // Scan method-level @Headers annotation
            for (annotation in method.annotations) {
                if (annotation.type !in headersAnnotationTypes) continue
                val valElem = annotation.elements.firstOrNull { it.name == "value" }
                    ?: annotation.elements.firstOrNull { it.value is ArrayEncodedValue || it.value is StringEncodedValue }
                val value = valElem?.value ?: continue
                val headerStrings = when (value) {
                    is ArrayEncodedValue -> value.value.filterIsInstance<StringEncodedValue>().map { it.value }
                    is StringEncodedValue -> listOf(value.value)
                    else -> emptyList()
                }
                for (headerStr in headerStrings) {
                    val colonIdx = headerStr.indexOf(':')
                    if (colonIdx <= 0) continue
                    val headerName = headerStr.substring(0, colonIdx).trim()
                    val headerValue = headerStr.substring(colonIdx + 1).trim()
                    if (headerName.isNotEmpty()) {
                        headerParams.add(headerName)
                        if (headerValue.isNotEmpty()) {
                            headerExamples.getOrPut(headerName) { mutableListOf() }.add(headerValue)
                        }
                    }
                }
            }

            // Scan parameter annotations (tracking register word offsets for call-site analysis)
            var wordOff = 1 // interface methods are always non-static (`this` at word 0)
            for (param in method.parameters) {
                for (annotation in param.annotations) {
                    val kind = retrofitParamAnnotations[annotation.type] ?: continue
                    when (kind) {
                        "url" -> {
                            hasUrlParam = true
                            urlParamWordOffset = wordOff
                            continue
                        }
                        "body", "fieldmap", "partmap" -> {
                            hasBody = true
                            continue
                        }
                        "querymap", "headermap" -> continue
                    }

                    val paramName = annotation.elements
                        .firstOrNull { it.name == "value" }
                        ?.value
                        ?.let { (it as? StringEncodedValue)?.value }
                        ?: annotation.elements
                            .mapNotNull { (it.value as? StringEncodedValue)?.value }
                            .firstOrNull { kind != "part" || it !in PART_ENCODING_DEFAULTS }
                        ?: continue

                    when (kind) {
                        "query" -> {
                            queryParams.add(paramName)
                            if (isCredentialParamName(paramName)) credentialParams.add(wordOff to paramName)
                        }
                        "field", "part" -> {
                            queryParams.add(paramName)
                            hasBody = true
                            if (isCredentialParamName(paramName)) credentialParams.add(wordOff to paramName)
                        }
                        "path" -> pathParams.add(paramName)
                        "header" -> {
                            headerParams.add(paramName)
                            if (isCredentialParamName(paramName)) credentialParams.add(wordOff to paramName)
                        }
                    }
                }
                val pType = param.type
                wordOff += if (pType == "J" || pType == "D") 2 else 1
            }

            val resolvedPath = path ?: ""
            val isDynamicUrl = hasUrlParam && resolvedPath.isEmpty()
            val baseUrls = findRetrofitBaseUrls(className, isDynamicUrl)
            val resolvedHeaderExamples = headerExamples.mapValues { it.value.distinct() }
                .filterValues { it.isNotEmpty() }

            val emittedUrls = linkedSetOf<String>()
            var templateEndpoint: ApiEndpoint? = null

            if (baseUrls.isNotEmpty()) {
                for (baseUrl in baseUrls) {
                    val fullUrl = combineBaseAndPath(baseUrl, resolvedPath)
                    val ep = ApiEndpoint(
                        fullUrl = fullUrl,
                        baseUrl = baseUrl,
                        path = resolvedPath,
                        httpMethod = resolvedMethod,
                        sourceClass = className,
                        sourceType = "retrofit",
                        methodName = method.name,
                        isDynamicUrl = isDynamicUrl,
                        queryParams = queryParams.distinct(),
                        pathParams = pathParams.distinct(),
                        headerParams = headerParams.distinct(),
                        hasBody = hasBody,
                        headerParamExamples = resolvedHeaderExamples
                    )
                    if (templateEndpoint == null) templateEndpoint = ep
                    addEndpoint(ep)
                    if (fullUrl.isNotEmpty()) emittedUrls.add(fullUrl)
                }
            } else if (resolvedPath.isNotEmpty() || isDynamicUrl) {
                val ep = ApiEndpoint(
                    fullUrl = resolvedPath,
                    baseUrl = "",
                    path = resolvedPath,
                    httpMethod = resolvedMethod,
                    sourceClass = className,
                    sourceType = "retrofit",
                    methodName = method.name,
                    isDynamicUrl = isDynamicUrl,
                    queryParams = queryParams.distinct(),
                    pathParams = pathParams.distinct(),
                    headerParams = headerParams.distinct(),
                    hasBody = hasBody,
                    headerParamExamples = resolvedHeaderExamples
                )
                templateEndpoint = ep
                addEndpoint(ep)
            } else {
                continue
            }

            if (emittedUrls.isNotEmpty()) {
                retrofitMethodUrls.getOrPut(mSig) { linkedSetOf() }.addAll(emittedUrls)
            }

            // Record sink-discovered API keys from static method-level @Headers annotations
            for ((hName, hVals) in resolvedHeaderExamples) {
                if (!isCredentialParamName(hName)) continue
                for (hVal in hVals) {
                    if (isLikelyApiKeyValue(hVal, hName)) {
                        recordSinkKey(hVal, className, emittedUrls)
                    }
                }
            }

            if (templateEndpoint != null) {
                retrofitMethodMeta[mSig] = RetrofitMethodMeta(
                    interfaceClass = className,
                    methodName = method.name,
                    httpMethod = resolvedMethod,
                    declaredPath = resolvedPath,
                    isDynamicUrl = isDynamicUrl,
                    urlParamWordOffset = urlParamWordOffset,
                    credentialParams = credentialParams,
                    endpointTemplate = templateEndpoint
                )
            }
        }
    }

    /**
     * Pass 2 call-site analysis for Retrofit interface invocations:
     * 1. Resolves `@Url` arguments (literal URLs, `HttpUrl.Builder` relative/absolute paths, or `StringBuilder` templates)
     * 2. Extracts embedded public API keys passed into credential-named `@Header`/`@Query`/`@Field` arguments
     */
    private fun processRetrofitCallSites(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        stringRegs: Array<Map<Int, String>?>,
        builtHttpUrls: Map<Int, List<HttpUrlBuilderState>>,
        sbTemplates: Map<Int, String>,
        callerClass: String
    ) {
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            val mSig = methodSignatureKey(ref.definingClass, ref.name, ref.parameterTypes)
            val meta = retrofitMethodMeta[mSig] ?: continue

            val callResolvedUrls = linkedSetOf<String>()
            retrofitMethodUrls[mSig]?.let { callResolvedUrls.addAll(it) }

            // 1. Resolve @Url argument (concrete URL or relative HttpUrl.Builder / StringBuilder path)
            val urlOff = meta.urlParamWordOffset
            if (urlOff != null) {
                val urlReg = DexUtils.getArgReg(instr, urlOff)
                if (urlReg != null) {
                    val discoveries = resolveDynamicUrlArg(instructions, cfg, feasibleFlow, stringRegs, builtHttpUrls, sbTemplates, i, urlReg)
                    if (discoveries.isNotEmpty()) {
                        dynamicUrlDiscoveries.getOrPut(mSig) { mutableListOf() }.addAll(discoveries)
                        for (d in discoveries) {
                            if (d.fullUrl.startsWith("http://") || d.fullUrl.startsWith("https://")) {
                                callResolvedUrls.add(d.fullUrl)
                            }
                        }
                    }
                }
            }

            // 2. Extract embedded vendor API keys flowing into credential-named Retrofit parameters
            for ((paramWordOff, paramName) in meta.credentialParams) {
                val argReg = DexUtils.getArgReg(instr, paramWordOff) ?: continue
                val keyCandidates = resolveCredentialValuesAt(instructions, cfg, stringRegs, i, argReg, feasibleFlow)
                for (cand in keyCandidates) {
                    if (isLikelyApiKeyValue(cand, paramName)) {
                        recordSinkKey(cand, callerClass, callResolvedUrls)
                    }
                }
            }
        }
    }

    private fun resolveDynamicUrlArg(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        stringRegs: Array<Map<Int, String>?>,
        builtHttpUrls: Map<Int, List<HttpUrlBuilderState>>,
        sbTemplates: Map<Int, String>,
        callIdx: Int,
        urlReg: Int
    ): List<DynamicUrlDiscovery> {
        val discoveries = mutableListOf<DynamicUrlDiscovery>()
        val directStr = stringRegs[callIdx]?.get(urlReg)
        if (!directStr.isNullOrBlank()) {
            buildDiscoveryFromString(directStr)?.let { discoveries.add(it) }
            if (discoveries.isNotEmpty()) return discoveries
        }

        for (defIdx in cfg.findReachingDefs(callIdx, urlReg)) {
            if (!feasibleFlow.reachable[defIdx]) continue
            val def = instructions[defIdx]
            when {
                (def.opcode == Opcode.CONST_STRING || def.opcode == Opcode.CONST_STRING_JUMBO) &&
                    def is ReferenceInstruction -> {
                    val s = (def.reference as? StringReference)?.string
                    if (!s.isNullOrBlank()) buildDiscoveryFromString(s)?.let { discoveries.add(it) }
                }
                def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0 -> {
                    val prodIdx = defIdx - 1
                    val states = builtHttpUrls[prodIdx]
                    if (!states.isNullOrEmpty()) {
                        for (st in states) {
                            val path = if (st.pathSegments.isNotEmpty()) {
                                st.pathSegments.joinToString("/")
                            } else ""
                            val hosts = st.hosts.filter { it.isNotEmpty() }
                            if (hosts.isNotEmpty()) {
                                val schemes = st.schemes.ifEmpty { setOf("https") }
                                val ports = st.ports
                                    .map { p -> if (p > 0 && p != 80 && p != 443) ":$p" else "" }
                                    .ifEmpty { listOf("") }
                                    .distinct()
                                for (scheme in schemes) for (host in hosts) for (port in ports) {
                                    val base = "$scheme://$host$port"
                                    val fullPath = if (path.isNotEmpty()) "/$path" else ""
                                    discoveries.add(
                                        DynamicUrlDiscovery(
                                            fullUrl = "$base$fullPath",
                                            baseUrl = base,
                                            path = fullPath,
                                            queryParams = st.queryParams,
                                            queryParamExamples = st.queryParamValues
                                        )
                                    )
                                }
                            } else if (path.isNotEmpty() || st.queryParams.isNotEmpty()) {
                                discoveries.add(
                                    DynamicUrlDiscovery(
                                        fullUrl = path,
                                        baseUrl = "",
                                        path = path,
                                        queryParams = st.queryParams,
                                        queryParamExamples = st.queryParamValues
                                    )
                                )
                            }
                        }
                    } else {
                        sbTemplates[prodIdx]?.let { tmpl ->
                            buildDiscoveryFromString(tmpl)?.let { discoveries.add(it) }
                        }
                    }
                }
            }
        }
        return discoveries
    }

    private fun buildDiscoveryFromString(raw: String): DynamicUrlDiscovery? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.contains(' ')) return null
        return if (isValidUrl(trimmed)) {
            val parsed = parseUrl(trimmed)
            DynamicUrlDiscovery(fullUrl = trimmed, baseUrl = parsed.first, path = parsed.second)
        } else if (trimmed.contains('/') && !trimmed.contains('\n') && trimmed.length <= 200) {
            DynamicUrlDiscovery(fullUrl = trimmed, baseUrl = "", path = trimmed)
        } else null
    }

    /**
     * Strategy 2: Detect OkHttp Request.Builder (url, HTTP verb, headers) and HttpUrl.parse()/get() calls,
     * including R8-obfuscated Request.Builder classes, scoped per logical builder object via CFG.
     */
    internal fun processOkHttpCalls(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        stringRegs: Array<Map<Int, String>?>,
        className: String,
        feasibleFlow: MethodCFG.FeasibleFlowResult = taintEngine.computeFeasibleFlow(instructions, cfg)
    ) {
        data class OkHttpBuilderInfo(
            val urls: MutableSet<String> = linkedSetOf(),
            var httpMethod: String? = null,
            var hasBody: Boolean = false,
            val headers: MutableSet<String> = linkedSetOf(),
            val headerExamples: MutableMap<String, MutableSet<String>> = linkedMapOf()
        )

        val seedRegs = mutableSetOf<Int>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            when {
                DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction -> {
                    seedRegs.add(instr.registerB)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    val mKey = "${ref.definingClass}->${ref.name}"
                    if (ref.definingClass in okhttpRequestBuilderClasses ||
                        mKey in okhttpUrlMethods || mKey in okhttpHeaderMethods || mKey in okhttpMethodMethods ||
                        ref.definingClass == "Lokhttp3/HttpUrl;" ||
                        ref.definingClass == "Lokhttp3/HttpUrl\$Companion;"
                    ) {
                        DexUtils.getArgReg(instr, 0)?.let { seedRegs.add(it) }
                        DexUtils.getArgReg(instr, 1)?.let { seedRegs.add(it) }
                    }
                }
            }
        }

        val regObjectsAt = cfg.computeObjectIds(
            initialSeedRegs = seedRegs,
            allocateUnknownCallResults = true,
            feasibleFlow = feasibleFlow
        ) { invokeIdx, prev, prevRef, pre ->
            val prevKey = "${prevRef.definingClass}->${prevRef.name}"
            when {
                (prevRef.definingClass == "Lokhttp3/HttpUrl;" &&
                    (prevRef.name == "parse" || prevRef.name == "get") &&
                    prevRef.parameterTypes.size == 1) ||
                    (prevRef.definingClass == "Lokhttp3/HttpUrl\$Companion;" &&
                        (prevRef.name == "parse" || prevRef.name == "get")) -> {
                    setOf(invokeIdx)
                }
                prevRef.returnType == prevRef.definingClass &&
                    (prevRef.definingClass in okhttpRequestBuilderClasses ||
                        prevKey in okhttpUrlMethods ||
                        prevKey in okhttpHeaderMethods ||
                        prevKey in okhttpMethodMethods) -> {
                    DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                }
                else -> null
            }
        }

        val builderInfos = linkedMapOf<Int, OkHttpBuilderInfo>()
        val httpUrlObjects = linkedMapOf<Int, String>() // invokeIdx -> parsed HttpUrl string
        val consumedHttpUrlObjects = mutableSetOf<Int>()

        // Pass 1: Collect parsed HttpUrl objects and direct Request.Builder URL/verb/header mutations
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val mKey = "${ref.definingClass}->${ref.name}"
            when {
                // HttpUrl.parse(String) / HttpUrl.get(String)
                ref.definingClass == "Lokhttp3/HttpUrl;" &&
                    (ref.name == "parse" || ref.name == "get") &&
                    ref.parameterTypes.size == 1 -> {
                    val argReg = DexUtils.getArgReg(instr, 0)
                    val url = argReg?.let { stringRegs[i]?.get(it) }
                    if (url != null && isValidUrl(url)) {
                        httpUrlObjects[i] = url
                    }
                }
                // HttpUrl$Companion.parse/get(String) (Kotlin toHttpUrl)
                ref.definingClass == "Lokhttp3/HttpUrl\$Companion;" &&
                    (ref.name == "parse" || ref.name == "get") -> {
                    val argReg = DexUtils.getArgReg(instr, 1)
                    val url = argReg?.let { stringRegs[i]?.get(it) }
                    if (url != null && isValidUrl(url)) {
                        httpUrlObjects[i] = url
                    }
                }
                // Request.Builder.url(String)
                mKey in okhttpUrlMethods &&
                    ref.parameterTypes.firstOrNull()?.toString() == "Ljava/lang/String;" -> {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val url = DexUtils.getArgReg(instr, 1)?.let { stringRegs[i]?.get(it) }
                    if (url != null && isValidUrl(url)) {
                        for (id in recvIds) {
                            builderInfos.getOrPut(id) { OkHttpBuilderInfo() }.urls.add(url)
                        }
                    }
                }
                // Request.Builder.method(verb, body) (unobfuscated or R8-fingerprinted)
                mKey in okhttpMethodMethods && ref.parameterTypes.size == 2 -> {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val verb = DexUtils.getArgReg(instr, 1)?.let { stringRegs[i]?.get(it) }?.uppercase()
                    if (verb != null && verb in HTTP_VERBS) {
                        for (id in recvIds) {
                            val info = builderInfos.getOrPut(id) { OkHttpBuilderInfo() }
                            info.httpMethod = verb
                            if (verb == "POST" || verb == "PUT" || verb == "PATCH") info.hasBody = true
                        }
                    }
                }
                // Request.Builder.get/head/post/put/patch/delete
                ref.definingClass == "Lokhttp3/Request\$Builder;" &&
                    ref.name in setOf("get", "head", "post", "put", "patch", "delete") -> {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    for (id in recvIds) {
                        val info = builderInfos.getOrPut(id) { OkHttpBuilderInfo() }
                        when (ref.name) {
                            "get" -> if (info.httpMethod == null) info.httpMethod = "GET"
                            "head" -> info.httpMethod = "HEAD"
                            "post" -> { info.httpMethod = "POST"; info.hasBody = true }
                            "put" -> { info.httpMethod = "PUT"; info.hasBody = true }
                            "patch" -> { info.httpMethod = "PATCH"; info.hasBody = true }
                            "delete" -> info.httpMethod = "DELETE"
                        }
                    }
                }
                // Request.Builder.addHeader(name, value) / header(name, value)
                mKey in okhttpHeaderMethods && ref.parameterTypes.size == 2 -> {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val headerName = DexUtils.getArgReg(instr, 1)?.let { stringRegs[i]?.get(it) }
                    if (!headerName.isNullOrEmpty()) {
                        val valReg = DexUtils.getArgReg(instr, 2)
                        val headerValue = valReg?.let { stringRegs[i]?.get(it) }
                        val candidates = if (isCredentialParamName(headerName) && valReg != null) {
                            resolveCredentialValuesAt(instructions, cfg, stringRegs, i, valReg, feasibleFlow)
                        } else {
                            listOfNotNull(headerValue)
                        }
                        for (id in recvIds) {
                            val info = builderInfos.getOrPut(id) { OkHttpBuilderInfo() }
                            info.headers.add(headerName)
                            for (v in candidates) {
                                if (v.length < 200) {
                                    info.headerExamples.getOrPut(headerName) { linkedSetOf() }.add(v)
                                }
                            }
                        }
                    }
                }
            }
        }

        // Pass 2: Link Request.Builder.url(HttpUrl) independently of instruction layout order
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val mKey = "${ref.definingClass}->${ref.name}"
            if (mKey in okhttpUrlMethods &&
                ref.parameterTypes.size == 1 &&
                ref.parameterTypes[0].toString() != "Ljava/lang/String;"
            ) {
                val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                val argIds = DexUtils.getArgReg(instr, 1)?.let { pre[it] } ?: continue
                for (argId in argIds) {
                    val url = httpUrlObjects[argId] ?: continue
                    consumedHttpUrlObjects.add(argId)
                    for (rId in recvIds) {
                        builderInfos.getOrPut(rId) { OkHttpBuilderInfo() }.urls.add(url)
                    }
                }
            }
        }

        // Emit per-builder endpoints with strictly that builder's own verb and headers
        for (info in builderInfos.values) {
            if (info.urls.isEmpty()) continue
            val headerEx = info.headerExamples.mapValues { it.value.toList() }.filterValues { it.isNotEmpty() }
            // Record sink-discovered API keys bound to this builder's exact URLs
            for ((hName, hVals) in headerEx) {
                if (!isCredentialParamName(hName)) continue
                for (hVal in hVals) {
                    if (isLikelyApiKeyValue(hVal, hName)) {
                        recordSinkKey(hVal, className, info.urls)
                    }
                }
            }
            for (url in info.urls) {
                val parsed = parseUrl(url)
                addEndpoint(
                    ApiEndpoint(
                        fullUrl = url,
                        baseUrl = parsed.first,
                        path = parsed.second,
                        httpMethod = info.httpMethod,
                        sourceClass = className,
                        sourceType = "okhttp",
                        headerParams = info.headers.toList(),
                        hasBody = info.hasBody,
                        headerParamExamples = headerEx
                    )
                )
            }
        }

        // Emit standalone HttpUrl.parse()/get() endpoints not consumed by a Request.Builder
        for ((id, url) in httpUrlObjects) {
            if (id in consumedHttpUrlObjects) continue
            val parsed = parseUrl(url)
            addEndpoint(
                ApiEndpoint(
                    fullUrl = url,
                    baseUrl = parsed.first,
                    path = parsed.second,
                    httpMethod = null,
                    sourceClass = className,
                    sourceType = "okhttp"
                )
            )
        }
    }

    /**
     * Strategy 2b: CFG-based OkHttp `HttpUrl.Builder` tracker
     * (`scheme`, `host`, `port`, `addPathSegment`/`addPathSegments`/`addEncodedPathSegment`, `addQueryParameter`, `build`).
     *
     * Returns a map of `build() instruction index -> converged builder states` (including relative
     * builders constructed from `HttpUrl.newBuilder()`) for Retrofit `@Url` call-site resolution.
     */
    internal fun processOkHttpUrlBuilder(
        instructions: List<Instruction>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        stringRegs: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        className: String,
        sbTemplates: Map<Int, String> = emptyMap()
    ): Map<Int, List<HttpUrlBuilderState>> {
        val successors = feasibleFlow.feasibleSuccessors
        val n = instructions.size
        // Instruction index -> (register -> (allocId -> immutable HttpUrlBuilderState))
        val stateAt = arrayOfNulls<MutableMap<Int, MutableMap<Int, HttpUrlBuilderState>>>(n)
        stateAt[0] = mutableMapOf()
        // Track registers holding StringBuilder.toString() templates for addPathSegment(sb.toString())
        val sbTemplateRegAt = arrayOfNulls<MutableMap<Int, String>>(n)
        if (sbTemplates.isNotEmpty()) sbTemplateRegAt[0] = mutableMapOf()

        fun commonNonPlaceholderPrefix(a: List<String>, b: List<String>): List<String> {
            val aCore = if (a.lastOrNull() == "{segment}") a.dropLast(1) else a
            val bCore = if (b.lastOrNull() == "{segment}") b.dropLast(1) else b
            val minLen = minOf(aCore.size, bCore.size)
            val prefix = mutableListOf<String>()
            for (idx in 0 until minLen) {
                if (aCore[idx] == bCore[idx]) prefix.add(aCore[idx])
                else break
            }
            prefix.add("{segment}")
            return prefix
        }

        fun joinBuilder(a: HttpUrlBuilderState, b: HttpUrlBuilderState): HttpUrlBuilderState {
            if (a == b) return a
            val mergedParams = a.queryParams + b.queryParams
            val mergedVals = mutableMapOf<String, Set<String>>()
            for ((k, v) in a.queryParamValues) mergedVals[k] = v
            for ((k, v) in b.queryParamValues) mergedVals[k] = (mergedVals[k] ?: emptySet()) + v
            val unionSites = a.appliedPathSites + b.appliedPathSites
            val mergedPaths: List<String>
            val mergedConflicted: Boolean
            when {
                a.pathConflicted || b.pathConflicted -> {
                    mergedPaths = commonNonPlaceholderPrefix(a.pathSegments, b.pathSegments)
                    mergedConflicted = true
                }
                a.pathSegments == b.pathSegments -> {
                    mergedPaths = a.pathSegments
                    mergedConflicted = false
                }
                b.appliedPathSites.size > a.appliedPathSites.size && b.appliedPathSites.containsAll(a.appliedPathSites) -> {
                    mergedPaths = b.pathSegments
                    mergedConflicted = false
                }
                a.appliedPathSites.size > b.appliedPathSites.size && a.appliedPathSites.containsAll(b.appliedPathSites) -> {
                    mergedPaths = a.pathSegments
                    mergedConflicted = false
                }
                else -> {
                    mergedPaths = commonNonPlaceholderPrefix(a.pathSegments, b.pathSegments)
                    mergedConflicted = true
                }
            }
            return HttpUrlBuilderState(
                schemes = a.schemes + b.schemes,
                hosts = a.hosts + b.hosts,
                ports = a.ports + b.ports,
                pathSegments = mergedPaths,
                appliedPathSites = unionSites,
                pathConflicted = mergedConflicted,
                queryParams = mergedParams,
                queryParamValues = mergedVals
            )
        }

        val worklist = ArrayDeque<Int>(n)
        worklist.add(0)
        val inWorklist = BooleanArray(n)
        inWorklist[0] = true

        while (worklist.isNotEmpty()) {
            val i = worklist.removeFirst()
            inWorklist[i] = false
            val pre = stateAt[i] ?: continue
            val preSb = sbTemplateRegAt[i]
            val instr = instructions[i]
            val op = instr.opcode
            val post = mutableMapOf<Int, MutableMap<Int, HttpUrlBuilderState>>()
            for ((r, map) in pre) post[r] = map.toMutableMap()
            val postSb = preSb?.toMutableMap()

            fun updateAllocIds(ids: Set<Int>, transform: (HttpUrlBuilderState) -> HttpUrlBuilderState) {
                for ((_, regMap) in post) {
                    for (id in ids) {
                        val cur = regMap[id] ?: continue
                        regMap[id] = transform(cur)
                    }
                }
            }

            when {
                DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction -> {
                    val src = pre[instr.registerB]
                    if (!src.isNullOrEmpty()) post[instr.registerA] = src.toMutableMap()
                    else post.remove(instr.registerA)
                    if (postSb != null) {
                        val srcT = preSb[instr.registerB]
                        if (srcT != null) postSb[instr.registerA] = srcT else postSb.remove(instr.registerA)
                    }
                }
                op == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                    var propagated: Map<Int, HttpUrlBuilderState>? = null
                    postSb?.remove(instr.registerA)
                    if (i > 0) {
                        val prev = instructions[i - 1]
                        val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                        if (prevRef != null) {
                            when {
                                prevRef.definingClass == "Lokhttp3/HttpUrl\$Builder;" &&
                                    prevRef.returnType == "Lokhttp3/HttpUrl\$Builder;" -> {
                                    val recv = DexUtils.getArgReg(prev, 0)
                                    propagated = recv?.let { pre[it] }
                                }
                                prevRef.definingClass == "Lokhttp3/HttpUrl;" && prevRef.name == "newBuilder" -> {
                                    propagated = mapOf(i to HttpUrlBuilderState())
                                }
                            }
                        }
                        sbTemplates[i - 1]?.let { tmpl -> postSb?.set(instr.registerA, tmpl) }
                    }
                    if (!propagated.isNullOrEmpty()) post[instr.registerA] = propagated.toMutableMap()
                    else post.remove(instr.registerA)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    if (ref.definingClass == "Lokhttp3/HttpUrl\$Builder;") {
                        val thisReg = DexUtils.getArgReg(instr, 0)
                        if (thisReg != null) {
                            if (ref.name == "<init>") {
                                post[thisReg] = mutableMapOf(i to HttpUrlBuilderState())
                            } else {
                                val targetIds = pre[thisReg]?.keys
                                if (!targetIds.isNullOrEmpty()) {
                                    when (ref.name) {
                                        "scheme" -> DexUtils.getArgReg(instr, 1)?.let { stringRegs[i]?.get(it) }?.let { v ->
                                            updateAllocIds(targetIds) { it.copy(schemes = setOf(v)) }
                                        }
                                        "host" -> DexUtils.getArgReg(instr, 1)?.let { stringRegs[i]?.get(it) }?.let { v ->
                                            updateAllocIds(targetIds) { it.copy(hosts = setOf(v)) }
                                        }
                                        "port" -> DexUtils.getArgReg(instr, 1)?.let { r ->
                                            feasibleFlow.intervals.getOrNull(i)?.get(r)?.constVal() ?: cfgInts[i]?.get(r)
                                        }?.let { v ->
                                            updateAllocIds(targetIds) { it.copy(ports = setOf(v)) }
                                        }
                                        "addPathSegment", "addEncodedPathSegment", "addPathSegments", "addEncodedPathSegments" -> {
                                            val argReg = DexUtils.getArgReg(instr, 1)
                                            val seg = argReg?.let { stringRegs[i]?.get(it) ?: preSb?.get(it) }
                                            if (!seg.isNullOrEmpty()) {
                                                val clean = seg.trim('/')
                                                if (clean.isNotEmpty()) {
                                                    updateAllocIds(targetIds) { st ->
                                                        if (st.pathConflicted || i in st.appliedPathSites) st
                                                        else st.copy(
                                                            pathSegments = st.pathSegments + clean,
                                                            appliedPathSites = st.appliedPathSites + i
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                        "addQueryParameter", "addEncodedQueryParameter" -> {
                                            val k = DexUtils.getArgReg(instr, 1)?.let { stringRegs[i]?.get(it) }
                                            if (!k.isNullOrEmpty()) {
                                                val v = DexUtils.getArgReg(instr, 2)?.let { stringRegs[i]?.get(it) }
                                                updateAllocIds(targetIds) { st ->
                                                    val newVals = if (v != null && v.length < 200) {
                                                        st.queryParamValues + (k to ((st.queryParamValues[k] ?: emptySet()) + v))
                                                    } else st.queryParamValues
                                                    st.copy(queryParams = st.queryParams + k, queryParamValues = newVals)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                DexUtils.writesNewValue(op) && instr is OneRegisterInstruction -> {
                    post.remove(instr.registerA)
                    postSb?.remove(instr.registerA)
                    if (op.setsWideRegister()) {
                        post.remove(instr.registerA + 1)
                        postSb?.remove(instr.registerA + 1)
                    }
                }
            }

            for (s in successors[i]) {
                var changed = false
                val target = stateAt[s]
                if (target == null) {
                    val copy = mutableMapOf<Int, MutableMap<Int, HttpUrlBuilderState>>()
                    for ((r, map) in post) if (map.isNotEmpty()) copy[r] = map.toMutableMap()
                    stateAt[s] = copy
                    changed = true
                } else {
                    for ((r, map) in post) {
                        if (map.isEmpty()) continue
                        val existing = target.getOrPut(r) { mutableMapOf() }
                        for ((id, st) in map) {
                            val prevSt = existing[id]
                            if (prevSt == null) {
                                existing[id] = st
                                changed = true
                            } else {
                                val joined = joinBuilder(prevSt, st)
                                if (joined != prevSt) {
                                    existing[id] = joined
                                    changed = true
                                }
                            }
                        }
                    }
                }
                if (postSb != null) {
                    val targetSb = sbTemplateRegAt[s]
                    if (targetSb == null) {
                        sbTemplateRegAt[s] = postSb.toMutableMap()
                        changed = true
                    } else {
                        val toRemove = mutableListOf<Int>()
                        for ((r, tmpl) in targetSb) {
                            if (postSb[r] != tmpl) {
                                toRemove.add(r)
                                changed = true
                            }
                        }
                        for (r in toRemove) targetSb.remove(r)
                    }
                }
                if (changed && !inWorklist[s]) {
                    worklist.add(s)
                    inWorklist[s] = true
                }
            }
        }

        // Emit at every reachable HttpUrl.Builder.build() call site from converged CFG states
        val builtAt = mutableMapOf<Int, List<HttpUrlBuilderState>>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            if (ref.definingClass != "Lokhttp3/HttpUrl\$Builder;" || ref.name != "build") continue
            val thisReg = DexUtils.getArgReg(instr, 0) ?: continue
            val states = stateAt[i]?.get(thisReg)?.values?.toList() ?: continue
            if (states.isNotEmpty()) builtAt[i] = states

            for (state in states) {
                val hosts = state.hosts.filter { it.isNotEmpty() }
                if (hosts.isEmpty()) continue
                val schemes = state.schemes.ifEmpty { setOf("https") }
                val portParts = state.ports
                    .map { p -> if (p > 0 && p != 80 && p != 443) ":$p" else "" }
                    .ifEmpty { listOf("") }
                    .distinct()
                val path = if (state.pathSegments.isNotEmpty()) "/" + state.pathSegments.joinToString("/") else ""
                val queryParams = state.queryParams.toList()
                val queryParamExamples = state.queryParamValues.mapValues { it.value.toList() }
                    .filterValues { it.isNotEmpty() }
                val builtUrls = linkedSetOf<String>()
                for (scheme in schemes) {
                    for (host in hosts) {
                        for (portPart in portParts) {
                            val baseUrl = "$scheme://$host$portPart"
                            val fullUrl = "$baseUrl$path"
                            builtUrls.add(fullUrl)
                            addEndpoint(
                                ApiEndpoint(
                                    fullUrl = fullUrl,
                                    baseUrl = baseUrl,
                                    path = path,
                                    httpMethod = null,
                                    sourceClass = className,
                                    sourceType = "okhttp",
                                    queryParams = queryParams,
                                    queryParamExamples = queryParamExamples
                                )
                            )
                        }
                    }
                }
                for ((qName, qVals) in queryParamExamples) {
                    if (!isCredentialParamName(qName)) continue
                    for (qVal in qVals) {
                        if (isLikelyApiKeyValue(qVal, qName)) {
                            recordSinkKey(qVal, className, builtUrls)
                        }
                    }
                }
            }
        }
        return builtAt
    }

    /**
     * Strategy 2c: Detect `java.net.URL` + `HttpURLConnection` endpoints, verbs, and headers,
     * scoped per logical `URL` -> `openConnection()` -> `HttpURLConnection` receiver via CFG.
     */
    internal fun processHttpUrlConnectionCalls(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        stringRegs: Array<Map<Int, String>?>,
        className: String,
        formattedUrls: Map<Int, String> = emptyMap(),
        sbTemplates: Map<Int, String> = emptyMap(),
        feasibleFlow: MethodCFG.FeasibleFlowResult = taintEngine.computeFeasibleFlow(instructions, cfg)
    ) {
        data class UrlConnInfo(
            val urls: MutableSet<String> = linkedSetOf(),
            var httpMethod: String? = null,
            val headers: MutableSet<String> = linkedSetOf(),
            val headerExamples: MutableMap<String, MutableSet<String>> = linkedMapOf()
        )

        val seedRegs = mutableSetOf<Int>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            when {
                DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction -> {
                    seedRegs.add(instr.registerB)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    if (ref.definingClass == "Ljava/net/URL;" ||
                        ref.definingClass == "Ljava/net/URLConnection;" ||
                        ref.definingClass == "Ljava/net/HttpURLConnection;" ||
                        ref.definingClass == "Ljavax/net/ssl/HttpsURLConnection;"
                    ) {
                        DexUtils.getArgReg(instr, 0)?.let { seedRegs.add(it) }
                    }
                }
            }
        }

        val regObjectsAt = cfg.computeObjectIds(
            initialSeedRegs = seedRegs,
            allocateUnknownCallResults = true,
            feasibleFlow = feasibleFlow
        ) { _, prev, prevRef, pre ->
            if (prevRef.definingClass == "Ljava/net/URL;" && prevRef.name == "openConnection") {
                DexUtils.getArgReg(prev, 0)?.let { pre[it] }
            } else null
        }

        val connInfos = linkedMapOf<Int, UrlConnInfo>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            when {
                ref.definingClass == "Ljava/net/URL;" && ref.name == "<init>" &&
                    ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "Ljava/lang/String;" -> {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val argReg = DexUtils.getArgReg(instr, 1) ?: continue
                    val urls = linkedSetOf<String>()
                    stringRegs[i]?.get(argReg)?.takeIf { isValidUrl(it) }?.let { urls.add(it) }
                    if (urls.isEmpty() && (formattedUrls.isNotEmpty() || sbTemplates.isNotEmpty())) {
                        for (defIdx in cfg.findReachingDefs(i, argReg)) {
                            if (!feasibleFlow.reachable[defIdx]) continue
                            val d = instructions[defIdx]
                            if (d.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                                formattedUrls[defIdx - 1]?.let { urls.add(it) }
                                sbTemplates[defIdx - 1]?.takeIf { isValidUrl(it.replace("{param}", "x")) }?.let { urls.add(it) }
                            }
                        }
                    }
                    for (url in urls) {
                        for (id in recvIds) {
                            connInfos.getOrPut(id) { UrlConnInfo() }.urls.add(url)
                        }
                    }
                }
                (ref.definingClass == "Ljava/net/HttpURLConnection;" ||
                    ref.definingClass == "Ljavax/net/ssl/HttpsURLConnection;") &&
                    ref.name == "setRequestMethod" && ref.parameterTypes.size == 1 -> {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val verb = DexUtils.getArgReg(instr, 1)?.let { stringRegs[i]?.get(it) }?.uppercase()
                    if (verb != null && verb in HTTP_VERBS) {
                        for (id in recvIds) {
                            connInfos.getOrPut(id) { UrlConnInfo() }.httpMethod = verb
                        }
                    }
                }
                (ref.definingClass == "Ljava/net/URLConnection;" ||
                    ref.definingClass == "Ljava/net/HttpURLConnection;" ||
                    ref.definingClass == "Ljavax/net/ssl/HttpsURLConnection;") &&
                    (ref.name == "setRequestProperty" || ref.name == "addRequestProperty") &&
                    ref.parameterTypes.size == 2 -> {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val k = DexUtils.getArgReg(instr, 1)?.let { stringRegs[i]?.get(it) }
                    if (!k.isNullOrEmpty()) {
                        val valReg = DexUtils.getArgReg(instr, 2)
                        val v = valReg?.let { stringRegs[i]?.get(it) }
                        val candidates = if (isCredentialParamName(k) && valReg != null) {
                            resolveCredentialValuesAt(instructions, cfg, stringRegs, i, valReg, feasibleFlow)
                        } else {
                            listOfNotNull(v)
                        }
                        for (id in recvIds) {
                            val info = connInfos.getOrPut(id) { UrlConnInfo() }
                            info.headers.add(k)
                            for (cand in candidates) {
                                if (cand.length < 200) {
                                    info.headerExamples.getOrPut(k) { linkedSetOf() }.add(cand)
                                }
                            }
                        }
                    }
                }
            }
        }

        for (info in connInfos.values) {
            if (info.urls.isEmpty()) continue
            val headerEx = info.headerExamples.mapValues { it.value.toList() }.filterValues { it.isNotEmpty() }
            for ((hName, hVals) in headerEx) {
                if (!isCredentialParamName(hName)) continue
                for (hVal in hVals) {
                    if (isLikelyApiKeyValue(hVal, hName)) {
                        recordSinkKey(hVal, className, info.urls)
                    }
                }
            }
            for (url in info.urls) {
                val parsed = parseUrl(url)
                addEndpoint(
                    ApiEndpoint(
                        fullUrl = url,
                        baseUrl = parsed.first,
                        path = parsed.second,
                        httpMethod = info.httpMethod,
                        sourceClass = className,
                        sourceType = "http_url_connection",
                        headerParams = info.headers.toList(),
                        hasBody = info.httpMethod == "POST" || info.httpMethod == "PUT" || info.httpMethod == "PATCH",
                        headerParamExamples = headerEx
                    )
                )
            }
        }
    }

    /**
     * Strategy 3: CFG-based StringBuilder tracker for concatenated URLs and path templates.
     * Tracks `new-instance` → `<init>` → `append()` (including fluent `move-result-object` aliases) → `toString()`.
     * When [collectTemplates] is true, also returns `toString() instruction index -> template` (substituting
     * dynamic components with `{param}`) for downstream `HttpUrl.Builder` / `URL` / Retrofit `@Url` callers.
     */
    private fun processStringBuilderConcat(
        instructions: List<Instruction>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        stringRegs: Array<Map<Int, String>?>,
        className: String,
        collectTemplates: Boolean = false
    ): Map<Int, String> {
        val successors = feasibleFlow.feasibleSuccessors
        // Fast pre-check: unless collecting path templates for an HTTP consumer, require "http" constant
        // or resolved string containing "http" (e.g. from R.string.* / static field)
        if (!collectTemplates) {
            var hasHttpConst = false
            for ((i, instr) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                val s = ((instr as? ReferenceInstruction)?.reference as? StringReference)?.string
                if (s != null && s.contains("http", ignoreCase = true)) {
                    hasHttpConst = true
                    break
                }
                val regMap = stringRegs[i]
                if (regMap != null && regMap.values.any { it.contains("http", ignoreCase = true) }) {
                    hasHttpConst = true
                    break
                }
            }
            if (!hasHttpConst) return emptyMap()
        }

        data class SbState(
            val parts: List<String> = emptyList(),
            val appliedSites: Set<Int> = emptySet(),
            val conflicted: Boolean = false
        )

        fun joinSb(a: SbState, b: SbState): SbState {
            if (a == b) return a
            val unionSites = a.appliedSites + b.appliedSites
            return when {
                a.conflicted || b.conflicted -> SbState(listOf("\u0000"), unionSites, conflicted = true)
                a.parts == b.parts -> SbState(a.parts, unionSites, conflicted = false)
                b.appliedSites.size > a.appliedSites.size && b.appliedSites.containsAll(a.appliedSites) -> b
                a.appliedSites.size > b.appliedSites.size && a.appliedSites.containsAll(b.appliedSites) -> a
                else -> SbState(listOf("\u0000"), unionSites, conflicted = true)
            }
        }

        val n = instructions.size
        val stateAt = arrayOfNulls<MutableMap<Int, MutableMap<Int, SbState>>>(n)
        stateAt[0] = mutableMapOf()

        val worklist = ArrayDeque<Int>(n)
        worklist.add(0)
        val inWorklist = BooleanArray(n)
        inWorklist[0] = true

        while (worklist.isNotEmpty()) {
            val i = worklist.removeFirst()
            inWorklist[i] = false
            val pre = stateAt[i] ?: continue
            val instr = instructions[i]
            val op = instr.opcode
            val post = mutableMapOf<Int, MutableMap<Int, SbState>>()
            for ((r, map) in pre) post[r] = map.toMutableMap()

            fun updateAllocIds(ids: Set<Int>, transform: (SbState) -> SbState) {
                for ((_, regMap) in post) {
                    for (id in ids) {
                        val cur = regMap[id] ?: continue
                        regMap[id] = transform(cur)
                    }
                }
            }

            when {
                DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction -> {
                    val src = pre[instr.registerB]
                    if (!src.isNullOrEmpty()) post[instr.registerA] = src.toMutableMap()
                    else post.remove(instr.registerA)
                }
                op == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                    var propagated: Map<Int, SbState>? = null
                    if (i > 0) {
                        val prev = instructions[i - 1]
                        val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                        if (prevRef != null &&
                            prevRef.definingClass == "Ljava/lang/StringBuilder;" &&
                            prevRef.name == "append"
                        ) {
                            val recvReg = DexUtils.getArgReg(prev, 0)
                            propagated = recvReg?.let { pre[it] }
                        }
                    }
                    if (!propagated.isNullOrEmpty()) post[instr.registerA] = propagated.toMutableMap()
                    else post.remove(instr.registerA)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    if (ref.definingClass == "Ljava/lang/StringBuilder;") {
                        when (ref.name) {
                            "<init>" -> {
                                val sbReg = DexUtils.getArgReg(instr, 0)
                                if (sbReg != null) {
                                    val initParts = if (ref.parameterTypes.size == 1 &&
                                        ref.parameterTypes[0].toString() == "Ljava/lang/String;"
                                    ) {
                                        val argReg = DexUtils.getArgReg(instr, 1)
                                        val initStr = argReg?.let { stringRegs[i]?.get(it) }
                                        listOf(initStr ?: "\u0000")
                                    } else {
                                        emptyList()
                                    }
                                    post[sbReg] = mutableMapOf(i to SbState(initParts, setOf(i)))
                                }
                            }
                            "append" -> {
                                if (ref.parameterTypes.size == 1) {
                                    val paramType = ref.parameterTypes[0].toString()
                                    val sbReg = DexUtils.getArgReg(instr, 0)
                                    val targetIds = sbReg?.let { pre[it]?.keys }
                                    if (!targetIds.isNullOrEmpty()) {
                                        val appended = if (paramType == "Ljava/lang/String;") {
                                            val argReg = DexUtils.getArgReg(instr, 1)
                                            argReg?.let { stringRegs[i]?.get(it) } ?: "\u0000"
                                        } else {
                                            "\u0000"
                                        }
                                        updateAllocIds(targetIds) { st ->
                                            if (st.conflicted || i in st.appliedSites) st
                                            else SbState(st.parts + appended, st.appliedSites + i)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                DexUtils.writesNewValue(op) && instr is OneRegisterInstruction -> {
                    post.remove(instr.registerA)
                    if (op.setsWideRegister()) post.remove(instr.registerA + 1)
                }
            }

            for (s in successors[i]) {
                val target = stateAt[s]
                if (target == null) {
                    val copy = mutableMapOf<Int, MutableMap<Int, SbState>>()
                    for ((r, map) in post) if (map.isNotEmpty()) copy[r] = map.toMutableMap()
                    stateAt[s] = copy
                    if (!inWorklist[s]) {
                        worklist.add(s)
                        inWorklist[s] = true
                    }
                } else {
                    var changed = false
                    for ((r, map) in post) {
                        if (map.isEmpty()) continue
                        val existing = target.getOrPut(r) { mutableMapOf() }
                        for ((id, st) in map) {
                            val prevSt = existing[id]
                            if (prevSt == null) {
                                existing[id] = st
                                changed = true
                            } else {
                                val joined = joinSb(prevSt, st)
                                if (joined != prevSt) {
                                    existing[id] = joined
                                    changed = true
                                }
                            }
                        }
                    }
                    if (changed && !inWorklist[s]) {
                        worklist.add(s)
                        inWorklist[s] = true
                    }
                }
            }
        }

        // Emit URLs at every reachable StringBuilder.toString() call from converged CFG states
        val templates = mutableMapOf<Int, String>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            if (ref.definingClass != "Ljava/lang/StringBuilder;" || ref.name != "toString") continue
            val sbReg = DexUtils.getArgReg(instr, 0) ?: continue
            val states = stateAt[i]?.get(sbReg)?.values ?: continue
            for (st in states) {
                if (st.parts.isEmpty() || st.conflicted) continue
                val hasDynamic = st.parts.any { it == "\u0000" }
                if (!hasDynamic) {
                    val result = st.parts.joinToString("")
                    if (collectTemplates) templates.putIfAbsent(i, result)
                    if (isValidUrl(result)) {
                        val parsed = parseUrl(result)
                        addEndpoint(
                            ApiEndpoint(
                                fullUrl = result,
                                baseUrl = parsed.first,
                                path = parsed.second,
                                httpMethod = null,
                                sourceClass = className,
                                sourceType = "concatenation"
                            )
                        )
                    }
                } else if (collectTemplates) {
                    val hasStatic = st.parts.any { it != "\u0000" && it.isNotEmpty() }
                    if (hasStatic) {
                        val rendered = st.parts.joinToString("") { if (it == "\u0000") "{param}" else it }
                        if (rendered.contains('/') && !rendered.contains(' ')) {
                            templates.putIfAbsent(i, rendered)
                        }
                    }
                }
            }
        }
        return templates
    }

    /**
     * Strategy 3b: CFG-based Uri.Builder URL detector.
     */
    private fun processUriBuilderCalls(
        instructions: List<Instruction>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        stringRegs: Array<Map<Int, String>?>,
        className: String
    ) {
        val successors = feasibleFlow.feasibleSuccessors

        fun joinUriBuilder(a: UriBuilderState, b: UriBuilderState): UriBuilderState {
            if (a == b) return a
            val mergedParams = a.queryParams + b.queryParams
            val mergedVals = mutableMapOf<String, Set<String>>()
            for ((k, v) in a.queryParamValues) mergedVals[k] = v
            for ((k, v) in b.queryParamValues) mergedVals[k] = (mergedVals[k] ?: emptySet()) + v
            val unionSites = a.appliedPathSites + b.appliedPathSites
            val mergedPaths: List<UriPathSegment>
            val mergedConflicted: Boolean
            when {
                a.pathConflicted || b.pathConflicted -> {
                    mergedPaths = DexUtils.commonPrefix(a.pathSegments, b.pathSegments)
                    mergedConflicted = true
                }
                a.pathSegments == b.pathSegments -> {
                    mergedPaths = a.pathSegments
                    mergedConflicted = false
                }
                b.appliedPathSites.size > a.appliedPathSites.size && b.appliedPathSites.containsAll(a.appliedPathSites) -> {
                    mergedPaths = b.pathSegments
                    mergedConflicted = false
                }
                a.appliedPathSites.size > b.appliedPathSites.size && a.appliedPathSites.containsAll(b.appliedPathSites) -> {
                    mergedPaths = a.pathSegments
                    mergedConflicted = false
                }
                else -> {
                    mergedPaths = DexUtils.commonPrefix(a.pathSegments, b.pathSegments)
                    mergedConflicted = true
                }
            }
            return UriBuilderState(
                baseUri = if (a.baseUri == b.baseUri) a.baseUri else minOf(a.baseUri, b.baseUri),
                pathSegments = mergedPaths,
                appliedPathSites = unionSites,
                pathConflicted = mergedConflicted,
                queryParams = mergedParams,
                queryParamValues = mergedVals
            )
        }

        val n = instructions.size
        val stateAt = arrayOfNulls<MutableMap<Int, MutableMap<Int, UriBuilderState>>>(n)
        stateAt[0] = mutableMapOf()
        val methodResAt = arrayOfNulls<MutableMap<Int, MethodReference>>(n)
        methodResAt[0] = mutableMapOf()

        val worklist = ArrayDeque<Int>(n)
        worklist.add(0)
        val inWorklist = BooleanArray(n)
        inWorklist[0] = true

        while (worklist.isNotEmpty()) {
            val i = worklist.removeFirst()
            inWorklist[i] = false
            val pre = stateAt[i] ?: continue
            val preMethods = methodResAt[i] ?: emptyMap()
            val instr = instructions[i]
            val op = instr.opcode

            val post = mutableMapOf<Int, MutableMap<Int, UriBuilderState>>()
            for ((r, map) in pre) post[r] = map.toMutableMap()
            val postMethods = preMethods.toMutableMap()

            fun updateAllocIds(ids: Set<Int>, transform: (UriBuilderState) -> UriBuilderState) {
                for ((_, regMap) in post) {
                    for (id in ids) {
                        val cur = regMap[id] ?: continue
                        regMap[id] = transform(cur)
                    }
                }
            }

            when {
                DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction -> {
                    val src = pre[instr.registerB]
                    if (!src.isNullOrEmpty()) post[instr.registerA] = src.toMutableMap()
                    else post.remove(instr.registerA)
                    val srcM = preMethods[instr.registerB]
                    if (srcM != null) postMethods[instr.registerA] = srcM else postMethods.remove(instr.registerA)
                }
                op == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                    var propagated: Map<Int, UriBuilderState>? = null
                    postMethods.remove(instr.registerA)
                    if (i > 0) {
                        val prev = instructions[i - 1]
                        val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                        if (prevRef != null) {
                            postMethods[instr.registerA] = prevRef
                            val defClass = prevRef.definingClass
                            val name = prevRef.name
                            when {
                                defClass == "Landroid/net/Uri;" && name == "parse" -> {
                                    val argReg = DexUtils.getArgReg(prev, 0)
                                    val baseUrl = argReg?.let { stringRegs[i - 1]?.get(it) }
                                    if (baseUrl != null && (baseUrl.startsWith("http://") || baseUrl.startsWith("https://"))) {
                                        propagated = mapOf(i to UriBuilderState(baseUri = baseUrl))
                                    }
                                }
                                defClass == "Landroid/net/Uri;" && name == "buildUpon" -> {
                                    val thisReg = DexUtils.getArgReg(prev, 0)
                                    propagated = thisReg?.let { pre[it] }
                                }
                                defClass == "Landroid/net/Uri\$Builder;" &&
                                    prevRef.returnType == "Landroid/net/Uri\$Builder;" -> {
                                    val thisReg = DexUtils.getArgReg(prev, 0)
                                    propagated = thisReg?.let { pre[it] }
                                }
                            }
                        }
                    }
                    if (!propagated.isNullOrEmpty()) post[instr.registerA] = propagated.toMutableMap()
                    else post.remove(instr.registerA)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    if (ref.definingClass == "Landroid/net/Uri\$Builder;") {
                        val thisReg = DexUtils.getArgReg(instr, 0)
                        val targetIds = thisReg?.let { pre[it]?.keys }
                        if (!targetIds.isNullOrEmpty()) {
                            when (ref.name) {
                                "appendEncodedPath", "appendPath" -> {
                                    val argReg = DexUtils.getArgReg(instr, 1)
                                    val seg: UriPathSegment? = if (argReg != null) {
                                        val literal = stringRegs[i]?.get(argReg)
                                        if (literal != null) UriPathSegment.Literal(literal.trim('/'))
                                        else preMethods[argReg]?.let { UriPathSegment.MethodCall(it) }
                                    } else null
                                    if (seg != null) {
                                        updateAllocIds(targetIds) { st ->
                                            if (st.pathConflicted || i in st.appliedPathSites) st
                                            else st.copy(
                                                pathSegments = st.pathSegments + seg,
                                                appliedPathSites = st.appliedPathSites + i
                                            )
                                        }
                                    }
                                }
                                "appendQueryParameter" -> {
                                    val keyReg = DexUtils.getArgReg(instr, 1)
                                    val paramName = keyReg?.let { stringRegs[i]?.get(it) }
                                    if (paramName != null) {
                                        val valReg = DexUtils.getArgReg(instr, 2)
                                        val paramValue = valReg?.let { stringRegs[i]?.get(it) }
                                        updateAllocIds(targetIds) { st ->
                                            val newVals = if (paramValue != null && paramValue.length < 200) {
                                                st.queryParamValues + (paramName to ((st.queryParamValues[paramName] ?: emptySet()) + paramValue))
                                            } else st.queryParamValues
                                            st.copy(queryParams = st.queryParams + paramName, queryParamValues = newVals)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                DexUtils.writesNewValue(op) && instr is OneRegisterInstruction -> {
                    post.remove(instr.registerA)
                    postMethods.remove(instr.registerA)
                    if (op.setsWideRegister()) {
                        post.remove(instr.registerA + 1)
                        postMethods.remove(instr.registerA + 1)
                    }
                }
            }

            for (s in successors[i]) {
                var changed = false
                val target = stateAt[s]
                if (target == null) {
                    val copy = mutableMapOf<Int, MutableMap<Int, UriBuilderState>>()
                    for ((r, map) in post) if (map.isNotEmpty()) copy[r] = map.toMutableMap()
                    stateAt[s] = copy
                    changed = true
                } else {
                    for ((r, map) in post) {
                        if (map.isEmpty()) continue
                        val existing = target.getOrPut(r) { mutableMapOf() }
                        for ((id, st) in map) {
                            val prevSt = existing[id]
                            if (prevSt == null) {
                                existing[id] = st
                                changed = true
                            } else {
                                val joined = joinUriBuilder(prevSt, st)
                                if (joined != prevSt) {
                                    existing[id] = joined
                                    changed = true
                                }
                            }
                        }
                    }
                }

                val targetM = methodResAt[s]
                if (targetM == null) {
                    methodResAt[s] = postMethods.toMutableMap()
                    changed = true
                } else {
                    val toRemove = mutableListOf<Int>()
                    for ((r, mRef) in targetM) {
                        if (postMethods[r] != mRef) {
                            toRemove.add(r)
                            changed = true
                        }
                    }
                    for (r in toRemove) targetM.remove(r)
                }

                if (changed && !inWorklist[s]) {
                    worklist.add(s)
                    inWorklist[s] = true
                }
            }
        }

        // Emit at every reachable Uri.Builder.build() call site from converged CFG states
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/net/Uri\$Builder;" || ref.name != "build") continue
            val thisReg = DexUtils.getArgReg(instr, 0) ?: continue
            val states = stateAt[i]?.get(thisReg)?.values ?: continue
            for (state in states) {
                emitUriBuilderEndpoints(state, className)
            }
        }
    }

    private fun emitUriBuilderEndpoints(state: UriBuilderState, className: String) {
        val parsed = try { java.net.URI(state.baseUri.trimEnd('/')) } catch (_: java.net.URISyntaxException) { return }
        if (parsed.host.isNullOrEmpty()) return
        val baseUrl = "${parsed.scheme}://${parsed.host}" +
            (if (parsed.port > 0) ":${parsed.port}" else "")
        val basePath = (parsed.rawPath ?: "").trimEnd('/')
        val queryList = state.queryParams.toList()
        val queryValLists = state.queryParamValues.mapValues { it.value.toList() }

        val hasMethodCalls = state.pathSegments.any { it is UriPathSegment.MethodCall }
        if (!hasMethodCalls) {
            val pathSuffix = if (state.pathSegments.isNotEmpty()) {
                "/" + state.pathSegments.joinToString("/") { (it as UriPathSegment.Literal).value }
            } else ""
            val fullPath = basePath + pathSuffix
            if (fullPath.isEmpty() && queryList.isEmpty()) return
            emitSingleUriBuilderEndpoint(baseUrl, fullPath, queryList, queryValLists, className)
            return
        }

        val targetMethod = state.pathSegments.filterIsInstance<UriPathSegment.MethodCall>().firstOrNull()?.methodRef
            ?: return
        val resolvedValues = resolveMethodReturnStrings(targetMethod)

        if (resolvedValues.isEmpty()) {
            val literalPath = state.pathSegments
                .filterIsInstance<UriPathSegment.Literal>()
                .joinToString("/") { it.value }
            val fullPath = if (literalPath.isNotEmpty()) "$basePath/$literalPath" else basePath
            if (fullPath.isNotEmpty() || queryList.isNotEmpty()) {
                emitSingleUriBuilderEndpoint(baseUrl, fullPath, queryList, queryValLists, className)
            }
            return
        }

        for ((implClass, returnValue) in resolvedValues) {
            val segments = state.pathSegments.map { segment ->
                when (segment) {
                    is UriPathSegment.Literal -> segment.value
                    is UriPathSegment.MethodCall -> returnValue.trim('/')
                }
            }
            val fullPath = basePath + "/" + segments.joinToString("/")

            val allParams = queryList.toMutableList()
            val allExamples = queryValLists.mapValues { it.value.toMutableList() }.toMutableMap()
            val (subclassParams, subclassExamples) = extractMapPutEntries(implClass)
            allParams.addAll(subclassParams)
            for ((k, v) in subclassExamples) {
                allExamples.getOrPut(k) { mutableListOf() }.addAll(v)
            }

            emitSingleUriBuilderEndpoint(baseUrl, fullPath, allParams, allExamples, implClass)
        }
    }

    private fun emitSingleUriBuilderEndpoint(
        baseUrl: String,
        fullPath: String,
        queryParams: List<String>,
        queryParamExamples: Map<String, List<String>> = emptyMap(),
        sourceClass: String
    ) {
        val fullUrl = "$baseUrl$fullPath"
        DexDebugLog.log("[UrlExtractor] Uri.Builder in $sourceClass: $fullUrl params=$queryParams examples=$queryParamExamples")

        addEndpoint(
            ApiEndpoint(
                fullUrl = fullUrl,
                baseUrl = baseUrl,
                path = fullPath,
                httpMethod = "GET",
                sourceClass = sourceClass,
                sourceType = "uri_builder",
                queryParams = queryParams.distinct(),
                queryParamExamples = queryParamExamples.mapValues { it.value.distinct() }
                    .filterValues { it.isNotEmpty() }
            )
        )
    }

    /**
     * Resolve all concrete return strings for a virtual/abstract method using the shared subtype index.
     */
    private fun resolveMethodReturnStrings(methodRef: MethodReference): List<Pair<String, String>> {
        val results = mutableListOf<Pair<String, String>>()
        val targetName = methodRef.name
        val targetProto = "${methodRef.returnType}(${methodRef.parameterTypes.joinToString("")})"

        val subclasses = taintEngine.getDirectSubtypeClasses(methodRef.definingClass)
        if (subclasses.isEmpty()) return emptyList()
        for (classDef in subclasses) {
            for (method in classDef.methods) {
                if (method.name != targetName) continue
                val proto = "${method.returnType}(${method.parameterTypes.joinToString("")})"
                if (proto != targetProto) continue

                val returnString = extractSimpleReturnString(method)
                if (returnString != null) {
                    results.add(classDef.type to returnString)
                    DexDebugLog.log("[UrlExtractor] Resolved $targetName in ${classDef.type} → \"$returnString\"")
                }
                break
            }
        }
        return results
    }

    private fun extractSimpleReturnString(method: DexBackedMethod): String? {
        val ctx = taintEngine.getMethodContext(method) ?: return null
        val instructions = ctx.instructions
        if (instructions.isEmpty()) return null
        val feasible = ctx.feasibleFlow
        val cfgStrings = ctx.resolvedStrings
        val returned = linkedSetOf<String>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasible.reachable[i]) continue
            if (instr.opcode == Opcode.RETURN_OBJECT && instr is OneRegisterInstruction) {
                cfgStrings[i]?.get(instr.registerA)?.let { returned.add(it) }
            }
        }
        return returned.firstOrNull()
    }

    /**
     * Extract Map.put(key, value) entries from a class's methods using shared MethodContext.
     */
    private fun extractMapPutEntries(smaliClassName: String): Pair<List<String>, Map<String, List<String>>> {
        val classDef = classIndex[smaliClassName] ?: return Pair(emptyList(), emptyMap())
        val keys = mutableListOf<String>()
        val examples = mutableMapOf<String, MutableList<String>>()
        val mapClasses = setOf(
            "Ljava/util/Map;", "Ljava/util/HashMap;",
            "Ljava/util/LinkedHashMap;", "Ljava/util/TreeMap;"
        )

        for (method in classDef.methods) {
            val impl = method.implementation ?: continue

            var hasMapPut = false
            for (instr in impl.instructions) {
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue
                val op = instr.opcode
                val isMapPut = ref.definingClass in mapClasses && ref.name == "put"
                val isStaticCall = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE
                val isStaticHelper = isStaticCall &&
                    ref.parameterTypes.size == 3 &&
                    ref.parameterTypes[0].toString() in mapClasses &&
                    ref.parameterTypes[1].toString() == "Ljava/lang/String;"
                if (isMapPut || isStaticHelper) {
                    hasMapPut = true
                    break
                }
            }
            if (!hasMapPut) continue

            val ctx = taintEngine.getMethodContext(method) ?: continue
            val instructions = ctx.instructions
            if (instructions.isEmpty()) continue
            val feasible = ctx.feasibleFlow
            val cfgStrings = ctx.resolvedStrings

            for ((i, instr) in instructions.withIndex()) {
                if (!feasible.reachable[i]) continue
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue
                val op = instr.opcode

                val isMapPut = ref.definingClass in mapClasses && ref.name == "put"
                val isStaticCall = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE
                val isStaticHelper = isStaticCall &&
                    ref.parameterTypes.size == 3 &&
                    ref.parameterTypes[0].toString() in mapClasses &&
                    ref.parameterTypes[1].toString() == "Ljava/lang/String;"

                if (!isMapPut && !isStaticHelper) continue

                val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                val valReg = DexUtils.getArgReg(instr, 2)

                val keyStr = cfgStrings[i]?.get(keyReg)
                if (keyStr != null && !keyStr.contains(" ") && keyStr.length < 50) {
                    keys.add(keyStr)
                    val valStr = valReg?.let { cfgStrings[i]?.get(it) }
                    val valInt = valReg?.let { ctx.resolveIntAt(i, it) }
                    val exampleValue = valStr ?: valInt?.toString()
                    if (exampleValue != null && exampleValue.length < 200) {
                        examples.getOrPut(keyStr) { mutableListOf() }.add(exampleValue)
                    }
                }
            }
        }
        return Pair(keys, examples)
    }

    /**
     * Strategy 4: Detect `String.format()` calls where the format template is an http(s) URL,
     * substituting CFG-resolved constant `Object[]` arguments before replacing remaining dynamic
     * specifiers with `PLACEHOLDER`. Returns `invokeIdx -> resolvedUrl` for `URL.<init>` consumers.
     */
    private fun processStringFormatUrls(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        stringRegs: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        className: String
    ): Map<Int, String> {
        val resolvedByInvoke = mutableMapOf<Int, String>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            if (ref.definingClass != "Ljava/lang/String;" || ref.name != "format") continue

            val (formatStringReg, argsArrayReg) = when (ref.parameterTypes.size) {
                2 -> DexUtils.getArgReg(instr, 0) to DexUtils.getArgReg(instr, 1)
                3 -> DexUtils.getArgReg(instr, 1) to DexUtils.getArgReg(instr, 2)
                else -> null to null
            }
            if (formatStringReg == null) continue

            val formatStr = stringRegs[i]?.get(formatStringReg) ?: continue
            if (!formatStr.contains('%')) continue

            val argValues = argsArrayReg?.let { reg ->
                DexUtils.extractObjectArrayStrings(instructions, cfg, stringRegs, i, reg, cfgInts)
            }
            val resolvedUrl = parseUrlFormatTemplate(formatStr, className, "String.format", argValues)
            if (resolvedUrl != null) {
                resolvedByInvoke[i] = resolvedUrl
            }
        }
        return resolvedByInvoke
    }

    /**
     * Strategy 4b: Scan class fields for URL format templates using shared MethodContext.
     */
    private fun processFieldUrlTemplates(
        classDef: DexBackedClassDef,
        className: String,
        methodContexts: Map<String, MethodContext>
    ) {
        val fieldStrings = mutableMapOf<String, String>()

        for (field in classDef.staticFields) {
            val value = field.initialValue
            if (value is StringEncodedValue) {
                fieldStrings[field.name] = value.value
            }
        }

        for (method in classDef.methods) {
            val methodName = method.name
            if (methodName != "<init>" && methodName != "<clinit>") continue
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val rawInstrs: Iterable<Instruction> = ctx?.instructions ?: impl.instructions

            // Fast pre-check: only run CFG when constructor/clinit contains an http(s) format template string
            var hasUrlFormatLit = false
            for (instr in rawInstrs) {
                val s = ((instr as? ReferenceInstruction)?.reference as? StringReference)?.string ?: continue
                if ((s.startsWith("http://") || s.startsWith("https://")) && s.contains('%')) {
                    hasUrlFormatLit = true
                    break
                }
            }
            if (!hasUrlFormatLit) continue

            val effectiveCtx = ctx ?: taintEngine.getMethodContext(method) ?: continue
            val instructions = effectiveCtx.instructions
            val feasible = effectiveCtx.feasibleFlow
            val cfgStrings = effectiveCtx.resolvedStrings

            for ((i, instr) in instructions.withIndex()) {
                if (!feasible.reachable[i]) continue
                val op = instr.opcode
                if (op != Opcode.IPUT_OBJECT && op != Opcode.SPUT_OBJECT) continue
                if (instr !is ReferenceInstruction) continue
                val fieldRef = instr.reference as? FieldReference ?: continue
                if (fieldRef.definingClass != className || fieldRef.type != "Ljava/lang/String;") continue
                val valueReg = when {
                    op == Opcode.SPUT_OBJECT && instr is OneRegisterInstruction -> instr.registerA
                    op == Opcode.IPUT_OBJECT && instr is TwoRegisterInstruction -> instr.registerA
                    else -> continue
                }
                cfgStrings[i]?.get(valueReg)?.let { fieldStrings[fieldRef.name] = it }
            }
        }

        for ((fieldName, formatStr) in fieldStrings) {
            if (!formatStr.startsWith("http://") && !formatStr.startsWith("https://")) continue
            if (!formatStr.contains('%')) continue
            parseUrlFormatTemplate(formatStr, className, fieldName)
        }
    }

    private fun parseUrlFormatTemplate(
        formatStr: String,
        className: String,
        source: String,
        argValues: List<String?>? = null
    ): String? {
        if (!formatStr.startsWith("http://") && !formatStr.startsWith("https://")) return null

        // Substitute positional format specifiers using CFG-resolved Object[] args where available
        var seqIdx = 0
        val cleanUrl = PRINTF_SPECIFIER_REGEX.replace(formatStr) { match ->
            val raw = match.value
            val argIdx = if (raw.contains('$')) {
                val posNum = raw.substring(1, raw.indexOf('$')).toIntOrNull()
                if (posNum != null && posNum >= 1) posNum - 1 else seqIdx++
            } else {
                seqIdx++
            }
            val resolvedArg = argValues?.getOrNull(argIdx)
            if (!resolvedArg.isNullOrEmpty() && !resolvedArg.contains(' ')) resolvedArg else "PLACEHOLDER"
        }

        val uri = try { java.net.URI(cleanUrl) } catch (_: java.net.URISyntaxException) { return null }
        val host = uri.host
        if (host.isNullOrEmpty()) return null
        // Reject synthetic placeholder-only URLs (e.g., "https://%s/%s/%s")
        val path = uri.rawPath ?: ""
        if (host.contains("PLACEHOLDER") && (path.isEmpty() || path.replace("PLACEHOLDER", "").replace("/", "").isEmpty())) {
            return null
        }

        val baseUrl = "${uri.scheme}://$host" +
            (if (uri.port > 0) ":${uri.port}" else "")

        val queryParams = mutableListOf<String>()
        val queryString = formatStr.substringAfter('?', "")
        if (queryString.isNotEmpty()) {
            for (param in queryString.split('&')) {
                val name = param.substringBefore('=').trim()
                if (name.isNotEmpty() && !name.startsWith("%")) {
                    queryParams.add(name)
                }
            }
        }

        val fullUrl = "$baseUrl$path"
        DexDebugLog.log("[UrlExtractor] Format template URL in $className ($source): $fullUrl params=$queryParams")

        addEndpoint(
            ApiEndpoint(
                fullUrl = fullUrl,
                baseUrl = baseUrl,
                path = path,
                httpMethod = "GET",
                sourceClass = className,
                sourceType = "string_format",
                queryParams = queryParams.distinct()
            )
        )
        return fullUrl
    }

    /**
     * Add literal URL endpoints from StringConstantCollector (Strategy 6).
     * Skips URLs already discovered in the same class by a richer strategy.
     */
    fun addLiteralUrls(urlsWithSource: List<Pair<String, String>>) {
        for ((url, sourceClass) in urlsWithSource) {
            if ("$url|$sourceClass" in seenUrlByClass) continue

            val parsed = parseUrl(url)
            addEndpoint(
                ApiEndpoint(
                    fullUrl = url,
                    baseUrl = parsed.first,
                    path = parsed.second,
                    httpMethod = null,
                    sourceClass = sourceClass,
                    sourceType = "literal"
                )
            )
        }
    }

    fun getResults(): List<ApiEndpoint> {
        materializeDynamicUrlEndpoints()
        return endpoints.values.toList()
    }

    /**
     * Enrich Retrofit `@Url` endpoints with concrete paths/URLs discovered at call sites
     * (e.g. `baseUrl.newBuilder().addPathSegments("auth/token").build()`), removing the bare
     * empty-path placeholder once at least one concrete call-site target is resolved.
     */
    private fun materializeDynamicUrlEndpoints() {
        if (dynamicUrlDiscoveries.isEmpty()) return
        for ((mSig, rawDiscoveries) in dynamicUrlDiscoveries) {
            val meta = retrofitMethodMeta[mSig] ?: continue
            if (!meta.isDynamicUrl || rawDiscoveries.isEmpty()) continue
            val template = meta.endpointTemplate
            val distinctDiscoveries = rawDiscoveries.distinctBy { "${it.baseUrl}|${it.path}|${it.fullUrl}" }

            // Remove the bare empty-path dynamic placeholder for this method
            val bareKey = "${template.httpMethod ?: "?"}|dynamic|${template.methodName ?: ""}|${template.fullUrl}|${template.sourceClass}"
            if (template.path.isEmpty() && template.baseUrl.isEmpty()) {
                endpoints.remove(bareKey)
            }

            for (disc in distinctDiscoveries) {
                val mergedQuery = (template.queryParams + disc.queryParams).distinct()
                val mergedQueryEx = mergeExampleMaps(
                    template.queryParamExamples,
                    disc.queryParamExamples.mapValues { it.value.toList() }
                )
                val resolvedBase = disc.baseUrl.ifEmpty { template.baseUrl }
                val resolvedPath = disc.path.ifEmpty { template.path }
                val resolvedFull = when {
                    resolvedBase.isNotEmpty() -> combineBaseAndPath(resolvedBase, resolvedPath)
                    else -> resolvedPath
                }
                addEndpoint(
                    template.copy(
                        fullUrl = resolvedFull,
                        baseUrl = resolvedBase,
                        path = resolvedPath,
                        isDynamicUrl = resolvedBase.isEmpty(),
                        queryParams = mergedQuery,
                        queryParamExamples = mergedQueryEx
                    )
                )
            }
        }
    }

    // --- Helpers ---

    private fun addEndpoint(endpoint: ApiEndpoint) {
        if (endpoint.fullUrl.isNotEmpty()) {
            seenUrlByClass.add("${endpoint.fullUrl}|${endpoint.sourceClass}")
        }
        val key = if (endpoint.isDynamicUrl) {
            "${endpoint.httpMethod ?: "?"}|dynamic|${endpoint.methodName ?: ""}|${endpoint.fullUrl}|${endpoint.sourceClass}"
        } else {
            "${endpoint.httpMethod ?: "?"}|${endpoint.fullUrl}|${endpoint.sourceClass}"
        }
        val existing = endpoints[key]
        if (existing != null) {
            val existingPriority = sourceTypePriority[existing.sourceType] ?: 0
            val newPriority = sourceTypePriority[endpoint.sourceType] ?: 0
            if (newPriority <= existingPriority) {
                val mergedQueryEx = mergeExampleMaps(existing.queryParamExamples, endpoint.queryParamExamples)
                val mergedHeaderEx = mergeExampleMaps(existing.headerParamExamples, endpoint.headerParamExamples)
                if (mergedQueryEx != existing.queryParamExamples || mergedHeaderEx != existing.headerParamExamples) {
                    endpoints[key] = existing.copy(
                        queryParamExamples = mergedQueryEx,
                        headerParamExamples = mergedHeaderEx
                    )
                }
                return
            }
            endpoints[key] = endpoint.copy(
                queryParamExamples = mergeExampleMaps(endpoint.queryParamExamples, existing.queryParamExamples),
                headerParamExamples = mergeExampleMaps(endpoint.headerParamExamples, existing.headerParamExamples)
            )
            return
        }
        endpoints[key] = endpoint
    }

    private fun mergeExampleMaps(
        a: Map<String, List<String>>,
        b: Map<String, List<String>>
    ): Map<String, List<String>> {
        if (b.isEmpty()) return a
        if (a.isEmpty()) return b
        val result = a.mapValues { it.value.toMutableList() }.toMutableMap()
        for ((k, v) in b) {
            val list = result.getOrPut(k) { mutableListOf() } as MutableList
            for (item in v) {
                if (item !in list) list.add(item)
            }
        }
        return result
    }

    private fun findRetrofitBaseUrls(interfaceClass: String, isDynamicUrl: Boolean = false): List<String> {
        retrofitInterfaceBaseUrls[interfaceClass]?.takeIf { it.isNotEmpty() }?.let { return it.toList() }
        retrofitBaseUrls[interfaceClass]?.let { return listOf(it) }
        if (retrofitBaseUrls.size == 1) {
            val single = retrofitBaseUrls.values.first()
            val isLocalPlaceholder = single.startsWith("http://localhost") ||
                single.startsWith("https://localhost") ||
                single.startsWith("http://127.0.0.1")
            if (!isDynamicUrl || !isLocalPlaceholder) {
                return listOf(single)
            }
        }
        return emptyList()
    }

    /**
     * Resolve one or more HTTP(S) base URLs feeding [reg] at [instrIdx] via CFG:
     * 1. Direct `resolvedStrings` constant (including `R.string.*`, `StringBuilder`, static fields)
     * 2. CFG `findReachingDefs` `const-string` (e.g. regional diamond branches)
     * 3. Static `String` field initializers (`sget-object`, including `<clinit>`)
     * 4. 1-2 hop `String` getter return constants (e.g. `SharedPreferences.getString("instance") ?: "https://..."`)
     */
    private fun resolveHttpUrlsAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        stringRegs: Array<Map<Int, String>?>,
        instrIdx: Int,
        reg: Int,
        feasibleFlow: MethodCFG.FeasibleFlowResult? = null
    ): List<String> {
        stringRegs[instrIdx]?.get(reg)?.takeIf { isValidUrl(it) }?.let { return listOf(it) }

        val urls = linkedSetOf<String>()
        for (s in resolveReachingStringValues(instructions, cfg, instrIdx, reg, depth = 0, visitedMethods = mutableSetOf(), feasibleFlow = feasibleFlow)) {
            if (isValidUrl(s)) urls.add(s)
        }
        return urls.toList()
    }

    /**
     * Resolve constant candidate values flowing into a credential-named HTTP parameter/header
     * via `resolvedStrings`, CFG `findReachingDefs` (e.g. `SharedPreferences.getString("apikey", "<default>")`,
     * `Context.getString(R.string.*)`), static/instance String fields, and bounded `String` helper getters.
     */
    private fun resolveCredentialValuesAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        stringRegs: Array<Map<Int, String>?>,
        instrIdx: Int,
        reg: Int,
        feasibleFlow: MethodCFG.FeasibleFlowResult? = null
    ): List<String> {
        val values = linkedSetOf<String>()
        stringRegs[instrIdx]?.get(reg)?.takeIf { it.isNotEmpty() }?.let { values.add(it) }
        values.addAll(resolveReachingStringValues(instructions, cfg, instrIdx, reg, depth = 0, visitedMethods = mutableSetOf(), feasibleFlow = feasibleFlow))
        return values.toList()
    }

    private fun resolveReachingStringValues(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        instrIdx: Int,
        reg: Int,
        depth: Int,
        visitedMethods: MutableSet<String>,
        feasibleFlow: MethodCFG.FeasibleFlowResult? = null
    ): List<String> {
        val out = linkedSetOf<String>()
        for (defIdx in cfg.findReachingDefs(instrIdx, reg)) {
            if (feasibleFlow != null && !feasibleFlow.reachable[defIdx]) continue
            val def = instructions[defIdx]
            when {
                (def.opcode == Opcode.CONST_STRING || def.opcode == Opcode.CONST_STRING_JUMBO) &&
                    def is ReferenceInstruction -> {
                    val s = (def.reference as? StringReference)?.string
                    if (!s.isNullOrEmpty()) out.add(s)
                }
                def.opcode == Opcode.SGET_OBJECT && def is ReferenceInstruction -> {
                    val fRef = def.reference as? FieldReference ?: continue
                    taintEngine.resolveStaticStringField(fRef)?.takeIf { it.isNotEmpty() }?.let { out.add(it) }
                }
                def.opcode == Opcode.IGET_OBJECT && def is ReferenceInstruction -> {
                    val fRef = def.reference as? FieldReference ?: continue
                    out.addAll(resolveInstanceStringField(fRef))
                }
                def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0 -> {
                    val prev = instructions[defIdx - 1]
                    val mRef = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (mRef.returnType != "Ljava/lang/String;") continue

                    // Context/Resources.getString(R.string.*) via resources.arsc
                    if (mRef.name == "getString" && mRef.parameterTypes.size == 1 &&
                        mRef.parameterTypes[0].toString() == "I" && taintEngine.resourceStringsById.isNotEmpty()
                    ) {
                        val idReg = DexUtils.getArgReg(prev, 1)
                        val resId = idReg?.let { feasibleFlow?.intervals?.getOrNull(defIdx - 1)?.get(it)?.constVal() }
                        resId?.let { taintEngine.resourceStringsById[it] }?.takeIf { it.isNotEmpty() }?.let { out.add(it) }
                        continue
                    }

                    // SharedPreferences.getString(key, defaultValue) -> extract defaultValue (arg word 2)
                    if (mRef.definingClass == "Landroid/content/SharedPreferences;" &&
                        mRef.name == "getString" &&
                        mRef.parameterTypes.size == 2
                    ) {
                        val defReg = DexUtils.getArgReg(prev, 2)
                        if (defReg != null) {
                            for (d2 in cfg.findReachingDefs(defIdx - 1, defReg)) {
                                if (feasibleFlow != null && !feasibleFlow.reachable[d2]) continue
                                val ins2 = instructions[d2]
                                if ((ins2.opcode == Opcode.CONST_STRING || ins2.opcode == Opcode.CONST_STRING_JUMBO) &&
                                    ins2 is ReferenceInstruction
                                ) {
                                    (ins2.reference as? StringReference)?.string?.takeIf { it.isNotEmpty() }?.let { out.add(it) }
                                } else if (ins2.opcode == Opcode.SGET_OBJECT && ins2 is ReferenceInstruction) {
                                    val fRef = ins2.reference as? FieldReference ?: continue
                                    taintEngine.resolveStaticStringField(fRef)?.takeIf { it.isNotEmpty() }?.let { out.add(it) }
                                } else if (ins2.opcode == Opcode.IGET_OBJECT && ins2 is ReferenceInstruction) {
                                    val fRef = ins2.reference as? FieldReference ?: continue
                                    out.addAll(resolveInstanceStringField(fRef))
                                }
                            }
                        }
                        continue
                    }

                    if (depth < 2 && !DexUtils.isFrameworkClass(mRef.definingClass)) {
                        out.addAll(resolveStringGetterReturns(mRef, depth + 1, visitedMethods))
                    }
                }
            }
        }
        return out.toList()
    }

    /**
     * Resolve constant String values written to an instance field via `iput-object` in `<init>`
     * of the field's defining class (and direct subclasses if initialized there). Cached per field.
     */
    private fun resolveInstanceStringField(fRef: FieldReference): List<String> {
        if (fRef.type != "Ljava/lang/String;" || DexUtils.isFrameworkClass(fRef.definingClass)) return emptyList()
        val key = "${fRef.definingClass}->${fRef.name}"
        instanceStringFieldCache[key]?.let { return it }

        val owner = classIndex[fRef.definingClass]
            ?: return emptyList<String>().also { instanceStringFieldCache[key] = it }
        val classesToCheck = mutableListOf(owner)
        classesToCheck.addAll(taintEngine.getDirectSubtypeClasses(fRef.definingClass))

        val values = linkedSetOf<String>()
        for (cls in classesToCheck) {
            for (method in cls.methods) {
                if (method.name != "<init>") continue
                val impl = method.implementation ?: continue
                var writesField = false
                for (ins in impl.instructions) {
                    if (ins.opcode == Opcode.IPUT_OBJECT && ins is ReferenceInstruction &&
                        (ins.reference as? FieldReference)?.let { "${it.definingClass}->${it.name}" == key } == true
                    ) {
                        writesField = true
                        break
                    }
                }
                if (!writesField) continue

                val ctx = taintEngine.getMethodContext(method) ?: continue
                val instrs = ctx.instructions
                val feasible = ctx.feasibleFlow
                val resolvedStrings = ctx.resolvedStrings
                for ((i, ins) in instrs.withIndex()) {
                    if (!feasible.reachable[i]) continue
                    if (ins.opcode != Opcode.IPUT_OBJECT || ins !is TwoRegisterInstruction || ins !is ReferenceInstruction) {
                        continue
                    }
                    val ref = ins.reference as? FieldReference ?: continue
                    if ("${ref.definingClass}->${ref.name}" != key) continue
                    resolvedStrings[i]?.get(ins.registerA)?.takeIf { it.isNotEmpty() }?.let {
                        values.add(it)
                        continue
                    }
                    for (defIdx in ctx.cfg.findReachingDefs(i, ins.registerA)) {
                        if (!feasible.reachable[defIdx]) continue
                        val d = instrs[defIdx]
                        when {
                            (d.opcode == Opcode.CONST_STRING || d.opcode == Opcode.CONST_STRING_JUMBO) &&
                                d is ReferenceInstruction -> {
                                (d.reference as? StringReference)?.string?.takeIf { it.isNotEmpty() }?.let { values.add(it) }
                            }
                            d.opcode == Opcode.SGET_OBJECT && d is ReferenceInstruction -> {
                                val sf = d.reference as? FieldReference ?: continue
                                taintEngine.resolveStaticStringField(sf)?.takeIf { it.isNotEmpty() }?.let { values.add(it) }
                            }
                        }
                    }
                }
            }
        }
        return values.toList().also { instanceStringFieldCache[key] = it }
    }

    /**
     * Bounded (up to 2 hops) helper return constant resolver: finds constant Strings reaching
     * any `RETURN_OBJECT` in [methodRef], handling `SharedPreferences.getString` defaults,
     * `Context.getString(R.string.*)`, static/instance String fields, nested String getters,
     * and abstract method subclass overrides.
     */
    private fun resolveStringGetterReturns(
        methodRef: MethodReference,
        depth: Int = 1,
        visitedMethods: MutableSet<String> = mutableSetOf()
    ): List<String> {
        val sig = methodSignatureKey(methodRef.definingClass, methodRef.name, methodRef.parameterTypes)
        val cacheKey = "$depth|$sig"
        stringGetterReturnCache[cacheKey]?.let { return it }
        if (!visitedMethods.add(sig)) return emptyList()

        val cls = classIndex[methodRef.definingClass]
            ?: return emptyList<String>().also { stringGetterReturnCache[cacheKey] = it }
        val method = taintEngine.resolveMethod(methodRef.definingClass, methodRef.name, methodRef.parameterTypes)

        val strings = linkedSetOf<String>()

        // Abstract or interface method (no local impl) -> inspect direct subclass/implementor overrides
        val impl = method?.implementation
        if (impl == null) {
            for (sub in taintEngine.getDirectSubtypeClasses(cls.type)) {
                val subMethod = taintEngine.resolveMethod(sub.type, methodRef.name, methodRef.parameterTypes) ?: continue
                strings.addAll(extractMethodReturnStrings(subMethod, depth, visitedMethods))
            }
            return strings.toList().also { stringGetterReturnCache[cacheKey] = it }
        }

        strings.addAll(extractMethodReturnStrings(method, depth, visitedMethods))
        return strings.toList().also { stringGetterReturnCache[cacheKey] = it }
    }

    private fun extractMethodReturnStrings(
        method: DexBackedMethod,
        depth: Int,
        visitedMethods: MutableSet<String>
    ): List<String> {
        val ctx = taintEngine.getMethodContext(method) ?: return emptyList()
        val instrs = ctx.instructions
        if (instrs.isEmpty()) return emptyList()

        val feasible = ctx.feasibleFlow
        val resolvedStrings = ctx.resolvedStrings
        val strings = linkedSetOf<String>()
        for ((i, ins) in instrs.withIndex()) {
            if (!feasible.reachable[i]) continue
            if (ins.opcode != Opcode.RETURN_OBJECT || ins !is OneRegisterInstruction) continue
            resolvedStrings[i]?.get(ins.registerA)?.takeIf { it.isNotEmpty() }?.let { strings.add(it) }
            strings.addAll(resolveReachingStringValues(instrs, ctx.cfg, i, ins.registerA, depth, visitedMethods, feasible))
        }
        return strings.toList()
    }

    private fun recordSinkKey(value: String, sourceClass: String, urls: Collection<String>) {
        val entry = sinkDiscoveredKeys.getOrPut(value) {
            SinkKeyEntry(value = value, sourceClass = sourceClass)
        }
        for (url in urls) {
            if (url.startsWith("http://") || url.startsWith("https://")) {
                entry.associatedUrls.add(url)
            }
        }
    }

    internal fun isCredentialParamName(name: String): Boolean {
        val norm = name.trim().lowercase()
        return norm in CREDENTIAL_PARAM_NAMES
    }

    internal fun isLikelyApiKeyValue(rawValue: String, paramName: String): Boolean {
        val trimmed = rawValue.trim()
        if (trimmed.isEmpty() || trimmed.length > 2048) return false

        // Strip standard HTTP auth scheme prefixes when checking the token body
        val lower = trimmed.lowercase()
        val tokenBody = when {
            lower.startsWith("bearer ") -> trimmed.substring(7).trim()
            lower.startsWith("basic ") -> trimmed.substring(6).trim()
            lower.startsWith("token ") -> trimmed.substring(6).trim()
            lower.startsWith("apikey ") -> trimmed.substring(7).trim()
            lower.startsWith("api-key ") -> trimmed.substring(8).trim()
            else -> trimmed
        }

        val minLen = if (paramName.equals("key", ignoreCase = true)) 16 else 8
        if (tokenBody.length < minLen) return false
        if (tokenBody.any { it.isWhitespace() }) return false
        if (tokenBody.startsWith("http://", ignoreCase = true) ||
            tokenBody.startsWith("https://", ignoreCase = true)
        ) return false
        if (tokenBody.contains('%') || tokenBody.contains('{') || tokenBody.contains('}')) return false

        val bodyLower = tokenBody.lowercase()
        if (bodyLower in NON_KEY_LITERALS) return false
        if (bodyLower.contains("placeholder") || bodyLower.contains("example") || bodyLower.contains("your_")) return false

        // Require at least one digit (filters out plain English header values / identifiers)
        // and at least 4 distinct characters (filters out dummy "00000000" / "xxxxxxxx")
        val hasDigit = tokenBody.any { it.isDigit() }
        if (!hasDigit) return false
        if (tokenBody.toSet().size < 4) return false

        return true
    }

    private fun combineBaseAndPath(baseUrl: String, path: String): String {
        if (path.startsWith("http://") || path.startsWith("https://")) return path
        val base = baseUrl.trimEnd('/')
        val p = path.trimStart('/')
        return if (p.isEmpty()) base else "$base/$p"
    }

    private fun isValidUrl(s: String): Boolean {
        if (!s.startsWith("http://") && !s.startsWith("https://")) return false
        if (s.length < 10) return false
        return try {
            val uri = java.net.URI(s)
            uri.host != null && uri.host.isNotEmpty()
        } catch (_: java.net.URISyntaxException) {
            false
        }
    }

    private fun parseUrl(url: String): Pair<String, String> {
        return try {
            val uri = java.net.URI(url)
            val base = "${uri.scheme}://${uri.host}" +
                (if (uri.port > 0) ":${uri.port}" else "")
            val path = uri.rawPath ?: ""
            base to path
        } catch (_: java.net.URISyntaxException) {
            url to ""
        }
    }

    companion object {
        private val CREDENTIAL_PARAM_NAMES = setOf(
            "authorization",
            "apikey", "api_key", "api-key", "x-api-key", "x_api_key",
            "api_token", "api-token", "apitoken", "x-api-token",
            "appkey", "app_key", "app-key", "appid", "app_id", "app-id",
            "access_token", "access-token", "x-access-token",
            "auth_token", "auth-token", "x-auth-token",
            "token", "x-token",
            "ocp-apim-subscription-key", "subscription-key", "subscription_key",
            "x-goog-api-key", "x-rapidapi-key",
            "client_secret", "x-client-secret",
            "key"
        )

        private val NON_KEY_LITERALS = setOf(
            "none", "null", "undefined", "default", "anonymous", "unknown", "empty",
            "application/json", "text/plain", "no-cache", "keep-alive", "gzip", "utf-8",
            "bearer", "basic", "token", "apikey"
        )
    }
}
