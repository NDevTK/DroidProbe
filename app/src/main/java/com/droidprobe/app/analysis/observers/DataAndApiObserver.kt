package com.droidprobe.app.analysis.observers

import com.droidprobe.app.analysis.engine.ChannelStore
import com.droidprobe.app.analysis.engine.DomainOps
import com.droidprobe.app.analysis.engine.HeapObj
import com.droidprobe.app.analysis.engine.PersistentIntMap
import com.droidprobe.app.analysis.engine.SymVal
import com.droidprobe.app.analysis.ir.CmpCond
import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.data.model.ApiEndpoint
import com.droidprobe.app.data.model.ContentProviderCallInfo
import com.droidprobe.app.data.model.ContentProviderInfo
import com.droidprobe.app.data.model.ContentResolverQueryInfo
import com.droidprobe.app.data.model.CrudOperationInfo
import com.droidprobe.app.data.model.DeepLinkInfo
import com.droidprobe.app.data.model.SensitiveString

/**
 * Thin declarative observer extracting data & API surfaces from the unified fair-BFS engine:
 * - Strictly separated ContentProvider `content://` URIs vs Deep-Link URIs
 * - Match-code scoped ContentProvider columns, query params/values/defaults, CRUD ops, and ContentResolver queries/calls
 * - Retrofit annotated API endpoints paired with resolved `Retrofit.Builder.baseUrl(...)` (modeling `@Url` dynamically)
 * - OkHttp / HttpURLConnection / URL endpoints
 * - Public APK-embedded API keys & tokens (from `rawDexStrings` + `resources.arsc`) linked with HTTP URLs
 */
class DataAndApiObserver(
    private val source: DexBytecodeSource,
    private val resources: ApkResourceContext,
    private val channels: ChannelStore
) : AnalysisObserver {

    private data class ProviderPatternKey(val authority: String?, val uriPattern: String, val sourceClass: String)

    private class MutableProviderEntry(
        val authority: String?,
        val uriPattern: String,
        var matchCode: Int?,
        val sourceClass: String,
        val sourceMethod: String?,
        val columns: LinkedHashSet<String> = LinkedHashSet(),
        val queryParams: LinkedHashSet<String> = LinkedHashSet(),
        val queryParamValues: LinkedHashMap<String, LinkedHashSet<String>> = LinkedHashMap(),
        val queryParamDefaults: LinkedHashMap<String, String> = LinkedHashMap()
    )

    private class MutableDeepLinkEntry(
        val scheme: String,
        val host: String?,
        val uriPattern: String,
        val sourceClass: String,
        val sourceMethod: String?,
        val queryParams: LinkedHashSet<String> = LinkedHashSet(),
        val queryParamValues: LinkedHashMap<String, LinkedHashSet<String>> = LinkedHashMap(),
        val queryParamDefaults: LinkedHashMap<String, String> = LinkedHashMap()
    )

    private class MutableCrudEntry(
        val operation: String,
        val sourceClass: String,
        val sourceMethod: String?,
        val contentValuesKeys: LinkedHashSet<String> = LinkedHashSet(),
        val mimeTypes: LinkedHashSet<String> = LinkedHashSet(),
        val projectionColumns: LinkedHashSet<String> = LinkedHashSet(),
        val selectionTemplates: LinkedHashSet<String> = LinkedHashSet(),
        val sortOrders: LinkedHashSet<String> = LinkedHashSet(),
        val openFileModes: LinkedHashSet<String> = LinkedHashSet()
    )

    private class RetrofitMethodTemplate(
        val interfaceClassId: Int,
        val interfaceDesc: String,
        val methodName: String,
        val paramCount: Int,
        val httpMethod: String,
        val path: String,
        val isDynamicUrl: Boolean,
        val queryParams: List<String>,
        val pathParams: List<String>,
        val headerParams: List<String>,
        val hasBody: Boolean,
        val queryParamByArgIdx: Map<Int, String>,
        val pathParamByArgIdx: Map<Int, String>,
        val headerParamByArgIdx: Map<Int, String>,
        val urlArgIdx: Int,
        val queryParamExamples: LinkedHashMap<String, LinkedHashSet<String>> = LinkedHashMap(),
        val pathParamExamples: LinkedHashMap<String, LinkedHashSet<String>> = LinkedHashMap(),
        val headerParamExamples: LinkedHashMap<String, LinkedHashSet<String>> = LinkedHashMap()
    )

    private data class HttpEndpointKey(
        val baseUrl: String,
        val path: String,
        val sourceClass: String,
        val sourceType: String
    )

    private class MutableHttpEndpoint(
        val fullUrl: String,
        val baseUrl: String,
        val path: String,
        var httpMethod: String?,
        val sourceClass: String,
        val sourceType: String,
        val methodName: String?,
        var hasBody: Boolean = false,
        val queryParams: LinkedHashSet<String> = LinkedHashSet(),
        val headerParams: LinkedHashSet<String> = LinkedHashSet(),
        val queryParamExamples: LinkedHashMap<String, LinkedHashSet<String>> = LinkedHashMap(),
        val headerParamExamples: LinkedHashMap<String, LinkedHashSet<String>> = LinkedHashMap()
    )

    private class PendingHttpBuilder {
        var httpMethod: String? = null
        var hasBody: Boolean = false
        val queryParams = LinkedHashSet<String>()
        val headerParams = LinkedHashSet<String>()
        val queryParamExamples = LinkedHashMap<String, LinkedHashSet<String>>()
        val headerParamExamples = LinkedHashMap<String, LinkedHashSet<String>>()
    }

    private val rawContentUris = LinkedHashSet<String>()
    private val deepLinkUriStrings = LinkedHashSet<String>()
    private val allUrlStrings = LinkedHashSet<String>()

    private val providerEntries = LinkedHashMap<ProviderPatternKey, MutableProviderEntry>()
    private val providerColumnsByClass = HashMap<Int, LinkedHashSet<String>>()
    private val providerQueryParamsByClass = HashMap<Int, LinkedHashSet<String>>()
    private val queryParamValuesByClassKey = HashMap<Pair<Int, String>, LinkedHashSet<String>>()
    private val queryParamDefaultsByClassKey = HashMap<Pair<Int, String>, String>()

    private val deepLinkEntries = LinkedHashMap<String, MutableDeepLinkEntry>()
    private val providerCalls = LinkedHashSet<ContentProviderCallInfo>()
    private val resolverQueries = LinkedHashSet<ContentResolverQueryInfo>()
    private val crudEntries = LinkedHashMap<Triple<Int, String, String?>, MutableCrudEntry>()

    private val retrofitTemplates = ArrayList<RetrofitMethodTemplate>()
    private val retrofitTemplatesByKey = HashMap<Pair<String, String>, ArrayList<RetrofitMethodTemplate>>()
    private val scannedRetrofitClasses = HashSet<Int>()
    private val dynamicHttpEndpoints = LinkedHashMap<HttpEndpointKey, MutableHttpEndpoint>()
    private val endpointByBuilderKey = HashMap<Long, MutableHttpEndpoint>()
    private val pendingByBuilderKey = HashMap<Long, PendingHttpBuilder>()
    private var exampleDiscoveryCount = 0
    private val sensitiveByValue = LinkedHashMap<String, SensitiveString>()
    private val keyAssociatedUrls = HashMap<String, LinkedHashSet<String>>()

    val discoveryCount: Int
        get() = providerEntries.size + deepLinkEntries.size + providerCalls.size +
            resolverQueries.size + crudEntries.size + retrofitTemplates.size +
            dynamicHttpEndpoints.size + sensitiveByValue.size + exampleDiscoveryCount

    init {
        seedFromRawStringsAndManifest()
    }

    private fun seedFromRawStringsAndManifest() {
        // 1. Seed deep links from manifest intent-filters (strictly non-content:// schemes)
        for (act in resources.manifest.activities) {
            if (!act.isEnabled) continue
            val smali = DexBytecodeSource.javaToSmali(act.name)
            for (f in act.intentFilters) {
                for (scheme in f.dataSchemes) {
                    if (scheme.isBlank() || scheme == "content") continue
                    val hosts = f.dataAuthorities.ifEmpty { listOf("") }
                    val paths = f.dataPaths.ifEmpty { listOf("") }
                    for (h in hosts) {
                        for (p in paths) {
                            val pattern = buildString {
                                append(scheme).append("://")
                                if (h.isNotEmpty()) append(h)
                                if (p.isNotEmpty()) {
                                    if (!p.startsWith("/")) append('/')
                                    append(p)
                                }
                            }
                            deepLinkUriStrings.add(pattern)
                            deepLinkEntries.putIfAbsent(
                                "$smali|$pattern",
                                MutableDeepLinkEntry(
                                    scheme = scheme,
                                    host = h.ifEmpty { null },
                                    uriPattern = pattern,
                                    sourceClass = smali,
                                    sourceMethod = null
                                )
                            )
                        }
                    }
                }
            }
        }

        // 2. Scan raw DEX strings + resources.arsc once for content:// URIs, deep-link URIs, URLs, and public API keys
        source.forEachRawDexString { s ->
            scanRawString(s, sourceClass = "")
        }
        for (s in resources.arsc.idToString.values) {
            scanRawString(s, sourceClass = "resources.arsc")
        }
        for ((resKey, s) in resources.arsc.namedStrings) {
            scanRawString(s, sourceClass = "res/values/strings.xml:$resKey")
        }
    }

    private fun scanRawString(s: String, sourceClass: String) {
        if (s.length < 8 || s.length > 1024) return
        when {
            s.startsWith("content://") && !s.contains(' ') -> {
                rawContentUris.add(s)
            }
            (s.startsWith("https://") || s.startsWith("http://")) && !s.contains(' ') -> {
                if (!isXmlNamespaceUrl(s)) allUrlStrings.add(s)
            }
            "://" in s && !s.contains(' ') -> {
                val scheme = s.substringBefore("://")
                if (isCustomDeepLinkScheme(scheme)) {
                    deepLinkUriStrings.add(s)
                }
            }
        }
        classifyPublicSecretOrKey(s)?.let { category ->
            sensitiveByValue.putIfAbsent(
                s,
                SensitiveString(value = s, category = category, sourceClass = sourceClass)
            )
        }
    }

    override fun onEvent(event: ObserverEvent) {
        when (event) {
            is ObserverEvent.ClassScannedEvent -> onClassScanned(event.classId)
            is ObserverEvent.InvokeEvent -> onInvoke(event)
            is ObserverEvent.StringCompareEvent -> onStringCompare(event)
            is ObserverEvent.BranchCompareEvent -> onBranchCompare(event)
            is ObserverEvent.PathFinishedEvent -> onPathFinished(event)
            else -> Unit
        }
    }

    private fun onClassScanned(classId: Int) {
        if (!scannedRetrofitClasses.add(classId)) return
        val clsMeta = source.classMeta(classId)
        val clsDesc = clsMeta.descriptor
        for (mid in clsMeta.methodIds) {
            val mm = source.methodMeta(mid)
            var httpMethod: String? = null
            var rawPath = ""
            val staticHeaders = ArrayList<String>()
            val staticHeaderExamples = LinkedHashMap<String, LinkedHashSet<String>>()
            for (anno in mm.annotations) {
                when (anno.typeDescriptor) {
                    "Lretrofit2/http/GET;" -> { httpMethod = "GET"; rawPath = anno.elements["value"] as? String ?: "" }
                    "Lretrofit2/http/POST;" -> { httpMethod = "POST"; rawPath = anno.elements["value"] as? String ?: "" }
                    "Lretrofit2/http/PUT;" -> { httpMethod = "PUT"; rawPath = anno.elements["value"] as? String ?: "" }
                    "Lretrofit2/http/DELETE;" -> { httpMethod = "DELETE"; rawPath = anno.elements["value"] as? String ?: "" }
                    "Lretrofit2/http/PATCH;" -> { httpMethod = "PATCH"; rawPath = anno.elements["value"] as? String ?: "" }
                    "Lretrofit2/http/HEAD;" -> { httpMethod = "HEAD"; rawPath = anno.elements["value"] as? String ?: "" }
                    "Lretrofit2/http/OPTIONS;" -> { httpMethod = "OPTIONS"; rawPath = anno.elements["value"] as? String ?: "" }
                    "Lretrofit2/http/HTTP;" -> {
                        httpMethod = (anno.elements["method"] as? String)?.uppercase() ?: "HTTP"
                        rawPath = anno.elements["path"] as? String ?: ""
                    }
                    "Lretrofit2/http/Headers;" -> {
                        val raw = anno.elements["value"]
                        if (raw is List<*>) {
                            for (h in raw) {
                                if (h is String && ':' in h) {
                                    val hName = h.substringBefore(':').trim()
                                    val hVal = h.substringAfter(':').trim()
                                    if (hName.isNotEmpty()) {
                                        staticHeaders.add(hName)
                                        if (hVal.isNotEmpty()) {
                                            if (staticHeaderExamples.getOrPut(hName) { LinkedHashSet() }.add(hVal)) {
                                                exampleDiscoveryCount++
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (httpMethod == null) continue

            val queryParams = ArrayList<String>()
            val pathParams = ArrayList<String>()
            val headerParams = ArrayList<String>(staticHeaders)
            val queryParamByArgIdx = LinkedHashMap<Int, String>()
            val pathParamByArgIdx = LinkedHashMap<Int, String>()
            val headerParamByArgIdx = LinkedHashMap<Int, String>()
            val inlineQueryExamples = LinkedHashMap<String, LinkedHashSet<String>>()
            var urlArgIdx = -1
            var isDynamicUrl = false
            var hasBody = false

            val cleanPath = rawPath.substringBefore('?')
            val inlineQuery = rawPath.substringAfter('?', "")
            if (inlineQuery.isNotEmpty()) {
                for (part in inlineQuery.split('&')) {
                    val k = part.substringBefore('=').trim()
                    val v = part.substringAfter('=', "").trim()
                    if (k.isNotEmpty()) {
                        queryParams.add(k)
                        if (v.isNotEmpty() && !v.startsWith("{")) {
                            if (inlineQueryExamples.getOrPut(k) { LinkedHashSet() }.add(v)) {
                                exampleDiscoveryCount++
                            }
                        }
                    }
                }
            }

            val paramAnnos = source.methodParamAnnotations(mid)
            for (pIdx in paramAnnos.indices) {
                val argIdx = pIdx + 1 // Retrofit interface methods are instance calls (arg 0 is receiver)
                for (pa in paramAnnos[pIdx]) {
                    when (pa.typeDescriptor) {
                        "Lretrofit2/http/Query;", "Lretrofit2/http/QueryName;" -> {
                            val qName = (pa.elements["value"] as? String)?.takeIf { it.isNotEmpty() }
                            if (qName != null) {
                                queryParams.add(qName)
                                queryParamByArgIdx[argIdx] = qName
                            }
                        }
                        "Lretrofit2/http/Path;" -> {
                            val pName = (pa.elements["value"] as? String)?.takeIf { it.isNotEmpty() }
                            if (pName != null) {
                                pathParams.add(pName)
                                pathParamByArgIdx[argIdx] = pName
                            }
                        }
                        "Lretrofit2/http/Header;" -> {
                            val hName = (pa.elements["value"] as? String)?.takeIf { it.isNotEmpty() }
                            if (hName != null) {
                                headerParams.add(hName)
                                headerParamByArgIdx[argIdx] = hName
                            }
                        }
                        "Lretrofit2/http/Url;" -> {
                            isDynamicUrl = true
                            urlArgIdx = argIdx
                        }
                        "Lretrofit2/http/Body;" -> hasBody = true
                    }
                }
            }

            val tpl = RetrofitMethodTemplate(
                interfaceClassId = classId,
                interfaceDesc = clsDesc,
                methodName = mm.name,
                paramCount = mm.paramDescriptors.size,
                httpMethod = httpMethod,
                path = if (isDynamicUrl) "" else cleanPath,
                isDynamicUrl = isDynamicUrl,
                queryParams = queryParams.distinct(),
                pathParams = pathParams.distinct(),
                headerParams = headerParams.distinct(),
                hasBody = hasBody,
                queryParamByArgIdx = queryParamByArgIdx,
                pathParamByArgIdx = pathParamByArgIdx,
                headerParamByArgIdx = headerParamByArgIdx,
                urlArgIdx = urlArgIdx,
                queryParamExamples = inlineQueryExamples,
                headerParamExamples = staticHeaderExamples
            )
            retrofitTemplates.add(tpl)
            retrofitTemplatesByKey.getOrPut(clsDesc to mm.name) { ArrayList(2) }.add(tpl)
        }
    }

    private fun onInvoke(ev: ObserverEvent.InvokeEvent) {
        val dc = ev.calleeOwner
        val mn = ev.calleeName
        val callerDesc = source.classDescriptor(ev.callerClassId)
        val callerMethodName = source.methodMeta(ev.callerMethodId).name
        val isProviderClass = source.isSubclassOf(ev.callerClassId, "Landroid/content/ContentProvider;")

        // 1. UriMatcher.addURI(authority, path, code)
        if (dc == "Landroid/content/UriMatcher;" && mn == "addURI" && ev.args.size >= 4) {
            val auth = DomainOps.stringOf(ev.args[1], ev.heap)
            val path = DomainOps.stringOf(ev.args[2], ev.heap) ?: ""
            val code = ev.args[3].intVal?.toInt()
            if (!auth.isNullOrBlank()) {
                val uri = "content://$auth${if (path.isNotEmpty()) "/${path.trimStart('/')}" else ""}"
                rawContentUris.add(uri)
                val key = ProviderPatternKey(auth, uri, callerDesc)
                val existing = providerEntries[key]
                if (existing != null) {
                    if (existing.matchCode == null && code != null) existing.matchCode = code
                } else {
                    providerEntries[key] = MutableProviderEntry(auth, uri, code, callerDesc, callerMethodName)
                }
            }
            return
        }

        // 2. Uri.parse / Uri.withAppendedPath / Uri.Builder.build -> separate content:// vs deep links
        if ((dc == "Landroid/net/Uri;" && (mn == "parse" || mn == "withAppendedPath")) ||
            (dc == "Landroid/net/Uri\$Builder;" && mn == "build")
        ) {
            val u = DomainOps.stringOf(ev.returnVal, ev.heap)
            if (u != null) {
                if (u.startsWith("content://")) {
                    rawContentUris.add(u)
                    val auth = extractAuthority(u)
                    val key = ProviderPatternKey(auth, u, callerDesc)
                    providerEntries.putIfAbsent(key, MutableProviderEntry(auth, u, null, callerDesc, callerMethodName))
                } else if (u.startsWith("http://") || u.startsWith("https://")) {
                    if (!isXmlNamespaceUrl(u)) allUrlStrings.add(u)
                } else if ("://" in u) {
                    val scheme = u.substringBefore("://")
                    if (isCustomDeepLinkScheme(scheme)) {
                        deepLinkUriStrings.add(u)
                        val host = u.substringAfter("://").substringBefore('/').substringBefore('?').ifEmpty { null }
                        deepLinkEntries.putIfAbsent(
                            "$callerDesc|$u",
                            MutableDeepLinkEntry(scheme, host, u, callerDesc, callerMethodName)
                        )
                    }
                }
            }
            return
        }

        // 3. Uri.getQueryParameter / getBooleanQueryParameter
        if (dc == "Landroid/net/Uri;" && (mn == "getQueryParameter" || mn == "getBooleanQueryParameter")) {
            val key = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
            if (!key.isNullOrBlank()) {
                val defVal = if (mn == "getBooleanQueryParameter") {
                    ev.args.getOrNull(2)?.intVal?.let { if (it != 0L) "true" else "false" }
                } else null
                providerQueryParamsByClass.getOrPut(ev.callerClassId) { LinkedHashSet() }.add(key)
                if (defVal != null) queryParamDefaultsByClassKey[ev.callerClassId to key] = defVal
            }
            return
        }

        // 4. ContentResolver.call / query / insert / update / delete
        if (dc == "Landroid/content/ContentResolver;") {
            when (mn) {
                "call" -> {
                    val uriOrAuth = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                    val auth = uriOrAuth?.let { if (it.startsWith("content://")) extractAuthority(it) else it }
                    val callMethod = DomainOps.stringOf(ev.args.getOrNull(2), ev.heap)
                    val callArg = DomainOps.stringOf(ev.args.getOrNull(3), ev.heap)
                    if (callMethod != null) {
                        providerCalls.add(ContentProviderCallInfo(auth, callMethod, callArg, callerDesc, callerMethodName))
                    }
                }
                "query" -> {
                    val uri = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                    val proj = extractStringArrayElements(ev.args.getOrNull(2), ev.heap)
                    val sel = DomainOps.stringOf(ev.args.getOrNull(3), ev.heap)
                    val sort = DomainOps.stringOf(ev.args.getOrNull(5), ev.heap)
                    if (uri != null || proj.isNotEmpty() || sel != null) {
                        resolverQueries.add(ContentResolverQueryInfo(uri, proj, sel, sort, callerDesc, callerMethodName, "query"))
                    }
                }
                "insert", "update", "delete" -> {
                    val uri = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                    val selIdx = if (mn == "update") 3 else if (mn == "delete") 2 else -1
                    val sel = if (selIdx >= 0) DomainOps.stringOf(ev.args.getOrNull(selIdx), ev.heap) else null
                    if (uri != null) {
                        resolverQueries.add(ContentResolverQueryInfo(uri, emptyList(), sel, null, callerDesc, callerMethodName, mn))
                    }
                }
            }
            return
        }

        // 5. ContentProvider CRUD operations & columns
        if (isProviderClass) {
            val op = mapProviderCrudOp(callerMethodName)
            if (dc == "Landroid/content/ContentValues;" && (mn == "put" || mn.startsWith("get") || mn == "containsKey")) {
                val key = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                if (op != null && !key.isNullOrBlank()) {
                    crudFor(ev.callerClassId, op, callerDesc, callerMethodName).contentValuesKeys.add(key)
                    providerColumnsByClass.getOrPut(ev.callerClassId) { LinkedHashSet() }.add(key)
                }
            } else if (dc == "Landroid/database/MatrixCursor;" && mn == "<init>") {
                val cols = extractStringArrayElements(ev.args.getOrNull(1), ev.heap)
                if (cols.isNotEmpty()) {
                    providerColumnsByClass.getOrPut(ev.callerClassId) { LinkedHashSet() }.addAll(cols)
                    if (op != null) crudFor(ev.callerClassId, op, callerDesc, callerMethodName).projectionColumns.addAll(cols)
                }
            } else if (dc == "Landroid/database/sqlite/SQLiteDatabase;" || dc == "Landroid/database/sqlite/SQLiteQueryBuilder;") {
                if (mn == "query") {
                    val proj = extractStringArrayElements(ev.args.getOrNull(2), ev.heap)
                    val sel = DomainOps.stringOf(ev.args.getOrNull(3), ev.heap)
                    val sort = DomainOps.stringOf(ev.args.getOrNull(7), ev.heap)
                    providerColumnsByClass.getOrPut(ev.callerClassId) { LinkedHashSet() }.addAll(proj)
                    if (op != null) {
                        val entry = crudFor(ev.callerClassId, op, callerDesc, callerMethodName)
                        entry.projectionColumns.addAll(proj)
                        if (sel != null) entry.selectionTemplates.add(sel)
                        if (sort != null) entry.sortOrders.add(sort)
                    }
                }
            } else if (dc == "Landroid/os/ParcelFileDescriptor;" && mn == "open") {
                val modeVal = ev.args.getOrNull(2)?.intVal?.toInt()
                if (op != null && modeVal != null) {
                    crudFor(ev.callerClassId, op, callerDesc, callerMethodName).openFileModes.add(formatPfdMode(modeVal))
                }
            }
        }

        // 6. Retrofit.Builder.baseUrl, Retrofit.create, and Retrofit interface call-site examples
        if (dc == "Lretrofit2/Retrofit\$Builder;" && mn == "baseUrl") {
            val u = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
            if (u != null && (u.startsWith("http://") || u.startsWith("https://"))) {
                allUrlStrings.add(u)
                channels.recordRetrofitBaseUrl(u)
            }
            return
        }
        if (dc == "Lretrofit2/Retrofit;" && mn == "create") {
            val ifaceCid = ev.args.getOrNull(1)?.classId ?: -1
            if (ifaceCid >= 0) {
                for (bu in channels.retrofitBaseUrlsFor(-1)) {
                    channels.recordRetrofitBaseUrl(bu, ifaceCid)
                }
            }
            return
        }
        retrofitTemplatesByKey[dc to mn]?.let { candidates ->
            val argCount = ev.paramDescriptors.size
            val matched = candidates.firstOrNull { it.paramCount == argCount } ?: candidates.firstOrNull()
            if (matched != null) {
                val baseUrls = channels.retrofitBaseUrlsFor(matched.interfaceClassId)
                for ((argIdx, qName) in matched.queryParamByArgIdx) {
                    val ex = scalarExampleOf(ev.args.getOrNull(argIdx), ev.paramDescriptors.getOrNull(argIdx - 1), ev.heap)
                    if (ex != null) {
                        if (matched.queryParamExamples.getOrPut(qName) { LinkedHashSet() }.add(ex)) {
                            exampleDiscoveryCount++
                        }
                        for (bu in baseUrls) linkKeysInString(ex, bu)
                    }
                }
                for ((argIdx, pName) in matched.pathParamByArgIdx) {
                    val ex = scalarExampleOf(ev.args.getOrNull(argIdx), ev.paramDescriptors.getOrNull(argIdx - 1), ev.heap)
                    if (ex != null) {
                        if (matched.pathParamExamples.getOrPut(pName) { LinkedHashSet() }.add(ex)) {
                            exampleDiscoveryCount++
                        }
                    }
                }
                for ((argIdx, hName) in matched.headerParamByArgIdx) {
                    val ex = scalarExampleOf(ev.args.getOrNull(argIdx), ev.paramDescriptors.getOrNull(argIdx - 1), ev.heap)
                    if (ex != null) {
                        if (matched.headerParamExamples.getOrPut(hName) { LinkedHashSet() }.add(ex)) {
                            exampleDiscoveryCount++
                        }
                        for (bu in baseUrls) linkKeysInString(ex, bu)
                    }
                }
                if (matched.urlArgIdx >= 0) {
                    val dynUrl = DomainOps.stringOf(ev.args.getOrNull(matched.urlArgIdx), ev.heap)
                    if (dynUrl != null && (dynUrl.startsWith("http://") || dynUrl.startsWith("https://")) && !isXmlNamespaceUrl(dynUrl)) {
                        allUrlStrings.add(dynUrl)
                        recordHttpEndpoint(dynUrl, matched.httpMethod, callerDesc, callerMethodName, "Retrofit", hasBody = matched.hasBody)
                        linkKeysInString(dynUrl, dynUrl)
                    }
                }
            }
            return
        }

        // 7. OkHttp Request.Builder / HttpUrl.Builder / URL / HttpURLConnection
        val recvOid = ev.args.firstOrNull()?.objId ?: -1
        val bKey = if (recvOid >= 0) builderKey(ev.callerMethodId, recvOid) else -1L
        if ((dc == "Lokhttp3/Request\$Builder;" && mn == "url") ||
            (dc == "Ljava/net/URL;" && mn == "<init>")
        ) {
            val u = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
            if (u != null && (u.startsWith("http://") || u.startsWith("https://")) && !isXmlNamespaceUrl(u)) {
                allUrlStrings.add(u)
                val ep = recordHttpEndpoint(
                    fullUrl = u,
                    httpMethod = null,
                    sourceClass = callerDesc,
                    methodName = callerMethodName,
                    sourceType = if (dc.startsWith("Lokhttp3/")) "OkHttp" else "HttpURLConnection"
                )
                if (bKey >= 0L) {
                    endpointByBuilderKey[bKey] = ep
                    pendingByBuilderKey.remove(bKey)?.let { mergePendingIntoEndpoint(it, ep) }
                }
                linkKeysInString(u, u)
            }
            return
        }
        if (dc == "Lokhttp3/Request\$Builder;") {
            when (mn) {
                "header", "addHeader" -> {
                    val hn = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                    val hv = DomainOps.stringOf(ev.args.getOrNull(2), ev.heap)
                    val ep = if (bKey >= 0L) endpointByBuilderKey[bKey] else null
                    val connUrl = ep?.fullUrl ?: ev.args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ev.heap[it]?.stringContent }
                    if (hv != null && connUrl != null) linkKeysInString(hv, connUrl)
                    if (!hn.isNullOrBlank()) {
                        if (ep != null) {
                            ep.headerParams.add(hn)
                            if (!hv.isNullOrBlank() && ep.headerParamExamples.getOrPut(hn) { LinkedHashSet() }.add(hv)) {
                                exampleDiscoveryCount++
                            }
                        } else if (bKey >= 0L) {
                            val p = pendingByBuilderKey.getOrPut(bKey) { PendingHttpBuilder() }
                            p.headerParams.add(hn)
                            if (!hv.isNullOrBlank()) p.headerParamExamples.getOrPut(hn) { LinkedHashSet() }.add(hv)
                        }
                    }
                }
                "get", "head", "post", "put", "delete", "patch", "method" -> {
                    val verb = if (mn == "method") {
                        DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)?.uppercase()
                    } else {
                        mn.uppercase()
                    }
                    val hasBody = when (mn) {
                        "post", "put", "patch" -> true
                        "delete" -> ev.args.size >= 2 && ev.args[1].isDefNonNull
                        "method" -> ev.args.size >= 3 && ev.args[2].isDefNonNull
                        else -> false
                    }
                    if (verb != null) {
                        val ep = if (bKey >= 0L) endpointByBuilderKey[bKey] else null
                        if (ep != null) {
                            if (ep.httpMethod == null) ep.httpMethod = verb
                            if (hasBody) ep.hasBody = true
                        } else if (bKey >= 0L) {
                            val p = pendingByBuilderKey.getOrPut(bKey) { PendingHttpBuilder() }
                            p.httpMethod = verb
                            if (hasBody) p.hasBody = true
                        }
                    }
                }
            }
            return
        }
        if (dc == "Lokhttp3/HttpUrl\$Builder;" && (mn == "addQueryParameter" || mn == "addEncodedQueryParameter")) {
            val qk = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
            val qv = DomainOps.stringOf(ev.args.getOrNull(2), ev.heap)
            if (!qk.isNullOrBlank() && bKey >= 0L) {
                val p = pendingByBuilderKey.getOrPut(bKey) { PendingHttpBuilder() }
                p.queryParams.add(qk)
                if (!qv.isNullOrBlank()) p.queryParamExamples.getOrPut(qk) { LinkedHashSet() }.add(qv)
            }
            return
        }
        if (dc == "Ljava/net/HttpURLConnection;" || dc == "Ljava/net/URLConnection;" || dc == "Ljavax/net/ssl/HttpsURLConnection;") {
            val connUrl = ev.args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ev.heap[it]?.stringContent }
            when (mn) {
                "setRequestProperty", "addRequestProperty" -> {
                    val hn = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                    val hv = DomainOps.stringOf(ev.args.getOrNull(2), ev.heap)
                    if (hv != null && connUrl != null) linkKeysInString(hv, connUrl)
                    if (!hn.isNullOrBlank() && connUrl != null && (connUrl.startsWith("http://") || connUrl.startsWith("https://")) && !isXmlNamespaceUrl(connUrl)) {
                        val ep = recordHttpEndpoint(connUrl, null, callerDesc, callerMethodName, "HttpURLConnection")
                        ep.headerParams.add(hn)
                        if (!hv.isNullOrBlank() && ep.headerParamExamples.getOrPut(hn) { LinkedHashSet() }.add(hv)) {
                            exampleDiscoveryCount++
                        }
                    }
                }
                "setRequestMethod" -> {
                    val verb = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)?.uppercase()
                    if (!verb.isNullOrBlank() && connUrl != null && (connUrl.startsWith("http://") || connUrl.startsWith("https://")) && !isXmlNamespaceUrl(connUrl)) {
                        val ep = recordHttpEndpoint(connUrl, verb, callerDesc, callerMethodName, "HttpURLConnection", hasBody = verb in setOf("POST", "PUT", "PATCH"))
                        if (ep.httpMethod == null) ep.httpMethod = verb
                    }
                }
            }
        }
    }

    private fun onStringCompare(ev: ObserverEvent.StringCompareEvent) {
        recordQueryParamValue(ev.lhs, ev.rhs)
        recordQueryParamValue(ev.rhs, ev.lhs)
    }

    private fun onBranchCompare(ev: ObserverEvent.BranchCompareEvent) {
        if (ev.cond != CmpCond.EQ && ev.cond != CmpCond.NE) return
        val k = ev.lhs.extraKeyTag
        val n = ev.rhs.intVal
        if (k != null && n != null && ev.lhs.extraOwnerClassId >= 0 && ev.lhs.sourceTags.any { it.startsWith("Uri.getQueryParameter") }) {
            queryParamValuesByClassKey.getOrPut(ev.lhs.extraOwnerClassId to k) { LinkedHashSet() }.add(n.toString())
        }
    }

    private fun onPathFinished(ev: ObserverEvent.PathFinishedEvent) {
        if (!ev.reachedReturn) return
        val mm = source.methodMeta(ev.rootMethodId)
        if (mm.name == "getType" && source.isSubclassOf(ev.rootClassId, "Landroid/content/ContentProvider;")) {
            val mime = DomainOps.stringOf(ev.returnVal, ev.heap)
            if (mime != null && '/' in mime && !mime.startsWith("content://")) {
                crudFor(ev.rootClassId, "GET_TYPE", source.classDescriptor(ev.rootClassId), mm.name).mimeTypes.add(mime)
            }
        }
    }

    private fun recordQueryParamValue(paramSide: SymVal, constSide: SymVal) {
        val key = paramSide.extraKeyTag ?: return
        val s = constSide.strVal ?: return
        if (paramSide.extraOwnerClassId < 0) return
        if (paramSide.sourceTags.none { it.startsWith("Uri.getQueryParameter") }) return
        queryParamValuesByClassKey.getOrPut(paramSide.extraOwnerClassId to key) { LinkedHashSet() }.add(s)
    }

    private fun builderKey(callerMethodId: Int, recvObjId: Int): Long =
        (callerMethodId.toLong() shl 32) or (recvObjId.toLong() and 0xFFFFFFFFL)

    private fun scalarExampleOf(v: SymVal?, paramDesc: String?, heap: PersistentIntMap<HeapObj>): String? {
        if (v == null || v.isDefNull) return null
        val s = DomainOps.stringOf(v, heap)
        if (!s.isNullOrBlank() && s.length <= 256) return s
        val iv = v.intVal ?: return null
        return when (paramDesc) {
            "Z", "Ljava/lang/Boolean;" -> if (iv != 0L) "true" else "false"
            else -> iv.toString()
        }
    }

    private fun mergePendingIntoEndpoint(pending: PendingHttpBuilder, ep: MutableHttpEndpoint) {
        if (ep.httpMethod == null && pending.httpMethod != null) ep.httpMethod = pending.httpMethod
        if (pending.hasBody) ep.hasBody = true
        ep.queryParams.addAll(pending.queryParams)
        ep.headerParams.addAll(pending.headerParams)
        for ((k, vals) in pending.queryParamExamples) {
            val dest = ep.queryParamExamples.getOrPut(k) { LinkedHashSet() }
            for (v in vals) if (dest.add(v)) exampleDiscoveryCount++
        }
        for ((k, vals) in pending.headerParamExamples) {
            val dest = ep.headerParamExamples.getOrPut(k) { LinkedHashSet() }
            for (v in vals) {
                if (dest.add(v)) exampleDiscoveryCount++
                linkKeysInString(v, ep.fullUrl)
            }
        }
    }

    private fun recordHttpEndpoint(
        fullUrl: String,
        httpMethod: String?,
        sourceClass: String,
        methodName: String?,
        sourceType: String,
        hasBody: Boolean = false
    ): MutableHttpEndpoint {
        val baseUrl = extractBaseUrl(fullUrl)
        val path = fullUrl.removePrefix(baseUrl).substringBefore('?').ifEmpty { "/" }
        val key = HttpEndpointKey(baseUrl, path, sourceClass, sourceType)
        val ep = dynamicHttpEndpoints.getOrPut(key) {
            MutableHttpEndpoint(
                fullUrl = fullUrl.substringBefore('?'),
                baseUrl = baseUrl,
                path = path,
                httpMethod = httpMethod,
                sourceClass = sourceClass,
                sourceType = sourceType,
                methodName = methodName,
                hasBody = hasBody
            )
        }
        if (ep.httpMethod == null && httpMethod != null) ep.httpMethod = httpMethod
        if (hasBody) ep.hasBody = true
        val queryStr = fullUrl.substringAfter('?', "")
        if (queryStr.isNotEmpty()) {
            for (part in queryStr.split('&')) {
                val k = part.substringBefore('=').trim()
                val v = part.substringAfter('=', "").trim()
                if (k.isNotEmpty()) {
                    ep.queryParams.add(k)
                    if (v.isNotEmpty() && !v.startsWith("{")) {
                        if (ep.queryParamExamples.getOrPut(k) { LinkedHashSet() }.add(v)) {
                            exampleDiscoveryCount++
                        }
                    }
                }
            }
        }
        return ep
    }

    private fun linkKeysInString(text: String, url: String) {
        for (keyVal in sensitiveByValue.keys) {
            if (keyVal in text) {
                keyAssociatedUrls.getOrPut(keyVal) { LinkedHashSet() }.add(url)
            }
        }
    }

    private fun crudFor(classId: Int, op: String, desc: String, method: String?): MutableCrudEntry =
        crudEntries.getOrPut(Triple(classId, op, method)) { MutableCrudEntry(op, desc, method) }

    private fun extractStringArrayElements(arrVal: SymVal?, heap: PersistentIntMap<HeapObj>): List<String> {
        if (arrVal == null || arrVal.objId < 0) return emptyList()
        val obj = heap[arrVal.objId] ?: return emptyList()
        val out = LinkedHashSet<String>()
        obj.arrayElems.forEach { _, elem ->
            DomainOps.stringOf(elem, heap)?.let { out.add(it) }
        }
        obj.arrayUnknown?.let { DomainOps.stringOf(it, heap)?.let { s -> out.add(s) } }
        return out.toList()
    }

    // ==================== Snapshot Projections ====================

    fun snapshotContentProviderUris(): List<ContentProviderInfo> = providerEntries.values.map { e ->
        val cid = source.classIdOf(e.sourceClass)
        val cols = LinkedHashSet(e.columns)
        if (cid >= 0) providerColumnsByClass[cid]?.let { cols.addAll(it) }
        val qParams = LinkedHashSet(e.queryParams)
        if (cid >= 0 && source.isSubclassOf(cid, "Landroid/content/ContentProvider;")) {
            providerQueryParamsByClass[cid]?.let { qParams.addAll(it) }
        }
        val qVals = LinkedHashMap<String, List<String>>()
        val qDefs = LinkedHashMap<String, String>()
        for (p in qParams) {
            queryParamValuesByClassKey[cid to p]?.takeIf { it.isNotEmpty() }?.let { qVals[p] = it.toList() }
            queryParamDefaultsByClassKey[cid to p]?.let { qDefs[p] = it }
        }
        ContentProviderInfo(
            authority = e.authority,
            uriPattern = e.uriPattern,
            matchCode = e.matchCode,
            associatedColumns = cols.toList(),
            queryParameters = qParams.toList(),
            queryParameterValues = qVals,
            queryParameterDefaults = qDefs,
            sourceClass = e.sourceClass,
            sourceMethod = e.sourceMethod
        )
    }

    fun snapshotDeepLinks(): List<DeepLinkInfo> = deepLinkEntries.values.map { e ->
        val cid = source.classIdOf(e.sourceClass)
        val qParams = LinkedHashSet(e.queryParams)
        if (cid >= 0 && !source.isSubclassOf(cid, "Landroid/content/ContentProvider;")) {
            providerQueryParamsByClass[cid]?.let { qParams.addAll(it) }
        }
        val qVals = LinkedHashMap<String, List<String>>()
        val qDefs = LinkedHashMap<String, String>()
        for (p in qParams) {
            queryParamValuesByClassKey[cid to p]?.takeIf { it.isNotEmpty() }?.let { qVals[p] = it.toList() }
            queryParamDefaultsByClassKey[cid to p]?.let { qDefs[p] = it }
        }
        DeepLinkInfo(
            scheme = e.scheme,
            host = e.host,
            uriPattern = e.uriPattern,
            queryParameters = qParams.toList(),
            queryParameterValues = qVals,
            queryParameterDefaults = qDefs,
            sourceClass = e.sourceClass,
            sourceMethod = e.sourceMethod
        )
    }

    fun snapshotRawContentUris(): List<String> = rawContentUris.toList()
    fun snapshotDeepLinkUriStrings(): List<String> = deepLinkUriStrings.toList()
    fun snapshotAllUrlStrings(): List<String> = allUrlStrings.toList()
    fun snapshotProviderCalls(): List<ContentProviderCallInfo> = providerCalls.toList()
    fun snapshotResolverQueries(): List<ContentResolverQueryInfo> = resolverQueries.toList()

    fun snapshotCrudOperations(): List<CrudOperationInfo> = crudEntries.values.map { e ->
        CrudOperationInfo(
            operation = e.operation,
            contentValuesKeys = e.contentValuesKeys.toList(),
            mimeTypes = e.mimeTypes.toList(),
            projectionColumns = e.projectionColumns.toList(),
            selectionTemplates = e.selectionTemplates.toList(),
            sortOrders = e.sortOrders.toList(),
            openFileModes = e.openFileModes.toList(),
            sourceClass = e.sourceClass,
            sourceMethod = e.sourceMethod
        )
    }

    fun snapshotApiEndpoints(): List<ApiEndpoint> {
        val out = LinkedHashSet<ApiEndpoint>(dynamicHttpEndpoints.size + retrofitTemplates.size)
        for (e in dynamicHttpEndpoints.values) {
            out.add(
                ApiEndpoint(
                    fullUrl = e.fullUrl,
                    baseUrl = e.baseUrl,
                    path = e.path,
                    httpMethod = e.httpMethod,
                    sourceClass = e.sourceClass,
                    sourceType = e.sourceType,
                    methodName = e.methodName,
                    queryParams = e.queryParams.toList(),
                    headerParams = e.headerParams.toList(),
                    hasBody = e.hasBody,
                    queryParamExamples = e.queryParamExamples.mapValues { it.value.toList() },
                    headerParamExamples = e.headerParamExamples.mapValues { it.value.toList() }
                )
            )
        }
        for (t in retrofitTemplates) {
            val baseUrls = channels.retrofitBaseUrlsFor(t.interfaceClassId).ifEmpty { setOf("") }
            val qEx = t.queryParamExamples.mapValues { it.value.toList() }
            val pEx = t.pathParamExamples.mapValues { it.value.toList() }
            val hEx = t.headerParamExamples.mapValues { it.value.toList() }
            for (rawBase in baseUrls) {
                val base = rawBase.trimEnd('/')
                val full = when {
                    t.isDynamicUrl -> base
                    t.path.startsWith("http://") || t.path.startsWith("https://") -> t.path
                    base.isNotEmpty() -> "$base/${t.path.trimStart('/')}"
                    else -> t.path
                }
                out.add(
                    ApiEndpoint(
                        fullUrl = full,
                        baseUrl = if (base.isNotEmpty()) extractBaseUrl(base) else "",
                        path = t.path,
                        httpMethod = t.httpMethod,
                        sourceClass = t.interfaceDesc,
                        sourceType = "Retrofit",
                        methodName = t.methodName,
                        isDynamicUrl = t.isDynamicUrl,
                        queryParams = t.queryParams,
                        pathParams = t.pathParams,
                        headerParams = t.headerParams,
                        hasBody = t.hasBody,
                        queryParamExamples = qEx,
                        pathParamExamples = pEx,
                        headerParamExamples = hEx
                    )
                )
            }
        }
        return out.toList()
    }

    fun snapshotSensitiveStrings(): List<SensitiveString> = sensitiveByValue.values.map { ss ->
        val urls = keyAssociatedUrls[ss.value]?.toList().orEmpty()
        if (urls.isEmpty()) ss else ss.copy(associatedUrls = urls)
    }

    companion object {
        private val GOOGLE_API_KEY_REGEX = Regex("^AIza[0-9A-Za-z_-]{35}$")
        private val STRIPE_KEY_REGEX = Regex("^(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}$")
        private val SLACK_TOKEN_REGEX = Regex("^xox[baprs]-[0-9a-zA-Z-]{10,}$")
        private val GITHUB_TOKEN_REGEX = Regex("^(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,}$")
        private val GITLAB_TOKEN_REGEX = Regex("^glpat-[0-9A-Za-z_-]{20,}$")
        private val TWILIO_KEY_REGEX = Regex("^SK[0-9a-fA-F]{32}$")
        private val SENDGRID_KEY_REGEX = Regex("^SG\\.[0-9A-Za-z_-]{22}\\.[0-9A-Za-z_-]{43}$")
        private val MAPBOX_TOKEN_REGEX = Regex("^(?:pk|sk)\\.eyJ[0-9A-Za-z_-]+\\.[0-9A-Za-z_-]+$")
        private val SQUARE_KEY_REGEX = Regex("^sq0(?:atp|csp)-[0-9A-Za-z_-]{22,}$")
        private val JWT_REGEX = Regex("^eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}$")
        private val AWS_ACCESS_KEY_REGEX = Regex("^AKIA[0-9A-Z]{16}$")

        private val EXCLUDED_SCHEMES = setOf(
            "http", "https", "content", "file", "javascript", "about", "data", "mailto", "android"
        )

        private fun classifyPublicSecretOrKey(s: String): String? = when {
            GOOGLE_API_KEY_REGEX.matches(s) -> "Google API Key"
            STRIPE_KEY_REGEX.matches(s) -> "Stripe Key"
            SLACK_TOKEN_REGEX.matches(s) -> "Slack Token"
            GITHUB_TOKEN_REGEX.matches(s) -> "GitHub Token"
            GITLAB_TOKEN_REGEX.matches(s) -> "GitLab Token"
            TWILIO_KEY_REGEX.matches(s) -> "Twilio Key"
            SENDGRID_KEY_REGEX.matches(s) -> "SendGrid Key"
            MAPBOX_TOKEN_REGEX.matches(s) -> "Mapbox Token"
            SQUARE_KEY_REGEX.matches(s) -> "Square Key"
            JWT_REGEX.matches(s) -> "JWT"
            AWS_ACCESS_KEY_REGEX.matches(s) -> "AWS Access Key"
            s.startsWith("Bearer ") && s.length >= 24 && !s.contains('\n') -> "Bearer Token"
            s.startsWith("-----BEGIN ") && s.contains("PRIVATE KEY-----") -> "Private Key"
            else -> null
        }

        private fun isCustomDeepLinkScheme(scheme: String): Boolean =
            scheme.length in 2..32 &&
                scheme[0].isLetter() &&
                scheme.all { it.isLetterOrDigit() || it == '+' || it == '-' || it == '.' } &&
                scheme.lowercase() !in EXCLUDED_SCHEMES

        private fun isXmlNamespaceUrl(url: String): Boolean =
            url.startsWith("http://schemas.android.com/") ||
                url.startsWith("http://www.w3.org/") ||
                url.startsWith("http://xml.org/") ||
                url.startsWith("http://ns.adobe.com/")

        private fun extractAuthority(uri: String): String? =
            if (uri.startsWith("content://")) {
                uri.removePrefix("content://").substringBefore('/').substringBefore('?').ifEmpty { null }
            } else null

        private fun extractBaseUrl(url: String): String {
            val schemeEnd = url.indexOf("://")
            if (schemeEnd < 0) return url
            val hostEnd = url.indexOf('/', schemeEnd + 3)
            return if (hostEnd < 0) url else url.substring(0, hostEnd)
        }

        private fun mapProviderCrudOp(methodName: String): String? = when (methodName) {
            "insert" -> "INSERT"
            "update" -> "UPDATE"
            "delete" -> "DELETE"
            "getType" -> "GET_TYPE"
            "query" -> "QUERY"
            "openFile", "openAssetFile" -> "OPEN_FILE"
            else -> null
        }

        private fun formatPfdMode(mode: Int): String = buildList {
            if ((mode and 0x10000000) != 0) add("r")
            if ((mode and 0x20000000) != 0) add("w")
            if ((mode and 0x08000000) != 0) add("c")
            if ((mode and 0x04000000) != 0) add("t")
            if ((mode and 0x02000000) != 0) add("a")
        }.joinToString("").ifEmpty { "0x${mode.toString(16)}" }
    }
}
