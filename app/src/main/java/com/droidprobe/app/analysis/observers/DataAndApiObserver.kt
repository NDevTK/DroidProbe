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
 * - Pure bootclasspath HTTP/network endpoints & examples from `java.net.URL`, `java.net.URI`, `HttpURLConnection`/`HttpsURLConnection`,
 *   `android.net.Uri`/`Uri.Builder`, `Socket`/`SSLSocket` HTTP wire output streams, and Android legacy `org.apache.http`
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

    private val dynamicHttpEndpoints = LinkedHashMap<HttpEndpointKey, MutableHttpEndpoint>()
    private val endpointByBuilderKey = HashMap<Long, MutableHttpEndpoint>()
    private val pendingByBuilderKey = HashMap<Long, PendingHttpBuilder>()
    private var exampleDiscoveryCount = 0
    private val sensitiveByValue = LinkedHashMap<String, SensitiveString>()
    private val keyAssociatedUrls = HashMap<String, LinkedHashSet<String>>()

    val discoveryCount: Int
        get() = providerEntries.size + deepLinkEntries.size + providerCalls.size +
            resolverQueries.size + crudEntries.size +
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
            is ObserverEvent.InvokeEvent -> onInvoke(event)
            is ObserverEvent.StringCompareEvent -> onStringCompare(event)
            is ObserverEvent.BranchCompareEvent -> onBranchCompare(event)
            is ObserverEvent.PathFinishedEvent -> onPathFinished(event)
            else -> Unit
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

        // 2. Uri.parse / Uri.withAppendedPath / Uri.Builder.build -> content:// vs HTTP/S API URI vs deep links
        if ((dc == "Landroid/net/Uri;" && (mn == "parse" || mn == "withAppendedPath")) ||
            (dc == "Landroid/net/Uri\$Builder;" && mn == "build")
        ) {
            val u = DomainOps.stringOrTemplateOf(ev.returnVal, ev.heap)
            if (u != null) {
                if (u.startsWith("content://")) {
                    rawContentUris.add(u)
                    val auth = extractAuthority(u)
                    val key = ProviderPatternKey(auth, u, callerDesc)
                    providerEntries.putIfAbsent(key, MutableProviderEntry(auth, u, null, callerDesc, callerMethodName))
                } else if (isValidHttpUrl(u)) {
                    allUrlStrings.add(u)
                    val ep = recordHttpEndpoint(u, null, callerDesc, callerMethodName, "Uri")
                    val recvId = ev.args.firstOrNull()?.objId ?: -1
                    if (dc == "Landroid/net/Uri\$Builder;" && recvId >= 0) {
                        pendingByBuilderKey.remove(builderKey(ev.callerMethodId, recvId))?.let {
                            mergePendingIntoEndpoint(it, ep)
                        }
                    }
                    linkKeysInString(u, u)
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
        if (dc == "Landroid/net/Uri\$Builder;" && mn == "appendQueryParameter") {
            val qk = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
            val qv = DomainOps.stringOf(ev.args.getOrNull(2), ev.heap)
            val recvId = ev.args.firstOrNull()?.objId ?: -1
            if (!qk.isNullOrBlank() && recvId >= 0) {
                val p = pendingByBuilderKey.getOrPut(builderKey(ev.callerMethodId, recvId)) { PendingHttpBuilder() }
                p.queryParams.add(qk)
                if (!qv.isNullOrBlank()) p.queryParamExamples.getOrPut(qk) { LinkedHashSet() }.add(qv)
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

        // 6. Bootclasspath URL / URI / HttpURLConnection / Socket HTTP wire / legacy org.apache.http
        val recvOid = ev.args.firstOrNull()?.objId ?: -1
        val bKey = if (recvOid >= 0) builderKey(ev.callerMethodId, recvOid) else -1L
        if ((dc == "Ljava/net/URL;" && mn == "<init>") ||
            (dc == "Ljava/net/URI;" && (mn == "<init>" || mn == "create" || mn == "resolve"))
        ) {
            val u = if (mn == "create" || mn == "resolve") {
                DomainOps.stringOrTemplateOf(ev.returnVal, ev.heap)
            } else {
                DomainOps.stringOrTemplateOf(ev.args.firstOrNull(), ev.heap)
                    ?: DomainOps.stringOrTemplateOf(ev.args.getOrNull(1), ev.heap)
            }
            if (u != null && isValidHttpUrl(u)) {
                allUrlStrings.add(u)
                val ep = recordHttpEndpoint(
                    fullUrl = u,
                    httpMethod = null,
                    sourceClass = callerDesc,
                    methodName = callerMethodName,
                    sourceType = if (dc == "Ljava/net/URI;") "URI" else "HttpURLConnection"
                )
                if (bKey >= 0L) {
                    endpointByBuilderKey[bKey] = ep
                    pendingByBuilderKey.remove(bKey)?.let { mergePendingIntoEndpoint(it, ep) }
                }
                linkKeysInString(u, u)
            }
            return
        }
        if (dc == "Ljava/net/HttpURLConnection;" || dc == "Ljava/net/URLConnection;" || dc == "Ljavax/net/ssl/HttpsURLConnection;") {
            val connUrl = DomainOps.stringOrTemplateOf(ev.args.firstOrNull(), ev.heap)
            when (mn) {
                "setRequestProperty", "addRequestProperty" -> {
                    val hn = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                    val hv = DomainOps.stringOf(ev.args.getOrNull(2), ev.heap)
                    if (hv != null && connUrl != null) linkKeysInString(hv, connUrl)
                    if (!hn.isNullOrBlank() && connUrl != null && isValidHttpUrl(connUrl)) {
                        val ep = recordHttpEndpoint(connUrl, null, callerDesc, callerMethodName, "HttpURLConnection")
                        ep.headerParams.add(hn)
                        if (!hv.isNullOrBlank() && ep.headerParamExamples.getOrPut(hn) { LinkedHashSet() }.add(hv)) {
                            exampleDiscoveryCount++
                        }
                    }
                }
                "setRequestMethod" -> {
                    val verb = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)?.uppercase()
                    if (!verb.isNullOrBlank() && connUrl != null && isValidHttpUrl(connUrl)) {
                        val ep = recordHttpEndpoint(connUrl, verb, callerDesc, callerMethodName, "HttpURLConnection", hasBody = verb in setOf("POST", "PUT", "PATCH"))
                        if (ep.httpMethod == null) ep.httpMethod = verb
                    }
                }
            }
            return
        }
        if (dc.startsWith("Lorg/apache/http/") && !source.isDefinedInDex(source.classIdOf(dc))) {
            val reqObj = ev.args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ev.heap[it] }
            val url = reqObj?.stringContent ?: DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
            val verb = when {
                dc.endsWith("HttpGet;") -> "GET"
                dc.endsWith("HttpPost;") -> "POST"
                dc.endsWith("HttpPut;") -> "PUT"
                dc.endsWith("HttpDelete;") -> "DELETE"
                else -> null
            }
            if (url != null && (url.startsWith("http://") || url.startsWith("https://")) && !isXmlNamespaceUrl(url)) {
                allUrlStrings.add(url)
                val ep = recordHttpEndpoint(url, verb, callerDesc, callerMethodName, "HttpClient", hasBody = verb == "POST" || verb == "PUT")
                if ((mn == "setHeader" || mn == "addHeader") && ev.args.size >= 3) {
                    val hn = DomainOps.stringOf(ev.args[1], ev.heap)
                    val hv = DomainOps.stringOf(ev.args[2], ev.heap)
                    if (!hn.isNullOrBlank()) {
                        ep.headerParams.add(hn)
                        if (!hv.isNullOrBlank() && ep.headerParamExamples.getOrPut(hn) { LinkedHashSet() }.add(hv)) {
                            exampleDiscoveryCount++
                        }
                        if (hv != null) linkKeysInString(hv, url)
                    }
                }
                linkKeysInString(url, url)
            }
            return
        }
        if ((dc == "Ljava/io/OutputStream;" || dc == "Ljava/io/BufferedOutputStream;" || dc == "Ljava/io/DataOutputStream;" ||
                dc == "Ljava/io/Writer;" || dc == "Ljava/io/OutputStreamWriter;" || dc == "Ljava/io/BufferedWriter;" ||
                dc == "Ljava/io/PrintWriter;" || dc == "Ljava/io/PrintStream;") &&
            (mn == "write" || mn == "writeBytes" || mn == "writeUTF" || mn == "print" || mn == "println" || mn == "append")
        ) {
            val outObj = ev.args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ev.heap[it] } ?: return
            if (outObj.fields.containsKey("\$isSocketOut")) {
                val wireBuf = outObj.fields["\$wireBuf"]?.strVal ?: DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                if (wireBuf != null) {
                    parseSocketHttpWire(wireBuf, outObj, callerDesc, callerMethodName)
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

    private fun parseSocketHttpWire(wireBuf: String, outObj: HeapObj, callerDesc: String, callerMethodName: String?) {
        val m = HTTP_WIRE_REQUEST_REGEX.find(wireBuf) ?: return
        val verb = m.groupValues[1].uppercase()
        val rawTarget = m.groupValues[2]
        val lines = wireBuf.substring(m.range.first).split("\r\n", "\n")
        var hostHeader: String? = null
        val headers = ArrayList<Pair<String, String>>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isBlank()) break
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val hn = line.substring(0, colon).trim()
            val hv = line.substring(colon + 1).trim()
            if (hn.equals("Host", ignoreCase = true) && hv.isNotEmpty()) {
                hostHeader = hv
            } else if (hn.isNotEmpty()) {
                headers.add(hn to hv)
            }
        }
        val fullUrl = when {
            rawTarget.startsWith("http://") || rawTarget.startsWith("https://") -> rawTarget
            else -> {
                val host = hostHeader ?: outObj.fields["\$host"]?.strVal ?: return
                val port = outObj.fields["\$port"]?.intVal?.toInt()
                val isTls = outObj.fields["\$isTls"]?.intVal == 1L || port == 443
                val scheme = if (isTls) "https" else "http"
                val hostWithPort = if (':' !in host && port != null && port > 0 && ((isTls && port != 443) || (!isTls && port != 80))) {
                    "$host:$port"
                } else {
                    host
                }
                val targetPath = if (rawTarget.startsWith("/")) rawTarget else "/$rawTarget"
                "$scheme://$hostWithPort$targetPath"
            }
        }
        if (isXmlNamespaceUrl(fullUrl)) return
        allUrlStrings.add(fullUrl)
        val ep = recordHttpEndpoint(
            fullUrl = fullUrl,
            httpMethod = verb,
            sourceClass = callerDesc,
            methodName = callerMethodName,
            sourceType = "Socket",
            hasBody = verb in setOf("POST", "PUT", "PATCH")
        )
        for ((hn, hv) in headers) {
            ep.headerParams.add(hn)
            if (hv.isNotEmpty() && ep.headerParamExamples.getOrPut(hn) { LinkedHashSet() }.add(hv)) {
                exampleDiscoveryCount++
            }
            if (hv.isNotEmpty()) linkKeysInString(hv, fullUrl)
        }
        linkKeysInString(fullUrl, fullUrl)
    }

    fun snapshotApiEndpoints(): List<ApiEndpoint> {
        val out = LinkedHashSet<ApiEndpoint>(dynamicHttpEndpoints.size)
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
        return out.toList()
    }

    fun snapshotSensitiveStrings(): List<SensitiveString> = sensitiveByValue.values.map { ss ->
        val urls = keyAssociatedUrls[ss.value]?.toList().orEmpty()
        if (urls.isEmpty()) ss else ss.copy(associatedUrls = urls)
    }

    companion object {
        private val HTTP_WIRE_REQUEST_REGEX = Regex("(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\\s+(\\S+)\\s+HTTP/1\\.[01]")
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

        private fun isValidHttpUrl(url: String): Boolean {
            if (!url.startsWith("http://") && !url.startsWith("https://")) return false
            if (isXmlNamespaceUrl(url)) return false
            if (url.any { it.isWhitespace() || it.code < 0x20 }) return false
            val afterScheme = url.substringAfter("://")
            val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
            if (authority.isEmpty()) return false
            if (authority.startsWith("http:") || authority.startsWith("https:")) return false
            val host = authority.substringAfterLast('@').substringBefore(':')
            if (host.isEmpty()) return false
            if (host.replace("{*}", "").none { it.isLetterOrDigit() }) {
                val pathAndQuery = afterScheme.substringAfter('/', "")
                return pathAndQuery.replace("{*}", "").any { it.isLetterOrDigit() }
            }
            if (host.endsWith("null") && '.' in host && host.substringAfterLast('.') !in setOf("null")) return false
            if (!host.all { it.isLetterOrDigit() || it == '.' || it == '-' || it == '_' || it == '{' || it == '}' || it == '*' || it == '[' || it == ']' }) return false
            return '.' in host || host == "localhost" || "{*}" in host
        }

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
