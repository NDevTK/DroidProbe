package com.droidprobe.app.analysis.dex

import android.util.Log
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.droidprobe.app.analysis.ArscParser
import com.droidprobe.app.analysis.SecurityAnalyzer
import com.droidprobe.app.analysis.manifest.BinaryManifestParser
import com.droidprobe.app.data.model.DeepLinkInfo
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.ExportedComponent
import com.droidprobe.app.data.model.ManifestAnalysis
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.util.zip.ZipFile
import kotlin.coroutines.coroutineContext

class DexAnalyzer {

    companion object {
        private const val TAG = "DexAnalyzer"

        /** Parameter types that indicate a method carries deep-link/IPC payload from a component. */
        private val IPC_CARRIER_TYPES = setOf(
            "Landroid/content/Intent;",
            "Landroid/net/Uri;",
            "Landroid/os/Bundle;",
            "Landroid/os/BaseBundle;",
            "Landroid/content/Context;",
            "Landroid/app/Activity;",
            "Ljava/lang/String;"
        )
    }

    data class ProgressUpdate(
        val currentDex: Int,
        val totalDex: Int,
        val currentClass: Int,
        val totalClasses: Int,
        val message: String
    )

    /**
     * Analyze all APK files belonging to a package (base APK + any split APKs).
     */
    suspend fun analyze(
        apkPaths: List<String>,
        manifestAnalysis: ManifestAnalysis,
        onProgress: ((ProgressUpdate) -> Unit)? = null
    ): DexAnalysis = withContext(Dispatchers.Default) {
        val validApkPaths = apkPaths.filter { it.isNotBlank() && File(it).exists() }
        require(validApkPaths.isNotEmpty()) { "No readable APK files provided" }
        val baseApkPath = validApkPaths.first()

        val dexFiles = loadDexFiles(validApkPaths)
        val stringCollector = StringConstantCollector()

        // Parse resources.arsc across all APKs and binary AndroidManifest.xml from base APK
        val arscData = try {
            ArscParser.parseFromApks(validApkPaths)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to parse resources.arsc across $validApkPaths", e)
            ArscParser.ArscData()
        }
        val binaryManifest = try {
            BinaryManifestParser().parseFromApk(baseApkPath, arscData)
        } catch (e: Exception) {
            Log.w(TAG, "Failed to parse binary AndroidManifest.xml from $baseApkPath", e)
            BinaryManifestParser.ParseResult(emptyMap(), emptyMap())
        }

        val disabledComps = binaryManifest.disabledComponents
        val effectiveManifest = manifestAnalysis.copy(
            activities = manifestAnalysis.activities.map { c -> if (c.name in disabledComps) c.copy(isEnabled = false) else c },
            services = manifestAnalysis.services.map { c -> if (c.name in disabledComps) c.copy(isEnabled = false) else c },
            receivers = manifestAnalysis.receivers.map { c -> if (c.name in disabledComps) c.copy(isEnabled = false) else c },
            providers = manifestAnalysis.providers.map { p -> if (p.name in disabledComps) p.copy(isEnabled = false) else p },
            targetSdkVersion = if (manifestAnalysis.targetSdkVersion > 0) {
                manifestAnalysis.targetSdkVersion
            } else {
                binaryManifest.targetSdkVersion
            },
            requestedPermissions = (manifestAnalysis.requestedPermissions + binaryManifest.requestedPermissions).distinct(),
            customPermissionProtectionLevels = binaryManifest.permissionProtectionLevels + manifestAnalysis.customPermissionProtectionLevels,
            sharedUserId = manifestAnalysis.sharedUserId ?: binaryManifest.sharedUserId
        )

        // Ingest resource strings & manifest <meta-data> into StringConstantCollector
        if (arscData.namedStrings.isNotEmpty()) {
            stringCollector.ingestExternalStrings(
                arscData.namedStrings.entries.map { (name, value) -> value to "resources.arsc:string/$name" }
            )
        }
        if (binaryManifest.allMetaData.isNotEmpty()) {
            stringCollector.ingestExternalStrings(
                binaryManifest.allMetaData.map { (name, value) -> value to "AndroidManifest.xml:meta-data/$name" }
            )
        }

        // --- Pass 1: Build class hierarchy and class index from all DEX classes ---
        val classHierarchy = mutableMapOf<String, String>()
        val classIndex = mutableMapOf<String, DexBackedClassDef>()
        for (dexFile in dexFiles) {
            for (classDef in dexFile.classes) {
                classIndex[classDef.type] = classDef
                classDef.superclass?.let { classHierarchy[classDef.type] = it }
            }
        }

        val passwordViewIds = LayoutInputAnalyzer.extractPasswordViewIds(validApkPaths)
        val taintEngine = InterproceduralTaintEngine(
            classHierarchy = classHierarchy,
            classIndex = classIndex,
            passwordViewIds = passwordViewIds,
            resourceStringsById = arscData.idToString
        )

        // Extract FileProvider XML configs across base + split APKs
        val fileProviderExtractor = FileProviderExtractor(effectiveManifest, taintEngine)
        fileProviderExtractor.processApkResources(validApkPaths, arscData, binaryManifest)

        // All manifest component classes in smali format (exported + non-exported, plus activity-alias targets)
        val componentClasses = mutableSetOf<String>()
        val manifestProtectedClasses = mutableSetOf<String>()
        fun addComponents(components: List<ExportedComponent>) {
            components.forEach { comp ->
                val smali = DexUtils.javaToSmali(comp.name)
                componentClasses.add(smali)
                manifestProtectedClasses.add(smali)
                comp.targetActivity?.let { target ->
                    val targetSmali = DexUtils.javaToSmali(target)
                    componentClasses.add(targetSmali)
                    manifestProtectedClasses.add(targetSmali)
                }
            }
        }
        addComponents(effectiveManifest.activities)
        addComponents(effectiveManifest.services)
        addComponents(effectiveManifest.receivers)
        effectiveManifest.providers.forEach { p ->
            manifestProtectedClasses.add(DexUtils.javaToSmali(p.name))
        }

        // Action / data-scheme / mimeType -> manifest component maps (for outgoing Intent attribution & intra-app ICC)
        val actionToComponents = mutableMapOf<String, MutableList<String>>()
        val manifestComponentsByAction = mutableMapOf<String, MutableSet<String>>()
        val manifestComponentsByScheme = mutableMapOf<String, MutableSet<String>>()
        val manifestComponentsByMimeType = mutableMapOf<String, MutableSet<String>>()
        val receiverActionsByClass = mutableMapOf<String, MutableSet<String>>()
        for (comp in effectiveManifest.activities + effectiveManifest.services + effectiveManifest.receivers) {
            if (!comp.isEnabled) continue
            val compSmali = DexUtils.javaToSmali(comp.name)
            val targetSmali = comp.targetActivity?.let { DexUtils.javaToSmali(it) }
            for (filter in comp.intentFilters) {
                for (act in filter.actions) {
                    val list = actionToComponents.getOrPut(act) { mutableListOf() }
                    if (comp.name !in list) list.add(comp.name)
                    manifestComponentsByAction.getOrPut(act) { linkedSetOf() }.add(compSmali)
                    targetSmali?.let { manifestComponentsByAction.getOrPut(act) { linkedSetOf() }.add(it) }
                }
                for (scheme in filter.dataSchemes) {
                    manifestComponentsByScheme.getOrPut(scheme) { linkedSetOf() }.add(compSmali)
                    targetSmali?.let { manifestComponentsByScheme.getOrPut(scheme) { linkedSetOf() }.add(it) }
                }
                for (mime in filter.mimeTypes) {
                    manifestComponentsByMimeType.getOrPut(mime) { linkedSetOf() }.add(compSmali)
                    targetSmali?.let { manifestComponentsByMimeType.getOrPut(mime) { linkedSetOf() }.add(it) }
                }
            }
        }
        for (rec in effectiveManifest.receivers) {
            if (!rec.isEnabled) continue
            val recSmali = DexUtils.javaToSmali(rec.name)
            for (filter in rec.intentFilters) {
                for (act in filter.actions) {
                    receiverActionsByClass.getOrPut(recSmali) { linkedSetOf() }.add(act)
                }
            }
        }

        val uriExtractor = UriPatternExtractor(effectiveManifest, taintEngine)
        val intentExtractor = IntentExtraExtractor(
            taintEngine = taintEngine,
            componentClasses = componentClasses,
            actionToComponents = actionToComponents
        )
        intentExtractor.addShortcutIntents(binaryManifest.shortcutIntents)

        val callExtractor = ContentProviderCallExtractor(taintEngine)
        val crudExtractor = ContentProviderCrudExtractor(taintEngine, effectiveManifest)
        val orderedBroadcastExtractor = OrderedBroadcastExtractor(taintEngine)
        val urlExtractor = UrlExtractor(taintEngine)
        val dynamicReceiverExtractor = DynamicReceiverExtractor(taintEngine)
        val webViewBridgeExtractor = WebViewBridgeExtractor(taintEngine)
        val securityDetector = SecurityPatternDetector(
            taintEngine = taintEngine,
            packageName = effectiveManifest.packageName
        )
        val hasManifestComponents = effectiveManifest.activities.isNotEmpty() ||
            effectiveManifest.services.isNotEmpty() ||
            effectiveManifest.receivers.isNotEmpty() ||
            effectiveManifest.providers.isNotEmpty()
        val deepSecurityAnalyzer = DeepBytecodeSecurityAnalyzer(
            engine = taintEngine,
            receiverActionsByClass = receiverActionsByClass,
            manifestComponentsByAction = manifestComponentsByAction,
            manifestComponentsByScheme = manifestComponentsByScheme,
            manifestComponentsByMimeType = manifestComponentsByMimeType,
            hasManifestComponents = hasManifestComponents
        )

        // --- Pass 1.4: Structural fingerprinting of R8 HTTP libraries & multi-hop wrappers ---
        coroutineContext.ensureActive()
        urlExtractor.fingerprintHttpLibraries()
        dynamicReceiverExtractor.preScanWrappers()
        intentExtractor.preScanForWrappers()

        // --- Pass 1.5: Pre-scan static URIs/arrays, @JavascriptInterface, wrappers, and Retrofit builders ---
        for (dexFile in dexFiles) {
            coroutineContext.ensureActive()
            for (classDef in dexFile.classes) {
                val className = classDef.type
                if (DexUtils.isFrameworkClass(className) && className !in manifestProtectedClasses) continue
                uriExtractor.preScanStaticUris(classDef)
                crudExtractor.preScanStaticArrays(classDef)
                webViewBridgeExtractor.preScanJavascriptInterfaces(classDef)
            }
        }
        for (dexFile in dexFiles) {
            coroutineContext.ensureActive()
            for (classDef in dexFile.classes) {
                val className = classDef.type
                if (DexUtils.isFrameworkClass(className) && className !in manifestProtectedClasses) continue
                uriExtractor.preScanForUriMatcherWrappers(classDef)
                uriExtractor.preScanForWrappers(classDef)
                uriExtractor.preScanForBulkParamReaders(classDef)
                urlExtractor.preScanRetrofitBuilders(classDef)
            }
        }
        // Pass 1.5c: Index Retrofit interface methods and compiled password-input View fields
        // (DataBinding, ViewBinding, findViewById, setInputType, lambda captures) before Pass 2
        for (dexFile in dexFiles) {
            coroutineContext.ensureActive()
            for (classDef in dexFile.classes) {
                val className = classDef.type
                if (DexUtils.isFrameworkClass(className) && className !in manifestProtectedClasses) continue
                urlExtractor.preScanRetrofitInterfaces(classDef)
                taintEngine.preScanPasswordViews(classDef)
            }
        }

        // --- Pass 2: Extract data from all classes using shared lazy MethodContext ---
        for ((dexIndex, dexFile) in dexFiles.withIndex()) {
            val classes = dexFile.classes.toList()
            for ((classIdx, classDef) in classes.withIndex()) {
                val className = classDef.type
                if (DexUtils.isFrameworkClass(className) && className !in manifestProtectedClasses) continue

                if (classIdx % 50 == 0 || classIdx == classes.lastIndex) {
                    coroutineContext.ensureActive()
                    onProgress?.invoke(
                        ProgressUpdate(
                            currentDex = dexIndex + 1,
                            totalDex = dexFiles.size,
                            currentClass = classIdx + 1,
                            totalClasses = classes.size,
                            message = "DEX ${dexIndex + 1}/${dexFiles.size}: ${className.substringAfterLast('/')}"
                        )
                    )
                }

                DexDebugLog.logVerbose(className,
                    "[DexAnalyzer] Processing class $className (dex ${dexIndex + 1}, class ${classIdx + 1}/${classes.size})")

                val methodContexts = MethodContext.buildForClass(classDef, taintEngine)
                taintEngine.withActiveClassContexts(className, methodContexts) {
                    stringCollector.process(classDef, methodContexts)
                    uriExtractor.process(classDef, methodContexts)
                    intentExtractor.process(classDef, methodContexts)
                    fileProviderExtractor.process(classDef, methodContexts)
                    callExtractor.process(classDef, methodContexts)
                    crudExtractor.process(classDef, methodContexts)
                    orderedBroadcastExtractor.process(classDef, methodContexts)
                    urlExtractor.process(classDef, methodContexts)
                    dynamicReceiverExtractor.process(classDef, methodContexts)
                    webViewBridgeExtractor.process(classDef, methodContexts)
                    securityDetector.process(classDef, methodContexts)
                    deepSecurityAnalyzer.process(classDef, methodContexts)
                }
            }
        }

        // Build directed IPC call graph from each exported component for helper attribution
        // (Intent READ extras, Intent.getAction(), deep-link orphan params, WebView security warnings)
        val allExportedComponents = (manifestAnalysis.activities + manifestAnalysis.receivers + manifestAnalysis.services)
            .filter { it.isExported }

        val reachableHelpersByExported = mutableMapOf<String, Set<String>>()
        val helperToExportedComponents = mutableMapOf<String, MutableSet<String>>()
        val helperToExportedComponent = mutableMapOf<String, String>()

        for (comp in allExportedComponents) {
            val compSmali = DexUtils.javaToSmali(comp.name)
            val scanSmali = comp.targetActivity?.let { DexUtils.javaToSmali(it) } ?: compSmali

            val reachableHelpers = collectDirectedIpcCallTargets(
                rootSmali = scanSmali,
                taintEngine = taintEngine,
                maxDepth = 3
            )
            reachableHelpersByExported[comp.name] = reachableHelpers
            for (helper in reachableHelpers) {
                helperToExportedComponents.getOrPut(helper) { linkedSetOf() }.add(comp.name)
                helperToExportedComponent.putIfAbsent(helper, comp.name)
            }
        }

        // Resolve extras in superclasses and directed IPC helper classes to their components
        val resolvedExtras = intentExtractor.resolveSuperclassExtras(helperToExportedComponents).toMutableList()

        // Resolve bytecode-discovered Intent.getAction() actions per component
        val resolvedComponentActions = intentExtractor.resolveComponentActions(helperToExportedComponents)
            .mapValues { it.value.toMutableList() }
            .toMutableMap()

        // Resolve activity-alias extras & actions: duplicate target activity's metadata to the alias
        for (comp in manifestAnalysis.activities) {
            if (!comp.isExported || comp.targetActivity == null) continue
            val targetExtras = resolvedExtras.filter { it.associatedComponent == comp.targetActivity }
            for (extra in targetExtras) {
                resolvedExtras.add(extra.copy(associatedComponent = comp.name))
            }
            val targetActs = resolvedComponentActions[comp.targetActivity]
            if (!targetActs.isNullOrEmpty()) {
                val aliasActs = resolvedComponentActions.getOrPut(comp.name) { mutableListOf() }
                for (a in targetActs) if (a !in aliasActs) aliasActs.add(a)
            }
        }

        // Link each extra to its component's manifest intent filter action (preserving specific actions already found)
        val componentActionMap = mutableMapOf<String, String>()
        for (comp in manifestAnalysis.activities + manifestAnalysis.receivers + manifestAnalysis.services) {
            val action = comp.intentFilters.flatMap { it.actions }.firstOrNull() ?: continue
            componentActionMap[comp.name] = action
        }
        val extrasWithActions = resolvedExtras.map { extra ->
            if (extra.associatedAction != null) {
                extra
            } else {
                val action = extra.associatedComponent?.let { componentActionMap[it] }
                if (action != null) extra.copy(associatedAction = action) else extra
            }
        }

        // Split typed URI results: ContentProviderInfo (content://) vs DeepLinkInfo (non-content://)
        val uriExtraction = uriExtractor.getResults()
        val contentProviderUris = uriExtraction.contentProviderUris.toMutableList()
        val deepLinks = uriExtraction.deepLinks.toMutableList()
        val seenDeepLinks = deepLinks.mapTo(mutableSetOf()) { "${it.sourceClass}|${it.uriPattern}" }

        // Propagate orphaned deep-link query params along the directed IPC call graph
        val orphanedParams = uriExtractor.getOrphanedParamsByClass()

        for (comp in allExportedComponents) {
            if (orphanedParams.isEmpty()) break
            val compSmali = DexUtils.javaToSmali(comp.name)
            val scanSmali = comp.targetActivity?.let { DexUtils.javaToSmali(it) } ?: compSmali

            val alreadyHasParams = deepLinks.any {
                (it.sourceClass == compSmali || it.sourceClass == scanSmali) &&
                    it.queryParameters.isNotEmpty()
            }
            if (alreadyHasParams) continue

            val reachableHelpers = reachableHelpersByExported[comp.name].orEmpty()
            val params = mutableSetOf<String>()
            val paramValues = mutableMapOf<String, MutableSet<String>>()
            val paramDefaults = mutableMapOf<String, String>()
            for (refClass in reachableHelpers + setOf(compSmali, scanSmali)) {
                val orphaned = orphanedParams[refClass] ?: continue
                params.addAll(orphaned.params)
                orphaned.values.forEach { (k, v) ->
                    paramValues.getOrPut(k) { mutableSetOf() }.addAll(v)
                }
                paramDefaults.putAll(orphaned.defaults)
            }
            if (params.isEmpty()) continue

            DexDebugLog.log("[DexAnalyzer] Directed call-graph param propagation: " +
                "${comp.name} ← ${params.size} params")

            emitFilterDeepLinksWithParams(
                comp = comp,
                compSmali = compSmali,
                params = params,
                paramValues = paramValues,
                paramDefaults = paramDefaults,
                seenDeepLinks = seenDeepLinks,
                deepLinks = deepLinks
            )
        }

        // Validated-host matching for exported deep-link components whose helper was invoked via DI/reflection
        if (orphanedParams.isNotEmpty()) {
            val validatedHosts = uriExtractor.getValidatedHostsByClass()
            for (comp in allExportedComponents) {
                val compSmali = DexUtils.javaToSmali(comp.name)
                val scanSmali = comp.targetActivity?.let { DexUtils.javaToSmali(it) } ?: compSmali

                val alreadyHasParams = deepLinks.any {
                    (it.sourceClass == compSmali || it.sourceClass == scanSmali) &&
                        it.queryParameters.isNotEmpty()
                }
                if (alreadyHasParams) continue

                val filterHosts = comp.intentFilters
                    .flatMap { it.dataAuthorities }
                    .map { it.substringBefore(':') }
                    .filter { it != "*" }
                    .toSet()
                if (filterHosts.isEmpty()) continue

                val params = mutableSetOf<String>()
                val paramValues = mutableMapOf<String, MutableSet<String>>()
                val paramDefaults = mutableMapOf<String, String>()
                for ((cls, orphaned) in orphanedParams) {
                    val classHosts = validatedHosts[cls] ?: continue
                    if (classHosts.intersect(filterHosts).isEmpty()) continue

                    params.addAll(orphaned.params)
                    orphaned.values.forEach { (k, v) ->
                        paramValues.getOrPut(k) { mutableSetOf() }.addAll(v)
                    }
                    paramDefaults.putAll(orphaned.defaults)
                }
                if (params.isEmpty()) continue

                emitFilterDeepLinksWithParams(
                    comp = comp,
                    compSmali = compSmali,
                    params = params,
                    paramValues = paramValues,
                    paramDefaults = paramDefaults,
                    seenDeepLinks = seenDeepLinks,
                    deepLinks = deepLinks
                )
            }
        }

        // Add literal URLs as fallback for any not already found by richer strategies
        urlExtractor.addLiteralUrls(stringCollector.getAllUrlStringsWithSource())
        val apiEndpoints = urlExtractor.getResults()

        // CFG-based inter-procedural dataflow for sensitive strings (incl. fingerprinted OkHttp + Retrofit sinks)
        val rawSensitiveStrings = stringCollector.getSensitiveStrings()
        val sinkDiscoveredKeys = urlExtractor.getSinkDiscoveredKeys()
        val mergedSecretsByValue = linkedMapOf<String, com.droidprobe.app.data.model.SensitiveString>()
        for (secret in rawSensitiveStrings) {
            mergedSecretsByValue[secret.value] = secret
        }
        for (sinkKey in sinkDiscoveredKeys) {
            val existing = mergedSecretsByValue[sinkKey.value]
            if (existing != null) {
                val mergedUrls = (existing.associatedUrls + sinkKey.associatedUrls).distinct().sorted()
                mergedSecretsByValue[sinkKey.value] = existing.copy(associatedUrls = mergedUrls)
            } else {
                mergedSecretsByValue[sinkKey.value] = sinkKey
            }
        }

        val sensitiveValues = mergedSecretsByValue.keys.toSet()
        val flowAnalyzer = SensitiveStringFlowAnalyzer(
            taintEngine = taintEngine,
            okhttpHeaderMethods = urlExtractor.getDiscoveredOkHttpHeaderMethods(),
            okhttpUrlMethods = urlExtractor.getDiscoveredOkHttpUrlMethods(),
            retrofitMethodUrls = urlExtractor.getRetrofitMethodUrls()
        )
        val flowAssociations = flowAnalyzer.analyze(sensitiveValues)
        val sensitiveStrings = mergedSecretsByValue.values.map { secret ->
            val urls = flowAssociations[secret.value]
            if (!urls.isNullOrEmpty()) {
                val combined = (secret.associatedUrls + urls).distinct().sorted()
                secret.copy(associatedUrls = combined)
            } else {
                secret
            }
        }.sortedBy { it.category }

        // --- Post-process: Populate associatedColumns with match-code scoping first ---
        val crudResults = crudExtractor.getResults()
        val columnsByMatchCode = crudExtractor.getColumnsByMatchCode()
        val providersWithScopedColumns = columnsByMatchCode.keys.map { it.substringBefore(':') }.toSet()
        val callerQueries = callExtractor.getQueryResults()

        val queryColumnsByClass = crudResults
            .filter { it.operation == "QUERY" }
            .groupBy { it.sourceClass }
            .mapValues { (_, ops) -> ops.flatMap { it.projectionColumns }.distinct() }

        val insertColumnsByClass = crudResults
            .filter { it.operation == "INSERT" }
            .groupBy { it.sourceClass }
            .mapValues { (_, ops) -> ops.flatMap { it.contentValuesKeys }.distinct() }

        val callerColumnsByAuthority = callerQueries
            .filter { it.projection.isNotEmpty() && it.uri != null }
            .groupBy { it.uri!!.removePrefix("content://").substringBefore('/') }
            .mapValues { (_, queries) -> queries.flatMap { it.projection }.distinct() }

        val enrichedProviderUris = contentProviderUris.map { info ->
            if (info.associatedColumns.isNotEmpty()) return@map info

            // Prefer exact UriMatcher match-code columns when the provider dispatches by match code
            val matchCodeCols = info.matchCode?.let { code ->
                columnsByMatchCode["${info.sourceClass}:$code"]
            }
            val merged = if (!matchCodeCols.isNullOrEmpty()) {
                matchCodeCols
            } else if (info.sourceClass in providersWithScopedColumns && info.matchCode != null) {
                // Provider has match-code scoping, and this specific match code had no dedicated MatrixCursor/SQLite columns
                // Fall back only to caller-observed columns for this authority (don't pollute with sibling tables' columns!)
                info.authority?.let { callerColumnsByAuthority[it] }.orEmpty()
            } else {
                val providerCols = queryColumnsByClass[info.sourceClass] ?: emptyList()
                val insertCols = insertColumnsByClass[info.sourceClass] ?: emptyList()
                val callerCols = info.authority?.let { callerColumnsByAuthority[it] } ?: emptyList()
                (providerCols + insertCols + callerCols).distinct()
            }

            if (merged.isNotEmpty()) info.copy(associatedColumns = merged) else info
        }

        // Merge caller-side ContentResolver.call() and provider-side ContentProvider.call() discoveries
        val mergedCalls = (callExtractor.getResults() + crudExtractor.getProviderCallResults())
            .distinctBy { "${it.authority}:${it.methodName}:${it.arg ?: ""}:${it.sourceClass}" }

        // --- Security analysis: cross-reference taint-verified DEX patterns with manifest ---
        val fileProviderResults = fileProviderExtractor.getResults()
        val dynamicReceivers = dynamicReceiverExtractor.getResults()
        val webViewBridges = webViewBridgeExtractor.getResults()

        // Propagate exported reachability across intra-app tainted Intent transitions
        // (e.g. exported DeeplinkActivity launching non-exported WebViewActivity with tainted URL extra)
        val exportedSmaliToName = mutableMapOf<String, String>()
        for (comp in allExportedComponents) {
            val smali = DexUtils.javaToSmali(comp.name)
            exportedSmaliToName[smali] = comp.name
            comp.targetActivity?.let { ta -> exportedSmaliToName.putIfAbsent(DexUtils.javaToSmali(ta), comp.name) }
        }
        val enrichedHelperToExported = helperToExportedComponent.toMutableMap()
        val transitionsBySource = securityDetector.getInternalTaintedTransitions()
            .groupBy({ it.first }, { it.second })
        if (transitionsBySource.isNotEmpty()) {
            fun resolveReachableOrigin(cls: String): String? {
                exportedSmaliToName[cls]?.let { return it }
                enrichedHelperToExported[cls]?.let { return it }
                var cur = cls
                while (cur.contains('$')) {
                    cur = cur.substring(0, cur.lastIndexOf('$')) + ";"
                    exportedSmaliToName[cur]?.let { return it }
                    enrichedHelperToExported[cur]?.let { return it }
                }
                return null
            }
            var changed = true
            var hops = 0
            while (changed && hops < 3) {
                changed = false
                hops++
                for ((src, targets) in transitionsBySource) {
                    val originExported = resolveReachableOrigin(src) ?: continue
                    for (dst in targets) {
                        if (dst !in exportedSmaliToName && dst !in enrichedHelperToExported) {
                            enrichedHelperToExported[dst] = originExported
                            changed = true
                        }
                    }
                }
            }
        }

        // Resolve unprotected exported entry point for each verified outgoing IPC call
        val unprotectedExportedBySmali = mutableMapOf<String, String>()
        val unprotectedHelperToComp = mutableMapOf<String, String>()
        for (comp in allExportedComponents) {
            if (comp.permission != null) continue
            val compSmali = DexUtils.javaToSmali(comp.name)
            unprotectedExportedBySmali[compSmali] = comp.name
            comp.targetActivity?.let { ta ->
                unprotectedExportedBySmali.putIfAbsent(DexUtils.javaToSmali(ta), comp.name)
            }
            for (helper in reachableHelpersByExported[comp.name].orEmpty()) {
                unprotectedHelperToComp.putIfAbsent(helper, comp.name)
            }
        }
        val outgoingIntents = securityDetector.getOutgoingIntents().map { out ->
            val resolvedEntry = unprotectedExportedBySmali[out.sourceClass]
                ?: run {
                    var cur = out.sourceClass
                    var found: String? = null
                    while (cur.contains('$') && found == null) {
                        cur = cur.substring(0, cur.lastIndexOf('$')) + ";"
                        found = unprotectedExportedBySmali[cur]
                    }
                    found
                }
                ?: unprotectedHelperToComp[out.sourceClass]
            if (resolvedEntry != null) out.copy(sourceExportedComponent = resolvedEntry) else out
        }

        val partialDex = DexAnalysis(
            packageName = effectiveManifest.packageName,
            contentProviderUris = enrichedProviderUris,
            deepLinks = deepLinks,
            intentExtras = extrasWithActions,
            fileProviderPaths = fileProviderResults,
            rawContentUriStrings = stringCollector.getContentUriStrings(),
            deepLinkUriStrings = stringCollector.getDeepLinkUriStrings(),
            contentProviderCalls = mergedCalls,
            crudOperations = crudResults,
            orderedBroadcasts = orderedBroadcastExtractor.getResults(),
            allUrlStrings = stringCollector.getAllUrlStrings(),
            sensitiveStrings = sensitiveStrings,
            apiEndpoints = apiEndpoints,
            discoveredActions = intentExtractor.getDiscoveredActions(),
            discoveredComponentActions = resolvedComponentActions.mapValues { it.value.sorted() },
            discoveredCategories = intentExtractor.getDiscoveredCategories(),
            discoveredDataUris = intentExtractor.getDiscoveredDataUris(),
            discoveredDataMimeTypes = intentExtractor.getDiscoveredDataMimeTypes(),
            contentResolverQueries = callerQueries,
            outgoingIntents = outgoingIntents,
            dynamicReceivers = dynamicReceivers,
            webViewBridges = webViewBridges
        )

        // Inter-procedural DEX runtime access-control & receiver-impact profiles
        val accessAnalyzer = ComponentAccessAnalyzer(taintEngine)
        val providerAccessProfiles = effectiveManifest.providers
            .filter { it.isExported }
            .mapNotNull { p ->
                val uriPaths = ComponentAccessAnalyzer.extractProviderUriPaths(p, enrichedProviderUris, classHierarchy)
                accessAnalyzer.analyzeProvider(p, effectiveManifest, uriPaths)?.let { p.name to it }
            }
            .toMap()
        val serviceAccessProfiles = effectiveManifest.services
            .filter { it.isExported }
            .mapNotNull { s -> accessAnalyzer.analyzeService(s, effectiveManifest)?.let { s.name to it } }
            .toMap()
        val manifestReceiverProfiles = effectiveManifest.receivers
            .filter { it.isExported && it.isEnabled }
            .mapNotNull { r -> accessAnalyzer.analyzeManifestReceiver(r, effectiveManifest)?.let { r.name to it } }
            .toMap()
        val activityResultProfiles = effectiveManifest.activities
            .filter { it.isExported && it.isEnabled && it.intentFilters.isNotEmpty() }
            .mapNotNull { a -> accessAnalyzer.analyzeActivityResult(a, effectiveManifest)?.let { a.name to it } }
            .toMap()
        val dynamicReceiverImpacts = dynamicReceivers
            .mapNotNull { r ->
                ComponentAccessAnalyzer.dynamicReceiverKey(r)?.let { key ->
                    accessAnalyzer.analyzeDynamicReceiver(r, effectiveManifest)?.let { key to it }
                }
            }
            .toMap()

        val allDexPatterns = securityDetector.getResults() + deepSecurityAnalyzer.finalizeAndGetResults()
        val securityWarnings = SecurityAnalyzer().analyze(
            manifest = effectiveManifest,
            dex = partialDex,
            dexPatterns = allDexPatterns,
            helperToExportedComponent = enrichedHelperToExported,
            jsEnabledClasses = securityDetector.getJsEnabledClasses(),
            fileAccessClasses = securityDetector.getFileAccessClasses(),
            universalFileAccessClasses = securityDetector.getUniversalFileAccessClasses(),
            classHierarchy = classHierarchy,
            providerAccessProfiles = providerAccessProfiles,
            serviceAccessProfiles = serviceAccessProfiles,
            manifestReceiverProfiles = manifestReceiverProfiles,
            dynamicReceiverImpacts = dynamicReceiverImpacts,
            activityResultProfiles = activityResultProfiles
        )
        DexDebugLog.log("[DexAnalyzer] Security analysis: ${securityWarnings.size} warnings")

        partialDex.copy(securityWarnings = securityWarnings)
    }

    /**
     * Build deduplicated [DeepLinkInfo] entries from a component's intent filters,
     * skipping wildcard file-extension filters (`host == "*"` or regex glob paths).
     */
    private fun emitFilterDeepLinksWithParams(
        comp: ExportedComponent,
        compSmali: String,
        params: Set<String>,
        paramValues: Map<String, Set<String>>,
        paramDefaults: Map<String, String>,
        seenDeepLinks: MutableSet<String>,
        deepLinks: MutableList<DeepLinkInfo>
    ) {
        val sortedParams = params.sorted()
        val sortedParamValues = paramValues
            .filter { it.value.isNotEmpty() }
            .mapValues { (_, v) -> v.sorted() }

        for (filter in comp.intentFilters) {
            val schemes = filter.dataSchemes.distinct().filter { it != "content" }
            val hosts = filter.dataAuthorities.distinct().filter { it != "*" }
            if (schemes.isEmpty() || hosts.isEmpty()) continue
            val paths = filter.dataPaths
                .distinct()
                .filter { !it.contains(".*") && !it.contains("\\.") }
                .ifEmpty { if (filter.dataPaths.isEmpty()) listOf("") else emptyList() }
            if (paths.isEmpty()) continue

            for (scheme in schemes) {
                for (host in hosts) {
                    for (path in paths) {
                        val uri = if (path.isNotEmpty()) "$scheme://$host$path" else "$scheme://$host"
                        if (!seenDeepLinks.add("$compSmali|$uri")) continue
                        deepLinks.add(
                            DeepLinkInfo(
                                scheme = scheme,
                                host = host,
                                uriPattern = uri,
                                queryParameters = sortedParams,
                                queryParameterValues = sortedParamValues,
                                queryParameterDefaults = paramDefaults,
                                sourceClass = compSmali,
                                sourceMethod = null
                            )
                        )
                    }
                }
            }
        }
    }

    private fun loadDexFiles(apkPaths: List<String>): List<DexBackedDexFile> {
        val results = mutableListOf<DexBackedDexFile>()
        val opcodes = Opcodes.forApi(35)

        for (apkPath in apkPaths) {
            try {
                ZipFile(File(apkPath)).use { zipFile ->
                    var index = 1
                    while (true) {
                        val entryName = if (index == 1) "classes.dex" else "classes${index}.dex"
                        val entry = zipFile.getEntry(entryName) ?: break
                        val bytes = zipFile.getInputStream(entry).use { it.readBytes() }
                        results.add(DexBackedDexFile(opcodes, bytes))
                        index++
                    }

                    // Also inspect embedded DEX payloads bundled under assets/ (e.g. dynamic.jar / plugin.dex)
                    val entries = zipFile.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        val name = entry.name
                        if (!name.startsWith("assets/")) continue
                        when {
                            name.endsWith(".dex", ignoreCase = true) -> {
                                try {
                                    val bytes = zipFile.getInputStream(entry).use { it.readBytes() }
                                    if (bytes.size >= 4 && bytes[0] == 'd'.code.toByte() &&
                                        bytes[1] == 'e'.code.toByte() && bytes[2] == 'x'.code.toByte() &&
                                        bytes[3] == '\n'.code.toByte()
                                    ) {
                                        results.add(DexBackedDexFile(opcodes, bytes))
                                    }
                                } catch (e: Exception) {
                                    Log.w(TAG, "Failed to parse embedded DEX asset $name in $apkPath", e)
                                }
                            }
                            name.endsWith(".jar", ignoreCase = true) || name.endsWith(".apk", ignoreCase = true) -> {
                                try {
                                    val nestedBytes = zipFile.getInputStream(entry).use { it.readBytes() }
                                    java.util.zip.ZipInputStream(java.io.ByteArrayInputStream(nestedBytes)).use { zis ->
                                        var nested = zis.nextEntry
                                        while (nested != null) {
                                            if (!nested.isDirectory && nested.name.endsWith(".dex", ignoreCase = true)) {
                                                val dexBytes = zis.readBytes()
                                                if (dexBytes.size >= 4 && dexBytes[0] == 'd'.code.toByte() &&
                                                    dexBytes[1] == 'e'.code.toByte() && dexBytes[2] == 'x'.code.toByte() &&
                                                    dexBytes[3] == '\n'.code.toByte()
                                                ) {
                                                    results.add(DexBackedDexFile(opcodes, dexBytes))
                                                }
                                            }
                                            zis.closeEntry()
                                            nested = zis.nextEntry
                                        }
                                    }
                                } catch (e: Exception) {
                                    Log.w(TAG, "Failed to inspect embedded DEX archive $name in $apkPath", e)
                                }
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to load DEX files from $apkPath", e)
            }
        }

        return results
    }

    /**
     * Directed call-graph traversal from an exported component following ONLY method invocations
     * that pass IPC/URI/component context (`Intent`, `Uri`, `Bundle`, `Context`, `Activity`, `String`,
     * or inner/lambda/companion delegates of a reached class). Never follows unrelated field types
     * or third-party library references.
     */
    private fun collectDirectedIpcCallTargets(
        rootSmali: String,
        taintEngine: InterproceduralTaintEngine,
        maxDepth: Int = 3
    ): Set<String> {
        val classHierarchy = taintEngine.classHierarchy
        val classIndex = taintEngine.classIndex
        val reached = mutableSetOf<String>()
        val scanned = mutableSetOf<String>()

        var frontier = mutableSetOf(rootSmali)
        var superclass = classHierarchy[rootSmali]
        val superVisited = mutableSetOf(rootSmali)
        while (superclass != null && superVisited.add(superclass) && !DexUtils.isFrameworkClass(superclass)) {
            frontier.add(superclass)
            superclass = classHierarchy[superclass]
        }

        for (depth in 0 until maxDepth) {
            val nextFrontier = mutableSetOf<String>()
            for (cls in frontier) {
                if (!scanned.add(cls)) continue
                val classDef = classIndex[cls] ?: continue
                val clsStem = cls.removeSuffix(";")

                for (method in classDef.methods) {
                    val mCtx = taintEngine.getMethodContext(method) ?: continue
                    val instructions = mCtx.instructions
                    val reachable = mCtx.feasibleFlow.reachable
                    for (i in instructions.indices) {
                        if (!reachable[i]) continue
                        val instr = instructions[i]
                        if (!DexUtils.isInvokeOpcode(instr.opcode)) continue

                        val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                        val target = ref.definingClass
                        if (target == cls || !target.startsWith("L") || DexUtils.isFrameworkClass(target)) continue

                        val isInnerOrLambda = target.startsWith("$clsStem\$")
                        val carriesIpcParam = ref.parameterTypes.any { pt ->
                            val t = pt.toString()
                            t in IPC_CARRIER_TYPES || t == cls || t == rootSmali
                        }
                        if (!isInnerOrLambda && !carriesIpcParam) continue

                        if (reached.add(target) && target !in scanned) {
                            nextFrontier.add(target)
                        }
                    }
                }
            }
            if (nextFrontier.isEmpty()) break
            frontier = nextFrontier
        }

        reached.remove(rootSmali)
        return reached
    }
}
