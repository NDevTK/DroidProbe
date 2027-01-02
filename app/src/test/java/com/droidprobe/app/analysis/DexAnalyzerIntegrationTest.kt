package com.droidprobe.app.analysis

import com.droidprobe.app.analysis.dex.DexAnalyzer
import com.droidprobe.app.analysis.manifest.BinaryManifestParser
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.ExportedComponent
import com.droidprobe.app.data.model.IntentFilterInfo
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.ProviderComponent
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.zip.ZipFile

class DexAnalyzerIntegrationTest {

    private fun testAppApk(): File {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue("Expected testapp.apk at ${apk.absolutePath}", apk.exists())
        return apk
    }

    private fun parseManifestFromApk(apk: File): ManifestAnalysis {
        val arsc = ArscParser.parseFromApk(apk.absolutePath)
        val bin = BinaryManifestParser().parseFromApk(apk.absolutePath, arsc)
        var pkg = ""
        val activities = ArrayList<ExportedComponent>()
        val services = ArrayList<ExportedComponent>()
        val receivers = ArrayList<ExportedComponent>()
        val providers = ArrayList<ProviderComponent>()
        val customPerms = ArrayList<String>()

        fun qualify(raw: String): String = when {
            raw.startsWith(".") -> "$pkg$raw"
            '.' !in raw -> "$pkg.$raw"
            else -> raw
        }

        fun filtersFor(name: String): List<IntentFilterInfo> =
            bin.filters[name].orEmpty().map { f ->
                IntentFilterInfo(
                    actions = f.actions,
                    categories = f.categories,
                    dataSchemes = f.dataSchemes,
                    dataAuthorities = f.dataAuthorities,
                    dataPaths = f.dataPaths,
                    mimeTypes = f.dataMimeTypes,
                    priority = f.priority
                )
            }

        ZipFile(apk).use { zip ->
            val bytes = zip.getInputStream(zip.getEntry("AndroidManifest.xml")).use { it.readBytes() }
            val events = AxmlParser().parse(bytes).orEmpty()
            for (ev in events) {
                if (ev !is AxmlParser.XmlEvent.StartElement) continue
                when (ev.name) {
                    "manifest" -> pkg = ev.attributes["package"] ?: ""
                    "permission" -> arsc.resolveReference(ev.attributes["name"])?.let { customPerms.add(it) }
                    "activity", "activity-alias", "service", "receiver" -> {
                        val rawName = arsc.resolveReference(ev.attributes["name"]) ?: continue
                        val name = qualify(rawName)
                        val filters = filtersFor(name)
                        val expAttr = ev.attributes["exported"]
                        val exported = when (expAttr) {
                            "true" -> true
                            "false" -> false
                            else -> filters.isNotEmpty()
                        }
                        val target = arsc.resolveReference(ev.attributes["targetActivity"])?.let { qualify(it) }
                        val comp = ExportedComponent(
                            name = name,
                            isExported = exported,
                            permission = arsc.resolveReference(ev.attributes["permission"]),
                            intentFilters = filters,
                            targetActivity = target,
                            isEnabled = name !in bin.disabledComponents
                        )
                        when (ev.name) {
                            "activity", "activity-alias" -> activities.add(comp)
                            "service" -> services.add(comp)
                            "receiver" -> receivers.add(comp)
                        }
                    }
                    "provider" -> {
                        val rawName = arsc.resolveReference(ev.attributes["name"]) ?: continue
                        val name = qualify(rawName)
                        providers.add(
                            ProviderComponent(
                                name = name,
                                authority = arsc.resolveReference(ev.attributes["authorities"]),
                                isExported = ev.attributes["exported"] == "true",
                                permission = arsc.resolveReference(ev.attributes["permission"]),
                                readPermission = arsc.resolveReference(ev.attributes["readPermission"]),
                                writePermission = arsc.resolveReference(ev.attributes["writePermission"]),
                                grantUriPermissions = ev.attributes["grantUriPermissions"] == "true",
                                pathPermissions = bin.providerPathPermissions[name].orEmpty(),
                                isEnabled = name !in bin.disabledComponents
                            )
                        )
                    }
                }
            }
        }
        return ManifestAnalysis(
            packageName = pkg,
            activities = activities,
            services = services,
            receivers = receivers,
            providers = providers,
            customPermissions = customPerms,
            targetSdkVersion = bin.targetSdkVersion,
            requestedPermissions = bin.requestedPermissions,
            customPermissionProtectionLevels = bin.permissionProtectionLevels,
            sharedUserId = bin.sharedUserId,
            applicationTaskAffinity = bin.applicationTaskAffinity
        )
    }

    @Test
    fun `analyzeStream explores testapp progressively and extracts full IPC, data, API, and security surfaces`() = runBlocking {
        val apk = testAppApk()
        val manifest = parseManifestFromApk(apk)
        assertEquals("com.droidprobe.testapp", manifest.packageName)

        val updates = ArrayList<DexAnalyzer.DexAnalysisUpdate.Snapshot>()
        var latest: DexAnalysis? = null

        withTimeoutOrNull(15_000L) {
            DexAnalyzer().analyzeStream(listOf(apk.absolutePath), manifest)
                .flowOn(Dispatchers.Default)
                .collect { update ->
                    if (update is DexAnalyzer.DexAnalysisUpdate.Snapshot) {
                        updates.add(update)
                        latest = update.analysis
                    }
                }
        }

        println("testapp snapshots=${updates.size} lastPhase='${updates.lastOrNull()?.phase}' exhausted=${updates.lastOrNull()?.isExhausted}")
        assertTrue("Should emit at least an initial and updated snapshot", updates.size >= 2)

        val dex = requireNotNull(latest)

        // 1. Intent extras: defaults & forward branch/switch/parseInt values
        val retryExtra = dex.intentExtras.firstOrNull { it.extraKey == "retry_count" }
        assertNotNull("Should extract retry_count extra", retryExtra)
        assertEquals("3", retryExtra!!.defaultValue)

        val debugExtra = dex.intentExtras.firstOrNull { it.extraKey == "debug_mode" }
        assertNotNull("Should extract debug_mode extra", debugExtra)
        assertEquals("false", debugExtra!!.defaultValue)

        val verboseExtra = dex.intentExtras.firstOrNull {
            it.extraKey == "verbose" && it.sourceClass.contains("DefaultValueActivity")
        }
        assertNotNull("Should extract verbose extra from DefaultValueActivity", verboseExtra)
        assertEquals("true", verboseExtra!!.defaultValue)

        val modeExtra = dex.intentExtras.firstOrNull { it.extraKey == "mode" }
        assertNotNull("Should extract mode extra from ValueScanActivity", modeExtra)
        assertTrue("mode values should contain light/dark/system: ${modeExtra!!.possibleValues}",
            modeExtra.possibleValues.containsAll(listOf("light", "dark", "system")))

        val levelExtra = dex.intentExtras.firstOrNull { it.extraKey == "level" }
        assertNotNull("Should extract level extra", levelExtra)
        assertTrue("level switch values should contain 1..4: ${levelExtra!!.possibleValues}",
            levelExtra.possibleValues.containsAll(listOf("1", "2", "3", "4")))

        val priorityCodeExtra = dex.intentExtras.firstOrNull { it.extraKey == "priority_code" }
        assertNotNull("Should extract priority_code extra", priorityCodeExtra)
        assertTrue("priority_code parseInt chain values should contain 10/20/30: ${priorityCodeExtra!!.possibleValues}",
            priorityCodeExtra.possibleValues.containsAll(listOf("10", "20", "30")))

        // 2. ContentProvider URIs strictly separated from DeepLinks
        val basicUris = dex.contentProviderUris.filter { it.authority == "com.droidprobe.testapp.basic" }
        val basicItems = basicUris.firstOrNull {
            it.sourceClass.contains("BasicProvider") && it.uriPattern.endsWith("/items")
        }
        assertNotNull("Should extract BasicProvider /items URI from $basicUris", basicItems)
        assertEquals("basicItems=$basicItems allBasic=$basicUris", 1, basicItems!!.matchCode)
        assertTrue("BasicProvider columns should include _id/name/value: ${basicItems.associatedColumns}",
            basicItems.associatedColumns.containsAll(listOf("_id", "name", "value")))
        assertTrue("BasicProvider query params should include filter/sort_by: ${basicItems.queryParameters}",
            basicItems.queryParameters.containsAll(listOf("filter", "sort_by")))
        assertTrue("filter query param values should include active/archived: ${basicItems.queryParameterValues}",
            basicItems.queryParameterValues["filter"]?.containsAll(listOf("active", "archived")) == true)

        assertTrue("ContentProvider URIs must never contain non-content:// schemes",
            dex.contentProviderUris.all { it.uriPattern.startsWith("content://") })
        assertTrue("DeepLinks must never contain content:// schemes",
            dex.deepLinks.none { it.scheme == "content" || it.uriPattern.startsWith("content://") })
        assertTrue("Should detect testapp://open deep link",
            dex.deepLinks.any { it.scheme == "testapp" && it.host == "open" })

        // 3. Ordered broadcasts
        val ordered = dex.orderedBroadcasts.firstOrNull { it.sourceClass.contains("OrderedReceiver") }
        assertNotNull("Should detect OrderedReceiver broadcast results", ordered)
        assertTrue(ordered!!.setsResultCode || ordered.setsResultData || ordered.abortsbroadcast)

        // 4. FileProvider XML + code reference
        assertTrue("Should extract FileProvider XML paths for com.droidprobe.testapp.fileprovider",
            dex.fileProviderPaths.any { it.authority == "com.droidprobe.testapp.fileprovider" })

        // 5. Pure-bytecode API endpoints & dropdown examples (zero Retrofit/OkHttp special-cases)
        val placesEp = dex.apiEndpoints.firstOrNull {
            it.fullUrl.startsWith("https://maps.googleapis.com/maps/api/place/nearbysearch/json")
        }
        assertNotNull("Should extract Uri.Builder places endpoint from ${dex.apiEndpoints}", placesEp)
        assertTrue("placesEp queryParams should include key/language/radius: ${placesEp!!.queryParams}",
            placesEp.queryParams.containsAll(listOf("key", "language", "radius")))
        assertTrue("placesEp radius example should contain 1000: ${placesEp.queryParamExamples}",
            placesEp.queryParamExamples["radius"]?.contains("1000") == true)

        val directionsEp = dex.apiEndpoints.firstOrNull {
            it.fullUrl.startsWith("https://maps.googleapis.com/maps/api/directions/json")
        }
        assertNotNull("Should extract Uri.Builder directions endpoint from ${dex.apiEndpoints}", directionsEp)
        assertTrue("directionsEp queryParams should include origin/destination/key: ${directionsEp!!.queryParams}",
            directionsEp.queryParams.containsAll(listOf("origin", "destination", "key")))

        // 6. Security warnings on testapp's actual manifest:
        //    - FileProvider root-path in res/xml/file_paths.xml is active and flagged.
        //    - VulnerableWebViewActivity is NOT declared in testapp's AndroidManifest.xml, so
        //      sound manifest-registration gating must NOT falsely flag it.
        val warnCategories = dex.securityWarnings.map { it.category }.toSet()
        assertTrue("Should detect FILE_PROVIDER_ROOT_PATH from testapp XML: $warnCategories",
            "FILE_PROVIDER_ROOT_PATH" in warnCategories)
        assertFalse("Unregistered VulnerableWebViewActivity must not produce false WEBVIEW_URL_INJECTION",
            "WEBVIEW_URL_INJECTION" in warnCategories)
        assertFalse("Should not report empty/null categories", warnCategories.any { it.isBlank() })

        // 7. When VulnerableWebViewActivity and IntentRedirectActivity ARE registered as exported,
        //    the engine must detect both WEBVIEW_URL_INJECTION and INTENT_REDIRECTION.
        val registeredManifest = manifest.copy(
            activities = manifest.activities + listOf(
                ExportedComponent(
                    name = "com.droidprobe.testapp.security.VulnerableWebViewActivity",
                    isExported = true,
                    permission = null,
                    intentFilters = emptyList()
                ),
                ExportedComponent(
                    name = "com.droidprobe.testapp.security.IntentRedirectActivity",
                    isExported = true,
                    permission = null,
                    intentFilters = emptyList()
                )
            )
        )
        var registeredDex: DexAnalysis? = null
        withTimeoutOrNull(15_000L) {
            DexAnalyzer().analyzeStream(listOf(apk.absolutePath), registeredManifest)
                .flowOn(Dispatchers.Default)
                .collect { update ->
                    if (update is DexAnalyzer.DexAnalysisUpdate.Snapshot) {
                        registeredDex = update.analysis
                    }
                }
        }
        val regCategories = requireNotNull(registeredDex).securityWarnings.map { it.category }.toSet()
        assertTrue("Should detect WEBVIEW_URL_INJECTION when VulnerableWebViewActivity is exported: $regCategories",
            "WEBVIEW_URL_INJECTION" in regCategories)
        assertTrue("Should detect INTENT_REDIRECTION when IntentRedirectActivity is exported: $regCategories",
            "INTENT_REDIRECTION" in regCategories)
    }
}
