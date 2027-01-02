package com.droidprobe.app.ui.analysis

import android.content.pm.PackageManager
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.droidprobe.app.analysis.SecurityAnalyzer
import com.droidprobe.app.analysis.dex.DexAnalyzer
import com.droidprobe.app.data.model.ApiEndpoint
import com.droidprobe.app.data.model.CrossAppIpcLink
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.SensitiveString
import com.droidprobe.app.data.repository.AnalysisRepository
import com.droidprobe.app.ui.apiexplorer.KEY_CATEGORIES
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URI
import java.net.URISyntaxException

data class DomainClassification(
    val label: String,
    val sortOrder: Int // higher = less interesting, sorted last
)

data class ApiSurfaceGroup(
    val host: String,
    val endpoints: List<ApiEndpoint>,
    val associatedKeys: List<SensitiveString>,
    val isExplorable: Boolean,
    val classification: DomainClassification?
)

data class AnalysisUiState(
    val packageName: String = "",
    val appName: String = "",
    val sourceDir: String = "",
    val manifestAnalysis: ManifestAnalysis? = null,
    val dexAnalysis: DexAnalysis? = null,
    val crossAppIpcLinks: List<CrossAppIpcLink> = emptyList(),
    val apiSurfaceGroups: List<ApiSurfaceGroup> = emptyList(),
    val unmatchedKeys: List<SensitiveString> = emptyList(),
    val otherSecrets: List<SensitiveString> = emptyList(),
    val isLoading: Boolean = true,
    val isDexAnalyzing: Boolean = false,
    val dexProgress: String = "",
    val error: String? = null
)

class AnalysisViewModel(
    private val packageName: String,
    private val analysisRepository: AnalysisRepository,
    private val packageManager: PackageManager
) : ViewModel() {

    private val _uiState = MutableStateFlow(AnalysisUiState(packageName = packageName))
    val uiState: StateFlow<AnalysisUiState> = _uiState.asStateFlow()

    private var dexJob: Job? = null

    init {
        analyze()
    }

    fun analyze(forceReanalyze: Boolean = false) {
        dexJob?.cancel()
        dexJob = viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, error = null) }
            try {
                val pkgMeta = withContext(Dispatchers.IO) {
                    val appInfo = packageManager.getApplicationInfo(packageName, 0)
                    val appName = packageManager.getApplicationLabel(appInfo).toString()
                    val sourceDir = appInfo.sourceDir
                    val apkPaths = buildList {
                        add(sourceDir)
                        appInfo.splitSourceDirs?.let { addAll(it) }
                    }
                    val versionCode = packageManager.getPackageInfo(packageName, 0).longVersionCode
                    PackageMeta(appName, sourceDir, apkPaths, versionCode)
                }

                val manifest = analysisRepository.analyzeManifest(
                    packageName,
                    pkgMeta.sourceDir,
                    pkgMeta.versionCode,
                    pkgMeta.appName
                )

                _uiState.update {
                    it.copy(
                        appName = pkgMeta.appName,
                        sourceDir = pkgMeta.sourceDir,
                        manifestAnalysis = manifest,
                        isLoading = false
                    )
                }

                // Automatically start open-ended streaming DEX BFS on background thread across base + split APKs
                analyzeDexInternal(pkgMeta.apkPaths, manifest, pkgMeta.versionCode, pkgMeta.appName, forceReanalyze)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        error = e.message ?: "Analysis failed"
                    )
                }
            }
        }
    }

    fun stopDexAnalysis() {
        dexJob?.cancel()
        dexJob = null
        _uiState.update {
            it.copy(
                isDexAnalyzing = false,
                dexProgress = ""
            )
        }
    }

    private suspend fun analyzeDexInternal(
        apkPaths: List<String>,
        manifest: ManifestAnalysis,
        versionCode: Long,
        appName: String,
        forceReanalyze: Boolean
    ) {
        _uiState.update {
            it.copy(
                isDexAnalyzing = true,
                dexProgress = "Exploring bytecode..."
            )
        }
        try {
            val crossAppSummaries = try {
                analysisRepository.getCrossAppSummaries(packageName)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "Failed to load cross-app summaries for $packageName", e)
                emptyList()
            }
            var lastCrossAppKey: IntArray? = null
            val securityAnalyzer = SecurityAnalyzer()
            analysisRepository.analyzeDexStream(
                apkPaths = apkPaths,
                manifestAnalysis = manifest,
                versionCode = versionCode,
                appName = appName,
                forceReanalyze = forceReanalyze
            ).collect { update ->
                when (update) {
                    is DexAnalyzer.DexAnalysisUpdate.Progress -> {
                        _uiState.update { it.copy(dexProgress = update.phase) }
                    }
                    is DexAnalyzer.DexAnalysisUpdate.Snapshot -> {
                        val prevLinks = _uiState.value.crossAppIpcLinks
                        val computed = withContext(Dispatchers.Default) {
                            val surface = buildApiSurface(update.analysis)
                            var mergedDex = update.analysis
                            var crossLinks = prevLinks
                            if (crossAppSummaries.isNotEmpty()) {
                                val key = intArrayOf(
                                    update.analysis.outgoingIntents.size,
                                    update.analysis.securityWarnings.size,
                                    update.analysis.contentProviderUris.size,
                                    update.analysis.contentResolverQueries.size,
                                    update.analysis.crudOperations.size
                                )
                                if (update.isExhausted || lastCrossAppKey == null || !key.contentEquals(lastCrossAppKey)) {
                                    lastCrossAppKey = key
                                    try {
                                        val crossResult = securityAnalyzer.analyzeCrossApp(manifest, update.analysis, crossAppSummaries)
                                        crossLinks = crossResult.ipcLinks
                                        if (crossResult.warnings.isNotEmpty()) {
                                            val combined = (update.analysis.securityWarnings + crossResult.warnings)
                                                .sortedWith(compareBy({ it.severity.ordinal }, { it.category }))
                                            mergedDex = update.analysis.copy(securityWarnings = combined)
                                        }
                                    } catch (e: Exception) {
                                        Log.w(TAG, "Failed to compute cross-app analysis for $packageName", e)
                                    }
                                }
                            }
                            Triple(surface, mergedDex, crossLinks)
                        }
                        val (surface, mergedDex, crossLinks) = computed
                        _uiState.update {
                            it.copy(
                                dexAnalysis = mergedDex,
                                crossAppIpcLinks = crossLinks,
                                apiSurfaceGroups = surface.groups,
                                unmatchedKeys = surface.unmatchedKeys,
                                otherSecrets = surface.otherSecrets,
                                isDexAnalyzing = !update.isExhausted,
                                dexProgress = if (update.isExhausted) "" else update.phase
                            )
                        }
                    }
                }
            }
        } catch (e: CancellationException) {
            _uiState.update {
                it.copy(
                    isDexAnalyzing = false,
                    dexProgress = ""
                )
            }
            throw e
        } catch (e: Exception) {
            _uiState.update {
                it.copy(
                    isDexAnalyzing = false,
                    dexProgress = "",
                    error = "DEX analysis failed: ${e.message}"
                )
            }
        }
    }

    class Factory(
        private val packageName: String,
        private val analysisRepository: AnalysisRepository,
        private val packageManager: PackageManager
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return AnalysisViewModel(packageName, analysisRepository, packageManager) as T
        }
    }

    private data class PackageMeta(
        val appName: String,
        val sourceDir: String,
        val apkPaths: List<String>,
        val versionCode: Long
    )

    internal data class ApiSurfaceSummary(
        val groups: List<ApiSurfaceGroup>,
        val unmatchedKeys: List<SensitiveString>,
        val otherSecrets: List<SensitiveString>
    )

    companion object {
        private const val TAG = "AnalysisVM"

        internal fun buildApiSurface(dex: DexAnalysis): ApiSurfaceSummary {
            val keySecrets = dex.sensitiveStrings.filter { it.category in KEY_CATEGORIES }
            val otherSecrets = dex.sensitiveStrings.filter { it.category !in KEY_CATEGORIES }

            val grouped = dex.apiEndpoints.groupBy { it.baseUrl.ifEmpty { "Unknown" } }
            val sortedEntries = grouped.entries.sortedWith(
                compareBy<Map.Entry<String, List<ApiEndpoint>>> {
                    classifyDomain(it.key)?.sortOrder ?: 0
                }.thenBy { it.key }
            )

            val matchedKeys = mutableMapOf<String, MutableList<SensitiveString>>()
            val unmatchedKeys = mutableListOf<SensitiveString>()
            for (secret in keySecrets) {
                val associatedHosts = secret.associatedUrls.mapNotNull { extractHost(it) }.toSet()
                val matchedHost = sortedEntries.map { it.key }.firstOrNull { host ->
                    val hostName = extractHost(host) ?: return@firstOrNull false
                    hostName in associatedHosts ||
                        grouped[host]?.any { it.sourceClass == secret.sourceClass } == true ||
                        (secret.category == "Google API Key" && hostName.endsWith("googleapis.com"))
                }
                if (matchedHost != null) {
                    matchedKeys.getOrPut(matchedHost) { mutableListOf() }.add(secret)
                } else {
                    unmatchedKeys.add(secret)
                }
            }

            val groups = sortedEntries.map { (host, endpoints) ->
                ApiSurfaceGroup(
                    host = host,
                    endpoints = endpoints.sortedWith(
                        compareBy({ it.isDynamicUrl }, { it.path }, { it.methodName.orEmpty() })
                    ),
                    associatedKeys = matchedKeys[host].orEmpty(),
                    isExplorable = isExplorableApi(host),
                    classification = classifyDomain(host)
                )
            }

            return ApiSurfaceSummary(
                groups = groups,
                unmatchedKeys = unmatchedKeys,
                otherSecrets = otherSecrets
            )
        }

        private fun extractHost(urlOrHost: String): String? {
            if (urlOrHost.isBlank() || urlOrHost == "Unknown") return null
            return try {
                val host = if (urlOrHost.contains("://")) URI(urlOrHost).host else urlOrHost
                host?.substringBefore('/')?.substringBefore(':')?.lowercase()?.ifEmpty { null }
            } catch (_: URISyntaxException) {
                urlOrHost.removePrefix("https://").removePrefix("http://")
                    .substringBefore('/').substringBefore(':').lowercase().ifEmpty { null }
            }
        }

        internal fun classifyDomain(baseUrl: String): DomainClassification? {
            val lower = baseUrl.lowercase()
            return when {
                lower.contains("firebase") || lower.contains("crashlytics") ||
                    lower.contains("mixpanel") || lower.contains("amplitude") ||
                    lower.contains("analytics") || lower.contains("flurry") ||
                    lower.contains("appsflyer") -> DomainClassification("Analytics", 3)
                lower.contains("doubleclick") || lower.contains("admob") ||
                    lower.contains("applovin") || lower.contains("mopub") ||
                    lower.contains("unity3d") || lower.contains("adcolony") ->
                    DomainClassification("Ads", 3)
                lower.contains("cloudfront") || lower.contains("cloudflare") ||
                    lower.contains("akamai") || lower.contains("fastly") ||
                    lower.contains("cdn") -> DomainClassification("CDN", 2)
                lower.contains("sentry") || lower.contains("bugsnag") ||
                    lower.contains("datadog") -> DomainClassification("Monitoring", 2)
                else -> null
            }
        }

        internal fun isExplorableApi(baseUrl: String): Boolean {
            val host = extractHost(baseUrl) ?: return false
            val skipPatterns = listOf(
                "cloudfront.net", "cloudflare.com", "akamai", "fastly.net",
                "firebaseinstallations", "firebaselogging", "crashlytics",
                "doubleclick.net", "googlesyndication.com", "googleadservices.com",
                "app-measurement.com", "google-analytics.com"
            )
            return skipPatterns.none { host.contains(it) }
        }
    }
}
