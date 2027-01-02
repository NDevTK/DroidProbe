package com.droidprobe.app.data.repository

import android.util.Log
import com.droidprobe.app.analysis.dex.DexAnalyzer
import com.droidprobe.app.analysis.manifest.ManifestAnalyzer
import com.droidprobe.app.data.db.dao.AnalysisResultDao
import com.droidprobe.app.data.db.entity.AnalysisResultEntity
import com.droidprobe.app.data.model.CrossAppSummary
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.ManifestAnalysis
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

class AnalysisRepository(
    private val manifestAnalyzer: ManifestAnalyzer,
    private val dexAnalyzer: DexAnalyzer,
    private val dao: AnalysisResultDao
) {
    companion object {
        private const val TAG = "AnalysisRepository"
        private const val PERSIST_INTERVAL_MS = 4000L

        // Bump whenever analysis logic or serialized models change.
        const val ANALYSIS_VERSION = 23
    }

    private val json = Json { ignoreUnknownKeys = true }

    // In-memory cache + live per-package StateFlows backed by Room for process-death resilience
    private val dexCache = ConcurrentHashMap<String, DexAnalysis>()
    private val liveDexFlows = ConcurrentHashMap<String, MutableStateFlow<DexAnalysis?>>()
    private val manifestCache = ConcurrentHashMap<String, ManifestAnalysis>()

    private fun liveDexFlowFor(packageName: String): MutableStateFlow<DexAnalysis?> =
        liveDexFlows.computeIfAbsent(packageName) { MutableStateFlow(dexCache[packageName]) }

    private fun publishDex(packageName: String, dex: DexAnalysis) {
        dexCache[packageName] = dex
        liveDexFlowFor(packageName).value = dex
    }

    private fun gzipCompress(data: String): ByteArray {
        val bos = ByteArrayOutputStream()
        GZIPOutputStream(bos).use { it.write(data.toByteArray(Charsets.UTF_8)) }
        return bos.toByteArray()
    }

    private fun gzipDecompress(data: ByteArray): String {
        return GZIPInputStream(ByteArrayInputStream(data)).use {
            it.readBytes().toString(Charsets.UTF_8)
        }
    }

    suspend fun analyzeManifest(
        packageName: String,
        apkPath: String? = null,
        versionCode: Long = 0,
        appName: String = ""
    ): ManifestAnalysis {
        manifestCache[packageName]?.let { return it }

        if (versionCode > 0) {
            val cached = withContext(Dispatchers.IO) { dao.getAnalysisResult(packageName) }
            if (cached != null &&
                cached.versionCode == versionCode &&
                cached.analysisVersion == ANALYSIS_VERSION
            ) {
                try {
                    val manifest = json.decodeFromString<ManifestAnalysis>(gzipDecompress(cached.manifestJson))
                    manifestCache[packageName] = manifest
                    return manifest
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to decode cached manifest for $packageName; re-analyzing", e)
                }
            }
        }

        return withContext(Dispatchers.IO) {
            manifestAnalyzer.analyze(packageName, apkPath).also { manifest ->
                manifestCache[packageName] = manifest
                if (versionCode > 0) {
                    persistResult(packageName, appName, versionCode, manifest, dex = null)
                }
            }
        }
    }

    /**
     * Load cached ManifestAnalysis from memory, falling back to Room after process death.
     */
    suspend fun loadCachedManifest(packageName: String): ManifestAnalysis? {
        manifestCache[packageName]?.let { return it }
        return withContext(Dispatchers.IO) {
            val cached = dao.getAnalysisResult(packageName) ?: return@withContext null
            if (cached.analysisVersion != ANALYSIS_VERSION) return@withContext null
            try {
                json.decodeFromString<ManifestAnalysis>(gzipDecompress(cached.manifestJson)).also {
                    manifestCache[packageName] = it
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to restore cached manifest for $packageName", e)
                null
            }
        }
    }

    /**
     * Load cached DexAnalysis from memory, falling back to Room after process death.
     */
    suspend fun loadCachedDex(packageName: String): DexAnalysis? {
        dexCache[packageName]?.let { return it }
        return withContext(Dispatchers.IO) {
            val cached = dao.getAnalysisResult(packageName) ?: return@withContext null
            if (cached.analysisVersion != ANALYSIS_VERSION) return@withContext null
            val bytes = cached.dexJson ?: return@withContext null
            try {
                json.decodeFromString<DexAnalysis>(gzipDecompress(bytes)).also {
                    publishDex(packageName, it)
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to restore cached DEX analysis for $packageName", e)
                null
            }
        }
    }

    /**
     * Observes live [DexAnalysis] snapshots for [packageName] as the background engine discovers
     * new findings, restoring from Room first if the process restarted.
     */
    fun observeDex(packageName: String): Flow<DexAnalysis?> = flow {
        if (dexCache[packageName] == null) {
            loadCachedDex(packageName)
        }
        emitAll(liveDexFlowFor(packageName))
    }

    /**
     * Stream live [DexAnalyzer.DexAnalysisUpdate] snapshots for [manifestAnalysis.packageName],
     * serving from Room cache immediately when up-to-date, publishing every snapshot to
     * [observeDex], and persisting progress to Room on [Dispatchers.IO].
     */
    fun analyzeDexStream(
        apkPaths: List<String>,
        manifestAnalysis: ManifestAnalysis,
        versionCode: Long = 0,
        appName: String = "",
        forceReanalyze: Boolean = false
    ): Flow<DexAnalyzer.DexAnalysisUpdate> = flow {
        val packageName = manifestAnalysis.packageName
        if (!forceReanalyze && versionCode > 0) {
            val cached = withContext(Dispatchers.IO) { dao.getAnalysisResult(packageName) }
            if (cached != null &&
                cached.versionCode == versionCode &&
                cached.analysisVersion == ANALYSIS_VERSION &&
                cached.dexJson != null
            ) {
                try {
                    val dex = json.decodeFromString<DexAnalysis>(gzipDecompress(cached.dexJson))
                    publishDex(packageName, dex)
                    emit(
                        DexAnalyzer.DexAnalysisUpdate.Snapshot(
                            analysis = dex,
                            phase = "Loaded from cache",
                            isExhausted = true
                        )
                    )
                    return@flow
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to decode cached DEX analysis for $packageName; re-analyzing", e)
                }
            }
        }

        var latestAnalysis: DexAnalysis? = null
        var lastPersistedAnalysis: DexAnalysis? = null
        var lastPersistMs = System.currentTimeMillis()
        try {
            dexAnalyzer.analyzeStream(apkPaths, manifestAnalysis).collect { update ->
                if (update is DexAnalyzer.DexAnalysisUpdate.Snapshot) {
                    publishDex(packageName, update.analysis)
                    latestAnalysis = update.analysis
                    val now = System.currentTimeMillis()
                    if (versionCode > 0 &&
                        (update.isExhausted || now - lastPersistMs >= PERSIST_INTERVAL_MS)
                    ) {
                        persistResult(packageName, appName, versionCode, manifestAnalysis, dex = update.analysis)
                        lastPersistedAnalysis = update.analysis
                        lastPersistMs = now
                    }
                }
                emit(update)
            }
        } finally {
            val pending = latestAnalysis
            if (versionCode > 0 && pending != null && pending !== lastPersistedAnalysis) {
                withContext(NonCancellable) {
                    persistResult(packageName, appName, versionCode, manifestAnalysis, dex = pending)
                }
            }
        }
    }.conflate()

    suspend fun analyzeDex(
        apkPaths: List<String>,
        manifestAnalysis: ManifestAnalysis,
        versionCode: Long = 0,
        appName: String = "",
        maxDurationMs: Long? = null,
        onUpdate: ((DexAnalyzer.DexAnalysisUpdate) -> Unit)? = null
    ): DexAnalysis {
        var latestDex: DexAnalysis? = null
        val collectBlock: suspend () -> Unit = {
            analyzeDexStream(apkPaths, manifestAnalysis, versionCode, appName).collect { update ->
                onUpdate?.invoke(update)
                if (update is DexAnalyzer.DexAnalysisUpdate.Snapshot) {
                    latestDex = update.analysis
                }
            }
        }
        if (maxDurationMs != null && maxDurationMs > 0L) {
            withTimeoutOrNull(maxDurationMs) { collectBlock() }
        } else {
            collectBlock()
        }
        return latestDex ?: dexCache[manifestAnalysis.packageName]
            ?: DexAnalysis(
                packageName = manifestAnalysis.packageName,
                contentProviderUris = emptyList(),
                intentExtras = emptyList(),
                fileProviderPaths = emptyList(),
                rawContentUriStrings = emptyList()
            )
    }

    private suspend fun persistResult(
        packageName: String,
        appName: String,
        versionCode: Long,
        manifest: ManifestAnalysis,
        dex: DexAnalysis?
    ) {
        withContext(Dispatchers.IO) {
            val dexBytes = dex?.let { gzipCompress(json.encodeToString(it)) }
            val summaryBytes = dex?.let {
                val summary = CrossAppSummary.fromAnalysis(manifest, appName, it)
                gzipCompress(json.encodeToString(summary))
            }
            dao.insertAnalysisResult(
                AnalysisResultEntity(
                    packageName = packageName,
                    appName = appName,
                    versionCode = versionCode,
                    analysisVersion = ANALYSIS_VERSION,
                    manifestJson = gzipCompress(json.encodeToString(manifest)),
                    dexJson = dexBytes,
                    crossAppSummaryJson = summaryBytes,
                    analyzedAt = System.currentTimeMillis()
                )
            )
        }
    }

    /**
     * Load compact CrossAppSummary projections for all analyzed apps except [excludePackage],
     * avoiding loading or deserializing full ManifestAnalysis or DexAnalysis blobs.
     */
    suspend fun getCrossAppSummaries(excludePackage: String): List<CrossAppSummary> {
        return withContext(Dispatchers.IO) {
            val rows = dao.getCrossAppSummariesExcept(ANALYSIS_VERSION, excludePackage)
            rows.mapNotNull { row ->
                try {
                    json.decodeFromString<CrossAppSummary>(gzipDecompress(row.crossAppSummaryJson))
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to decode cross-app summary for ${row.packageName}", e)
                    null
                }
            }
        }
    }
}
