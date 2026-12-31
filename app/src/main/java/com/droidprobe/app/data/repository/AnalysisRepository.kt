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
import kotlinx.coroutines.withContext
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

        // Bump whenever analysis logic or serialized models change.
        const val ANALYSIS_VERSION = 6
    }

    private val json = Json { ignoreUnknownKeys = true }

    // In-memory cache backed by Room for process-death resilience
    private val dexCache = ConcurrentHashMap<String, DexAnalysis>()
    private val manifestCache = ConcurrentHashMap<String, ManifestAnalysis>()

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
                    dexCache[packageName] = it
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to restore cached DEX analysis for $packageName", e)
                null
            }
        }
    }

    suspend fun analyzeDex(
        apkPaths: List<String>,
        manifestAnalysis: ManifestAnalysis,
        versionCode: Long = 0,
        appName: String = "",
        onProgress: ((DexAnalyzer.ProgressUpdate) -> Unit)? = null
    ): DexAnalysis {
        val packageName = manifestAnalysis.packageName

        if (versionCode > 0) {
            val cached = withContext(Dispatchers.IO) { dao.getAnalysisResult(packageName) }
            if (cached != null &&
                cached.versionCode == versionCode &&
                cached.analysisVersion == ANALYSIS_VERSION &&
                cached.dexJson != null
            ) {
                try {
                    val dex = json.decodeFromString<DexAnalysis>(gzipDecompress(cached.dexJson))
                    dexCache[packageName] = dex
                    return dex
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to decode cached DEX analysis for $packageName; re-analyzing", e)
                }
            }
        }

        return dexAnalyzer.analyze(apkPaths, manifestAnalysis, onProgress).also { dex ->
            dexCache[packageName] = dex
            if (versionCode > 0) {
                persistResult(packageName, appName, versionCode, manifestAnalysis, dex = dex)
            }
        }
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
                val summary = CrossAppSummary.fromAnalysis(packageName, appName, it)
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
