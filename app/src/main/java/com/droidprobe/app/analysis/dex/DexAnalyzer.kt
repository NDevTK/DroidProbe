package com.droidprobe.app.analysis.dex

import com.droidprobe.app.analysis.SecurityAnalyzer
import com.droidprobe.app.analysis.engine.ChannelStore
import com.droidprobe.app.analysis.engine.UnifiedEngine
import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.analysis.observers.ApkResourceContext
import com.droidprobe.app.analysis.observers.DataAndApiObserver
import com.droidprobe.app.analysis.observers.IpcSurfaceObserver
import com.droidprobe.app.analysis.observers.ResolvedDigestCall
import com.droidprobe.app.analysis.observers.SecurityFindingObserver
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.ManifestAnalysis
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.isActive

/**
 * Clean façade over the unified Int-IR / fair-BFS abstract interpreter.
 *
 * Streams live [DexAnalysisUpdate.Snapshot]s as exploration advances across base and split APKs
 * until natural exhaustion or cooperative coroutine cancellation.
 */
class DexAnalyzer {

    sealed interface DexAnalysisUpdate {
        data class Progress(val phase: String) : DexAnalysisUpdate
        data class Snapshot(
            val analysis: DexAnalysis,
            val phase: String,
            val isExhausted: Boolean
        ) : DexAnalysisUpdate
    }

    /** Live analysis session exposing observers and snapshot assembly for tests and streaming. */
    class Session(
        val manifest: ManifestAnalysis,
        val source: DexBytecodeSource,
        val resources: ApkResourceContext,
        val channels: ChannelStore,
        val ipcObserver: IpcSurfaceObserver,
        val dataObserver: DataAndApiObserver,
        val securityObserver: SecurityFindingObserver,
        val engine: UnifiedEngine,
        private val securityAnalyzer: SecurityAnalyzer = SecurityAnalyzer()
    ) {
        fun buildSnapshot(): DexAnalysis {
            val fpPaths = ipcObserver.snapshotFileProviderPaths()
            val dynReceivers = ipcObserver.snapshotDynamicReceivers()
            val bridges = ipcObserver.snapshotWebViewBridges()
            val warnings = securityAnalyzer.gradeFindings(
                manifest = manifest,
                detected = securityObserver.snapshotFindings(),
                fileProviderPaths = fpPaths,
                dynamicReceivers = dynReceivers,
                webViewBridges = bridges
            )
            return DexAnalysis(
                packageName = manifest.packageName,
                contentProviderUris = dataObserver.snapshotContentProviderUris(),
                deepLinks = dataObserver.snapshotDeepLinks(),
                intentExtras = ipcObserver.snapshotIntentExtras(),
                fileProviderPaths = fpPaths,
                rawContentUriStrings = dataObserver.snapshotRawContentUris(),
                deepLinkUriStrings = dataObserver.snapshotDeepLinkUriStrings(),
                contentProviderCalls = dataObserver.snapshotProviderCalls(),
                crudOperations = dataObserver.snapshotCrudOperations(),
                orderedBroadcasts = ipcObserver.snapshotOrderedBroadcasts(),
                allUrlStrings = dataObserver.snapshotAllUrlStrings(),
                sensitiveStrings = dataObserver.snapshotSensitiveStrings(),
                apiEndpoints = dataObserver.snapshotApiEndpoints(),
                discoveredActions = ipcObserver.snapshotDiscoveredActions(),
                discoveredComponentActions = ipcObserver.snapshotDiscoveredComponentActions(),
                discoveredCategories = ipcObserver.snapshotDiscoveredCategories(),
                discoveredDataUris = ipcObserver.snapshotDiscoveredDataUris(),
                discoveredDataMimeTypes = ipcObserver.snapshotDiscoveredDataMimeTypes(),
                contentResolverQueries = dataObserver.snapshotResolverQueries(),
                outgoingIntents = ipcObserver.snapshotOutgoingIntents(),
                dynamicReceivers = dynReceivers,
                webViewBridges = bridges,
                securityWarnings = warnings
            )
        }

        fun resolvedDigestCalls(): List<ResolvedDigestCall> =
            securityObserver.snapshotResolvedDigestCalls()

        fun close() {
            engine.close()
        }
    }

    fun openSession(apkPaths: List<String>, manifestAnalysis: ManifestAnalysis): Session {
        val source = DexBytecodeSource.loadFromApks(apkPaths)
        val resources = ApkResourceContext.build(apkPaths, manifestAnalysis, source)
        val channels = ChannelStore()
        val ipcObserver = IpcSurfaceObserver(source, resources)
        val dataObserver = DataAndApiObserver(source, resources, channels)
        val securityObserver = SecurityFindingObserver(source, resources, channels)
        val engine = UnifiedEngine(
            source = source,
            resources = resources,
            channels = channels,
            observers = listOf(ipcObserver, dataObserver, securityObserver)
        )
        return Session(
            manifest = manifestAnalysis,
            source = source,
            resources = resources,
            channels = channels,
            ipcObserver = ipcObserver,
            dataObserver = dataObserver,
            securityObserver = securityObserver,
            engine = engine
        )
    }

    /**
     * Streams live [DexAnalysisUpdate]s across base and split APKs using fair-BFS quantum execution.
     * Emits an initial snapshot immediately after DEX/resource indexing, then streams incremental
     * snapshots periodically until natural exhaustion (`isExhausted = true`) or caller cancellation.
     */
    fun analyzeStream(
        apkPaths: List<String>,
        manifestAnalysis: ManifestAnalysis
    ): Flow<DexAnalysisUpdate> = flow {
        emit(DexAnalysisUpdate.Progress("Indexing DEX bytecode and resources..."))
        val session = openSession(apkPaths, manifestAnalysis)
        try {
            // Immediate Snapshot #1 with manifest deep links, FileProvider XML, raw URIs, and public keys
            emit(
                DexAnalysisUpdate.Snapshot(
                    analysis = session.buildSnapshot(),
                    phase = "Indexed ${session.engine.totalClassCount} DEX classes",
                    isExhausted = session.engine.isExhausted
                )
            )
            if (session.engine.isExhausted) return@flow

            var lastEmitMs = System.currentTimeMillis()
            var lastFindingCount = 0
            var quantaSinceCheck = 0

            while (currentCoroutineContext().isActive && session.engine.stepQuantum()) {
                quantaSinceCheck++
                if (quantaSinceCheck >= QUANTA_PER_TIME_CHECK) {
                    quantaSinceCheck = 0
                    val now = System.currentTimeMillis()
                    val curFindings = session.securityObserver.snapshotFindings().size
                    if (now - lastEmitMs >= SNAPSHOT_INTERVAL_MS || curFindings > lastFindingCount) {
                        lastEmitMs = now
                        lastFindingCount = curFindings
                        emit(
                            DexAnalysisUpdate.Snapshot(
                                analysis = session.buildSnapshot(),
                                phase = session.engine.currentPhase,
                                isExhausted = false
                            )
                        )
                    }
                }
            }

            emit(
                DexAnalysisUpdate.Snapshot(
                    analysis = session.buildSnapshot(),
                    phase = session.engine.currentPhase,
                    isExhausted = session.engine.isExhausted
                )
            )
        } finally {
            session.close()
        }
    }

    /** Convenience suspending entry point collecting [analyzeStream] to completion. */
    suspend fun analyze(
        apkPaths: List<String>,
        manifestAnalysis: ManifestAnalysis,
        onProgress: ((String) -> Unit)? = null
    ): DexAnalysis {
        var latest: DexAnalysis? = null
        analyzeStream(apkPaths, manifestAnalysis).collect { update ->
            when (update) {
                is DexAnalysisUpdate.Progress -> onProgress?.invoke(update.phase)
                is DexAnalysisUpdate.Snapshot -> {
                    onProgress?.invoke(update.phase)
                    latest = update.analysis
                }
            }
        }
        return requireNotNull(latest) { "DEX analysis stream ended without emitting a snapshot" }
    }

    companion object {
        private const val SNAPSHOT_INTERVAL_MS = 350L
        private const val QUANTA_PER_TIME_CHECK = 16
    }
}
