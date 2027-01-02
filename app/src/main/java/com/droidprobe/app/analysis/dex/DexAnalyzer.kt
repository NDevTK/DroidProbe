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
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.yield
import java.util.concurrent.Executors

/**
 * Clean façade over the unified Int-IR / fair-BFS abstract interpreter.
 *
 * Executes all DEX parsing and bytecode exploration strictly on a dedicated background thread
 * (below UI thread priority so mobile rendering stays fluid) and streams conflated live
 * [DexAnalysisUpdate.Snapshot]s as new findings appear until natural exhaustion or cancellation.
 */
class DexAnalyzer(
    private val analysisDispatcher: CoroutineDispatcher = DEFAULT_ANALYSIS_DISPATCHER
) {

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
        /** Cheap O(1) fingerprint of total discovered findings across all observers. */
        fun discoverySignature(): Long =
            (securityObserver.findingCount.toLong() shl 40) xor
                (ipcObserver.discoveryCount.toLong() shl 20) xor
                dataObserver.discoveryCount.toLong()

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
     * Streams live [DexAnalysisUpdate]s across base and split APKs on a dedicated background
     * thread. Emits Snapshot #1 immediately after DEX/resource indexing, then streams incremental
     * snapshots as soon as new findings appear (debounced to keep Compose frames smooth) and on a
     * steady progress heartbeat until natural exhaustion (`isExhausted = true`) or cancellation.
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
            var lastDiscoverySig = session.discoverySignature()
            var lastSecurityCount = session.securityObserver.findingCount
            var quantaSinceCheck = 0

            while (currentCoroutineContext().isActive && session.engine.stepQuantum()) {
                quantaSinceCheck++
                if (quantaSinceCheck >= QUANTA_PER_TIME_CHECK) {
                    quantaSinceCheck = 0
                    yield()
                    val now = System.currentTimeMillis()
                    val curSig = session.discoverySignature()
                    val curSecCount = session.securityObserver.findingCount
                    val elapsed = now - lastEmitMs
                    val hasNewSecurity = curSecCount != lastSecurityCount
                    val hasNewSurface = curSig != lastDiscoverySig
                    val shouldEmit = hasNewSecurity ||
                        (hasNewSurface && elapsed >= MIN_FINDING_EMIT_INTERVAL_MS) ||
                        elapsed >= SNAPSHOT_INTERVAL_MS
                    if (shouldEmit) {
                        lastEmitMs = now
                        lastDiscoverySig = curSig
                        lastSecurityCount = curSecCount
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
    }.flowOn(analysisDispatcher).conflate()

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
        private const val MIN_FINDING_EMIT_INTERVAL_MS = 120L
        private const val SNAPSHOT_INTERVAL_MS = 350L
        private const val QUANTA_PER_TIME_CHECK = 16

        private val DEFAULT_ANALYSIS_DISPATCHER: CoroutineDispatcher =
            Executors.newSingleThreadExecutor { runnable ->
                Thread(runnable, "DroidProbe-Analyzer").apply {
                    isDaemon = true
                    priority = (Thread.NORM_PRIORITY - 1).coerceAtLeast(Thread.MIN_PRIORITY)
                }
            }.asCoroutineDispatcher()
    }
}
