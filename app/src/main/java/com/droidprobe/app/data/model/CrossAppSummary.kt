package com.droidprobe.app.data.model

import kotlinx.serialization.Serializable

@Serializable
data class CrossAppIntentTarget(
    val associatedComponent: String? = null,
    val associatedAction: String? = null
)

/**
 * Compact persisted projection for cross-app chain detection.
 * Stored in its own column on AnalysisResultEntity so cross-app queries never
 * deserialize full ManifestAnalysis or DexAnalysis blobs for other apps.
 */
@Serializable
data class CrossAppSummary(
    val packageName: String,
    val appName: String,
    val intentTargets: List<CrossAppIntentTarget> = emptyList(),
    val providerCallAuthorities: List<String> = emptyList(),
    val rawContentUriStrings: List<String> = emptyList(),
    val sensitiveStrings: List<SensitiveString> = emptyList()
) {
    companion object {
        fun fromAnalysis(
            packageName: String,
            appName: String,
            dex: DexAnalysis
        ): CrossAppSummary = CrossAppSummary(
            packageName = packageName,
            appName = appName,
            intentTargets = dex.intentExtras
                .filter { it.associatedComponent != null || it.associatedAction != null }
                .map { CrossAppIntentTarget(it.associatedComponent, it.associatedAction) }
                .distinct(),
            providerCallAuthorities = dex.contentProviderCalls
                .mapNotNull { it.authority }
                .distinct(),
            rawContentUriStrings = dex.rawContentUriStrings.distinct(),
            sensitiveStrings = dex.sensitiveStrings
        )
    }
}
