package com.droidprobe.app.data.model

import kotlinx.serialization.Serializable

/**
 * Verified outgoing IPC call (`startActivity*`, `startService`, `bindService`, `sendBroadcast*`)
 * stored in [CrossAppSummary] for cross-app graph and privilege-boundary analysis.
 */
@Serializable
data class CrossAppOutgoingIntent(
    val sourceClass: String,
    val sourceExportedComponent: String? = null,
    val launchMethod: String,
    val targetPackage: String? = null,
    val targetComponent: String? = null,
    val action: String? = null,
    val carriesIncomingData: Boolean = false
)

/**
 * Verified `ContentResolver` call/query/CRUD access stored in [CrossAppSummary].
 */
@Serializable
data class CrossAppProviderAccess(
    val authority: String,
    val operation: String,
    val sourceClass: String,
    val sourceExportedComponent: String? = null
)

/**
 * Verified directional IPC edge between the inspected app and another analyzed app.
 * Displayed in the Cross-App IPC Graph (reconnaissance), separate from vulnerability warnings.
 */
@Serializable
data class CrossAppIpcLink(
    val otherPackage: String,
    val otherAppName: String,
    val direction: String, // "INBOUND_INTENT", "OUTBOUND_INTENT", "INBOUND_PROVIDER", "OUTBOUND_PROVIDER"
    val summary: String,
    val detail: String
)

/**
 * Result of cross-app analysis: strictly separated into verified privilege-boundary
 * vulnerability warnings and informational cross-app IPC graph edges.
 */
data class CrossAppAnalysisResult(
    val warnings: List<SecurityWarning>,
    val ipcLinks: List<CrossAppIpcLink>
)

/**
 * Compact persisted projection for cross-app IPC graph and privilege-boundary chain detection.
 * Stored in its own column on AnalysisResultEntity so cross-app queries never deserialize
 * full ManifestAnalysis or DexAnalysis blobs for other apps.
 */
@Serializable
data class CrossAppSummary(
    val packageName: String,
    val appName: String,
    val sharedUserId: String? = null,
    val requestedPermissions: List<String> = emptyList(),
    val exportedAuthorities: List<String> = emptyList(),
    val exportedCustomActions: List<String> = emptyList(),
    val outgoingIntents: List<CrossAppOutgoingIntent> = emptyList(),
    val providerAccesses: List<CrossAppProviderAccess> = emptyList()
) {
    companion object {
        fun fromAnalysis(
            manifest: ManifestAnalysis,
            appName: String,
            dex: DexAnalysis,
            unprotectedHelperToComponent: Map<String, String> = emptyMap()
        ): CrossAppSummary {
            // Map unprotected exported component smali classes -> component Java name
            val unprotectedBySmali = mutableMapOf<String, String>()
            for (comp in manifest.activities + manifest.services + manifest.receivers) {
                if (!comp.isExported || comp.permission != null) continue
                val smali = "L${comp.name.replace('.', '/')};"
                unprotectedBySmali[smali] = comp.name
                comp.targetActivity?.let { target ->
                    unprotectedBySmali.putIfAbsent("L${target.replace('.', '/')};", comp.name)
                }
            }

            fun resolveUnprotectedExported(sourceClass: String): String? {
                unprotectedBySmali[sourceClass]?.let { return it }
                var cur = sourceClass
                while (cur.contains('$')) {
                    cur = cur.substring(0, cur.lastIndexOf('$')) + ";"
                    unprotectedBySmali[cur]?.let { return it }
                }
                return unprotectedHelperToComponent[sourceClass]
            }

            val exportedAuthorities = manifest.providers
                .filter { it.isExported }
                .flatMap { it.authority?.split(';').orEmpty() }
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .distinct()

            val exportedCustomActions = linkedSetOf<String>()
            for (comp in manifest.activities + manifest.services + manifest.receivers) {
                if (!comp.isExported) continue
                for (filter in comp.intentFilters) {
                    for (act in filter.actions) {
                        if (!isGenericStandardAction(act)) exportedCustomActions.add(act)
                    }
                }
            }
            for (rec in dex.dynamicReceivers) {
                if (rec.isExported == false) continue
                if (rec.isExported == null && manifest.targetSdkVersion >= 34) continue
                for (act in rec.actions) {
                    if (!isGenericStandardAction(act)) exportedCustomActions.add(act)
                }
            }

            val outgoing = dex.outgoingIntents
                .filter { it.targetPackage != manifest.packageName }
                .map { out ->
                    CrossAppOutgoingIntent(
                        sourceClass = out.sourceClass,
                        sourceExportedComponent = out.sourceExportedComponent ?: resolveUnprotectedExported(out.sourceClass),
                        launchMethod = out.launchMethod,
                        targetPackage = out.targetPackage,
                        targetComponent = out.targetComponent,
                        action = out.action,
                        carriesIncomingData = out.carriesIncomingData
                    )
                }.distinct()

            val providerAccesses = buildList {
                for (call in dex.contentProviderCalls) {
                    val auth = call.authority?.takeIf { it.isNotEmpty() } ?: continue
                    add(
                        CrossAppProviderAccess(
                            authority = auth,
                            operation = "call(${call.methodName})",
                            sourceClass = call.sourceClass,
                            sourceExportedComponent = resolveUnprotectedExported(call.sourceClass)
                        )
                    )
                }
                for (q in dex.contentResolverQueries) {
                    val auth = q.uri?.let(::extractAuthority) ?: continue
                    add(
                        CrossAppProviderAccess(
                            authority = auth,
                            operation = q.operation,
                            sourceClass = q.sourceClass,
                            sourceExportedComponent = resolveUnprotectedExported(q.sourceClass)
                        )
                    )
                }
            }.distinct()

            return CrossAppSummary(
                packageName = manifest.packageName,
                appName = appName,
                sharedUserId = manifest.sharedUserId,
                requestedPermissions = manifest.requestedPermissions.distinct(),
                exportedAuthorities = exportedAuthorities,
                exportedCustomActions = exportedCustomActions.toList(),
                outgoingIntents = outgoing,
                providerAccesses = providerAccesses
            )
        }

        private fun isGenericStandardAction(action: String): Boolean =
            action.startsWith("android.") ||
                action.startsWith("com.android.") ||
                action.startsWith("androidx.") ||
                action.startsWith("com.google.android.") ||
                action.startsWith("com.google.firebase.")

        private fun extractAuthority(uri: String): String? {
            if (!uri.startsWith("content://")) return null
            val auth = uri.removePrefix("content://")
                .substringBefore('/')
                .substringBefore('?')
                .substringBefore('#')
            return auth.ifEmpty { null }
        }
    }
}
