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
    val extraKeys: List<String> = emptyList(),
    val mimeType: String? = null,
    val carriesIncomingData: Boolean = false
)

/**
 * Exported component handling a generic standard action (e.g. `ACTION_SEND`, `ACTION_VIEW`)
 * along with its declared MIME types and non-standard custom extra keys read in DEX bytecode,
 * enabling high-precision cross-app matching without false edges across unrelated share targets.
 */
@Serializable
data class CrossAppGenericActionTarget(
    val componentName: String,
    val actions: List<String>,
    val mimeTypes: List<String> = emptyList(),
    val customExtraKeys: List<String> = emptyList()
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

@Serializable
data class CrossAppActivityAffinity(
    val activityName: String,
    val taskAffinity: String,
    val isExplicitCustom: Boolean,
    val allowTaskReparenting: Boolean = false,
    val launchMode: String? = null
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
    val exportedGenericActionTargets: List<CrossAppGenericActionTarget> = emptyList(),
    val outgoingIntents: List<CrossAppOutgoingIntent> = emptyList(),
    val providerAccesses: List<CrossAppProviderAccess> = emptyList(),
    val activityAffinities: List<CrossAppActivityAffinity> = emptyList(),
    val exportedActivityActionPriorities: Map<String, Int> = emptyMap(),
    val internalActivityActionPriorities: Map<String, Int> = emptyMap()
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
                if (!comp.isExported || !comp.isEnabled || comp.permission != null) continue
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
                .filter { it.isExported && it.isEnabled }
                .flatMap { it.authority?.split(';').orEmpty() }
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .distinct()

            // Index custom (non-standard) extra keys read directly by each component class (or its inner classes)
            val extrasByCompName = mutableMapOf<String, MutableSet<String>>()
            for (extra in dex.intentExtras) {
                val key = extra.extraKey
                if (key.isEmpty() || isStandardExtraKey(key)) continue
                val srcComp = extra.sourceClass.removePrefix("L").removeSuffix(";").replace('/', '.').substringBefore('$')
                extrasByCompName.getOrPut(srcComp) { linkedSetOf() }.add(key)
            }

            val exportedCustomActions = linkedSetOf<String>()
            val genericActionTargets = mutableListOf<CrossAppGenericActionTarget>()
            for (comp in manifest.activities + manifest.services + manifest.receivers) {
                if (!comp.isExported || !comp.isEnabled) continue
                val genericActs = linkedSetOf<String>()
                val mimeTypes = linkedSetOf<String>()
                for (filter in comp.intentFilters) {
                    val requiresDataScheme = filter.dataSchemes.isNotEmpty()
                    for (act in filter.actions) {
                        if (!isGenericStandardAction(act)) {
                            exportedCustomActions.add(act)
                        } else if (act != "android.intent.action.MAIN" && !requiresDataScheme) {
                            genericActs.add(act)
                            mimeTypes.addAll(filter.mimeTypes)
                        }
                    }
                }
                if (genericActs.isNotEmpty()) {
                    val compExtras = linkedSetOf<String>()
                    extrasByCompName[comp.name]?.let { compExtras.addAll(it) }
                    comp.targetActivity?.let { extrasByCompName[it]?.let { s -> compExtras.addAll(s) } }
                    if (compExtras.isNotEmpty()) {
                        genericActionTargets.add(
                            CrossAppGenericActionTarget(
                                componentName = comp.name,
                                actions = genericActs.toList(),
                                mimeTypes = mimeTypes.toList(),
                                customExtraKeys = compExtras.toList()
                            )
                        )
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

            val exportedActivityActionPriorities = linkedMapOf<String, Int>()
            val internalActivityActionPriorities = linkedMapOf<String, Int>()
            for (act in manifest.activities) {
                if (!act.isEnabled) continue
                for (filter in act.intentFilters) {
                    for (action in filter.actions) {
                        if (isGenericStandardAction(action)) continue
                        val prevInt = internalActivityActionPriorities[action]
                        if (prevInt == null || filter.priority > prevInt) {
                            internalActivityActionPriorities[action] = filter.priority
                        }
                        if (act.isExported) {
                            val prevExp = exportedActivityActionPriorities[action]
                            if (prevExp == null || filter.priority > prevExp) {
                                exportedActivityActionPriorities[action] = filter.priority
                            }
                        }
                    }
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
                        extraKeys = out.extraKeys.filter { !isStandardExtraKey(it) }.distinct(),
                        mimeType = out.mimeType,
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

            val activityAffinities = manifest.activities
                .filter { it.isEnabled }
                .mapNotNull { act ->
                    val eff = manifest.effectiveTaskAffinity(act)
                    if (eff.isEmpty()) return@mapNotNull null
                    CrossAppActivityAffinity(
                        activityName = act.name,
                        taskAffinity = eff,
                        isExplicitCustom = act.hasExplicitTaskAffinity && eff != manifest.packageName,
                        allowTaskReparenting = act.allowTaskReparenting,
                        launchMode = act.launchMode
                    )
                }
                .distinct()

            return CrossAppSummary(
                packageName = manifest.packageName,
                appName = appName,
                sharedUserId = manifest.sharedUserId,
                requestedPermissions = manifest.requestedPermissions.distinct(),
                exportedAuthorities = exportedAuthorities,
                exportedCustomActions = exportedCustomActions.toList(),
                exportedGenericActionTargets = genericActionTargets,
                outgoingIntents = outgoing,
                providerAccesses = providerAccesses,
                activityAffinities = activityAffinities,
                exportedActivityActionPriorities = exportedActivityActionPriorities,
                internalActivityActionPriorities = internalActivityActionPriorities
            )
        }

        fun isStandardExtraKey(key: String): Boolean =
            key.startsWith("android.") ||
                key.startsWith("androidx.") ||
                key.startsWith("com.android.") ||
                key.startsWith("com.google.android.") ||
                key == "create_new_tab"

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
