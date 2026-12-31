package com.droidprobe.app.analysis.manifest

import android.content.pm.ActivityInfo
import android.content.pm.ComponentInfo
import android.content.pm.PackageManager
import android.content.pm.ProviderInfo
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.PatternMatcher
import android.util.Log
import com.droidprobe.app.data.model.ExportedComponent
import com.droidprobe.app.data.model.IntentFilterInfo
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.PathPermissionInfo
import com.droidprobe.app.data.model.ProviderComponent

class ManifestAnalyzer(private val packageManager: PackageManager) {

    fun analyze(packageName: String, apkPath: String? = null): ManifestAnalysis {
        val flags = PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or
                PackageManager.GET_PROVIDERS or
                PackageManager.GET_PERMISSIONS or
                PackageManager.GET_META_DATA

        val packageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getPackageInfo(
                packageName,
                PackageManager.PackageInfoFlags.of(flags.toLong())
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, flags)
        }

        val protectionLevels = packageInfo.permissions?.associate { perm ->
            val baseLevel = when (perm.protection) {
                android.content.pm.PermissionInfo.PROTECTION_NORMAL -> "normal"
                android.content.pm.PermissionInfo.PROTECTION_DANGEROUS -> "dangerous"
                android.content.pm.PermissionInfo.PROTECTION_SIGNATURE -> "signature"
                @Suppress("DEPRECATION")
                android.content.pm.PermissionInfo.PROTECTION_SIGNATURE_OR_SYSTEM -> "signatureOrSystem"
                else -> "unknown"
            }
            val isPrivileged = (perm.protectionFlags and android.content.pm.PermissionInfo.PROTECTION_FLAG_PRIVILEGED) != 0
            perm.name to (if (isPrivileged) "$baseLevel|privileged" else baseLevel)
        } ?: emptyMap()

        val appTaskAffinity = packageInfo.applicationInfo?.taskAffinity
        val base = ManifestAnalysis(
            packageName = packageName,
            activities = extractComponents(packageInfo.activities, ComponentType.ACTIVITY, appTaskAffinity),
            services = extractComponents(packageInfo.services, ComponentType.SERVICE, appTaskAffinity),
            receivers = extractComponents(packageInfo.receivers, ComponentType.RECEIVER, appTaskAffinity),
            providers = extractProviders(packageInfo.providers),
            customPermissions = packageInfo.permissions?.map { it.name } ?: emptyList(),
            targetSdkVersion = packageInfo.applicationInfo?.targetSdkVersion ?: 0,
            requestedPermissions = packageInfo.requestedPermissions?.toList() ?: emptyList(),
            customPermissionProtectionLevels = protectionLevels,
            sharedUserId = packageInfo.sharedUserId?.takeIf { it.isNotEmpty() },
            applicationTaskAffinity = appTaskAffinity
        )

        // Enrich with binary manifest XML for complete intent filters, targetSdk, permissions, and taskAffinity
        if (apkPath != null) {
            try {
                val parseResult = BinaryManifestParser().parseFromApk(apkPath)
                if (parseResult.filters.isNotEmpty() ||
                    parseResult.aliasTargets.isNotEmpty() ||
                    parseResult.targetSdkVersion > 0 ||
                    parseResult.requestedPermissions.isNotEmpty() ||
                    parseResult.permissionProtectionLevels.isNotEmpty() ||
                    parseResult.sharedUserId != null ||
                    parseResult.disabledComponents.isNotEmpty() ||
                    parseResult.applicationTaskAffinity != null ||
                    parseResult.activityTaskAffinities.isNotEmpty() ||
                    parseResult.activityReparenting.isNotEmpty() ||
                    parseResult.providerPathPermissions.isNotEmpty()
                ) {
                    return enrichWithBinaryFilters(base, parseResult)
                }
            } catch (e: Exception) {
                Log.w(TAG, "Binary manifest parse failed for $packageName; falling back to PackageManager", e)
            }
        }

        return base
    }

    private fun enrichWithBinaryFilters(
        base: ManifestAnalysis,
        parseResult: BinaryManifestParser.ParseResult
    ): ManifestAnalysis {
        val binaryFilters = parseResult.filters
        val aliasTargets = parseResult.aliasTargets
        val disabled = parseResult.disabledComponents

        fun enrichComponents(components: List<ExportedComponent>, isActivity: Boolean): List<ExportedComponent> {
            return components.map { component ->
                var enriched = if (component.name in disabled) {
                    component.copy(isEnabled = false)
                } else {
                    component
                }
                if (isActivity) {
                    val hasExplicitAff = component.name in parseResult.activityTaskAffinities
                    val binAff = parseResult.activityTaskAffinities[component.name]
                    enriched = enriched.copy(
                        taskAffinity = if (hasExplicitAff) binAff else null,
                        hasExplicitTaskAffinity = hasExplicitAff,
                        allowTaskReparenting = enriched.allowTaskReparenting || component.name in parseResult.activityReparenting,
                        launchMode = parseResult.activityLaunchModes[component.name] ?: enriched.launchMode
                    )
                }
                // Set targetActivity from binary manifest for activity-aliases
                val target = aliasTargets[component.name]
                if (target != null && enriched.targetActivity == null) {
                    enriched = enriched.copy(targetActivity = target)
                }
                val rawFilters = binaryFilters[component.name]
                if (rawFilters != null && rawFilters.isNotEmpty()) {
                    enriched = enriched.copy(intentFilters = rawFilters.map { raw ->
                        val authorities = if (raw.dataAuthorities.isNotEmpty()) {
                            raw.dataAuthorities
                        } else {
                            raw.dataHosts.mapIndexed { i, host ->
                                val port = raw.dataPorts.getOrNull(i)
                                if (port != null) "$host:$port" else host
                            }
                        }
                        IntentFilterInfo(
                            actions = raw.actions,
                            categories = raw.categories,
                            dataSchemes = raw.dataSchemes,
                            dataAuthorities = authorities,
                            dataPaths = raw.dataPaths,
                            mimeTypes = raw.dataMimeTypes,
                            priority = raw.priority
                        )
                    })
                }
                enriched
            }
        }

        val mergedRequested = (base.requestedPermissions + parseResult.requestedPermissions).distinct()
        val mergedProtectionLevels = parseResult.permissionProtectionLevels + base.customPermissionProtectionLevels

        return base.copy(
            activities = enrichComponents(base.activities, isActivity = true),
            services = enrichComponents(base.services, isActivity = false),
            receivers = enrichComponents(base.receivers, isActivity = false),
            providers = base.providers.map { p ->
                val binPathPerms = parseResult.providerPathPermissions[p.name]
                p.copy(
                    isEnabled = p.name !in disabled && p.isEnabled,
                    pathPermissions = if (p.pathPermissions.isNotEmpty()) p.pathPermissions else binPathPerms.orEmpty()
                )
            },
            targetSdkVersion = if (base.targetSdkVersion > 0) base.targetSdkVersion else parseResult.targetSdkVersion,
            requestedPermissions = mergedRequested,
            customPermissionProtectionLevels = mergedProtectionLevels,
            sharedUserId = base.sharedUserId ?: parseResult.sharedUserId,
            applicationTaskAffinity = parseResult.applicationTaskAffinity ?: base.applicationTaskAffinity
        )
    }

    private fun extractComponents(
        components: Array<out ComponentInfo>?,
        type: ComponentType,
        appTaskAffinity: String?
    ): List<ExportedComponent> {
        if (components == null) return emptyList()
        return components.map { component ->
            val actInfo = if (type == ComponentType.ACTIVITY) component as? ActivityInfo else null
            val actAff = actInfo?.taskAffinity
            val hasExplicitAff = actAff != null && actAff.isNotEmpty() &&
                actAff != component.packageName && actAff != appTaskAffinity
            ExportedComponent(
                name = component.name,
                isExported = component.exported,
                permission = when (component) {
                    is ActivityInfo -> component.permission
                    is ServiceInfo -> component.permission
                    else -> null
                },
                intentFilters = queryFilters(component.packageName, component.name, type),
                targetActivity = actInfo?.targetActivity,
                isEnabled = component.enabled,
                taskAffinity = actAff,
                hasExplicitTaskAffinity = hasExplicitAff,
                allowTaskReparenting = actInfo != null &&
                    (actInfo.flags and ActivityInfo.FLAG_ALLOW_TASK_REPARENTING) != 0,
                launchMode = actInfo?.let { decodeLaunchMode(it.launchMode) }
            )
        }
    }

    private fun decodeLaunchMode(mode: Int): String = when (mode) {
        ActivityInfo.LAUNCH_MULTIPLE -> "standard"
        ActivityInfo.LAUNCH_SINGLE_TOP -> "singleTop"
        ActivityInfo.LAUNCH_SINGLE_TASK -> "singleTask"
        ActivityInfo.LAUNCH_SINGLE_INSTANCE -> "singleInstance"
        ActivityInfo.LAUNCH_SINGLE_INSTANCE_PER_TASK -> "singleInstancePerTask"
        else -> mode.toString()
    }

    private enum class ComponentType { ACTIVITY, SERVICE, RECEIVER }

    private fun queryFilters(packageName: String, className: String, type: ComponentType): List<IntentFilterInfo> {
        return try {
            val intent = android.content.Intent().apply {
                component = android.content.ComponentName(packageName, className)
            }
            val resolveInfos = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val flags = PackageManager.ResolveInfoFlags.of(PackageManager.GET_RESOLVED_FILTER.toLong())
                when (type) {
                    ComponentType.ACTIVITY -> packageManager.queryIntentActivities(intent, flags)
                    ComponentType.SERVICE -> packageManager.queryIntentServices(intent, flags)
                    ComponentType.RECEIVER -> packageManager.queryBroadcastReceivers(intent, flags)
                }
            } else {
                @Suppress("DEPRECATION")
                val flags = PackageManager.GET_RESOLVED_FILTER
                when (type) {
                    ComponentType.ACTIVITY -> packageManager.queryIntentActivities(intent, flags)
                    ComponentType.SERVICE -> packageManager.queryIntentServices(intent, flags)
                    ComponentType.RECEIVER -> packageManager.queryBroadcastReceivers(intent, flags)
                }
            }

            resolveInfos.mapNotNull { resolveInfo ->
                resolveInfo.filter?.let { filter ->
                    IntentFilterInfo(
                        actions = (0 until filter.countActions()).map { filter.getAction(it) },
                        categories = (0 until filter.countCategories()).map { filter.getCategory(it) },
                        dataSchemes = (0 until filter.countDataSchemes()).map { filter.getDataScheme(it) },
                        dataAuthorities = (0 until filter.countDataAuthorities()).map {
                            val auth = filter.getDataAuthority(it)
                            if (auth.port == -1) auth.host else "${auth.host}:${auth.port}"
                        },
                        dataPaths = (0 until filter.countDataPaths()).map {
                            filter.getDataPath(it).path
                        },
                        mimeTypes = (0 until filter.countDataTypes()).map { filter.getDataType(it) },
                        priority = filter.priority
                    )
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to query intent filters for $packageName/$className", e)
            emptyList()
        }
    }

    private fun extractProviders(providers: Array<out ProviderInfo>?): List<ProviderComponent> {
        if (providers == null) return emptyList()
        return providers.map { provider ->
            ProviderComponent(
                name = provider.name,
                authority = provider.authority,
                isExported = provider.exported,
                permission = provider.readPermission ?: provider.writePermission,
                readPermission = provider.readPermission,
                writePermission = provider.writePermission,
                grantUriPermissions = provider.grantUriPermissions,
                pathPermissions = provider.pathPermissions?.map { pp ->
                    PathPermissionInfo(
                        path = pp.path ?: pp.readPermission ?: "unknown",
                        type = when (pp.type) {
                            PatternMatcher.PATTERN_LITERAL -> "literal"
                            PatternMatcher.PATTERN_PREFIX -> "prefix"
                            PatternMatcher.PATTERN_SIMPLE_GLOB -> "glob"
                            PatternMatcher.PATTERN_ADVANCED_GLOB -> "advanced_glob"
                            PatternMatcher.PATTERN_SUFFIX -> "suffix"
                            else -> "pattern"
                        },
                        readPermission = pp.readPermission,
                        writePermission = pp.writePermission
                    )
                } ?: emptyList(),
                isEnabled = provider.enabled
            )
        }
    }

    companion object {
        private const val TAG = "ManifestAnalyzer"
    }
}
