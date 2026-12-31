package com.droidprobe.app.data.model

import kotlinx.serialization.Serializable

@Serializable
data class ManifestAnalysis(
    val packageName: String,
    val activities: List<ExportedComponent>,
    val services: List<ExportedComponent>,
    val receivers: List<ExportedComponent>,
    val providers: List<ProviderComponent>,
    val customPermissions: List<String>,
    val targetSdkVersion: Int = 0,
    val requestedPermissions: List<String> = emptyList(),
    val customPermissionProtectionLevels: Map<String, String> = emptyMap(),
    val sharedUserId: String? = null,
    val applicationTaskAffinity: String? = null
) {
    /**
     * Effective Android taskAffinity for [activity]: explicit activity attribute if set
     * (including `""` for task isolation), else `<application android:taskAffinity>`, else [packageName].
     */
    fun effectiveTaskAffinity(activity: ExportedComponent): String =
        activity.taskAffinity ?: applicationTaskAffinity ?: packageName
}

@Serializable
data class ExportedComponent(
    val name: String,
    val isExported: Boolean,
    val permission: String?,
    val intentFilters: List<IntentFilterInfo>,
    val targetActivity: String? = null,
    val isEnabled: Boolean = true,
    val taskAffinity: String? = null,
    val hasExplicitTaskAffinity: Boolean = false,
    val allowTaskReparenting: Boolean = false,
    val launchMode: String? = null
)

@Serializable
data class IntentFilterInfo(
    val actions: List<String>,
    val categories: List<String>,
    val dataSchemes: List<String>,
    val dataAuthorities: List<String>,
    val dataPaths: List<String>,
    val mimeTypes: List<String>,
    val priority: Int = 0
)

@Serializable
data class ProviderComponent(
    val name: String,
    val authority: String?,
    val isExported: Boolean,
    val permission: String?,
    val readPermission: String?,
    val writePermission: String?,
    val grantUriPermissions: Boolean,
    val pathPermissions: List<PathPermissionInfo>,
    val isEnabled: Boolean = true
)

@Serializable
data class PathPermissionInfo(
    val path: String,
    val type: String,
    val readPermission: String?,
    val writePermission: String?
)
