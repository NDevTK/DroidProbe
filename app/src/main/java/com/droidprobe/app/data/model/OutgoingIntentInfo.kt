package com.droidprobe.app.data.model

import kotlinx.serialization.Serializable

/**
 * Verified outgoing IPC invocation (`startActivity`, `startService`, `sendBroadcast`, etc.)
 * discovered via CFG object-ID tracking on the `Intent` argument.
 */
@Serializable
data class OutgoingIntentInfo(
    val sourceClass: String,
    val sourceMethod: String,
    val launchMethod: String,
    val targetPackage: String? = null,
    val targetComponent: String? = null,
    val action: String? = null,
    val categories: List<String> = emptyList(),
    val extraKeys: List<String> = emptyList(),
    val mimeType: String? = null,
    val carriesIncomingData: Boolean = false,
    val sourceComponent: String? = null,
    val sourceExportedComponent: String? = null
)
