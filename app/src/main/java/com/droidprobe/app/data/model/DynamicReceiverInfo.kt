package com.droidprobe.app.data.model

import kotlinx.serialization.Serializable

/**
 * Dynamically registered BroadcastReceiver discovered via `Context.registerReceiver` /
 * `ContextCompat.registerReceiver` (or wrapper helpers) in DEX bytecode.
 */
@Serializable
data class DynamicReceiverInfo(
    val receiverClass: String?,
    val actions: List<String>,
    val permission: String? = null,
    val isExported: Boolean? = null,
    val registeringClass: String,
    val registeringMethod: String? = null,
    val receiverClassId: Int? = null
)
