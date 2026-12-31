package com.droidprobe.app.data.model

import kotlinx.serialization.Serializable

@Serializable
data class DeepLinkInfo(
    val scheme: String,
    val host: String?,
    val uriPattern: String,
    val queryParameters: List<String> = emptyList(),
    val queryParameterValues: Map<String, List<String>> = emptyMap(),
    /** Known default values for query parameters. Presence means the param is optional. */
    val queryParameterDefaults: Map<String, String> = emptyMap(),
    val sourceClass: String,
    val sourceMethod: String? = null
)
