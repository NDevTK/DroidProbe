package com.droidprobe.app.data.model

import kotlinx.serialization.Serializable

/**
 * WebView JS-to-Native bridge discovered via `@JavascriptInterface` annotations
 * and `WebView.addJavascriptInterface(obj, jsObjectName)` calls.
 */
@Serializable
data class WebViewBridgeInfo(
    val jsObjectName: String?,
    val bridgeClass: String,
    val exposedMethods: List<String>,
    val hostClass: String,
    val hostMethod: String? = null
)
