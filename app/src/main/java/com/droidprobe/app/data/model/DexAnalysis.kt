package com.droidprobe.app.data.model

import kotlinx.serialization.Serializable

@Serializable
data class SensitiveString(
    val value: String,
    val category: String,
    val sourceClass: String = "",
    val associatedUrls: List<String> = emptyList()
)

@Serializable
data class ApiEndpoint(
    val fullUrl: String,
    val baseUrl: String,
    val path: String,
    val httpMethod: String? = null,
    val sourceClass: String,
    val sourceType: String,
    val methodName: String? = null,
    val isDynamicUrl: Boolean = false,
    val queryParams: List<String> = emptyList(),
    val pathParams: List<String> = emptyList(),
    val headerParams: List<String> = emptyList(),
    val hasBody: Boolean = false,
    val queryParamExamples: Map<String, List<String>> = emptyMap(),
    val pathParamExamples: Map<String, List<String>> = emptyMap(),
    val headerParamExamples: Map<String, List<String>> = emptyMap(),
    val bodyParams: List<String> = emptyList(),
    val bodyParamExamples: Map<String, List<String>> = emptyMap(),
    val bodyParamTypes: Map<String, String> = emptyMap(),
    val bodyContentType: String? = null,
    val bodyExamples: List<String> = emptyList()
)

@Serializable
data class DexAnalysis(
    val packageName: String,
    val contentProviderUris: List<ContentProviderInfo>,
    val deepLinks: List<DeepLinkInfo> = emptyList(),
    val intentExtras: List<IntentInfo>,
    val fileProviderPaths: List<FileProviderInfo>,
    val rawContentUriStrings: List<String>,
    val deepLinkUriStrings: List<String> = emptyList(),
    val contentProviderCalls: List<ContentProviderCallInfo> = emptyList(),
    val crudOperations: List<CrudOperationInfo> = emptyList(),
    val orderedBroadcasts: List<OrderedBroadcastInfo> = emptyList(),
    val allUrlStrings: List<String> = emptyList(),
    val sensitiveStrings: List<SensitiveString> = emptyList(),
    val apiEndpoints: List<ApiEndpoint> = emptyList(),
    val discoveredActions: Set<String> = emptySet(),
    val discoveredComponentActions: Map<String, List<String>> = emptyMap(),
    val discoveredCategories: Set<String> = emptySet(),
    val discoveredDataUris: Set<String> = emptySet(),
    val discoveredDataMimeTypes: Map<String, String> = emptyMap(),
    val contentResolverQueries: List<ContentResolverQueryInfo> = emptyList(),
    val outgoingIntents: List<OutgoingIntentInfo> = emptyList(),
    val dynamicReceivers: List<DynamicReceiverInfo> = emptyList(),
    val webViewBridges: List<WebViewBridgeInfo> = emptyList(),
    val securityWarnings: List<SecurityWarning> = emptyList()
)
