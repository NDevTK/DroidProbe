package com.droidprobe.app.ui.apiexplorer

import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.DiscoveryDocument
import com.droidprobe.app.data.model.DiscoveryMethod
import com.droidprobe.app.data.model.ExecutionResult
import com.droidprobe.app.data.model.KeyStatus
import com.droidprobe.app.data.repository.AnalysisRepository
import com.droidprobe.app.interaction.ApiSpecFetcher
import com.droidprobe.app.scanner.PackageScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.MalformedURLException

data class ApiExplorerUiState(
    val rootUrl: String = "",
    val apiKeys: List<String> = emptyList(),
    val selectedApiKey: String? = null,
    val discovery: DiscoveryDocument? = null,
    val isLoading: Boolean = false,
    val error: String? = null,
    val selectedMethod: DiscoveryMethod? = null,
    val paramValues: Map<String, String> = emptyMap(),
    val requestBody: String = "",
    val executionResult: ExecutionResult? = null,
    val isExecuting: Boolean = false,
    val keyValidation: Map<String, KeyStatus> = emptyMap(),
    val userSelectedKey: Boolean = false,
    val autoExecuteResult: Pair<DiscoveryMethod, ExecutionResult>? = null
)

/** Categories of sensitive strings that represent API keys/tokens (vs other secrets). */
val KEY_CATEGORIES = setOf(
    "API Key", "JWT", "Google API Key", "Stripe Key", "Square Key", "Slack Token",
    "GitHub Token", "GitLab Token", "Twilio Key", "SendGrid Key",
    "Mapbox Token", "Algolia Key", "Bearer Token"
)

class ApiExplorerViewModel(
    private val packageName: String,
    private val rootUrl: String,
    private val packageScanner: PackageScanner,
    private val fetcher: ApiSpecFetcher,
    private val analysisRepository: AnalysisRepository
) : ViewModel() {

    private val _uiState = MutableStateFlow(ApiExplorerUiState(rootUrl = rootUrl))
    val uiState: StateFlow<ApiExplorerUiState> = _uiState.asStateFlow()

    private var certSha1: String? = null
    private var remoteDiscovery: DiscoveryDocument? = null

    init {
        initialize()
    }

    private fun initialize() {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, error = null) }
            val dex = analysisRepository.loadCachedDex(packageName)
            certSha1 = withContext(Dispatchers.IO) {
                packageScanner.extractCertSha1(packageName)
            }
            val selectedKey = loadApiKeys(dex)
            fetchDiscoveryInternal(dex, selectedKey)
            // Keep API keys, endpoints, and parameter dropdown examples live-updated as DEX analysis progresses
            analysisRepository.observeDex(packageName).collect { liveDex ->
                if (liveDex != null && liveDex !== dex) {
                    val freshKeys = liveDex.sensitiveStrings
                        .filter { it.category in KEY_CATEGORIES }
                        .map { it.value }
                        .distinct()
                    val rebuiltDoc = withContext(Dispatchers.Default) {
                        val rootHost = extractHost(rootUrl)
                        val matchingEndpoints = liveDex.apiEndpoints.filter {
                            it.baseUrl.contains(rootHost, ignoreCase = true)
                        }
                        val virtualDoc = fetcher.synthesizeFromEndpoints(rootUrl, matchingEndpoints)
                        val remoteDoc = remoteDiscovery
                        when {
                            remoteDoc != null && virtualDoc != null -> fetcher.mergeDocuments(remoteDoc, virtualDoc)
                            remoteDoc != null -> remoteDoc
                            else -> virtualDoc
                        }
                    }
                    _uiState.update { state ->
                        val nextDoc = rebuiltDoc ?: state.discovery
                        val refreshedMethod = state.selectedMethod?.let { sel ->
                            nextDoc?.let { findMethodById(it, sel.id) } ?: sel
                        }
                        val refreshedParams = if (refreshedMethod != null) {
                            refreshedMethod.parameters.mapValues { (name, param) ->
                                state.paramValues[name]?.takeIf { it.isNotEmpty() } ?: param.default ?: ""
                            }
                        } else {
                            state.paramValues
                        }
                        state.copy(
                            apiKeys = freshKeys,
                            selectedApiKey = state.selectedApiKey ?: freshKeys.firstOrNull(),
                            discovery = nextDoc,
                            selectedMethod = refreshedMethod,
                            paramValues = refreshedParams,
                            error = if (nextDoc != null) null else state.error
                        )
                    }
                }
            }
        }
    }

    private fun findMethodById(doc: DiscoveryDocument, methodId: String): DiscoveryMethod? {
        fun search(resources: Map<String, com.droidprobe.app.data.model.DiscoveryResource>): DiscoveryMethod? {
            for ((_, res) in resources) {
                for ((_, m) in res.methods) {
                    if (m.id == methodId) return m
                }
                search(res.resources)?.let { return it }
            }
            return null
        }
        return search(doc.resources)
    }

    private fun loadApiKeys(dex: DexAnalysis?): String? {
        if (dex == null) return null
        val allKeys = dex.sensitiveStrings.filter { it.category in KEY_CATEGORIES }
        if (allKeys.isEmpty()) return null

        val keys = allKeys.map { it.value }.distinct()
        val rootHost = extractHost(rootUrl)

        // CFG-verified: associatedUrls contains actual endpoints each key flows to
        val scored = allKeys.distinctBy { it.value }.sortedByDescending { secret ->
            if (secret.associatedUrls.any { it.contains(rootHost, ignoreCase = true) }) 1 else 0
        }

        val bestKey = scored.firstOrNull()?.value ?: keys.first()
        _uiState.update {
            it.copy(apiKeys = keys, selectedApiKey = bestKey)
        }
        return bestKey
    }

    private suspend fun fetchDiscoveryInternal(dex: DexAnalysis?, apiKey: String? = null) {
        _uiState.update { it.copy(isLoading = true, error = null) }
        Log.d(TAG, "fetchDiscovery: rootUrl=$rootUrl apiKey=${if (apiKey.isNullOrBlank()) "none" else "present"}")

        // Build virtual doc from DEX endpoints
        val rootHost = extractHost(rootUrl)
        val matchingEndpoints = dex?.apiEndpoints?.filter {
            it.baseUrl.contains(rootHost, ignoreCase = true)
        } ?: emptyList()
        Log.d(TAG, "fetchDiscovery: ${matchingEndpoints.size} DEX endpoints for $rootHost")
        for (ep in matchingEndpoints.take(10)) {
            Log.d(TAG, "  DEX endpoint: ${ep.httpMethod} ${ep.path.ifEmpty { "@Url ${ep.methodName.orEmpty()}" }} (${ep.sourceType})")
        }
        val virtualDoc = fetcher.synthesizeFromEndpoints(rootUrl, matchingEndpoints)
        Log.d(TAG, "fetchDiscovery: virtualDoc=${if (virtualDoc != null) "${virtualDoc.resources.size} resources" else "null"}")

        // Attempt remote fetch — use X-Goog-Api-Key header + Spatula for Google APIs
        val remoteResult = fetcher.fetchSpec(rootUrl, apiKey, packageName, certSha1)
        Log.d(TAG, "fetchDiscovery: remoteResult=${if (remoteResult.isSuccess) "success" else "failure: ${remoteResult.exceptionOrNull()?.message}"}")

        val finalDoc = remoteResult.fold(
            onSuccess = { remoteDoc ->
                remoteDiscovery = remoteDoc
                Log.d(TAG, "fetchDiscovery: remote doc '${remoteDoc.name}' with ${remoteDoc.resources.size} resources")
                if (virtualDoc != null) fetcher.mergeDocuments(remoteDoc, virtualDoc)
                else remoteDoc
            },
            onFailure = {
                remoteDiscovery = null
                Log.d(TAG, "fetchDiscovery: falling back to virtualDoc")
                virtualDoc
            }
        )

        if (finalDoc != null) {
            Log.d(TAG, "fetchDiscovery: showing '${finalDoc.name}' with ${finalDoc.resources.size} resources, rootUrl=${finalDoc.rootUrl}")
            _uiState.update { it.copy(discovery = finalDoc, isLoading = false) }
            autoValidateAndExecute(finalDoc)
        } else {
            val errMsg = remoteResult.exceptionOrNull()?.message
                ?: "No API specification found and no endpoints extracted"
            Log.w(TAG, "fetchDiscovery: FAILED — $errMsg")
            _uiState.update {
                it.copy(isLoading = false, error = errMsg)
            }
        }
    }

    private fun extractHost(url: String): String = try {
        java.net.URL(url).host.ifEmpty { url }
    } catch (_: MalformedURLException) {
        url
    }

    companion object {
        private const val TAG = "ApiExplorerVM"
    }

    private fun autoValidateAndExecute(doc: DiscoveryDocument) {
        val keys = _uiState.value.apiKeys
        if (keys.isEmpty()) return

        // Find a simple GET method with no required path params
        val testMethod = findTestMethod(doc) ?: return

        viewModelScope.launch {
            // Mark all keys as TESTING
            val keysToTest = keys.take(5)
            _uiState.update {
                it.copy(keyValidation = keysToTest.associateWith { KeyStatus.TESTING })
            }

            val jobs = keysToTest.map { key ->
                async {
                    val result = withTimeoutOrNull(8_000L) {
                        fetcher.executeMethod(
                            rootUrl = doc.rootUrl.ifEmpty { rootUrl },
                            servicePath = doc.servicePath,
                            method = testMethod,
                            params = emptyMap(),
                            apiKey = key,
                            packageName = packageName,
                            certSha1 = certSha1
                        ).getOrNull()
                    }
                    key to result
                }
            }

            var firstValidResult: Pair<String, ExecutionResult>? = null

            for (job in jobs) {
                val (key, result) = job.await()
                val status = when {
                    result == null -> KeyStatus.UNTESTED
                    result.statusCode in 200..299 -> KeyStatus.VALID
                    result.statusCode in listOf(401, 403) -> KeyStatus.INVALID
                    else -> KeyStatus.UNTESTED
                }
                _uiState.update {
                    it.copy(keyValidation = it.keyValidation + (key to status))
                }
                if (status == KeyStatus.VALID && firstValidResult == null) {
                    firstValidResult = key to result!!
                }
            }

            // Auto-select first valid key and show result
            if (firstValidResult != null && !_uiState.value.userSelectedKey) {
                _uiState.update {
                    it.copy(
                        selectedApiKey = firstValidResult.first,
                        autoExecuteResult = testMethod to firstValidResult.second
                    )
                }
            }
        }
    }

    private fun findTestMethod(doc: DiscoveryDocument): DiscoveryMethod? {
        val allMethods = mutableListOf<DiscoveryMethod>()
        fun collect(resources: Map<String, com.droidprobe.app.data.model.DiscoveryResource>) {
            for ((_, res) in resources) {
                allMethods.addAll(res.methods.values)
                collect(res.resources)
            }
        }
        collect(doc.resources)

        // Prefer GET with a concrete path and no required path params
        return allMethods
            .filter { it.httpMethod == "GET" }
            .sortedWith(
                compareBy<DiscoveryMethod> { it.path.isEmpty() }
                    .thenBy { m -> m.parameters.count { it.value.required && it.value.location == "path" } }
            )
            .firstOrNull()
    }

    fun retry() {
        viewModelScope.launch {
            val dex = analysisRepository.loadCachedDex(packageName)
            if (certSha1 == null) {
                certSha1 = withContext(Dispatchers.IO) {
                    packageScanner.extractCertSha1(packageName)
                }
            }
            fetchDiscoveryInternal(dex, _uiState.value.selectedApiKey)
        }
    }

    fun selectApiKey(key: String) {
        _uiState.update { it.copy(selectedApiKey = key, userSelectedKey = true) }
    }

    fun selectMethod(method: DiscoveryMethod?) {
        if (method == null) {
            _uiState.update { it.copy(selectedMethod = null, paramValues = emptyMap(), requestBody = "", executionResult = null) }
            return
        }
        val defaults = method.parameters.mapValues { (_, param) ->
            param.default ?: ""
        }
        val hasBodyParams = method.parameters.values.any { it.location == "body" }
        val initialBody = when {
            hasBodyParams -> fetcher.buildRequestBodyFromParams(method, defaults)
            method.bodyExamples.isNotEmpty() -> method.bodyExamples.first()
            else -> ""
        }
        _uiState.update {
            it.copy(selectedMethod = method, paramValues = defaults, requestBody = initialBody, executionResult = null)
        }
    }

    fun updateParam(name: String, value: String) {
        _uiState.update { state ->
            val updatedParams = state.paramValues + (name to value)
            val method = state.selectedMethod
            val updatedBody = if (method != null && method.parameters[name]?.location == "body") {
                fetcher.buildRequestBodyFromParams(method, updatedParams)
            } else {
                state.requestBody
            }
            state.copy(paramValues = updatedParams, requestBody = updatedBody)
        }
    }

    fun updateRequestBody(body: String) {
        _uiState.update { it.copy(requestBody = body) }
    }

    fun executeMethod() {
        val state = _uiState.value
        val method = state.selectedMethod ?: return
        val discovery = state.discovery ?: return

        viewModelScope.launch {
            _uiState.update { it.copy(isExecuting = true, executionResult = null) }
            val canSendBody = method.hasBody || method.httpMethod in listOf("POST", "PUT", "PATCH")
            val body = if (canSendBody && state.requestBody.isNotBlank()) {
                state.requestBody
            } else null

            fetcher.executeMethod(
                rootUrl = discovery.rootUrl.ifEmpty { rootUrl },
                servicePath = discovery.servicePath,
                method = method,
                params = state.paramValues,
                apiKey = state.selectedApiKey,
                requestBody = body,
                packageName = packageName,
                certSha1 = certSha1
            ).fold(
                onSuccess = { result ->
                    _uiState.update { it.copy(executionResult = result, isExecuting = false) }
                },
                onFailure = { e ->
                    _uiState.update {
                        it.copy(
                            executionResult = ExecutionResult(-1, e.message ?: "Request failed", emptyMap()),
                            isExecuting = false
                        )
                    }
                }
            )
        }
    }

    class Factory(
        private val packageName: String,
        private val rootUrl: String,
        private val packageScanner: PackageScanner,
        private val fetcher: ApiSpecFetcher,
        private val analysisRepository: AnalysisRepository
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return ApiExplorerViewModel(packageName, rootUrl, packageScanner, fetcher, analysisRepository) as T
        }
    }
}
