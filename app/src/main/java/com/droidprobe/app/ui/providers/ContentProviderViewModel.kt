package com.droidprobe.app.ui.providers

import android.net.Uri
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.droidprobe.app.data.model.ContentProviderCallInfo
import com.droidprobe.app.data.model.CrudOperationInfo
import com.droidprobe.app.data.model.ProviderComponent
import com.droidprobe.app.data.repository.AnalysisRepository
import com.droidprobe.app.interaction.ContentProviderInteractor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class QueryableUri(
    val uri: String,
    val source: String,
    val sourceClass: String?,
    val matchCode: Int?,
    val columns: List<String>,
    val suggestedSelections: List<String> = emptyList(),
    val suggestedSortOrders: List<String> = emptyList(),
    val result: ContentProviderInteractor.QueryResult? = null,
    val isQuerying: Boolean = false
)

data class ContentProviderUiState(
    val packageName: String = "",
    val providers: List<ProviderComponent> = emptyList(),
    val queryableUris: List<QueryableUri> = emptyList(),
    val callMethods: List<ContentProviderCallInfo> = emptyList(),
    val crudOperations: List<CrudOperationInfo> = emptyList(),
    val expandedUri: String? = null,
    val error: String? = null
)

class ContentProviderViewModel(
    private val packageName: String,
    private val interactor: ContentProviderInteractor,
    private val analysisRepository: AnalysisRepository
) : ViewModel() {

    private val _uiState = MutableStateFlow(ContentProviderUiState(packageName = packageName))
    val uiState: StateFlow<ContentProviderUiState> = _uiState.asStateFlow()

    init {
        loadAnalysis()
    }

    private fun loadAnalysis() {
        viewModelScope.launch {
            try {
                val manifest = analysisRepository.analyzeManifest(packageName)
                analysisRepository.observeDex(packageName).collect { dex ->
                    val built = withContext(Dispatchers.Default) {
                        val urisByUri = linkedMapOf<String, QueryableUri>()

                        fun addOrMergeUri(entry: QueryableUri) {
                            val existing = urisByUri[entry.uri]
                            if (existing == null) {
                                urisByUri[entry.uri] = entry
                            } else {
                                urisByUri[entry.uri] = existing.copy(
                                    source = if (existing.source == "DEX" || entry.source != "DEX") existing.source else entry.source,
                                    sourceClass = existing.sourceClass ?: entry.sourceClass,
                                    matchCode = existing.matchCode ?: entry.matchCode,
                                    columns = (existing.columns + entry.columns).distinct(),
                                    suggestedSelections = (existing.suggestedSelections + entry.suggestedSelections).distinct(),
                                    suggestedSortOrders = (existing.suggestedSortOrders + entry.suggestedSortOrders).distinct()
                                )
                            }
                        }

                        // Build lookup maps for CRUD query metadata by source class (smali format)
                        val crudQueryOps = dex?.crudOperations?.filter { it.operation == "QUERY" } ?: emptyList()
                        val selectionsByClass = crudQueryOps.groupBy { it.sourceClass }
                            .mapValues { (_, ops) -> ops.flatMap { it.selectionTemplates }.distinct() }
                        val sortsByClass = crudQueryOps.groupBy { it.sourceClass }
                            .mapValues { (_, ops) -> ops.flatMap { it.sortOrders }.distinct() }

                        // Caller-side query suggestions by authority
                        val callerQueries = dex?.contentResolverQueries ?: emptyList()
                        val callerSelByAuth = callerQueries.filter { it.uri != null && it.selection != null }
                            .groupBy { it.uri!!.removePrefix("content://").substringBefore('/') }
                            .mapValues { (_, qs) -> qs.mapNotNull { it.selection }.distinct() }
                        val callerSortByAuth = callerQueries.filter { it.uri != null && it.sortOrder != null }
                            .groupBy { it.uri!!.removePrefix("content://").substringBefore('/') }
                            .mapValues { (_, qs) -> qs.mapNotNull { it.sortOrder }.distinct() }

                        dex?.contentProviderUris?.forEach { info ->
                            val smaliClass = info.sourceClass
                            val authority = info.authority
                            val selections = (selectionsByClass[smaliClass] ?: emptyList()) +
                                (authority?.let { callerSelByAuth[it] } ?: emptyList())
                            val sorts = (sortsByClass[smaliClass] ?: emptyList()) +
                                (authority?.let { callerSortByAuth[it] } ?: emptyList())

                            addOrMergeUri(
                                QueryableUri(
                                    uri = info.uriPattern,
                                    source = "DEX",
                                    sourceClass = smaliClass
                                        .removePrefix("L").removeSuffix(";").replace('/', '.'),
                                    matchCode = info.matchCode,
                                    columns = info.associatedColumns,
                                    suggestedSelections = selections.distinct(),
                                    suggestedSortOrders = sorts.distinct()
                                )
                            )
                        }

                        dex?.rawContentUriStrings?.forEach { raw ->
                            if (raw !in urisByUri) {
                                addOrMergeUri(
                                    QueryableUri(
                                        uri = raw,
                                        source = "String constant",
                                        sourceClass = null,
                                        matchCode = null,
                                        columns = emptyList()
                                    )
                                )
                            }
                        }

                        val dexAuthorities = urisByUri.keys.mapNotNull { Uri.parse(it).authority }.toSet()
                        manifest.providers.filter { it.isExported }.forEach { provider ->
                            val rawAuth = provider.authority ?: return@forEach
                            for (auth in rawAuth.split(';').map { it.trim() }.filter { it.isNotEmpty() }) {
                                if (auth !in dexAuthorities) {
                                    addOrMergeUri(
                                        QueryableUri(
                                            uri = "content://$auth/",
                                            source = "Manifest",
                                            sourceClass = provider.name,
                                            matchCode = null,
                                            columns = emptyList()
                                        )
                                    )
                                }
                            }
                        }

                        val dedupedCalls = (dex?.contentProviderCalls ?: emptyList())
                            .distinctBy { Triple(it.authority, it.methodName, it.arg) }
                        val dedupedCrud = (dex?.crudOperations ?: emptyList())
                            .distinctBy { it.sourceClass to it.operation }
                        Triple(urisByUri.values.toList(), dedupedCalls, dedupedCrud)
                    }
                    val (freshUris, dedupedCalls, dedupedCrud) = built
                    _uiState.update { state ->
                        val prevByUri = state.queryableUris.associateBy { it.uri }
                        val mergedUris = freshUris.map { u ->
                            val old = prevByUri[u.uri]
                            if (old != null) u.copy(result = old.result, isQuerying = old.isQuerying) else u
                        }
                        state.copy(
                            providers = manifest.providers,
                            queryableUris = mergedUris,
                            callMethods = dedupedCalls,
                            crudOperations = dedupedCrud
                        )
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "Failed to load content provider analysis for $packageName", e)
                _uiState.update { it.copy(error = e.message ?: "Failed to load analysis") }
            }
        }
    }

    fun queryUri(queryableUri: QueryableUri) {
        viewModelScope.launch {
            _uiState.update { state ->
                state.copy(
                    queryableUris = state.queryableUris.map {
                        if (it.uri == queryableUri.uri) it.copy(isQuerying = true) else it
                    },
                    error = null
                )
            }
            try {
                val result = interactor.query(
                    ContentProviderInteractor.QueryParams(
                        uri = Uri.parse(queryableUri.uri),
                        projection = queryableUri.columns.ifEmpty { null }?.toTypedArray(),
                        selection = null,
                        selectionArgs = null,
                        sortOrder = queryableUri.suggestedSortOrders.firstOrNull()
                    )
                )
                _uiState.update { state ->
                    state.copy(
                        queryableUris = state.queryableUris.map {
                            if (it.uri == queryableUri.uri) it.copy(
                                result = result,
                                isQuerying = false
                            ) else it
                        },
                        expandedUri = queryableUri.uri,
                        error = if (result.error != null) result.error else null
                    )
                }
            } catch (e: Exception) {
                _uiState.update { state ->
                    state.copy(
                        queryableUris = state.queryableUris.map {
                            if (it.uri == queryableUri.uri) it.copy(
                                result = ContentProviderInteractor.QueryResult(
                                    emptyList(), emptyList(), 0, e.message ?: "Query failed"
                                ),
                                isQuerying = false
                            ) else it
                        },
                        error = e.message
                    )
                }
            }
        }
    }

    fun queryAll() {
        _uiState.value.queryableUris.filter { it.result == null }.forEach { queryUri(it) }
    }

    fun toggleExpand(uri: String) {
        _uiState.update {
            it.copy(expandedUri = if (it.expandedUri == uri) null else uri)
        }
    }

    class Factory(
        private val packageName: String,
        private val interactor: ContentProviderInteractor,
        private val analysisRepository: AnalysisRepository
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return ContentProviderViewModel(packageName, interactor, analysisRepository) as T
        }
    }

    companion object {
        private const val TAG = "ContentProviderVM"
    }
}
