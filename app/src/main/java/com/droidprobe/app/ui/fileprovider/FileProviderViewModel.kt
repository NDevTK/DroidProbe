package com.droidprobe.app.ui.fileprovider

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.droidprobe.app.data.model.FileProviderInfo
import com.droidprobe.app.data.repository.AnalysisRepository
import com.droidprobe.app.interaction.FileProviderAccessor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * A discovered file provider path with its probe result.
 */
data class ProbablePath(
    val info: FileProviderInfo,
    val uri: String,
    val key: String,
    val result: FileProviderAccessor.FileInfo? = null,
    val isProbing: Boolean = false
)

data class FileProviderUiState(
    val packageName: String = "",
    val paths: List<ProbablePath> = emptyList(),
    val error: String? = null
)

class FileProviderViewModel(
    private val packageName: String,
    private val accessor: FileProviderAccessor,
    private val analysisRepository: AnalysisRepository
) : ViewModel() {

    private val _uiState = MutableStateFlow(FileProviderUiState(packageName = packageName))
    val uiState: StateFlow<FileProviderUiState> = _uiState.asStateFlow()

    init {
        loadDiscoveredPaths()
    }

    private fun loadDiscoveredPaths() {
        viewModelScope.launch {
            analysisRepository.observeDex(packageName).collect { dex ->
                val allInfos = dex?.fileProviderPaths ?: emptyList()
                val freshPaths = withContext(Dispatchers.Default) {
                    buildProbablePaths(allInfos)
                }
                _uiState.update { state ->
                    val prevByKey = state.paths.associateBy { it.key }
                    val merged = freshPaths.map { p ->
                        val old = prevByKey[p.key]
                        if (old != null) p.copy(result = old.result, isProbing = old.isProbing) else p
                    }
                    state.copy(paths = merged)
                }
            }
        }
    }

    companion object {
        internal fun buildProbablePaths(allInfos: List<FileProviderInfo>): List<ProbablePath> {
            val seen = mutableSetOf<String>()
            val paths = mutableListOf<ProbablePath>()

            val byAuthority = allInfos.groupBy { it.authority }

            for ((authority, infos) in byAuthority) {
                val xmlRoots = infos.filter { it.pathType != "code-reference" }
                val codeRefs = infos.filter { it.pathType == "code-reference" && it.filePath != null }
                val matchedRootIds = mutableSetOf<String>()

                for (codeRef in codeRefs) {
                    val filePath = codeRef.filePath ?: continue
                    val cleanFile = filePath.trimStart('/')

                    if (xmlRoots.isEmpty()) {
                        val uri = "content://$authority/$cleanFile"
                        val key = "$authority:code:$cleanFile"
                        if (seen.add(key)) {
                            paths.add(ProbablePath(info = codeRef, uri = uri, key = key))
                        }
                        continue
                    }

                    // Filter XML roots by resolved storageRootHint (e.g. files-path vs cache-path)
                    val typeMatched = if (codeRef.storageRootHint != null) {
                        xmlRoots.filter {
                            it.pathType == codeRef.storageRootHint || it.pathType == "root-path"
                        }.ifEmpty { xmlRoots }
                    } else {
                        xmlRoots
                    }

                    // Match subdirectory prefix against each root's configured path attribute
                    val exactSubdirMatches = mutableListOf<Pair<FileProviderInfo, String>>()
                    val catchAllMatches = mutableListOf<Pair<FileProviderInfo, String>>()
                    for (root in typeMatched) {
                        val rootSubdir = root.path.trim('/').let { if (it == ".") "" else it }
                        when {
                            rootSubdir.isEmpty() -> catchAllMatches.add(root to cleanFile)
                            cleanFile == rootSubdir -> exactSubdirMatches.add(root to "")
                            cleanFile.startsWith("$rootSubdir/") -> {
                                exactSubdirMatches.add(root to cleanFile.removePrefix("$rootSubdir/"))
                            }
                        }
                    }

                    val candidates = when {
                        exactSubdirMatches.isNotEmpty() || catchAllMatches.isNotEmpty() -> {
                            exactSubdirMatches + catchAllMatches
                        }
                        codeRef.storageRootHint == null -> typeMatched.map { it to cleanFile }
                        else -> emptyList()
                    }

                    for ((root, relPath) in candidates) {
                        matchedRootIds.add("${root.pathType}:${root.path}:${root.name}")
                        val suffix = if (relPath.isEmpty()) "" else "/$relPath"
                        val uri = "content://$authority/${root.name}$suffix"
                        val key = "$authority:${root.name}:$relPath"
                        if (!seen.add(key)) continue
                        paths.add(
                            ProbablePath(
                                info = root.copy(filePath = relPath.ifEmpty { cleanFile }),
                                uri = uri,
                                key = key
                            )
                        )
                    }
                }

                // Keep XML roots that had no matching code references as root-only probe targets
                for (root in xmlRoots) {
                    val rootId = "${root.pathType}:${root.path}:${root.name}"
                    if (rootId in matchedRootIds) continue
                    val uri = "content://$authority/${root.name}/"
                    val key = "$authority:$rootId"
                    if (!seen.add(key)) continue
                    paths.add(ProbablePath(info = root, uri = uri, key = key))
                }
            }

            return paths
        }
    }

    fun probePath(path: ProbablePath) {
        viewModelScope.launch {
            _uiState.update { state ->
                state.copy(
                    paths = state.paths.map {
                        if (it.key == path.key) it.copy(isProbing = true) else it
                    },
                    error = null
                )
            }

            try {
                val uri = Uri.parse(path.uri)
                val result = accessor.probeUri(uri)
                _uiState.update { state ->
                    state.copy(
                        paths = state.paths.map {
                            if (it.key == path.key) it.copy(result = result, isProbing = false) else it
                        }
                    )
                }
            } catch (e: Exception) {
                _uiState.update { state ->
                    state.copy(
                        paths = state.paths.map {
                            if (it.key == path.key) it.copy(isProbing = false) else it
                        },
                        error = e.message
                    )
                }
            }
        }
    }

    fun probeAll() {
        _uiState.value.paths.filter { it.result == null }.forEach { probePath(it) }
    }

    class Factory(
        private val packageName: String,
        private val accessor: FileProviderAccessor,
        private val analysisRepository: AnalysisRepository
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return FileProviderViewModel(packageName, accessor, analysisRepository) as T
        }
    }
}
