package com.droidprobe.app.ui.analysis

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.droidprobe.app.DroidProbeApplication
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.SensitiveString
import com.droidprobe.app.ui.components.SectionHeader

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AnalysisScreen(
    packageName: String,
    onNavigateBack: () -> Unit,
    onNavigateToContentProvider: (String) -> Unit,
    onNavigateToIntentBuilder: (String) -> Unit,
    onNavigateToFileProvider: (String) -> Unit,
    onNavigateToApiExplorer: (String, String) -> Unit = { _, _ -> },
    viewModel: AnalysisViewModel = viewModel(
        factory = run {
            val app = LocalContext.current.applicationContext as DroidProbeApplication
            AnalysisViewModel.Factory(
                packageName = packageName,
                analysisRepository = app.appModule.analysisRepository,
                packageManager = app.packageManager
            )
        }
    )
) {
    val uiState by viewModel.uiState.collectAsState()

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = uiState.appName.ifEmpty { packageName },
                            style = MaterialTheme.typography.titleLarge,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = packageName,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onNavigateBack) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back"
                        )
                    }
                },
                actions = {
                    if (!uiState.isLoading && !uiState.isDexAnalyzing) {
                        IconButton(onClick = { viewModel.analyze(forceReanalyze = true) }) {
                            Icon(
                                Icons.Default.Refresh,
                                contentDescription = "Re-analyze"
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                )
            )
        },
        containerColor = MaterialTheme.colorScheme.background
    ) { padding ->
        when {
            uiState.isLoading -> {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(padding),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        CircularProgressIndicator()
                        Spacer(modifier = Modifier.height(16.dp))
                        Text("Analyzing manifest...")
                    }
                }
            }
            uiState.error != null -> {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(padding),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = uiState.error!!,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            }
            else -> {
                val manifest = uiState.manifestAnalysis ?: return@Scaffold

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(padding)
                        .verticalScroll(rememberScrollState())
                ) {
                    // Quick action buttons — vertical stacked icons with labels
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceEvenly
                    ) {
                        ActionButton(
                            icon = Icons.Default.Storage,
                            label = "Content Providers",
                            enabled = manifest.providers.any { it.isExported },
                            onClick = { onNavigateToContentProvider(packageName) }
                        )
                        ActionButton(
                            icon = Icons.AutoMirrored.Filled.Send,
                            label = "Intent Builder",
                            enabled = uiState.dexAnalysis != null &&
                                (manifest.activities.any { it.isExported } ||
                                    manifest.services.any { it.isExported } ||
                                    manifest.receivers.any { it.isExported }),
                            onClick = { onNavigateToIntentBuilder(packageName) }
                        )
                        ActionButton(
                            icon = Icons.Default.Folder,
                            label = "File Providers",
                            enabled = uiState.dexAnalysis?.fileProviderPaths?.isNotEmpty() == true,
                            onClick = { onNavigateToFileProvider(packageName) }
                        )
                    }

                    HorizontalDivider(
                        modifier = Modifier.padding(horizontal = 16.dp),
                        color = MaterialTheme.colorScheme.outline.copy(alpha = 0.3f)
                    )

                    // Custom Permissions
                    if (manifest.customPermissions.isNotEmpty()) {
                        SectionHeader(
                            title = "Custom Permissions",
                            count = manifest.customPermissions.size
                        ) {
                            Column(modifier = Modifier.padding(horizontal = 16.dp)) {
                                manifest.customPermissions.forEach { perm ->
                                    CustomPermissionRow(perm, manifest)
                                }
                            }
                        }
                    }

                    if (uiState.isDexAnalyzing) {
                        Spacer(modifier = Modifier.height(8.dp))
                        LinearProgressIndicator(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp)
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = uiState.dexProgress.ifEmpty { "Exploring bytecode..." },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(onClick = { viewModel.stopDexAnalysis() }) {
                                Text("Stop")
                            }
                        }
                    }

                    uiState.dexAnalysis?.let { dex ->
                        // Security Warnings — split per-app vs cross-app privilege-boundary findings
                        if (dex.securityWarnings.isNotEmpty()) {
                            val crossAppCategories = setOf(
                                "CROSS_APP_REDIRECT_CHAIN",
                                "CROSS_APP_PERMISSION_BYPASS",
                                "CROSS_APP_TASK_HIJACKING"
                            )
                            val perAppWarnings = dex.securityWarnings.filter { it.category !in crossAppCategories }
                            val crossAppWarnings = dex.securityWarnings.filter { it.category in crossAppCategories }

                            // Per-app warnings
                            if (perAppWarnings.isNotEmpty()) {
                                val criticalCount = perAppWarnings.count {
                                    it.severity == com.droidprobe.app.data.model.SecurityWarning.Severity.CRITICAL
                                }
                                val highCount = perAppWarnings.count {
                                    it.severity == com.droidprobe.app.data.model.SecurityWarning.Severity.HIGH
                                }
                                val label = buildString {
                                    append("Security Warnings")
                                    val parts = mutableListOf<String>()
                                    if (criticalCount > 0) parts.add("$criticalCount critical")
                                    if (highCount > 0) parts.add("$highCount high")
                                    if (parts.isNotEmpty()) append(" (${parts.joinToString()})")
                                }
                                SectionHeader(
                                    title = label,
                                    count = perAppWarnings.size,
                                    initiallyExpanded = criticalCount > 0 || highCount > 0
                                ) {
                                    Column(modifier = Modifier.padding(horizontal = 16.dp)) {
                                        perAppWarnings.forEach { warning ->
                                            SecurityWarningRow(warning)
                                        }
                                    }
                                }
                            }

                            // Cross-app vulnerability chains
                            if (crossAppWarnings.isNotEmpty()) {
                                val criticalCount = crossAppWarnings.count {
                                    it.severity == com.droidprobe.app.data.model.SecurityWarning.Severity.CRITICAL
                                }
                                val highCount = crossAppWarnings.count {
                                    it.severity == com.droidprobe.app.data.model.SecurityWarning.Severity.HIGH
                                }
                                val label = buildString {
                                    append("Cross-App Vulnerabilities")
                                    val parts = mutableListOf<String>()
                                    if (criticalCount > 0) parts.add("$criticalCount critical")
                                    if (highCount > 0) parts.add("$highCount high")
                                    if (parts.isNotEmpty()) append(" (${parts.joinToString()})")
                                }
                                SectionHeader(
                                    title = label,
                                    count = crossAppWarnings.size,
                                    initiallyExpanded = criticalCount > 0 || highCount > 0
                                ) {
                                    Column(modifier = Modifier.padding(horizontal = 16.dp)) {
                                        crossAppWarnings.forEach { warning ->
                                            SecurityWarningRow(warning)
                                        }
                                    }
                                }
                            }
                        }

                        // Cross-App IPC Graph (verified directional IPC links — separate from warnings)
                        if (uiState.crossAppIpcLinks.isNotEmpty()) {
                            SectionHeader(
                                title = "Cross-App IPC Graph",
                                count = uiState.crossAppIpcLinks.size
                            ) {
                                Column(modifier = Modifier.padding(horizontal = 16.dp)) {
                                    uiState.crossAppIpcLinks.forEach { link ->
                                        CrossAppIpcLinkRow(link)
                                    }
                                }
                            }
                        }

                        // Unified API Surfaces: pre-computed in AnalysisViewModel
                        if (uiState.apiSurfaceGroups.isNotEmpty() || uiState.unmatchedKeys.isNotEmpty() || uiState.otherSecrets.isNotEmpty()) {
                            val totalCount = uiState.apiSurfaceGroups.sumOf {
                                it.endpoints.size + it.associatedKeys.size
                            } + uiState.unmatchedKeys.size
                            if (totalCount > 0) {
                                val firstExplorableHost = uiState.apiSurfaceGroups
                                    .firstOrNull { it.isExplorable }?.host
                                SectionHeader(
                                    title = "API Surfaces",
                                    count = totalCount
                                ) {
                                    Column(modifier = Modifier.padding(horizontal = 16.dp)) {
                                        uiState.apiSurfaceGroups.forEach { group ->
                                            EndpointGroupHeader(
                                                host = group.host,
                                                count = group.endpoints.size,
                                                classification = group.classification,
                                                onExplore = if (group.isExplorable || group.associatedKeys.isNotEmpty()) {
                                                    { onNavigateToApiExplorer(packageName, group.host) }
                                                } else null
                                            )
                                            group.associatedKeys.forEach { secret ->
                                                KeyRow(secret = secret, onExplore = {
                                                    onNavigateToApiExplorer(packageName, group.host)
                                                })
                                            }
                                            group.endpoints.forEach { endpoint ->
                                                EndpointRow(endpoint)
                                            }
                                            Spacer(modifier = Modifier.height(8.dp))
                                        }

                                        if (uiState.unmatchedKeys.isNotEmpty()) {
                                            EndpointGroupHeader(
                                                host = "Unassociated Keys",
                                                count = uiState.unmatchedKeys.size,
                                                classification = null,
                                                onExplore = null
                                            )
                                            uiState.unmatchedKeys.forEach { secret ->
                                                KeyRow(
                                                    secret = secret,
                                                    onExplore = if (firstExplorableHost != null) {
                                                        { onNavigateToApiExplorer(packageName, firstExplorableHost) }
                                                    } else null
                                                )
                                            }
                                            Spacer(modifier = Modifier.height(8.dp))
                                        }
                                    }
                                }
                            }

                            // Other secrets (non-key: Firebase URLs, DB URIs, private keys)
                            if (uiState.otherSecrets.isNotEmpty()) {
                                SectionHeader(
                                    title = "Other Secrets",
                                    count = uiState.otherSecrets.size
                                ) {
                                    Column(modifier = Modifier.padding(horizontal = 16.dp)) {
                                        uiState.otherSecrets.forEach { secret ->
                                            SensitiveStringRow(secret)
                                        }
                                    }
                                }
                            }
                        }

                        // Dynamically registered BroadcastReceivers
                        if (dex.dynamicReceivers.isNotEmpty()) {
                            SectionHeader(
                                title = "Dynamic Receivers",
                                count = dex.dynamicReceivers.size
                            ) {
                                Column(modifier = Modifier.padding(horizontal = 16.dp)) {
                                    dex.dynamicReceivers.forEach { receiver ->
                                        DynamicReceiverRow(receiver)
                                    }
                                }
                            }
                        }

                        // WebView @JavascriptInterface JS-to-Native Bridges
                        if (dex.webViewBridges.isNotEmpty()) {
                            SectionHeader(
                                title = "WebView JS Bridges",
                                count = dex.webViewBridges.size
                            ) {
                                Column(modifier = Modifier.padding(horizontal = 16.dp)) {
                                    dex.webViewBridges.forEach { bridge ->
                                        WebViewBridgeRow(bridge)
                                    }
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(32.dp))
                }
            }
        }
    }
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "Copied", Toast.LENGTH_SHORT).show()
}

private fun smaliToReadable(smali: String): String {
    // Convert "Lcom/foo/Bar;" → "com.foo.Bar"
    return smali.removePrefix("L").removeSuffix(";").replace('/', '.')
}

@Composable
private fun ActionButton(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier.padding(4.dp)
    ) {
        androidx.compose.material3.FilledTonalIconButton(
            onClick = onClick,
            enabled = enabled,
            modifier = Modifier.height(48.dp).width(48.dp)
        ) {
            Icon(icon, contentDescription = label)
        }
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = if (enabled) MaterialTheme.colorScheme.onSurface
            else MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f),
            maxLines = 1,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center
        )
    }
}

@Composable
private fun CustomPermissionRow(perm: String, manifest: ManifestAnalysis) {
    val context = LocalContext.current

    // Find components using this permission
    val users = buildList {
        manifest.activities.filter { it.permission == perm }.forEach { add("Activity" to it.name) }
        manifest.services.filter { it.permission == perm }.forEach { add("Service" to it.name) }
        manifest.receivers.filter { it.permission == perm }.forEach { add("Receiver" to it.name) }
        manifest.providers.filter { it.permission == perm || it.readPermission == perm || it.writePermission == perm }
            .forEach { add("Provider" to it.name) }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { copyToClipboard(context, "Permission", perm) }
            .padding(vertical = 4.dp)
    ) {
        Text(
            text = perm,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (users.isNotEmpty()) {
            users.forEach { (type, name) ->
                Row(
                    modifier = Modifier.padding(start = 8.dp, top = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        color = MaterialTheme.colorScheme.primaryContainer,
                        shape = MaterialTheme.shapes.small
                    ) {
                        Text(
                            text = type,
                            modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onPrimaryContainer
                        )
                    }
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = name.substringAfterLast('.'),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun KeyRow(
    secret: SensitiveString,
    onExplore: (() -> Unit)? = null
) {
    val context = LocalContext.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { copyToClipboard(context, "Key", secret.value) }
            .padding(start = 8.dp, top = 2.dp, bottom = 2.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Surface(
            color = MaterialTheme.colorScheme.error.copy(alpha = 0.15f),
            shape = MaterialTheme.shapes.small
        ) {
            Text(
                text = secret.category,
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.error
            )
        }
        Spacer(modifier = Modifier.width(6.dp))
        Text(
            text = secret.value,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (onExplore != null) {
            Surface(
                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.15f),
                shape = MaterialTheme.shapes.small,
                onClick = onExplore
            ) {
                Text(
                    text = "Try",
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }
    }
}

@Composable
private fun SensitiveStringRow(secret: SensitiveString) {
    val context = LocalContext.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { copyToClipboard(context, "Secret", secret.value) }
            .padding(vertical = 3.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Surface(
                color = MaterialTheme.colorScheme.error.copy(alpha = 0.15f),
                shape = MaterialTheme.shapes.small
            ) {
                Text(
                    text = secret.category,
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = secret.value,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
        }
        if (secret.sourceClass.isNotEmpty()) {
            Text(
                text = smaliToReadable(secret.sourceClass),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = 4.dp, top = 1.dp)
            )
        }
        secret.associatedUrls.forEach { url ->
            Text(
                text = url,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.secondary.copy(alpha = 0.8f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = 4.dp, top = 1.dp)
            )
        }
    }
}

@Composable
private fun EndpointGroupHeader(
    host: String,
    count: Int,
    classification: DomainClassification?,
    onExplore: (() -> Unit)? = null
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = host.removePrefix("https://").removePrefix("http://"),
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        Spacer(modifier = Modifier.width(6.dp))
        if (onExplore != null) {
            Surface(
                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.15f),
                shape = MaterialTheme.shapes.small,
                onClick = onExplore
            ) {
                Text(
                    text = "Explore",
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
            Spacer(modifier = Modifier.width(4.dp))
        }
        Surface(
            color = MaterialTheme.colorScheme.surfaceVariant,
            shape = MaterialTheme.shapes.small
        ) {
            Text(
                text = count.toString(),
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        if (classification != null) {
            Spacer(modifier = Modifier.width(4.dp))
            Surface(
                color = MaterialTheme.colorScheme.tertiary.copy(alpha = 0.15f),
                shape = MaterialTheme.shapes.small
            ) {
                Text(
                    text = classification.label,
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.tertiary
                )
            }
        }
    }
}

@Composable
private fun EndpointRow(endpoint: com.droidprobe.app.data.model.ApiEndpoint) {
    val context = LocalContext.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { copyToClipboard(context, "URL", endpoint.fullUrl.ifEmpty { endpoint.methodName.orEmpty() }) }
            .padding(start = 8.dp, top = 2.dp, bottom = 2.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (endpoint.httpMethod != null) {
                Surface(
                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.15f),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = endpoint.httpMethod,
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                Spacer(modifier = Modifier.width(4.dp))
            }
            if (endpoint.isDynamicUrl) {
                Surface(
                    color = MaterialTheme.colorScheme.tertiary.copy(alpha = 0.15f),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = "@Url",
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.tertiary
                    )
                }
                Spacer(modifier = Modifier.width(4.dp))
            }
            if (endpoint.sourceType != "literal") {
                Surface(
                    color = MaterialTheme.colorScheme.secondary.copy(alpha = 0.15f),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = endpoint.sourceType,
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.secondary
                    )
                }
                Spacer(modifier = Modifier.width(4.dp))
            }
            if (endpoint.hasBody) {
                Surface(
                    color = MaterialTheme.colorScheme.tertiary.copy(alpha = 0.15f),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = "body",
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.tertiary
                    )
                }
                Spacer(modifier = Modifier.width(4.dp))
            }
            Text(
                text = endpoint.path.ifEmpty {
                    if (endpoint.isDynamicUrl) {
                        endpoint.methodName?.let { "$it()" } ?: "<dynamic @Url>"
                    } else {
                        endpoint.fullUrl
                    }
                },
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (endpoint.fullUrl.startsWith("http://") || endpoint.fullUrl.startsWith("https://")) {
                IconButton(
                    onClick = {
                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(endpoint.fullUrl)))
                    },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        Icons.AutoMirrored.Filled.OpenInNew,
                        contentDescription = "Open in browser",
                        modifier = Modifier.size(16.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
        // Show extracted params (query, path, header, body)
        val paramParts = mutableListOf<String>()
        if (endpoint.queryParams.isNotEmpty()) paramParts.add("query: ${endpoint.queryParams.joinToString()}")
        if (endpoint.pathParams.isNotEmpty()) paramParts.add("path: ${endpoint.pathParams.joinToString()}")
        if (endpoint.headerParams.isNotEmpty()) paramParts.add("headers: ${endpoint.headerParams.joinToString()}")
        if (endpoint.bodyParams.isNotEmpty()) paramParts.add("body: ${endpoint.bodyParams.joinToString()}")
        if (paramParts.isNotEmpty()) {
            Text(
                text = paramParts.joinToString(" | "),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = 4.dp, top = 1.dp)
            )
        }
    }
}

@Composable
private fun SecurityWarningRow(warning: com.droidprobe.app.data.model.SecurityWarning) {
    val severityColor = when (warning.severity) {
        com.droidprobe.app.data.model.SecurityWarning.Severity.CRITICAL -> MaterialTheme.colorScheme.error
        com.droidprobe.app.data.model.SecurityWarning.Severity.HIGH -> MaterialTheme.colorScheme.error.copy(alpha = 0.8f)
        com.droidprobe.app.data.model.SecurityWarning.Severity.MEDIUM ->
            MaterialTheme.colorScheme.tertiary
        com.droidprobe.app.data.model.SecurityWarning.Severity.INFO ->
            MaterialTheme.colorScheme.onSurfaceVariant
    }
    val severityLabel = warning.severity.name

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        color = severityColor.copy(alpha = 0.08f),
        shape = MaterialTheme.shapes.small
    ) {
        Row(modifier = Modifier.padding(8.dp)) {
            // Severity badge
            Surface(
                color = severityColor.copy(alpha = 0.2f),
                shape = MaterialTheme.shapes.small
            ) {
                Text(
                    text = severityLabel,
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    style = MaterialTheme.typography.labelSmall,
                    color = severityColor
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = warning.title,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = warning.description,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 2.dp)
                )
                if (warning.componentName != null) {
                    Text(
                        text = warning.componentName.substringAfterLast('.'),
                        style = MaterialTheme.typography.labelSmall,
                        color = severityColor,
                        modifier = Modifier.padding(top = 1.dp)
                    )
                }
                if (warning.evidence != null) {
                    Text(
                        text = warning.evidence,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
                        modifier = Modifier.padding(top = 1.dp),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
private fun DynamicReceiverRow(receiver: com.droidprobe.app.data.model.DynamicReceiverInfo) {
    val context = LocalContext.current
    val exportLabel = when (receiver.isExported) {
        true -> "EXPORTED"
        false -> "NOT_EXPORTED"
        null -> "LEGACY"
    }
    val badgeColor = when (receiver.isExported) {
        true -> MaterialTheme.colorScheme.error
        false -> MaterialTheme.colorScheme.primary
        null -> MaterialTheme.colorScheme.tertiary
    }
    val actionsText = receiver.actions.joinToString(", ").ifEmpty { "(dynamic IntentFilter)" }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { copyToClipboard(context, "Dynamic Receiver", actionsText) }
            .padding(vertical = 3.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
        shape = MaterialTheme.shapes.small
    ) {
        Column(modifier = Modifier.padding(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(
                    color = badgeColor.copy(alpha = 0.18f),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = exportLabel,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = badgeColor
                    )
                }
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = smaliToReadable(receiver.receiverClass ?: receiver.registeringClass).substringAfterLast('.'),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Text(
                text = actionsText,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 3.dp)
            )
            val regDesc = buildString {
                append("Registered in ")
                append(smaliToReadable(receiver.registeringClass).substringAfterLast('.'))
                receiver.registeringMethod?.let { append(".$it()") }
                receiver.permission?.let { append(" · perm: $it") }
            }
            Text(
                text = regDesc,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                modifier = Modifier.padding(top = 1.dp),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun WebViewBridgeRow(bridge: com.droidprobe.app.data.model.WebViewBridgeInfo) {
    val context = LocalContext.current
    val jsLabel = bridge.jsObjectName?.let { "window.$it" } ?: smaliToReadable(bridge.bridgeClass).substringAfterLast('.')
    val methodsText = bridge.exposedMethods.joinToString(", ").ifEmpty { "(no @JavascriptInterface methods resolved)" }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { copyToClipboard(context, "WebView JS Bridge", "$jsLabel: $methodsText") }
            .padding(vertical = 3.dp),
        color = MaterialTheme.colorScheme.error.copy(alpha = 0.06f),
        shape = MaterialTheme.shapes.small
    ) {
        Column(modifier = Modifier.padding(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(
                    color = MaterialTheme.colorScheme.error.copy(alpha = 0.18f),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = "JS BRIDGE",
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = jsLabel,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Text(
                text = methodsText,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 3.dp)
            )
            Text(
                text = "${smaliToReadable(bridge.hostClass).substringAfterLast('.')}" +
                    (bridge.hostMethod?.let { ".$it()" } ?: "") +
                    " → ${smaliToReadable(bridge.bridgeClass).substringAfterLast('.')}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                modifier = Modifier.padding(top = 1.dp),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun CrossAppIpcLinkRow(link: com.droidprobe.app.data.model.CrossAppIpcLink) {
    val context = LocalContext.current
    val badgeLabel = when (link.direction) {
        "INBOUND_INTENT" -> "IN INTENT"
        "OUTBOUND_INTENT" -> "OUT INTENT"
        "INBOUND_PROVIDER" -> "IN PROVIDER"
        "OUTBOUND_PROVIDER" -> "OUT PROVIDER"
        else -> link.direction
    }
    val badgeColor = if (link.direction.startsWith("INBOUND")) {
        MaterialTheme.colorScheme.tertiary
    } else {
        MaterialTheme.colorScheme.primary
    }

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { copyToClipboard(context, "Cross-App IPC Link", "${link.summary} — ${link.detail}") }
            .padding(vertical = 3.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f),
        shape = MaterialTheme.shapes.small
    ) {
        Column(modifier = Modifier.padding(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(
                    color = badgeColor.copy(alpha = 0.18f),
                    shape = MaterialTheme.shapes.small
                ) {
                    Text(
                        text = badgeLabel,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = badgeColor
                    )
                }
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = link.summary,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Text(
                text = "${link.detail} (${link.otherPackage})",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 3.dp),
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
