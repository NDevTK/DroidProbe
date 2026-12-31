package com.droidprobe.app.analysis

import com.droidprobe.app.analysis.dex.SecurityPatternDetector
import com.droidprobe.app.data.model.CrossAppSummary
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.ExportedComponent
import com.droidprobe.app.data.model.FileProviderInfo
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.SecurityWarning
import com.droidprobe.app.data.model.SecurityWarning.Severity

/**
 * Generates security warnings by cross-referencing DEX-detected patterns with
 * manifest analysis.
 *
 * Two modes:
 * - Single-app: [analyze], including unprotected exports, taint-verified DEX patterns,
 *   broad FileProvider configs, hardcoded secrets, and internal permission escalation.
 * - Cross-app: [analyzeCrossApp], using compact [CrossAppSummary] DB projections.
 */
class SecurityAnalyzer {

    fun analyze(
        manifest: ManifestAnalysis,
        dex: DexAnalysis,
        dexPatterns: List<SecurityPatternDetector.DetectedPattern>,
        helperToExportedComponent: Map<String, String> = emptyMap()
    ): List<SecurityWarning> {
        val warnings = mutableListOf<SecurityWarning>()

        // Build exported component set (smali format) for cross-referencing
        val exportedSmali = mutableSetOf<String>()
        val exportedBySmali = mutableMapOf<String, String>() // smali -> component name
        fun addExported(components: List<ExportedComponent>) {
            components.filter { it.isExported }.forEach { comp ->
                val smali = "L${comp.name.replace('.', '/')};"
                exportedSmali.add(smali)
                exportedBySmali[smali] = comp.name
                comp.targetActivity?.let { target ->
                    val targetSmali = "L${target.replace('.', '/')};"
                    exportedSmali.add(targetSmali)
                    exportedBySmali.putIfAbsent(targetSmali, comp.name)
                }
            }
        }
        addExported(manifest.activities)
        addExported(manifest.services)
        addExported(manifest.receivers)

        // 1. Unprotected exported components
        checkUnprotectedExports(manifest, warnings)

        // 2. Taint-verified DEX patterns in exported components (including inner/helper classes)
        checkDexPatternsInExports(
            dexPatterns, exportedSmali, exportedBySmali, helperToExportedComponent, warnings
        )

        // 3. Broad FileProvider configurations
        checkBroadFileProvider(dex.fileProviderPaths, manifest, warnings)

        // 4. Hardcoded secrets in exported component classes
        checkSecretsInExports(dex, exportedSmali, exportedBySmali, warnings)

        // 5. Internal permission escalation (unprotected exported component -> permission-guarded component)
        checkPermissionEscalation(manifest, dex, warnings)

        // 6. Exported or unprotected custom-action dynamic BroadcastReceivers
        checkDynamicReceivers(dex.dynamicReceivers, warnings)

        // 7. WebView @JavascriptInterface bridges
        checkWebViewBridges(dex.webViewBridges, exportedSmali, exportedBySmali, helperToExportedComponent, warnings)

        return warnings.sortedWith(compareBy({ it.severity.ordinal }, { it.category }))
    }

    private fun checkUnprotectedExports(manifest: ManifestAnalysis, warnings: MutableList<SecurityWarning>) {
        fun check(components: List<ExportedComponent>, type: String) {
            for (comp in components) {
                if (!comp.isExported) continue
                if (comp.permission != null) continue
                // Skip launcher activities — they're expected to be exported without permission
                val isLauncher = comp.intentFilters.any { filter ->
                    filter.actions.contains("android.intent.action.MAIN") &&
                        filter.categories.contains("android.intent.category.LAUNCHER")
                }
                if (isLauncher) continue

                warnings.add(
                    SecurityWarning(
                        severity = Severity.MEDIUM,
                        category = "UNPROTECTED_EXPORT",
                        title = "Exported $type without permission",
                        description = "${comp.name.substringAfterLast('.')} is exported with no permission guard. " +
                            "Any app can interact with this component.",
                        componentName = comp.name
                    )
                )
            }
        }
        check(manifest.activities, "activity")
        check(manifest.services, "service")
        check(manifest.receivers, "receiver")

        for (prov in manifest.providers) {
            if (!prov.isExported) continue
            if (prov.readPermission == null && prov.writePermission == null && prov.permission == null) {
                warnings.add(
                    SecurityWarning(
                        severity = Severity.HIGH,
                        category = "UNPROTECTED_EXPORT",
                        title = "Exported provider without permission",
                        description = "${prov.name.substringAfterLast('.')} (${prov.authority}) is exported " +
                            "with no read/write permission. Any app can query or modify its data.",
                        componentName = prov.name
                    )
                )
            }
        }
    }

    private fun resolveExportedComponent(
        sourceClass: String,
        exportedBySmali: Map<String, String>,
        helperToExportedComponent: Map<String, String>
    ): String? {
        exportedBySmali[sourceClass]?.let { return it }
        // Walk enclosing outer classes (Activity$WebViewHelper$1 -> Activity)
        var current = sourceClass
        while (current.contains('$')) {
            val idx = current.lastIndexOf('$')
            current = current.substring(0, idx) + ";"
            exportedBySmali[current]?.let { return it }
        }
        return helperToExportedComponent[sourceClass]
    }

    private fun checkDexPatternsInExports(
        patterns: List<SecurityPatternDetector.DetectedPattern>,
        exportedSmali: Set<String>,
        exportedBySmali: Map<String, String>,
        helperToExportedComponent: Map<String, String>,
        warnings: MutableList<SecurityWarning>
    ) {
        val seen = mutableSetOf<String>()
        for (pattern in patterns) {
            val componentName = resolveExportedComponent(
                pattern.sourceClass, exportedBySmali, helperToExportedComponent
            )
            val isInExported = pattern.sourceClass in exportedSmali || componentName != null

            when (pattern.category) {
                "WEBVIEW_JS_ENABLED" -> {
                    if (isInExported && seen.add("WEBVIEW_JS_ENABLED:${componentName}:${pattern.sourceClass}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "WEBVIEW_JS_ENABLED",
                                title = "WebView JavaScript enabled in exported component",
                                description = "JavaScript is enabled in an exported component's WebView. " +
                                    "If the WebView URL can be influenced via intent data, this enables XSS attacks.",
                                componentName = componentName,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "WEBVIEW_FILE_ACCESS" -> {
                    if (isInExported && seen.add("WEBVIEW_FILE_ACCESS:${componentName}:${pattern.sourceClass}:${pattern.detail}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "WEBVIEW_FILE_ACCESS",
                                title = "WebView file access enabled in exported component",
                                description = "${pattern.detail} in an exported component. " +
                                    "Combined with JavaScript, this can leak local files.",
                                componentName = componentName,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "SSL_ERROR_PROCEED" -> {
                    if (seen.add("SSL_ERROR_PROCEED:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "SSL_ERROR_PROCEED",
                                title = "WebView ignores TLS certificate errors",
                                description = "SslErrorHandler.proceed() bypasses HTTPS certificate validation, " +
                                    "allowing active network attackers to intercept WebView traffic.",
                                componentName = componentName,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "MUTABLE_IMPLICIT_PENDING_INTENT" -> {
                    if (seen.add("MUTABLE_IMPLICIT_PENDING_INTENT:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "MUTABLE_IMPLICIT_PENDING_INTENT",
                                title = "Mutable PendingIntent with implicit Intent",
                                description = "A PendingIntent created with FLAG_MUTABLE wraps an implicit Intent with no target component or package. " +
                                    "A malicious app can intercept the broadcast/intent and mutate its destination or extras.",
                                componentName = componentName,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "UNFLAGGED_IMPLICIT_PENDING_INTENT" -> {
                    if (seen.add("UNFLAGGED_IMPLICIT_PENDING_INTENT:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.MEDIUM,
                                category = "MUTABLE_IMPLICIT_PENDING_INTENT",
                                title = "PendingIntent without FLAG_IMMUTABLE wraps implicit Intent",
                                description = "A PendingIntent omits FLAG_IMMUTABLE while wrapping an implicit Intent. " +
                                    "On Android versions below API 31 (or targetSdk < 31), this defaults to mutable and can be hijacked.",
                                componentName = componentName,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "INTENT_REDIRECTION" -> {
                    if (seen.add("INTENT_REDIRECTION:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val severity = if (isInExported) Severity.CRITICAL else Severity.HIGH
                        warnings.add(
                            SecurityWarning(
                                severity = severity,
                                category = "INTENT_REDIRECTION",
                                title = "Intent redirection (confused deputy)",
                                description = "A Parcelable extra flows into launching another component. " +
                                    "An attacker can craft the extra to redirect execution with this app's privileges." +
                                    if (isInExported) " The containing component is exported." else "",
                                componentName = componentName,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "PATH_TRAVERSAL" -> {
                    if (seen.add("PATH_TRAVERSAL:${pattern.sourceClass}:${pattern.sourceMethod}:${pattern.detail}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.MEDIUM,
                                category = "PATH_TRAVERSAL",
                                title = "Potential path traversal in ContentProvider",
                                description = "An untrusted URI path segment flows into a filesystem API in a ContentProvider. " +
                                    "Encoded separators (%2F..%2F) can bypass naive path checks.",
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }
            }
        }
    }

    private fun checkDynamicReceivers(
        dynamicReceivers: List<com.droidprobe.app.data.model.DynamicReceiverInfo>,
        warnings: MutableList<SecurityWarning>
    ) {
        val seen = mutableSetOf<String>()
        for (rec in dynamicReceivers) {
            if (rec.isExported == false) continue
            if (rec.permission != null) continue
            val customActions = rec.actions.filter { !isSystemBroadcastAction(it) }
            if (customActions.isEmpty()) continue

            val key = "${rec.registeringClass}|${rec.receiverClass.orEmpty()}|${customActions.joinToString(",")}"
            if (!seen.add(key)) continue

            val regJava = rec.registeringClass.removePrefix("L").removeSuffix(";").replace('/', '.')
            val severity = if (rec.isExported == true) Severity.HIGH else Severity.MEDIUM
            val flagDesc = if (rec.isExported == true) "with RECEIVER_EXPORTED" else "without RECEIVER_NOT_EXPORTED"
            warnings.add(
                SecurityWarning(
                    severity = severity,
                    category = "EXPORTED_DYNAMIC_RECEIVER",
                    title = "Unprotected dynamic BroadcastReceiver",
                    description = "${regJava.substringAfterLast('.')} dynamically registers a receiver $flagDesc " +
                        "and no permission guard for custom action(s): ${customActions.joinToString()}. " +
                        "Any app can send forged broadcasts to trigger it while active.",
                    componentName = regJava,
                    sourceClass = rec.registeringClass,
                    evidence = customActions.joinToString()
                )
            )
        }
    }

    private fun checkWebViewBridges(
        bridges: List<com.droidprobe.app.data.model.WebViewBridgeInfo>,
        exportedSmali: Set<String>,
        exportedBySmali: Map<String, String>,
        helperToExportedComponent: Map<String, String>,
        warnings: MutableList<SecurityWarning>
    ) {
        val seen = mutableSetOf<String>()
        for (bridge in bridges) {
            if (bridge.exposedMethods.isEmpty() && bridge.jsObjectName == null) continue
            val dedup = "${bridge.hostClass}|${bridge.jsObjectName.orEmpty()}|${bridge.bridgeClass}"
            if (!seen.add(dedup)) continue

            val componentName = resolveExportedComponent(
                bridge.hostClass, exportedBySmali, helperToExportedComponent
            )
            val isInExported = bridge.hostClass in exportedSmali || componentName != null
            val severity = if (isInExported) Severity.HIGH else Severity.MEDIUM
            val jsLabel = bridge.jsObjectName?.let { "window.$it" } ?: bridge.bridgeClass.substringAfterLast('/').removeSuffix(";")
            val methodsStr = if (bridge.exposedMethods.isNotEmpty()) {
                bridge.exposedMethods.joinToString(", ")
            } else {
                "(methods in ${bridge.bridgeClass})"
            }
            warnings.add(
                SecurityWarning(
                    severity = severity,
                    category = "WEBVIEW_JS_BRIDGE",
                    title = "WebView JavaScript bridge ($jsLabel)",
                    description = "Exposes native Java/Kotlin methods to WebView JavaScript via @JavascriptInterface. " +
                        "If untrusted or attacker-controlled web content loads in this WebView, it can invoke these native methods." +
                        if (isInExported) " Reachable from exported component." else "",
                    componentName = componentName,
                    sourceClass = bridge.hostClass,
                    evidence = "$jsLabel → $methodsStr"
                )
            )
        }
    }

    private fun isSystemBroadcastAction(action: String): Boolean =
        action.startsWith("android.") ||
            action.startsWith("com.android.") ||
            action.startsWith("androidx.") ||
            action.startsWith("com.google.android.c2dm.") ||
            action.startsWith("com.google.android.gms.")

    private fun checkBroadFileProvider(
        paths: List<FileProviderInfo>,
        manifest: ManifestAnalysis,
        warnings: MutableList<SecurityWarning>
    ) {
        for (fp in paths) {
            if (fp.pathType == "code-reference") continue
            val isBroad = fp.pathType == "root-path" ||
                (fp.path.isEmpty() || fp.path == "." || fp.path == "/")
            if (!isBroad) continue

            val provider = manifest.providers.find { prov ->
                prov.authority?.split(';')?.any { it.trim() == fp.authority } == true
            }
            val isAccessible = provider?.isExported == true || provider?.grantUriPermissions == true

            if (isAccessible) {
                val severity = if (fp.pathType == "root-path") Severity.HIGH else Severity.MEDIUM
                warnings.add(
                    SecurityWarning(
                        severity = severity,
                        category = "BROAD_FILE_PROVIDER",
                        title = "Broad FileProvider path configuration",
                        description = "${fp.pathType} with path=\"${fp.path}\" exposes " +
                            (if (fp.pathType == "root-path") "the entire filesystem"
                            else "the entire ${fp.pathType} directory") +
                            ". Authority: ${fp.authority}",
                        componentName = provider?.name,
                        evidence = "${fp.pathType} path=\"${fp.path}\" name=\"${fp.name}\""
                    )
                )
            }
        }
    }

    private fun checkSecretsInExports(
        dex: DexAnalysis,
        exportedSmali: Set<String>,
        exportedBySmali: Map<String, String>,
        warnings: MutableList<SecurityWarning>
    ) {
        for (secret in dex.sensitiveStrings) {
            if (secret.sourceClass in exportedSmali) {
                warnings.add(
                    SecurityWarning(
                        severity = Severity.INFO,
                        category = "SECRET_IN_EXPORT",
                        title = "Hardcoded ${secret.category} in exported component",
                        description = "A ${secret.category} is hardcoded in an exported component's class. " +
                            "It may be extractable by decompiling the APK.",
                        componentName = exportedBySmali[secret.sourceClass],
                        sourceClass = secret.sourceClass,
                        evidence = "${secret.value.take(8)}...${secret.value.takeLast(4)}"
                    )
                )
            }
        }
    }

    /**
     * Single-app internal permission escalation: detects when an unprotected exported component
     * constructs/sends intents targeting one of this app's permission-guarded components.
     */
    private fun checkPermissionEscalation(
        manifest: ManifestAnalysis,
        dex: DexAnalysis,
        warnings: MutableList<SecurityWarning>
    ) {
        val unprotected = mutableSetOf<String>()
        val permissioned = mutableMapOf<String, String>()
        for (comp in manifest.activities + manifest.services + manifest.receivers) {
            if (comp.isExported && comp.permission == null) {
                unprotected.add(comp.name)
            }
            if (comp.permission != null) {
                permissioned[comp.name] = comp.permission
            }
        }
        if (unprotected.isEmpty() || permissioned.isEmpty()) return

        val reported = mutableSetOf<Pair<String, String>>()
        for (extra in dex.intentExtras) {
            val comp = extra.associatedComponent ?: continue
            val requiredPerm = permissioned[comp] ?: continue
            val sourceJava = extra.sourceClass.removePrefix("L").removeSuffix(";").replace('/', '.')
            if (sourceJava in unprotected && reported.add(sourceJava to comp)) {
                warnings.add(
                    SecurityWarning(
                        severity = Severity.HIGH,
                        category = "PERMISSION_ESCALATION",
                        title = "Permission escalation path",
                        description = "Unprotected component ${sourceJava.substringAfterLast('.')} " +
                            "sends intents to permission-guarded ${comp.substringAfterLast('.')} " +
                            "(requires $requiredPerm). External apps may exploit this to bypass the permission check.",
                        componentName = sourceJava,
                        evidence = "$sourceJava → $comp ($requiredPerm)"
                    )
                )
            }
        }
    }

    /**
     * Cross-app chain detection using compact [CrossAppSummary] projections:
     * - Intent redirection chains: OtherApp → this app (has INTENT_REDIRECTION) → arbitrary target
     * - Provider access chains: Other apps query this app's exported providers
     * - Shared secrets: Identical keys/tokens across multiple apps
     */
    fun analyzeCrossApp(
        manifest: ManifestAnalysis,
        dex: DexAnalysis,
        otherApps: List<CrossAppSummary>
    ): List<SecurityWarning> {
        if (otherApps.isEmpty()) return emptyList()
        val warnings = mutableListOf<SecurityWarning>()

        checkIntentRedirectionChains(manifest, dex, otherApps, warnings)
        checkProviderAccessChains(manifest, otherApps, warnings)
        checkSharedSecrets(dex, otherApps, warnings)

        return warnings.sortedWith(compareBy({ it.severity.ordinal }, { it.category }))
    }

    private fun checkIntentRedirectionChains(
        manifest: ManifestAnalysis,
        dex: DexAnalysis,
        otherApps: List<CrossAppSummary>,
        warnings: MutableList<SecurityWarning>
    ) {
        val redirectComponents = dex.securityWarnings
            .filter { it.category == "INTENT_REDIRECTION" && it.componentName != null }
            .mapNotNull { it.componentName }
            .toSet()
        if (redirectComponents.isEmpty()) return

        val redirectActions = mutableSetOf<String>()
        for (comp in manifest.activities + manifest.services + manifest.receivers) {
            if (comp.name in redirectComponents) {
                redirectActions.addAll(comp.intentFilters.flatMap { it.actions })
            }
        }

        for (other in otherApps) {
            for (target in other.intentTargets) {
                val targetsRedirect = (target.associatedComponent != null && target.associatedComponent in redirectComponents) ||
                    (target.associatedAction != null && target.associatedAction in redirectActions)
                if (!targetsRedirect) continue

                warnings.add(
                    SecurityWarning(
                        severity = Severity.CRITICAL,
                        category = "CHAIN_INTENT_REDIRECT",
                        title = "Intent redirection chain: ${other.appName}",
                        description = "${other.appName} (${other.packageName}) sends intents to " +
                            "${target.associatedComponent?.substringAfterLast('.') ?: target.associatedAction}, " +
                            "which has intent redirection. An attacker controlling ${other.appName}'s intent " +
                            "can redirect execution through this app with its privileges.",
                        componentName = target.associatedComponent ?: redirectComponents.first(),
                        evidence = "Chain: ${other.packageName} → ${manifest.packageName} → arbitrary"
                    )
                )
                break
            }
        }
    }

    private fun checkProviderAccessChains(
        manifest: ManifestAnalysis,
        otherApps: List<CrossAppSummary>,
        warnings: MutableList<SecurityWarning>
    ) {
        val authorities = manifest.providers
            .filter { it.isExported }
            .flatMap { it.authority?.split(';').orEmpty() }
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSet()
        if (authorities.isEmpty()) return

        for (other in otherApps) {
            val matchedCallAuths = other.providerCallAuthorities.filter { it in authorities }
            val matchedUriRefs = other.rawContentUriStrings.filter { uri ->
                val uriAuth = extractContentUriAuthority(uri)
                uriAuth != null && uriAuth in authorities
            }

            if (matchedCallAuths.isNotEmpty() || matchedUriRefs.isNotEmpty()) {
                val refCount = matchedCallAuths.size + matchedUriRefs.size
                val matchedAuthorities = (matchedCallAuths + matchedUriRefs.mapNotNull(::extractContentUriAuthority))
                    .distinct()
                warnings.add(
                    SecurityWarning(
                        severity = Severity.INFO,
                        category = "CROSS_APP_PROVIDER_ACCESS",
                        title = "${other.appName} accesses this app's providers",
                        description = "${other.appName} (${other.packageName}) references " +
                            "$refCount provider URI${if (refCount != 1) "s" else ""} belonging to this app. " +
                            "Verify that exposed data is intentionally shared.",
                        evidence = "Authorities: ${matchedAuthorities.joinToString()}"
                    )
                )
            }
        }
    }

    private fun extractContentUriAuthority(uri: String): String? {
        if (!uri.startsWith("content://")) return null
        val rest = uri.removePrefix("content://")
        val auth = rest.substringBefore('/').substringBefore('?').substringBefore('#')
        return auth.ifEmpty { null }
    }

    private fun checkSharedSecrets(
        dex: DexAnalysis,
        otherApps: List<CrossAppSummary>,
        warnings: MutableList<SecurityWarning>
    ) {
        if (dex.sensitiveStrings.isEmpty()) return
        val ourSecrets = dex.sensitiveStrings.map { it.value }.toSet()

        for (other in otherApps) {
            val shared = other.sensitiveStrings.filter { it.value in ourSecrets }
            if (shared.isEmpty()) continue

            val categories = shared.map { it.category }.distinct()
            warnings.add(
                SecurityWarning(
                    severity = Severity.MEDIUM,
                    category = "SHARED_SECRET",
                    title = "Shared credentials with ${other.appName}",
                    description = "${shared.size} secret${if (shared.size != 1) "s" else ""} " +
                        "(${categories.joinToString()}) are identical in both apps. " +
                        "If one app is compromised, shared keys may grant access to the other app's resources.",
                    evidence = shared.joinToString { "${it.value.take(8)}..." }
                )
            )
        }
    }
}
