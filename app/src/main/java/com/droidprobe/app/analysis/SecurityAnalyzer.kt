package com.droidprobe.app.analysis

import com.droidprobe.app.analysis.dex.SecurityPatternDetector
import com.droidprobe.app.data.model.CrossAppAnalysisResult
import com.droidprobe.app.data.model.CrossAppIpcLink
import com.droidprobe.app.data.model.CrossAppSummary
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.DynamicReceiverInfo
import com.droidprobe.app.data.model.ExportedComponent
import com.droidprobe.app.data.model.FileProviderInfo
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.ProviderComponent
import com.droidprobe.app.data.model.SecurityWarning
import com.droidprobe.app.data.model.SecurityWarning.Severity

/**
 * Generates high-signal security warnings by cross-referencing CFG taint-verified DEX findings
 * with Android manifest exposure and permission boundaries.
 *
 * Design principles:
 * - **Zero hypothetical pattern-matching alerts**: no warnings for ordinary exported Activities,
 *   plain `setJavaScriptEnabled(true)` without tainted URL flow, non-exported `FileProvider`
 *   cache/files paths, hardcoded public client API keys, or raw string matches.
 * - **Exploitability & reachability gating**: `INTENT_REDIRECTION`, `WEBVIEW_URL_INJECTION`,
 *   `WEBVIEW_UNIVERSAL_FILE_ACCESS`, and `PATH_TRAVERSAL` require external reachability and
 *   respect manifest permission boundaries and sanitization kills.
 * - **True Cross-App Privilege-Boundary Analysis**: [analyzeCrossApp] separates real cross-app
 *   privilege-bypass / redirection chains (`warnings`) from bidirectional verified IPC graph
 *   edges (`ipcLinks`).
 */
class SecurityAnalyzer {

    fun analyze(
        manifest: ManifestAnalysis,
        dex: DexAnalysis,
        dexPatterns: List<SecurityPatternDetector.DetectedPattern>,
        helperToExportedComponent: Map<String, String> = emptyMap(),
        jsEnabledClasses: Set<String> = emptySet(),
        fileAccessClasses: Set<String> = emptySet(),
        universalFileAccessClasses: Set<String> = emptySet(),
        classHierarchy: Map<String, String> = emptyMap()
    ): List<SecurityWarning> {
        val warnings = mutableListOf<SecurityWarning>()

        // Index exported components by smali class (including activity-alias targets)
        val exportedBySmali = mutableMapOf<String, ExportedComponent>()
        fun indexExported(components: List<ExportedComponent>) {
            for (comp in components) {
                if (!comp.isExported) continue
                val smali = javaToSmali(comp.name)
                exportedBySmali[smali] = comp
                comp.targetActivity?.let { target ->
                    exportedBySmali.putIfAbsent(javaToSmali(target), comp)
                }
            }
        }
        indexExported(manifest.activities)
        indexExported(manifest.services)
        indexExported(manifest.receivers)

        val exportedByName = (manifest.activities + manifest.services + manifest.receivers)
            .filter { it.isExported }
            .associateBy { it.name }

        val providersBySmali = manifest.providers.associateBy { javaToSmali(it.name) }

        // Exposed dynamic BroadcastReceiver classes (for Intent redirection reachability)
        val exposedDynamicReceiverClasses = dex.dynamicReceivers
            .filter { rec ->
                rec.isExported != false &&
                    rec.permission == null &&
                    rec.actions.any { !isSystemOrOemBroadcast(it) }
            }
            .flatMap { listOfNotNull(it.receiverClass, it.registeringClass) }
            .toSet()

        val webViewBridgeHostClasses = dex.webViewBridges.map { it.hostClass }.toSet()

        // 1. Unprotected exported ContentProviders & non-framework exported Services
        checkUnprotectedProvidersAndServices(manifest, warnings)

        // 2. Taint-verified DEX vulnerability findings gated by reachability & permission level
        checkTaintVerifiedPatterns(
            manifest = manifest,
            dexPatterns = dexPatterns,
            exportedBySmali = exportedBySmali,
            exportedByName = exportedByName,
            helperToExportedComponent = helperToExportedComponent,
            exposedDynamicReceiverClasses = exposedDynamicReceiverClasses,
            providersBySmali = providersBySmali,
            classHierarchy = classHierarchy,
            jsEnabledClasses = jsEnabledClasses,
            fileAccessClasses = fileAccessClasses,
            universalFileAccessClasses = universalFileAccessClasses,
            webViewBridgeHostClasses = webViewBridgeHostClasses,
            warnings = warnings
        )

        // 3. Exported FileProvider or <root-path> blast-radius configuration
        checkHighRiskFileProvider(dex.fileProviderPaths, manifest, warnings)

        // 4. Unprotected exported dynamic BroadcastReceivers on custom/app actions
        checkDynamicReceivers(dex.dynamicReceivers, manifest, warnings)

        return warnings.sortedWith(compareBy({ it.severity.ordinal }, { it.category }))
    }

    /**
     * Only flag unprotected exported **ContentProviders** (`HIGH`) and unprotected exported
     * **Services** (`MEDIUM`) that do not implement standard Android framework binder contracts.
     * Ordinary exported Activities and BroadcastReceivers are attack-surface inventory, not bugs.
     */
    private fun checkUnprotectedProvidersAndServices(
        manifest: ManifestAnalysis,
        warnings: MutableList<SecurityWarning>
    ) {
        for (prov in manifest.providers) {
            if (!prov.isExported) continue
            if (prov.readPermission == null && prov.writePermission == null && prov.permission == null) {
                warnings.add(
                    SecurityWarning(
                        severity = Severity.HIGH,
                        category = "UNPROTECTED_PROVIDER",
                        title = "Exported ContentProvider without permission",
                        description = "${prov.name.substringAfterLast('.')} (${prov.authority ?: "unknown authority"}) " +
                            "is exported with no read/write permission. Any app can query or modify its data.",
                        componentName = prov.name,
                        evidence = prov.authority
                    )
                )
            }
        }

        for (svc in manifest.services) {
            if (!svc.isExported || svc.permission != null) continue
            val actions = svc.intentFilters.flatMap { it.actions }
            if (actions.isNotEmpty() && actions.all { isStandardFrameworkServiceAction(it) }) continue
            warnings.add(
                SecurityWarning(
                    severity = Severity.MEDIUM,
                    category = "UNPROTECTED_SERVICE",
                    title = "Exported Service without permission",
                    description = "${svc.name.substringAfterLast('.')} is exported without an android:permission guard. " +
                        "Any app can start or bind to this service.",
                    componentName = svc.name,
                    evidence = actions.takeIf { it.isNotEmpty() }?.joinToString()
                )
            )
        }
    }

    private fun resolveExportedComponent(
        sourceClass: String,
        exportedBySmali: Map<String, ExportedComponent>,
        exportedByName: Map<String, ExportedComponent>,
        helperToExportedComponent: Map<String, String>
    ): ExportedComponent? {
        exportedBySmali[sourceClass]?.let { return it }
        var current = sourceClass
        while (current.contains('$')) {
            current = current.substring(0, current.lastIndexOf('$')) + ";"
            exportedBySmali[current]?.let { return it }
        }
        val helperCompName = helperToExportedComponent[sourceClass] ?: return null
        return exportedByName[helperCompName]
    }

    private fun matchesClassOrOuter(sourceClass: String, classSet: Set<String>): Boolean {
        if (sourceClass in classSet) return true
        var current = sourceClass
        while (current.contains('$')) {
            current = current.substring(0, current.lastIndexOf('$')) + ";"
            if (current in classSet) return true
        }
        return false
    }

    private fun checkTaintVerifiedPatterns(
        manifest: ManifestAnalysis,
        dexPatterns: List<SecurityPatternDetector.DetectedPattern>,
        exportedBySmali: Map<String, ExportedComponent>,
        exportedByName: Map<String, ExportedComponent>,
        helperToExportedComponent: Map<String, String>,
        exposedDynamicReceiverClasses: Set<String>,
        providersBySmali: Map<String, ProviderComponent>,
        classHierarchy: Map<String, String>,
        jsEnabledClasses: Set<String>,
        fileAccessClasses: Set<String>,
        universalFileAccessClasses: Set<String>,
        webViewBridgeHostClasses: Set<String>,
        warnings: MutableList<SecurityWarning>
    ) {
        val seen = mutableSetOf<String>()

        for (pattern in dexPatterns) {
            val exportedComp = resolveExportedComponent(
                pattern.sourceClass, exportedBySmali, exportedByName, helperToExportedComponent
            )
            val componentName = exportedComp?.name

            when (pattern.category) {
                "INTENT_REDIRECTION" -> {
                    val inExposedDynReceiver = matchesClassOrOuter(pattern.sourceClass, exposedDynamicReceiverClasses)
                    if (exportedComp == null && !inExposedDynReceiver) continue
                    if (exportedComp != null && isSignatureProtected(exportedComp.permission, manifest)) continue

                    if (seen.add("INTENT_REDIRECTION:${componentName ?: pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val isUnprotected = exportedComp != null && exportedComp.permission == null
                        val severity = if (isUnprotected) Severity.CRITICAL else Severity.HIGH
                        val entryDesc = when {
                            exportedComp != null && exportedComp.permission != null ->
                                "Reachable from exported ${exportedComp.name.substringAfterLast('.')} (guarded by ${exportedComp.permission})."
                            exportedComp != null ->
                                "Reachable from unprotected exported ${exportedComp.name.substringAfterLast('.')}."
                            else ->
                                "Reachable from an unprotected dynamically registered BroadcastReceiver."
                        }
                        warnings.add(
                            SecurityWarning(
                                severity = severity,
                                category = "INTENT_REDIRECTION",
                                title = "Intent redirection (confused deputy)",
                                description = "An attacker-controlled Intent extra flows unsanitized into launching another component. " +
                                    "Any caller can redirect execution or grant private URI permissions with this app's privileges. $entryDesc",
                                componentName = componentName ?: smaliToJava(pattern.sourceClass),
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "PATH_TRAVERSAL_OPEN", "PATH_TRAVERSAL_META" -> {
                    val isOpen = pattern.category == "PATH_TRAVERSAL_OPEN"
                    val provider = resolveProvider(pattern.sourceClass, providersBySmali, classHierarchy)
                    // Skip dead/unregistered ContentProvider classes not declared in AndroidManifest.xml
                    if (provider == null && providersBySmali.isNotEmpty() && classHierarchy.isNotEmpty()) continue
                    // Skip unreachable providers (not exported and no URI grants)
                    if (provider != null && !provider.isExported && !provider.grantUriPermissions) continue

                    val guardPerm = provider?.let { it.permission ?: it.readPermission ?: it.writePermission }
                    if (isSignatureProtected(guardPerm, manifest)) continue
                    // Metadata-only oracle behind an explicit permission is low signal
                    if (!isOpen && guardPerm != null) continue

                    if (seen.add("PATH_TRAVERSAL:${pattern.sourceClass}:${pattern.sourceMethod}:${pattern.detail}")) {
                        val isDirectlyExposed = provider == null || (provider.isExported && guardPerm == null)
                        val severity = when {
                            isOpen && isDirectlyExposed -> Severity.HIGH
                            else -> Severity.MEDIUM
                        }
                        val scopeNote = when {
                            provider != null && !provider.isExported && provider.grantUriPermissions ->
                                " Provider is non-exported but has grantUriPermissions=true."
                            guardPerm != null ->
                                " Guarded by permission $guardPerm."
                            else -> ""
                        }
                        val impactDesc = if (isOpen) {
                            "An untrusted ContentProvider URI path flows into a file open/I/O sink without canonical-path validation. " +
                                "Encoded separators (%2F..%2F) can read or overwrite arbitrary app files."
                        } else {
                            "An untrusted ContentProvider URI path flows into a File metadata probe without canonical-path validation, " +
                                "allowing file existence/size probing via encoded separators (%2F..%2F)."
                        }
                        warnings.add(
                            SecurityWarning(
                                severity = severity,
                                category = "PATH_TRAVERSAL",
                                title = if (isOpen) "Path traversal in ContentProvider" else "Path traversal oracle in ContentProvider",
                                description = "$impactDesc$scopeNote",
                                componentName = provider?.name ?: smaliToJava(pattern.sourceClass),
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "WEBVIEW_URL_INJECTION" -> {
                    if (exportedComp == null) continue
                    if (isSignatureProtected(exportedComp.permission, manifest)) continue

                    if (seen.add("WEBVIEW_URL_INJECTION:${exportedComp.name}:${pattern.sourceClass}:${pattern.detail}")) {
                        val compSmali = javaToSmali(exportedComp.name)
                        val hasJs = matchesClassOrOuter(pattern.sourceClass, jsEnabledClasses) || compSmali in jsEnabledClasses
                        val hasFile = matchesClassOrOuter(pattern.sourceClass, fileAccessClasses) || compSmali in fileAccessClasses
                        val hasUniversal = matchesClassOrOuter(pattern.sourceClass, universalFileAccessClasses) || compSmali in universalFileAccessClasses
                        val hasBridge = matchesClassOrOuter(pattern.sourceClass, webViewBridgeHostClasses) || compSmali in webViewBridgeHostClasses

                        val severity = when {
                            hasBridge || hasUniversal -> Severity.CRITICAL
                            hasJs || hasFile -> Severity.HIGH
                            else -> Severity.MEDIUM
                        }
                        val amplifiers = buildList {
                            if (hasBridge) add("@JavascriptInterface bridge")
                            if (hasUniversal) add("universal/file URL access")
                            if (hasJs) add("JavaScript enabled")
                            if (hasFile) add("file access enabled")
                        }
                        val ampNote = if (amplifiers.isNotEmpty()) {
                            " Amplifiers present: ${amplifiers.joinToString()}."
                        } else ""

                        warnings.add(
                            SecurityWarning(
                                severity = severity,
                                category = "WEBVIEW_URL_INJECTION",
                                title = "Tainted Intent URL flows into WebView",
                                description = "Untrusted data from an incoming Intent in exported ${exportedComp.name.substringAfterLast('.')} " +
                                    "reaches a WebView load/eval sink without host allowlist validation.$ampNote",
                                componentName = exportedComp.name,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "WEBVIEW_UNIVERSAL_FILE_ACCESS" -> {
                    if (exportedComp == null) continue
                    if (isSignatureProtected(exportedComp.permission, manifest)) continue

                    if (seen.add("WEBVIEW_UNIVERSAL_FILE_ACCESS:${exportedComp.name}:${pattern.detail}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "WEBVIEW_UNIVERSAL_FILE_ACCESS",
                                title = "WebView cross-origin file URL access enabled",
                                description = "${pattern.detail} in exported ${exportedComp.name.substringAfterLast('.')} " +
                                    "allows scripts loaded from file:// URLs to read arbitrary app-private files or cross-origin content.",
                                componentName = exportedComp.name,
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
                                description = "A PendingIntent created with FLAG_MUTABLE wraps a locally constructed implicit Intent " +
                                    "with no target component or package. A malicious app can intercept it and mutate its destination or extras.",
                                componentName = componentName,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "UNFLAGGED_IMPLICIT_PENDING_INTENT" -> {
                    // On targetSdk >= 31, omitting FLAG_IMMUTABLE/FLAG_MUTABLE throws IllegalArgumentException at runtime
                    // (unreachable compat branch rather than a silently mutable PendingIntent).
                    if (manifest.targetSdkVersion >= 31) continue
                    if (seen.add("UNFLAGGED_IMPLICIT_PENDING_INTENT:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.MEDIUM,
                                category = "MUTABLE_IMPLICIT_PENDING_INTENT",
                                title = "PendingIntent without FLAG_IMMUTABLE wraps implicit Intent",
                                description = "A PendingIntent omits FLAG_IMMUTABLE while wrapping an implicit Intent " +
                                    "(targetSdk=${if (manifest.targetSdkVersion > 0) manifest.targetSdkVersion else "unknown"} < 31), " +
                                    "making it mutable by default and hijackable.",
                                componentName = componentName,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }
            }
        }
    }

    /**
     * Only flag genuinely dangerous FileProvider misconfigurations:
     * 1. An exported FileProvider (`CRITICAL` — FileProvider must never be exported).
     * 2. `<root-path>` exposing `/` (`MEDIUM` — severe blast-radius multiplier if any URI grant is misused).
     * Standard `<files-path>` / `<cache-path>` entries on non-exported FileProviders are NOT flagged.
     */
    private fun checkHighRiskFileProvider(
        paths: List<FileProviderInfo>,
        manifest: ManifestAnalysis,
        warnings: MutableList<SecurityWarning>
    ) {
        val seenExported = mutableSetOf<String>()
        val seenRoot = mutableSetOf<String>()

        for (fp in paths) {
            if (fp.pathType == "code-reference") continue
            val provider = manifest.providers.find { prov ->
                prov.authority?.split(';')?.any { it.trim() == fp.authority } == true
            }

            if (provider?.isExported == true && seenExported.add(provider.name)) {
                warnings.add(
                    SecurityWarning(
                        severity = Severity.CRITICAL,
                        category = "EXPORTED_FILE_PROVIDER",
                        title = "Exported FileProvider",
                        description = "${provider.name.substringAfterLast('.')} (${fp.authority}) is declared exported=true, " +
                            "exposing FileProvider-configured directories directly to other apps.",
                        componentName = provider.name,
                        evidence = fp.authority
                    )
                )
            }

            if (fp.pathType == "root-path" && seenRoot.add("${fp.authority}|${fp.name}|${fp.path}")) {
                warnings.add(
                    SecurityWarning(
                        severity = Severity.MEDIUM,
                        category = "FILE_PROVIDER_ROOT_PATH",
                        title = "FileProvider exposes <root-path>",
                        description = "<root-path name=\"${fp.name}\" path=\"${fp.path}\"/> maps the entire device filesystem " +
                            "under authority ${fp.authority}. While non-exported, any URI-grant confused deputy can reach /data/data/ private files.",
                        componentName = provider?.name,
                        evidence = "root-path path=\"${fp.path}\" name=\"${fp.name}\""
                    )
                )
            }
        }
    }

    private fun checkDynamicReceivers(
        dynamicReceivers: List<DynamicReceiverInfo>,
        manifest: ManifestAnalysis,
        warnings: MutableList<SecurityWarning>
    ) {
        val seen = mutableSetOf<String>()
        for (rec in dynamicReceivers) {
            if (rec.isExported == false) continue
            // On targetSdk >= 34, Android rejects flagless dynamic registration for non-system actions
            if (rec.isExported == null && manifest.targetSdkVersion >= 34) continue
            if (rec.permission != null) continue
            val customActions = rec.actions.filter { !isSystemOrOemBroadcast(it) }
            if (customActions.isEmpty()) continue

            val key = "${rec.registeringClass}|${rec.receiverClass.orEmpty()}|${customActions.joinToString(",")}"
            if (!seen.add(key)) continue

            val regJava = smaliToJava(rec.registeringClass)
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

    // ==================== Cross-App Privilege-Boundary & IPC Graph Analysis ====================

    /**
     * Cross-app analysis using verified outgoing IPC edges and manifest permissions:
     *
     * 1. **Vulnerability Warnings (`warnings`)**:
     *    - `CROSS_APP_REDIRECT_CHAIN` (`CRITICAL`): another app holds the permission required by a
     *      permission-guarded `INTENT_REDIRECTION` component in this app AND exposes an unprotected
     *      exported entry point sending attacker-influenced IPC to it.
     *    - `CROSS_APP_PERMISSION_BYPASS` (`CRITICAL`/`HIGH`): another app holds a non-normal
     *      permission required by a permission-guarded component or ContentProvider in this app AND
     *      exposes an unprotected exported entry point that explicitly invokes it.
     * 2. **Cross-App IPC Graph (`ipcLinks`)**:
     *    - Verified bidirectional explicit Intent and ContentResolver edges between apps (never
     *      matching incoming `get*Extra()` reads, raw URI strings, or generic `ACTION_VIEW`/`SEND`).
     */
    fun analyzeCrossApp(
        manifest: ManifestAnalysis,
        dex: DexAnalysis,
        otherApps: List<CrossAppSummary>
    ): CrossAppAnalysisResult {
        if (otherApps.isEmpty()) return CrossAppAnalysisResult(emptyList(), emptyList())

        val warnings = mutableListOf<SecurityWarning>()
        val ipcLinks = mutableListOf<CrossAppIpcLink>()
        val seenWarnings = mutableSetOf<String>()
        val seenLinks = mutableSetOf<String>()

        val thisExportedComponents = (manifest.activities + manifest.services + manifest.receivers)
            .filter { it.isExported }
        val thisExportedComponentsByName = thisExportedComponents.associateBy { it.name }
        val customActionToComponents = mutableMapOf<String, MutableList<ExportedComponent>>()
        for (comp in thisExportedComponents) {
            for (filter in comp.intentFilters) {
                for (act in filter.actions) {
                    if (!isGenericStandardAction(act)) {
                        customActionToComponents.getOrPut(act) { mutableListOf() }.add(comp)
                    }
                }
            }
        }

        val thisProviderByAuth = mutableMapOf<String, ProviderComponent>()
        for (prov in manifest.providers) {
            if (!prov.isExported) continue
            for (auth in prov.authority?.split(';').orEmpty().map { it.trim() }.filter { it.isNotEmpty() }) {
                thisProviderByAuth[auth] = prov
            }
        }

        val redirectComponentNames = dex.securityWarnings
            .filter { it.category == "INTENT_REDIRECTION" && it.componentName != null }
            .mapNotNull { it.componentName }
            .toSet()

        val otherByPackage = otherApps.associateBy { it.packageName }
        val otherByAuthority = mutableMapOf<String, MutableList<CrossAppSummary>>()
        for (other in otherApps) {
            if (other.packageName == manifest.packageName) continue
            for (auth in other.exportedAuthorities) {
                otherByAuthority.getOrPut(auth) { mutableListOf() }.add(other)
            }
        }

        // --- Inbound edges & privilege-bypass chains from otherApps -> this app ---
        for (other in otherApps) {
            if (other.packageName == manifest.packageName) continue
            val otherPerms = other.requestedPermissions.toSet()

            // A. Verified outgoing Intents from otherApp targeting this app's exported components
            for (out in other.outgoingIntents) {
                // If explicitly targeted at a different package (including otherApp itself), it cannot hit this app
                if (out.targetPackage != null && out.targetPackage != manifest.packageName) continue

                val matchedTargets = linkedSetOf<ExportedComponent>()
                out.targetComponent?.let { tc ->
                    // Match explicit component when package explicitly matches this app, OR when
                    // package was dynamic/unresolved and component belongs to this app's package namespace
                    val packageMatches = out.targetPackage == manifest.packageName ||
                        (out.targetPackage == null && tc.startsWith("${manifest.packageName}."))
                    if (packageMatches) {
                        thisExportedComponentsByName[tc]?.let { matchedTargets.add(it) }
                    }
                }
                if (matchedTargets.isEmpty() && out.action != null && !isGenericStandardAction(out.action)) {
                    customActionToComponents[out.action]?.let { matchedTargets.addAll(it) }
                }
                if (matchedTargets.isEmpty()) continue

                for (target in matchedTargets) {
                    val linkKey = "IN_INTENT|${other.packageName}|${out.sourceClass}|${target.name}|${out.action.orEmpty()}"
                    if (seenLinks.add(linkKey)) {
                        ipcLinks.add(
                            CrossAppIpcLink(
                                otherPackage = other.packageName,
                                otherAppName = other.appName,
                                direction = "INBOUND_INTENT",
                                summary = "${other.appName} → ${target.name.substringAfterLast('.')}",
                                detail = "${smaliToJava(out.sourceClass).substringAfterLast('.')} calls ${out.launchMethod}()" +
                                    (out.action?.let { " [$it]" } ?: "")
                            )
                        )
                    }

                    // Privilege-boundary check: target requires a non-normal permission that otherApp holds,
                    // AND otherApp invokes it from an unprotected exported entry point!
                    val requiredPerm = target.permission ?: continue
                    if (isNormalPermission(requiredPerm, manifest)) continue
                    if (requiredPerm !in otherPerms) continue
                    val entryComp = out.sourceExportedComponent ?: continue

                    val isRedirectTarget = target.name in redirectComponentNames
                    val category = if (isRedirectTarget && out.carriesIncomingData) {
                        "CROSS_APP_REDIRECT_CHAIN"
                    } else {
                        "CROSS_APP_PERMISSION_BYPASS"
                    }
                    val warnKey = "$category|${other.packageName}|$entryComp|${target.name}"
                    if (seenWarnings.add(warnKey)) {
                        val severity = if (isRedirectTarget || out.carriesIncomingData) Severity.CRITICAL else Severity.HIGH
                        val title = if (category == "CROSS_APP_REDIRECT_CHAIN") {
                            "Cross-app Intent redirection chain via ${other.appName}"
                        } else {
                            "Cross-app permission bypass via ${other.appName}"
                        }
                        val dataNote = if (out.carriesIncomingData) " with attacker-controlled incoming Intent data" else ""
                        warnings.add(
                            SecurityWarning(
                                severity = severity,
                                category = category,
                                title = title,
                                description = "${other.appName} (${other.packageName}) holds $requiredPerm and exposes unprotected " +
                                    "${entryComp.substringAfterLast('.')}, which calls ${out.launchMethod}() targeting " +
                                    "${target.name.substringAfterLast('.')}$dataNote.",
                                componentName = target.name,
                                evidence = "${other.packageName}/${entryComp.substringAfterLast('.')} ($requiredPerm) → ${target.name.substringAfterLast('.')}"
                            )
                        )
                    }
                }
            }

            // B. Verified ContentResolver calls/queries from otherApp targeting this app's providers
            for (access in other.providerAccesses) {
                val prov = thisProviderByAuth[access.authority] ?: continue

                val linkKey = "IN_PROV|${other.packageName}|${access.authority}|${access.operation}"
                if (seenLinks.add(linkKey)) {
                    ipcLinks.add(
                        CrossAppIpcLink(
                            otherPackage = other.packageName,
                            otherAppName = other.appName,
                            direction = "INBOUND_PROVIDER",
                            summary = "${other.appName} ${access.operation} → ${access.authority}",
                            detail = "Called from ${smaliToJava(access.sourceClass).substringAfterLast('.')}"
                        )
                    )
                }

                // Privilege-boundary check: provider requires a non-normal permission held by otherApp,
                // invoked from an unprotected exported entry point in otherApp
                val requiredPerm = prov.permission ?: prov.readPermission ?: prov.writePermission ?: continue
                if (isNormalPermission(requiredPerm, manifest)) continue
                if (requiredPerm !in otherPerms) continue
                val entryComp = access.sourceExportedComponent ?: continue

                val warnKey = "CROSS_APP_PERM_PROV|${other.packageName}|$entryComp|${access.authority}"
                if (seenWarnings.add(warnKey)) {
                    warnings.add(
                        SecurityWarning(
                            severity = Severity.HIGH,
                            category = "CROSS_APP_PERMISSION_BYPASS",
                            title = "Cross-app provider permission bypass via ${other.appName}",
                            description = "${other.appName} (${other.packageName}) holds $requiredPerm and accesses " +
                                "permission-guarded provider ${access.authority} (${access.operation}) from unprotected " +
                                "exported ${entryComp.substringAfterLast('.')}.",
                            componentName = prov.name,
                            evidence = "${other.packageName}/${entryComp.substringAfterLast('.')} ($requiredPerm) → content://${access.authority}"
                        )
                    )
                }
            }
        }

        // --- Outbound IPC Graph edges from this app -> otherApps ---
        for (out in dex.outgoingIntents) {
            val targetOther = out.targetPackage?.takeIf { it != manifest.packageName }?.let { otherByPackage[it] }
                ?: continue
            val targetLabel = out.targetComponent?.substringAfterLast('.') ?: out.action ?: targetOther.appName
            val linkKey = "OUT_INTENT|${targetOther.packageName}|${out.sourceClass}|$targetLabel"
            if (seenLinks.add(linkKey)) {
                ipcLinks.add(
                    CrossAppIpcLink(
                        otherPackage = targetOther.packageName,
                        otherAppName = targetOther.appName,
                        direction = "OUTBOUND_INTENT",
                        summary = "${smaliToJava(out.sourceClass).substringAfterLast('.')} → ${targetOther.appName} ($targetLabel)",
                        detail = "${out.launchMethod}()" + (out.action?.let { " [$it]" } ?: "")
                    )
                )
            }
        }

        for (call in dex.contentProviderCalls) {
            val auth = call.authority ?: continue
            for (targetOther in otherByAuthority[auth].orEmpty()) {
                val linkKey = "OUT_PROV|${targetOther.packageName}|$auth|call:${call.methodName}"
                if (seenLinks.add(linkKey)) {
                    ipcLinks.add(
                        CrossAppIpcLink(
                            otherPackage = targetOther.packageName,
                            otherAppName = targetOther.appName,
                            direction = "OUTBOUND_PROVIDER",
                            summary = "call(${call.methodName}) → ${targetOther.appName} ($auth)",
                            detail = "Called from ${smaliToJava(call.sourceClass).substringAfterLast('.')}"
                        )
                    )
                }
            }
        }
        for (q in dex.contentResolverQueries) {
            val auth = q.uri?.let(::extractContentUriAuthority) ?: continue
            for (targetOther in otherByAuthority[auth].orEmpty()) {
                val linkKey = "OUT_PROV|${targetOther.packageName}|$auth|query"
                if (seenLinks.add(linkKey)) {
                    ipcLinks.add(
                        CrossAppIpcLink(
                            otherPackage = targetOther.packageName,
                            otherAppName = targetOther.appName,
                            direction = "OUTBOUND_PROVIDER",
                            summary = "query() → ${targetOther.appName} ($auth)",
                            detail = "Called from ${smaliToJava(q.sourceClass).substringAfterLast('.')}"
                        )
                    )
                }
            }
        }

        return CrossAppAnalysisResult(
            warnings = warnings.sortedWith(compareBy({ it.severity.ordinal }, { it.category })),
            ipcLinks = ipcLinks.sortedWith(compareBy({ it.direction }, { it.otherAppName }, { it.summary }))
        )
    }

    // ==================== Helpers ====================

    private fun resolveProvider(
        sourceClass: String,
        providersBySmali: Map<String, ProviderComponent>,
        classHierarchy: Map<String, String>
    ): ProviderComponent? {
        providersBySmali[sourceClass]?.let { return it }
        var current = sourceClass
        while (current.contains('$')) {
            current = current.substring(0, current.lastIndexOf('$')) + ";"
            providersBySmali[current]?.let { return it }
        }
        if (classHierarchy.isNotEmpty()) {
            for ((provSmali, prov) in providersBySmali) {
                var sup: String? = classHierarchy[provSmali]
                val visited = mutableSetOf(provSmali)
                while (sup != null && visited.add(sup)) {
                    if (sup == sourceClass) return prov
                    sup = classHierarchy[sup]
                }
            }
        }
        return null
    }

    private fun isSignatureProtected(permission: String?, manifest: ManifestAnalysis): Boolean {
        if (permission == null) return false
        val level = manifest.customPermissionProtectionLevels[permission]
        if (level != null && (level.startsWith("signature") || level.startsWith("internal"))) {
            return true
        }
        return permission.startsWith("android.permission.BIND_") ||
            permission in SYSTEM_SIGNATURE_PERMISSIONS
    }

    private fun isNormalPermission(permission: String, manifest: ManifestAnalysis): Boolean {
        val level = manifest.customPermissionProtectionLevels[permission]
        if (level != null) return level == "normal"
        return permission in KNOWN_NORMAL_PERMISSIONS
    }

    private fun isStandardFrameworkServiceAction(action: String): Boolean =
        action.startsWith("android.service.") ||
            action.startsWith("android.accessibilityservice.") ||
            action.startsWith("android.nfc.cardemulation.") ||
            action.startsWith("android.support.customtabs.") ||
            action.startsWith("androidx.browser.customtabs.") ||
            action.startsWith("androidx.car.app.") ||
            action.startsWith("androidx.health.platform.") ||
            action.startsWith("androidx.health.connect.") ||
            action.startsWith("androidx.media.") ||
            action.startsWith("androidx.media2.") ||
            action.startsWith("androidx.media3.") ||
            action.startsWith("androidx.wear.") ||
            action.startsWith("com.google.firebase.") ||
            action.startsWith("com.google.android.gms.") ||
            action in STANDARD_SERVICE_ACTIONS

    private fun isSystemOrOemBroadcast(action: String): Boolean =
        SYSTEM_OR_OEM_BROADCAST_PREFIXES.any { action.startsWith(it) }

    private fun isGenericStandardAction(action: String): Boolean =
        action.startsWith("android.") ||
            action.startsWith("com.android.") ||
            action.startsWith("androidx.") ||
            action.startsWith("com.google.android.") ||
            action.startsWith("com.google.firebase.")

    private fun extractContentUriAuthority(uri: String): String? {
        if (!uri.startsWith("content://")) return null
        val auth = uri.removePrefix("content://")
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
        return auth.ifEmpty { null }
    }

    private fun javaToSmali(javaName: String): String =
        if (javaName.startsWith("L") && javaName.endsWith(";")) javaName
        else "L${javaName.replace('.', '/')};"

    private fun smaliToJava(smali: String): String =
        smali.removePrefix("L").removeSuffix(";").replace('/', '.')

    companion object {
        private val SYSTEM_SIGNATURE_PERMISSIONS = setOf(
            "android.permission.MANAGE_DOCUMENTS",
            "android.permission.DUMP",
            "android.permission.BROADCAST_SMS",
            "android.permission.BROADCAST_WAP_PUSH",
            "android.permission.SEND_RESPOND_VIA_MESSAGE",
            "android.permission.STATUS_BAR_SERVICE",
            "com.google.android.c2dm.permission.SEND"
        )

        private val KNOWN_NORMAL_PERMISSIONS = setOf(
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.ACCESS_WIFI_STATE",
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.WAKE_LOCK",
            "android.permission.VIBRATE",
            "android.permission.FOREGROUND_SERVICE"
        )

        private val STANDARD_SERVICE_ACTIONS = setOf(
            "android.intent.action.MEDIA_BUTTON",
            "android.view.InputMethod",
            "android.media.browse.MediaBrowserService",
            "android.media.MediaRouteProviderService",
            "android.media.MediaRoute2ProviderService",
            "android.accounts.AccountAuthenticator",
            "android.content.SyncAdapter",
            "android.content.res.Resources",
            "android.telecom.InCallService",
            "android.telecom.ConnectionService"
        )

        private val SYSTEM_OR_OEM_BROADCAST_PREFIXES = listOf(
            "android.",
            "com.android.",
            "androidx.",
            "com.google.android.",
            "com.oculus.",
            "com.meta.",
            "com.samsung.",
            "com.sec.android.",
            "com.huawei.",
            "com.xiaomi.",
            "com.miui.",
            "com.oneplus.",
            "com.oppo.",
            "com.vivo.",
            "com.amazon.",
            "com.qualcomm.",
            "com.motorola.",
            "com.lge.",
            "com.sonyericsson.",
            "com.htc.",
            "org.chromium."
        )
    }
}
