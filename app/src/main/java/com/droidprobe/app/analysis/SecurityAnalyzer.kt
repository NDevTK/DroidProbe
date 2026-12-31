package com.droidprobe.app.analysis

import com.droidprobe.app.analysis.dex.ComponentAccessAnalyzer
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
 * and inter-procedural bytecode access-control checks with Android manifest exposure and
 * permission boundaries.
 *
 * Design principles:
 * - **Zero hypothetical pattern-matching alerts**: no warnings for ordinary exported Activities,
 *   plain `setJavaScriptEnabled(true)` without tainted URL flow, non-exported `FileProvider`
 *   cache/files paths, hardcoded public client API keys, runtime-guarded providers/services, or
 *   raw string matches.
 * - **Exploitability & reachability gating**: `INTENT_REDIRECTION`, `WEBVIEW_URL_INJECTION`,
 *   `WEBVIEW_UNIVERSAL_FILE_ACCESS`, and `PATH_TRAVERSAL` require external reachability and
 *   respect manifest permission boundaries and sanitization kills.
 * - **True Cross-App Privilege-Boundary Analysis**: [analyzeCrossApp] separates real cross-app
 *   privilege-bypass / redirection chains (`warnings`) from symmetric bidirectional verified IPC
 *   graph edges (`ipcLinks`), including `sharedUserId` and dynamic receivers.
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
        classHierarchy: Map<String, String> = emptyMap(),
        providerAccessProfiles: Map<String, ComponentAccessAnalyzer.ProviderAccessProfile> = emptyMap(),
        serviceAccessProfiles: Map<String, ComponentAccessAnalyzer.ServiceAccessProfile> = emptyMap(),
        dynamicReceiverImpacts: Map<String, ComponentAccessAnalyzer.DynamicReceiverImpact> = emptyMap()
    ): List<SecurityWarning> {
        val warnings = mutableListOf<SecurityWarning>()

        // Index enabled exported components by smali class (including activity-alias targets)
        val exportedBySmali = mutableMapOf<String, ExportedComponent>()
        fun indexExported(components: List<ExportedComponent>) {
            for (comp in components) {
                if (!comp.isExported || !comp.isEnabled) continue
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
            .filter { it.isExported && it.isEnabled }
            .associateBy { it.name }

        val providersBySmali = manifest.providers
            .filter { it.isEnabled }
            .associateBy { javaToSmali(it.name) }

        // Exposed dynamic BroadcastReceiver classes (for Intent redirection reachability)
        val exposedDynamicReceiverClasses = dex.dynamicReceivers
            .filter { rec ->
                rec.isExported != false &&
                    rec.permission == null &&
                    rec.actions.any { !isSystemOrOemBroadcast(it) } &&
                    rec.receiverClass?.let { dynamicReceiverImpacts[it]?.hasRuntimeGuard } != true
            }
            .flatMap { listOfNotNull(it.receiverClass, it.registeringClass) }
            .toSet()

        val webViewBridgeHostClasses = dex.webViewBridges.map { it.hostClass }.toSet()

        // 1. Unprotected exported ContentProviders & non-framework exported Services (bytecode-verified)
        checkUnprotectedProvidersAndServices(
            manifest = manifest,
            providerAccessProfiles = providerAccessProfiles,
            serviceAccessProfiles = serviceAccessProfiles,
            warnings = warnings
        )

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

        // 4. Unprotected exported dynamic BroadcastReceivers on custom/app actions (graded by payload impact)
        checkDynamicReceivers(dex.dynamicReceivers, manifest, dynamicReceiverImpacts, warnings)

        return warnings.sortedWith(compareBy({ it.severity.ordinal }, { it.category }))
    }

    /**
     * Flag exported **ContentProviders** (`HIGH`) and non-framework exported **Services** (`MEDIUM`)
     * that lack BOTH a non-normal manifest permission AND DEX runtime caller/permission enforcement
     * on their implemented IPC entry points.
     */
    private fun checkUnprotectedProvidersAndServices(
        manifest: ManifestAnalysis,
        providerAccessProfiles: Map<String, ComponentAccessAnalyzer.ProviderAccessProfile>,
        serviceAccessProfiles: Map<String, ComponentAccessAnalyzer.ServiceAccessProfile>,
        warnings: MutableList<SecurityWarning>
    ) {
        for (prov in manifest.providers) {
            if (!prov.isExported || !prov.isEnabled) continue
            val profile = providerAccessProfiles[prov.name]
            if (profile != null) {
                if (profile.unguardedMethods.isEmpty()) continue
                val methodsDesc = profile.unguardedMethods.sorted().joinToString()
                val weakPerms = profile.weakPermissionMethods.values.distinct()
                val weakNote = if (weakPerms.isNotEmpty()) {
                    " Guarded only by normal-level permission ${weakPerms.joinToString()} (auto-granted to any app at install time)."
                } else {
                    " No manifest permission or runtime caller check guards: $methodsDesc."
                }
                warnings.add(
                    SecurityWarning(
                        severity = Severity.HIGH,
                        category = "UNPROTECTED_PROVIDER",
                        title = if (weakPerms.isNotEmpty()) {
                            "Exported ContentProvider guarded only by normal permission"
                        } else {
                            "Exported ContentProvider without permission"
                        },
                        description = "${prov.name.substringAfterLast('.')} (${prov.authority ?: "unknown authority"}) " +
                            "exposes unguarded IPC method(s) [$methodsDesc].$weakNote",
                        componentName = prov.name,
                        evidence = listOfNotNull(prov.authority, "unguarded=$methodsDesc").joinToString(" | ")
                    )
                )
            } else {
                val perms = listOfNotNull(prov.permission, prov.readPermission, prov.writePermission)
                val allWeakOrMissing = perms.isEmpty() || perms.all { isNormalPermission(it, manifest) }
                if (!allWeakOrMissing) continue
                val weakNote = if (perms.isNotEmpty()) {
                    " Guarded only by normal-level permission ${perms.distinct().joinToString()} (auto-granted to any app at install time)."
                } else {
                    " Any app can query or modify its data."
                }
                warnings.add(
                    SecurityWarning(
                        severity = Severity.HIGH,
                        category = "UNPROTECTED_PROVIDER",
                        title = if (perms.isNotEmpty()) {
                            "Exported ContentProvider guarded only by normal permission"
                        } else {
                            "Exported ContentProvider without permission"
                        },
                        description = "${prov.name.substringAfterLast('.')} (${prov.authority ?: "unknown authority"}) " +
                            "is exported without a non-normal read/write permission.$weakNote",
                        componentName = prov.name,
                        evidence = prov.authority
                    )
                )
            }
        }

        for (svc in manifest.services) {
            if (!svc.isExported || !svc.isEnabled) continue
            val svcPerm = svc.permission
            if (svcPerm != null && !isNormalPermission(svcPerm, manifest)) continue
            val actions = svc.intentFilters.flatMap { it.actions }
            if (actions.isNotEmpty() && actions.all { isStandardFrameworkServiceAction(it) }) continue

            val profile = serviceAccessProfiles[svc.name]
            if (profile != null && profile.unguardedEntries.isEmpty()) continue

            val entryNote = profile?.unguardedEntries?.takeIf { it.isNotEmpty() }?.let {
                " Unguarded entry point(s): ${it.sorted().joinToString()}."
            } ?: ""
            val permNote = if (svcPerm != null) {
                " Guarded only by normal-level permission $svcPerm (auto-granted at install time)."
            } else ""
            warnings.add(
                SecurityWarning(
                    severity = Severity.MEDIUM,
                    category = "UNPROTECTED_SERVICE",
                    title = "Exported Service without permission",
                    description = "${svc.name.substringAfterLast('.')} is exported without a non-normal android:permission " +
                        "or runtime caller check.$entryNote$permNote Any app can start or bind to this service.",
                    componentName = svc.name,
                    evidence = actions.takeIf { it.isNotEmpty() }?.joinToString()
                        ?: profile?.unguardedEntries?.sorted()?.joinToString()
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
        val activeActivityOrServiceSmali = buildSet {
            for (c in manifest.activities + manifest.services) {
                if (!c.isEnabled) continue
                add(javaToSmali(c.name))
                c.targetActivity?.let { add(javaToSmali(it)) }
            }
        }
        val disabledComponentSmali = buildSet {
            for (c in manifest.activities + manifest.services + manifest.receivers) {
                if (!c.isEnabled) add(javaToSmali(c.name))
            }
            for (p in manifest.providers) {
                if (!p.isEnabled) add(javaToSmali(p.name))
            }
        }

        fun isSubclassInHierarchy(cls: String, ancestor: String): Boolean {
            var cur: String? = cls
            val visited = mutableSetOf<String>()
            while (cur != null && visited.add(cur)) {
                if (cur == ancestor) return true
                cur = classHierarchy[cur]
            }
            return false
        }

        fun isUndeclaredActivityOrService(sourceClass: String): Boolean {
            val outer = if ('$' in sourceClass) sourceClass.substringBefore('$') + ";" else sourceClass
            if (outer in disabledComponentSmali) return true
            if (activeActivityOrServiceSmali.isEmpty() || classHierarchy.isEmpty()) return false
            val isActOrSvc = isSubclassInHierarchy(outer, "Landroid/app/Activity;") ||
                isSubclassInHierarchy(outer, "Landroid/app/Service;")
            if (!isActOrSvc) return false
            if (outer in activeActivityOrServiceSmali) return false
            return activeActivityOrServiceSmali.none { decl -> isSubclassInHierarchy(decl, outer) }
        }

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

                "INTENT_RESULT_PROXY" -> {
                    if (exportedComp == null) continue
                    if (isSignatureProtected(exportedComp.permission, manifest)) continue
                    if (seen.add("INTENT_RESULT_PROXY:${exportedComp.name}:${pattern.sourceMethod}")) {
                        val hasPrivateGrantProvider = manifest.providers.any { !it.isExported && it.grantUriPermissions }
                        val severity = if (hasPrivateGrantProvider) Severity.CRITICAL else Severity.HIGH
                        val grantNote = if (hasPrivateGrantProvider) {
                            " This app declares non-exported grantUriPermissions=true provider(s) that can be read/written via FLAG_GRANT_READ/WRITE_URI_PERMISSION."
                        } else ""
                        warnings.add(
                            SecurityWarning(
                                severity = severity,
                                category = "INTENT_RESULT_PROXY",
                                title = "Exported Activity echoes Intent via setResult()",
                                description = "Exported ${exportedComp.name.substringAfterLast('.')} returns an attacker-influenced " +
                                    "Intent through setResult(), enabling URI permission theft or result spoofing.$grantNote",
                                componentName = exportedComp.name,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "UNTRUSTED_PACKAGE_CODE_LOAD" -> {
                    if (seen.add("UNTRUSTED_PACKAGE_CODE_LOAD:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.CRITICAL,
                                category = "UNTRUSTED_PACKAGE_CODE_LOAD",
                                title = "Dynamic code loading from unverified package",
                                description = "${srcJava.substringAfterLast('.')} calls " +
                                    "createPackageContext() with CONTEXT_INCLUDE_CODE without verifying the target package's signing certificate, " +
                                    "allowing arbitrary code execution by an attacker-installed app.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "EXTERNAL_DEX_LOAD" -> {
                    if (seen.add("EXTERNAL_DEX_LOAD:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.CRITICAL,
                                category = "EXTERNAL_DEX_LOAD",
                                title = "Dynamic code loading from external/untrusted storage",
                                description = "${srcJava.substringAfterLast('.')} loads DEX/native code " +
                                    "from external storage or an untrusted path, enabling arbitrary code execution via file tampering.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "ARBITRARY_FILE_WRITE" -> {
                    if (exportedComp == null) continue
                    if (isSignatureProtected(exportedComp.permission, manifest)) continue
                    if (seen.add("ARBITRARY_FILE_WRITE:${exportedComp.name}:${pattern.sourceMethod}")) {
                        val severity = if (exportedComp.permission == null) Severity.CRITICAL else Severity.HIGH
                        warnings.add(
                            SecurityWarning(
                                severity = severity,
                                category = "ARBITRARY_FILE_WRITE",
                                title = "Arbitrary file write via incoming Intent/Uri",
                                description = "Exported ${exportedComp.name.substringAfterLast('.')} passes attacker-controlled " +
                                    "Intent/Uri path or filename data into a file-write sink without canonical-path validation, " +
                                    "allowing arbitrary app file overwrite.",
                                componentName = exportedComp.name,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "UNTRUSTED_URI_EXTERNAL_COPY" -> {
                    if (seen.add("UNTRUSTED_URI_EXTERNAL_COPY:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "UNTRUSTED_URI_EXTERNAL_COPY",
                                title = "Untrusted result Uri copied to external storage",
                                description = "${srcJava.substringAfterLast('.')}.onActivityResult() copies " +
                                    "a returned Uri from an implicit startActivityForResult() into external storage without validating " +
                                    "the URI scheme, allowing a malicious picker app to exfiltrate private app files via file:// URIs.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "CONTENT_PROVIDER_SQL_INJECTION" -> {
                    val provider = resolveProvider(pattern.sourceClass, providersBySmali, classHierarchy)
                    if (provider == null && providersBySmali.isNotEmpty() && classHierarchy.isNotEmpty()) continue
                    if (provider != null && !provider.isExported && !provider.grantUriPermissions) continue
                    val guardPerm = provider?.let { it.permission ?: it.readPermission ?: it.writePermission }
                    if (isSignatureProtected(guardPerm, manifest)) continue
                    if (seen.add("CONTENT_PROVIDER_SQL_INJECTION:${provider?.name ?: pattern.sourceClass}:${pattern.sourceMethod}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "CONTENT_PROVIDER_SQL_INJECTION",
                                title = "SQL injection in ContentProvider",
                                description = "Untrusted ContentProvider URI data in ${(provider?.name ?: smaliToJava(pattern.sourceClass)).substringAfterLast('.')} " +
                                    "is concatenated directly into a SQLite query/selection clause without parameterization or numeric parsing.",
                                componentName = provider?.name ?: smaliToJava(pattern.sourceClass),
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "WEAK_CRYPTO_ECB" -> {
                    if (seen.add("WEAK_CRYPTO_ECB:${pattern.sourceClass}:${pattern.sourceMethod}:${pattern.detail}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.MEDIUM,
                                category = "WEAK_CRYPTO_ECB",
                                title = "Insecure symmetric cipher mode (ECB)",
                                description = "${srcJava.substringAfterLast('.')} initializes a symmetric " +
                                    "Cipher in ECB mode (or bare block cipher defaulting to ECB), leaking plaintext block equality.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "HARDCODED_CRYPTO_KEY" -> {
                    if (seen.add("HARDCODED_CRYPTO_KEY:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "HARDCODED_CRYPTO_KEY",
                                title = "Hardcoded symmetric encryption key",
                                description = "${srcJava.substringAfterLast('.')} constructs a SecretKeySpec " +
                                    "from hardcoded constant bytes embedded in the APK, allowing trivial offline decryption.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "UNSAFE_DESERIALIZATION" -> {
                    if (seen.add("UNSAFE_DESERIALIZATION:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "UNSAFE_DESERIALIZATION",
                                title = "Unsafe deserialization gadget",
                                description = "${srcJava.substringAfterLast('.')} performs dangerous " +
                                    "reflection, file/command execution, or native pointer freeing on untrusted deserialized data.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "CREDENTIAL_LOG_LEAK" -> {
                    if (isUndeclaredActivityOrService(pattern.sourceClass)) continue
                    if (seen.add("CREDENTIAL_LOG_LEAK:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.MEDIUM,
                                category = "CREDENTIAL_LOG_LEAK",
                                title = "Credentials logged to Android logcat",
                                description = "${srcJava.substringAfterLast('.')} writes dynamic " +
                                    "password/credential values to Android system logs.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "HARDCODED_AUTH_CREDENTIALS" -> {
                    if (seen.add("HARDCODED_AUTH_CREDENTIALS:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "HARDCODED_AUTH_CREDENTIALS",
                                title = "Hardcoded authentication credentials",
                                description = "${srcJava.substringAfterLast('.')} validates user " +
                                    "credentials against hardcoded constants embedded in bytecode.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "TAINTED_PREF_NETWORK_URL" -> {
                    if (exportedComp == null) continue
                    if (isSignatureProtected(exportedComp.permission, manifest)) continue
                    if (seen.add("TAINTED_PREF_NETWORK_URL:${exportedComp.name}:${pattern.detail}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "TAINTED_PREF_NETWORK_URL",
                                title = "Attacker-controlled Intent/Uri hijacks network endpoint URL",
                                description = "Untrusted data from exported ${exportedComp.name.substringAfterLast('.')} " +
                                    "persists into SharedPreferences and flows into an HTTP/Retrofit request URL, " +
                                    "allowing credential or API traffic hijacking.",
                                componentName = exportedComp.name,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "SENSITIVE_DATA_IN_IMPLICIT_INTENT" -> {
                    if (isUndeclaredActivityOrService(pattern.sourceClass)) continue
                    if (seen.add("SENSITIVE_DATA_IN_IMPLICIT_INTENT:${pattern.sourceClass}:${pattern.sourceMethod}:${pattern.detail}")) {
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "SENSITIVE_DATA_IN_IMPLICIT_INTENT",
                                title = "Sensitive data sent via unprotected implicit Intent",
                                description = "${smaliToJava(pattern.sourceClass).substringAfterLast('.')} places sensitive " +
                                    "device, location, or credential data into an implicit Intent without pinning a target package/component " +
                                    "or requiring a receiver permission, allowing any app to intercept it.",
                                componentName = componentName ?: smaliToJava(pattern.sourceClass),
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "SENSITIVE_DATA_LEAK" -> {
                    if (isUndeclaredActivityOrService(pattern.sourceClass)) continue
                    if (seen.add("SENSITIVE_DATA_LEAK:${pattern.sourceClass}:${pattern.sourceMethod}:${pattern.detail}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "SENSITIVE_DATA_LEAK",
                                title = "Sensitive data leaked to log, SMS, or external storage",
                                description = "${srcJava.substringAfterLast('.')} leaks sensitive device identifier, " +
                                    "location, or password data to system logs, SMS, or plaintext external storage.",
                                componentName = componentName ?: srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "STATIC_CRYPTO_IV" -> {
                    if (seen.add("STATIC_CRYPTO_IV:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.MEDIUM,
                                category = "STATIC_CRYPTO_IV",
                                title = "Static hardcoded initialization vector (IV)",
                                description = "${srcJava.substringAfterLast('.')} initializes IvParameterSpec from " +
                                    "hardcoded constant bytes, making ciphertexts deterministic across identical plaintexts.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "PBE_CONSTANT_SALT" -> {
                    if (seen.add("PBE_CONSTANT_SALT:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.MEDIUM,
                                category = "PBE_CONSTANT_SALT",
                                title = "Hardcoded constant PBE salt",
                                description = "${srcJava.substringAfterLast('.')} derives a password-based encryption key " +
                                    "using a hardcoded constant salt, enabling precomputed dictionary attacks.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "INSECURE_TRUST_MANAGER" -> {
                    if (seen.add("INSECURE_TRUST_MANAGER:${pattern.sourceClass}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "INSECURE_TRUST_MANAGER",
                                title = "Custom X509TrustManager accepts all TLS certificates",
                                description = "${srcJava.substringAfterLast('.')} implements X509TrustManager.checkServerTrusted() " +
                                    "without certificate validation or throwing CertificateException, allowing active MITM attacks.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "INSECURE_HOSTNAME_VERIFIER" -> {
                    if (seen.add("INSECURE_HOSTNAME_VERIFIER:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "INSECURE_HOSTNAME_VERIFIER",
                                title = "TLS hostname verification disabled",
                                description = "${srcJava.substringAfterLast('.')} accepts any TLS server hostname " +
                                    "without verification, allowing MITM attacks with any trusted certificate.",
                                componentName = srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "UNSAFE_INTENT_URI_SCHEME" -> {
                    if (seen.add("UNSAFE_INTENT_URI_SCHEME:${pattern.sourceClass}:${pattern.sourceMethod}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "UNSAFE_INTENT_URI_SCHEME",
                                title = "Unsafe intent:// URI parsing and launch",
                                description = "${srcJava.substringAfterLast('.')} parses an untrusted intent:// URI via " +
                                    "Intent.parseUri() and launches it without stripping the component / requiring CATEGORY_BROWSABLE " +
                                    "or validating the target package, allowing access to private components or extra theft.",
                                componentName = componentName ?: srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "WORLD_ACCESSIBLE_STORAGE" -> {
                    if (seen.add("WORLD_ACCESSIBLE_STORAGE:${pattern.sourceClass}:${pattern.sourceMethod}:${pattern.detail}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        warnings.add(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "WORLD_ACCESSIBLE_STORAGE",
                                title = "World-readable or world-writable app storage",
                                description = "${srcJava.substringAfterLast('.')} opens app storage with MODE_WORLD_READABLE " +
                                    "or MODE_WORLD_WRITEABLE, exposing private data to other apps on the device.",
                                componentName = componentName ?: srcJava,
                                sourceClass = pattern.sourceClass,
                                evidence = pattern.detail
                            )
                        )
                    }
                }

                "WEBVIEW_EXTERNAL_STORAGE_LOAD" -> {
                    if (isUndeclaredActivityOrService(pattern.sourceClass)) continue
                    if (seen.add("WEBVIEW_EXTERNAL_STORAGE_LOAD:${pattern.sourceClass}:${pattern.sourceMethod}:${pattern.detail}")) {
                        val srcJava = smaliToJava(pattern.sourceClass)
                        val hasUniversal = matchesClassOrOuter(pattern.sourceClass, universalFileAccessClasses)
                        val hasJs = matchesClassOrOuter(pattern.sourceClass, jsEnabledClasses)
                        val hasBridge = matchesClassOrOuter(pattern.sourceClass, webViewBridgeHostClasses)
                        val severity = if (hasUniversal || hasBridge || hasJs) Severity.CRITICAL else Severity.HIGH
                        warnings.add(
                            SecurityWarning(
                                severity = severity,
                                category = "WEBVIEW_EXTERNAL_STORAGE_LOAD",
                                title = "WebView loads file:// content from external storage",
                                description = "${srcJava.substringAfterLast('.')} loads a file:// URL from world-writable " +
                                    "external storage into WebView, enabling local script injection and private file theft.",
                                componentName = componentName ?: srcJava,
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
        dynamicReceiverImpacts: Map<String, ComponentAccessAnalyzer.DynamicReceiverImpact>,
        warnings: MutableList<SecurityWarning>
    ) {
        val seen = mutableSetOf<String>()
        for (rec in dynamicReceivers) {
            if (rec.isExported == false) continue
            // On targetSdk >= 34, Android rejects flagless dynamic registration for non-system actions
            if (rec.isExported == null && manifest.targetSdkVersion >= 34) continue
            if (rec.permission != null && !isNormalPermission(rec.permission, manifest)) continue
            val customActions = rec.actions.filter { !isSystemOrOemBroadcast(it) }
            if (customActions.isEmpty()) continue

            val impact = ComponentAccessAnalyzer.dynamicReceiverKey(rec)?.let { dynamicReceiverImpacts[it] }
            if (impact?.hasRuntimeGuard == true) continue

            val key = "${rec.registeringClass}|${rec.receiverClass.orEmpty()}|${rec.receiverClassId?.toString().orEmpty()}|${customActions.joinToString(",")}"
            if (!seen.add(key)) continue

            val regJava = smaliToJava(rec.registeringClass)
            val severity = when {
                impact != null -> if (impact.readsIncomingPayload) Severity.HIGH else Severity.MEDIUM
                rec.isExported == true -> Severity.HIGH
                else -> Severity.MEDIUM
            }
            val flagDesc = if (rec.isExported == true) "with RECEIVER_EXPORTED" else "without RECEIVER_NOT_EXPORTED"
            val impactNote = when {
                impact?.readsIncomingPayload == true ->
                    " onReceive() reads attacker-controlled Intent extras/data from forged broadcasts."
                impact != null ->
                    " Action-only handler (no Intent extras/data read); any app can send forged broadcasts to trigger it while active."
                else ->
                    " Any app can send forged broadcasts to trigger it while active."
            }
            warnings.add(
                SecurityWarning(
                    severity = severity,
                    category = "EXPORTED_DYNAMIC_RECEIVER",
                    title = "Unprotected dynamic BroadcastReceiver",
                    description = "${regJava.substringAfterLast('.')} dynamically registers a receiver $flagDesc " +
                        "and no non-normal permission guard for custom action(s): ${customActions.joinToString()}.$impactNote",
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
     *    - Symmetric bidirectional explicit Intent, custom-action (manifest + dynamic receiver),
     *      `sharedUserId`, and ContentResolver edges between apps (never matching incoming
     *      `get*Extra()` reads, raw URI strings, or generic `ACTION_VIEW`/`SEND`).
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

        val allThisComponents = (manifest.activities + manifest.services + manifest.receivers).filter { it.isEnabled }
        val allThisComponentsByName = allThisComponents.associateBy { it.name }
        val thisExportedComponents = allThisComponents.filter { it.isExported }
        val thisExportedComponentsByName = thisExportedComponents.associateBy { it.name }

        val customExtrasByThisComp = mutableMapOf<String, MutableSet<String>>()
        for (extra in dex.intentExtras) {
            val key = extra.extraKey
            if (key.isEmpty() || CrossAppSummary.isStandardExtraKey(key)) continue
            val srcComp = smaliToJava(extra.sourceClass).substringBefore('$')
            customExtrasByThisComp.getOrPut(srcComp) { linkedSetOf() }.add(key)
        }

        val customActionToComponents = mutableMapOf<String, MutableList<ExportedComponent>>()
        val genericActionToComponents = mutableMapOf<String, MutableList<Pair<ExportedComponent, Set<String>>>>()
        val compMimeTypes = mutableMapOf<String, MutableSet<String>>()
        for (comp in thisExportedComponents) {
            val compExtras = linkedSetOf<String>()
            customExtrasByThisComp[comp.name]?.let { compExtras.addAll(it) }
            comp.targetActivity?.let { customExtrasByThisComp[it]?.let { s -> compExtras.addAll(s) } }

            for (filter in comp.intentFilters) {
                val requiresDataScheme = filter.dataSchemes.isNotEmpty()
                for (act in filter.actions) {
                    if (!isGenericStandardAction(act)) {
                        customActionToComponents.getOrPut(act) { mutableListOf() }.add(comp)
                    } else if (act != "android.intent.action.MAIN" && !requiresDataScheme && compExtras.isNotEmpty()) {
                        genericActionToComponents.getOrPut(act) { mutableListOf() }.add(comp to compExtras)
                        compMimeTypes.getOrPut("${comp.name}|$act") { linkedSetOf() }.addAll(filter.mimeTypes)
                    }
                }
            }
        }
        val customActionToDynReceivers = mutableMapOf<String, MutableList<DynamicReceiverInfo>>()
        for (rec in dex.dynamicReceivers) {
            if (rec.isExported == false) continue
            if (rec.isExported == null && manifest.targetSdkVersion >= 34) continue
            for (act in rec.actions) {
                if (!isGenericStandardAction(act)) {
                    customActionToDynReceivers.getOrPut(act) { mutableListOf() }.add(rec)
                }
            }
        }

        val thisProviderByAuth = mutableMapOf<String, ProviderComponent>()
        for (prov in manifest.providers) {
            if (!prov.isExported || !prov.isEnabled) continue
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
        val otherByCustomAction = mutableMapOf<String, MutableList<CrossAppSummary>>()
        for (other in otherApps) {
            if (other.packageName == manifest.packageName) continue
            for (auth in other.exportedAuthorities) {
                otherByAuthority.getOrPut(auth) { mutableListOf() }.add(other)
            }
            for (act in other.exportedCustomActions) {
                if (!isGenericStandardAction(act)) {
                    otherByCustomAction.getOrPut(act) { mutableListOf() }.add(other)
                }
            }
        }

        // --- Inbound edges & privilege-bypass chains from otherApps -> this app ---
        for (other in otherApps) {
            if (other.packageName == manifest.packageName) continue
            val otherPerms = other.requestedPermissions.toSet()
            val sharesUid = manifest.sharedUserId != null && other.sharedUserId == manifest.sharedUserId

            // A. Verified outgoing Intents from otherApp targeting this app's components or dynamic receivers
            for (out in other.outgoingIntents) {
                if (out.targetPackage != null && out.targetPackage != manifest.packageName) continue

                val matchedTargets = linkedSetOf<ExportedComponent>()
                val sharedExtrasByTarget = mutableMapOf<String, List<String>>()
                out.targetComponent?.let { tc ->
                    val packageMatches = out.targetPackage == manifest.packageName ||
                        (out.targetPackage == null && tc.startsWith("${manifest.packageName}."))
                    if (packageMatches) {
                        val comp = if (sharesUid && out.targetPackage == manifest.packageName) {
                            allThisComponentsByName[tc]
                        } else {
                            thisExportedComponentsByName[tc]
                        }
                        comp?.let { matchedTargets.add(it) }
                    }
                }
                if (matchedTargets.isEmpty() && out.action != null && !isGenericStandardAction(out.action)) {
                    customActionToComponents[out.action]?.let { matchedTargets.addAll(it) }
                }
                if (matchedTargets.isEmpty() && out.targetPackage == null && out.targetComponent == null &&
                    out.action != null && isGenericStandardAction(out.action) && out.action != "android.intent.action.MAIN"
                ) {
                    val outCustomExtras = out.extraKeys.filter { !CrossAppSummary.isStandardExtraKey(it) }.toSet()
                    if (outCustomExtras.isNotEmpty()) {
                        for ((comp, compExtras) in genericActionToComponents[out.action].orEmpty()) {
                            val shared = outCustomExtras.intersect(compExtras)
                            if (shared.isEmpty()) continue
                            val mimes = compMimeTypes["${comp.name}|${out.action}"].orEmpty()
                            if (!mimeTypesCompatible(out.mimeType, mimes)) continue
                            matchedTargets.add(comp)
                            sharedExtrasByTarget[comp.name] = shared.sorted()
                        }
                    }
                }

                // Match dynamically registered BroadcastReceivers on custom actions
                val matchedDynReceivers = if (out.action != null && !isGenericStandardAction(out.action)) {
                    customActionToDynReceivers[out.action].orEmpty()
                } else emptyList()

                if (matchedTargets.isEmpty() && matchedDynReceivers.isEmpty()) continue

                for (rec in matchedDynReceivers) {
                    val targetName = smaliToJava(rec.registeringClass)
                    val linkKey = "IN_DYN|${other.packageName}|${out.sourceClass}|$targetName|${out.action.orEmpty()}"
                    if (seenLinks.add(linkKey)) {
                        ipcLinks.add(
                            CrossAppIpcLink(
                                otherPackage = other.packageName,
                                otherAppName = other.appName,
                                direction = "INBOUND_INTENT",
                                summary = "${other.appName} → ${targetName.substringAfterLast('.')} (dynamic receiver)",
                                detail = "${smaliToJava(out.sourceClass).substringAfterLast('.')} calls ${out.launchMethod}()" +
                                    (out.action?.let { " [$it]" } ?: "")
                            )
                        )
                    }
                }

                for (target in matchedTargets) {
                    val uidNote = if (!target.isExported && sharesUid) " [sharedUserId]" else ""
                    val extraNote = sharedExtrasByTarget[target.name]?.takeIf { it.isNotEmpty() }
                        ?.let { " (extra=${it.joinToString(",")})" } ?: ""
                    val linkKey = "IN_INTENT|${other.packageName}|${out.sourceClass}|${target.name}|${out.action.orEmpty()}"
                    if (seenLinks.add(linkKey)) {
                        ipcLinks.add(
                            CrossAppIpcLink(
                                otherPackage = other.packageName,
                                otherAppName = other.appName,
                                direction = "INBOUND_INTENT",
                                summary = "${other.appName} → ${target.name.substringAfterLast('.')}",
                                detail = "${smaliToJava(out.sourceClass).substringAfterLast('.')} calls ${out.launchMethod}()" +
                                    (out.action?.let { " [$it]" } ?: "") + extraNote + uidNote
                            )
                        )
                    }

                    // Privilege-boundary check: target requires a non-normal permission that otherApp holds,
                    // AND otherApp invokes it from an unprotected exported entry point!
                    if (!target.isExported) continue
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

        // --- Outbound IPC Graph edges from this app -> otherApps (explicit, custom action, or generic action + custom extra) ---
        for (out in dex.outgoingIntents) {
            val matchedOthers = linkedSetOf<Pair<CrossAppSummary, String?>>() // (other, extraNote)
            val explicitTarget = out.targetPackage?.takeIf { it != manifest.packageName }?.let { otherByPackage[it] }
            if (explicitTarget != null) {
                matchedOthers.add(explicitTarget to null)
            } else if (out.targetPackage == null && out.action != null && !isGenericStandardAction(out.action)) {
                otherByCustomAction[out.action]?.forEach { matchedOthers.add(it to null) }
            } else if (out.targetPackage == null && out.targetComponent == null &&
                out.action != null && isGenericStandardAction(out.action) && out.action != "android.intent.action.MAIN"
            ) {
                val outCustomExtras = out.extraKeys.filter { !CrossAppSummary.isStandardExtraKey(it) }.toSet()
                if (outCustomExtras.isNotEmpty()) {
                    for (other in otherApps) {
                        if (other.packageName == manifest.packageName) continue
                        for (target in other.exportedGenericActionTargets) {
                            if (out.action !in target.actions) continue
                            val shared = outCustomExtras.intersect(target.customExtraKeys.toSet())
                            if (shared.isEmpty()) continue
                            if (!mimeTypesCompatible(out.mimeType, target.mimeTypes)) continue
                            matchedOthers.add(other to " (extra=${shared.sorted().joinToString(",")})")
                            break
                        }
                    }
                }
            }
            for ((targetOther, extraNote) in matchedOthers) {
                val targetLabel = out.targetComponent?.substringAfterLast('.') ?: out.action ?: targetOther.appName
                val linkKey = "OUT_INTENT|${targetOther.packageName}|${out.sourceClass}|$targetLabel"
                if (seenLinks.add(linkKey)) {
                    ipcLinks.add(
                        CrossAppIpcLink(
                            otherPackage = targetOther.packageName,
                            otherAppName = targetOther.appName,
                            direction = "OUTBOUND_INTENT",
                            summary = "${smaliToJava(out.sourceClass).substringAfterLast('.')} → ${targetOther.appName} ($targetLabel)",
                            detail = "${out.launchMethod}()" + (out.action?.let { " [$it]" } ?: "") + (extraNote ?: "")
                        )
                    )
                }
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
                val linkKey = "OUT_PROV|${targetOther.packageName}|$auth|${q.operation}"
                if (seenLinks.add(linkKey)) {
                    ipcLinks.add(
                        CrossAppIpcLink(
                            otherPackage = targetOther.packageName,
                            otherAppName = targetOther.appName,
                            direction = "OUTBOUND_PROVIDER",
                            summary = "${q.operation}() → ${targetOther.appName} ($auth)",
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

    private fun mimeTypesCompatible(senderMime: String?, targetMimes: Collection<String>): Boolean {
        if (senderMime.isNullOrEmpty() || targetMimes.isEmpty()) return true
        val sLow = senderMime.lowercase()
        val sType = sLow.substringBefore('/')
        return targetMimes.any { raw ->
            val tLow = raw.lowercase()
            tLow == "*/*" || tLow == sLow ||
                (tLow.endsWith("/*") && tLow.substringBefore('/') == sType) ||
                (sLow.endsWith("/*") && tLow.substringBefore('/') == sType)
        }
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
