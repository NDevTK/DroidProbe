package com.droidprobe.app.analysis

import com.droidprobe.app.analysis.observers.DetectedFinding
import com.droidprobe.app.data.model.CrossAppAnalysisResult
import com.droidprobe.app.data.model.CrossAppIpcLink
import com.droidprobe.app.data.model.CrossAppOutgoingIntent
import com.droidprobe.app.data.model.CrossAppSummary
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.DynamicReceiverInfo
import com.droidprobe.app.data.model.FileProviderInfo
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.SecurityWarning
import com.droidprobe.app.data.model.SecurityWarning.Severity
import com.droidprobe.app.data.model.WebViewBridgeInfo

/**
 * High-signal security finding grader, manifest boundary analyzer, and cross-app IPC graph builder.
 *
 * Strictly separates verified privilege-boundary vulnerabilities ([SecurityWarning]) from
 * informational cross-app reconnaissance edges ([CrossAppIpcLink]), avoiding noisy pattern-matching
 * or hypothetical manifest-only alerts.
 */
class SecurityAnalyzer {

    fun gradeFindings(
        manifest: ManifestAnalysis,
        detected: List<DetectedFinding>,
        fileProviderPaths: List<FileProviderInfo>,
        dynamicReceivers: List<DynamicReceiverInfo>,
        webViewBridges: List<WebViewBridgeInfo>
    ): List<SecurityWarning> {
        val warnings = LinkedHashMap<String, SecurityWarning>()

        fun addWarning(w: SecurityWarning) {
            val key = "${w.category}|${w.componentName.orEmpty()}|${w.sourceClass.orEmpty()}|${w.title}"
            warnings.putIfAbsent(key, w)
        }

        val sigPermissions = manifest.customPermissionProtectionLevels
            .filterValues { it.contains("signature", ignoreCase = true) }
            .keys

        // Index component permissions for boundary checks
        val compPermissions = HashMap<String, String?>()
        val exportedComps = HashSet<String>()
        for (c in manifest.activities + manifest.services + manifest.receivers) {
            if (!c.isEnabled) continue
            compPermissions[c.name] = c.permission
            if (c.isExported) exportedComps.add(c.name)
        }
        for (p in manifest.providers) {
            if (!p.isEnabled) continue
            compPermissions[p.name] = p.permission ?: p.writePermission ?: p.readPermission
            if (p.isExported) exportedComps.add(p.name)
        }

        // 1. Grade bytecode-verified findings from SecurityFindingObserver
        for (f in detected) {
            val perm = f.componentName?.let { compPermissions[it] }
            val isSignatureProtected = perm != null && (perm in sigPermissions || perm.startsWith("android.permission."))
            val isNonExportedComp = f.componentName != null && f.componentName in compPermissions && f.componentName !in exportedComps
            // Attacker-input IPC sinks on a non-exported or signature-protected component are not directly reachable by external apps
            // (ContentProvider SQL injection remains valid on exported signature-protected providers because authorized clients still pass untrusted query strings).
            if (f.category in IPC_ATTACKER_CATEGORIES && (isNonExportedComp || (isSignatureProtected && f.category != "CONTENT_PROVIDER_SQL_INJECTION"))) continue

            val severity = when (f.category) {
                "INTENT_REDIRECTION", "URI_PERMISSION_GRANT_PROXY", "COMMAND_INJECTION",
                "UNSAFE_DESERIALIZATION", "CONTENT_PROVIDER_SQL_INJECTION", "SQL_INJECTION",
                "PATH_TRAVERSAL", "ARBITRARY_FILE_WRITE", "INSECURE_TRUST_MANAGER",
                "INSECURE_HOSTNAME_VERIFIER", "WEBVIEW_UNIVERSAL_FILE_ACCESS",
                "WEBVIEW_SSL_ERROR_PROCEED", "PRIVILEGED_SMS_INJECTION" -> Severity.CRITICAL

                "WEAK_CRYPTO_ALGORITHM", "ECB_CIPHER_MODE", "HARDCODED_CRYPTO_KEY",
                "STATIC_IV", "WEAK_PBE_PARAMETERS", "WEAK_KEY_SIZE", "PREDICTABLE_PRNG_SEED",
                "INSECURE_RANDOM", "HARDCODED_KEYSTORE_PASSWORD", "CREDENTIAL_LOG_LEAK",
                "SENSITIVE_DATA_LEAK", "SENSITIVE_DATA_IN_IMPLICIT_INTENT",
                "CLEARTEXT_HTTP_DATA_LEAK", "WEBVIEW_URL_INJECTION", "INTENT_RESULT_PROXY",
                "UNSAFE_REFLECTION", "UNTRUSTED_URI_EXTERNAL_COPY",
                "BROKEN_PERMISSION_CHECK", "UNSAFE_PENDING_INTENT", "IMPLICIT_SERVICE_START",
                "EXTERNAL_STORAGE_APK_INSTALL", "RAW_SQL_INJECTION",
                "WORLD_READABLE_WRITABLE_STORAGE", "UNVERIFIED_SSL_SOCKET",
                "WEAK_TLS_PROTOCOL" -> Severity.HIGH

                "WEAK_MAC_ALGORITHM", "STICKY_BROADCAST", "WEAK_CUSTOM_PERMISSION" -> Severity.MEDIUM
                else -> Severity.MEDIUM
            }

            addWarning(
                SecurityWarning(
                    severity = severity,
                    category = f.category,
                    title = f.title,
                    description = f.description,
                    componentName = f.componentName,
                    sourceClass = f.sourceClass,
                    evidence = f.evidence
                )
            )
        }

        // 2. High-signal FileProvider over-broad root-path exposure
        for (fp in fileProviderPaths) {
            if (fp.pathType == "root-path") {
                addWarning(
                    SecurityWarning(
                        severity = Severity.HIGH,
                        category = "FILE_PROVIDER_ROOT_PATH",
                        title = "FileProvider Exposes Device Root (<root-path>)",
                        description = "FileProvider authority '${fp.authority}' defines <root-path name=\"${fp.name}\" path=\"${fp.path}\">, enabling URI grants to arbitrary filesystem locations.",
                        componentName = fp.authority,
                        evidence = "<root-path name=\"${fp.name}\" path=\"${fp.path}\"/>"
                    )
                )
            }
        }

        // 3. Exported ContentProvider with grantUriPermissions and no read/write permission
        for (p in manifest.providers) {
            if (!p.isEnabled || !p.isExported) continue
            val unprotectedRead = p.permission == null && p.readPermission == null
            val unprotectedWrite = p.permission == null && p.writePermission == null
            if (p.grantUriPermissions && (unprotectedRead || unprotectedWrite)) {
                addWarning(
                    SecurityWarning(
                        severity = Severity.HIGH,
                        category = "EXPORTED_PROVIDER_GRANT_URI",
                        title = "Unprotected Exported Provider Grants URI Permissions",
                        description = "Exported ContentProvider ${p.name} (${p.authority ?: "unknown"}) allows grantUriPermissions without read/write permission enforcement.",
                        componentName = p.name,
                        evidence = "exported=true grantUriPermissions=true authority=${p.authority}"
                    )
                )
            }
        }

        // 3b. Exported component guarded by a weak (normal-level) or undefined self-namespaced custom permission
        val normalCustomPerms = manifest.customPermissionProtectionLevels
            .filterValues { it.equals("normal", ignoreCase = true) }
            .keys
        val pkgPrefix = manifest.packageName.takeIf { it.isNotEmpty() }?.let { "$it." }
        val definedCustomPerms = manifest.customPermissionProtectionLevels.keys + manifest.customPermissions
        for ((compName, permName) in compPermissions) {
            if (compName !in exportedComps || permName == null) continue
            if (permName in normalCustomPerms) {
                addWarning(
                    SecurityWarning(
                        severity = Severity.MEDIUM,
                        category = "WEAK_CUSTOM_PERMISSION",
                        title = "Exported Component Protected by Normal-Level Permission",
                        description = "Exported component $compName is guarded by custom permission '$permName' with protectionLevel=\"normal\", which Android automatically grants to any requesting app at install time.",
                        componentName = compName,
                        evidence = "exported=true permission=$permName (protectionLevel=normal)"
                    )
                )
            } else if (pkgPrefix != null &&
                permName.startsWith(pkgPrefix) &&
                permName !in definedCustomPerms
            ) {
                addWarning(
                    SecurityWarning(
                        severity = Severity.MEDIUM,
                        category = "WEAK_CUSTOM_PERMISSION",
                        title = "Exported Component Protected by Undefined Custom Permission",
                        description = "Exported component $compName requires custom permission '$permName' under this app's package namespace, but no matching <permission> is declared in AndroidManifest.xml. Any third-party app can define this permission with protectionLevel=\"normal\" to gain access.",
                        componentName = compName,
                        evidence = "exported=true permission=$permName (undefined in manifest)"
                    )
                )
            }
        }

        // 4. Unprotected dynamically registered BroadcastReceiver explicitly exported with custom actions
        for (rec in dynamicReceivers) {
            val explicitlyExported = rec.isExported == true || (rec.isExported == null && manifest.targetSdkVersion in 1..33)
            val customActs = rec.actions.filter { !it.startsWith("android.") && !it.startsWith("androidx.") }
            if (explicitlyExported && rec.permission == null && customActs.isNotEmpty()) {
                addWarning(
                    SecurityWarning(
                        severity = Severity.MEDIUM,
                        category = "UNPROTECTED_DYNAMIC_RECEIVER",
                        title = "Unprotected Exported Dynamic Receiver",
                        description = "Dynamically registered receiver ${rec.receiverClass ?: rec.registeringClass} accepts broadcasts (${customActs.joinToString()}) without a sender permission.",
                        componentName = rec.receiverClass,
                        sourceClass = rec.registeringClass,
                        evidence = "registerReceiver(${customActs.joinToString()}, permission=null)"
                    )
                )
            }
        }

        // 5. Exposed WebView JS bridge in exported component
        for (bridge in webViewBridges) {
            if (bridge.jsObjectName != null && bridge.exposedMethods.isNotEmpty()) {
                val hostJava = bridge.hostClass.removePrefix("L").removeSuffix(";").replace('/', '.').substringBefore('$')
                if (hostJava in exportedComps) {
                    addWarning(
                        SecurityWarning(
                            severity = Severity.MEDIUM,
                            category = "WEBVIEW_JS_BRIDGE",
                            title = "WebView JavaScript Bridge Exposed (${bridge.jsObjectName})",
                            description = "Exported component $hostJava exposes ${bridge.exposedMethods.size} @JavascriptInterface method(s) as window.${bridge.jsObjectName}.",
                            componentName = hostJava,
                            sourceClass = bridge.hostClass,
                            evidence = "addJavascriptInterface(${bridge.bridgeClass}, \"${bridge.jsObjectName}\"): ${bridge.exposedMethods.joinToString()}"
                        )
                    )
                }
            }
        }

        return warnings.values.sortedWith(compareBy({ it.severity.ordinal }, { it.category }, { it.title }))
    }

    /**
     * Computes bidirectional verified cross-app IPC links and privilege-boundary vulnerability warnings
     * against compact [CrossAppSummary] projections of other analyzed apps.
     */
    fun analyzeCrossApp(
        manifest: ManifestAnalysis,
        dex: DexAnalysis,
        otherApps: List<CrossAppSummary>
    ): CrossAppAnalysisResult {
        if (otherApps.isEmpty()) return CrossAppAnalysisResult(emptyList(), emptyList())

        val self = CrossAppSummary.fromAnalysis(manifest, manifest.packageName, dex)
        val links = LinkedHashSet<CrossAppIpcLink>()
        val warnings = LinkedHashMap<String, SecurityWarning>()

        fun addWarn(w: SecurityWarning) {
            val k = "${w.category}|${w.componentName.orEmpty()}|${w.title}"
            warnings.putIfAbsent(k, w)
        }

        val selfProtectedComps = buildProtectedComponentMap(manifest)
        val selfExportedComps = (manifest.activities + manifest.services + manifest.receivers)
            .filter { it.isEnabled && it.isExported }
            .map { it.name }
            .toSet()

        for (other in otherApps) {
            if (other.packageName == manifest.packageName) continue

            // A. Outbound Intents: self -> other
            for (out in self.outgoingIntents) {
                val matchReason = matchOutgoingIntentToTarget(out, other) ?: continue
                links.add(
                    CrossAppIpcLink(
                        otherPackage = other.packageName,
                        otherAppName = other.appName,
                        direction = "OUTBOUND_INTENT",
                        summary = "${out.launchMethod} -> ${other.packageName}",
                        detail = "$matchReason (from ${shortClass(out.sourceClass)})"
                    )
                )
                if (out.carriesIncomingData && out.sourceExportedComponent != null) {
                    addWarn(
                        SecurityWarning(
                            severity = Severity.HIGH,
                            category = "CROSS_APP_REDIRECT_CHAIN",
                            title = "Cross-App Intent Forwarding to ${other.appName}",
                            description = "Unprotected exported component ${out.sourceExportedComponent} forwards attacker-controlled Intent data via ${out.launchMethod} to ${other.packageName} ($matchReason).",
                            componentName = out.sourceExportedComponent,
                            sourceClass = out.sourceClass,
                            evidence = "${out.launchMethod} -> ${other.packageName} ($matchReason)"
                        )
                    )
                }
            }

            // B. Inbound Intents: other -> self
            for (inc in other.outgoingIntents) {
                val matchReason = matchOutgoingIntentToTarget(inc, self) ?: continue
                links.add(
                    CrossAppIpcLink(
                        otherPackage = other.packageName,
                        otherAppName = other.appName,
                        direction = "INBOUND_INTENT",
                        summary = "${other.packageName} ${inc.launchMethod} -> ${manifest.packageName}",
                        detail = "$matchReason (from ${other.packageName}/${shortClass(inc.sourceClass)})"
                    )
                )
                val targetComp = inc.targetComponent
                val requiredPerm = targetComp?.let { selfProtectedComps[it] }
                if (inc.sourceExportedComponent != null && requiredPerm != null && requiredPerm in other.requestedPermissions) {
                    addWarn(
                        SecurityWarning(
                            severity = Severity.HIGH,
                            category = "CROSS_APP_PERMISSION_BYPASS",
                            title = "Cross-App Permission Re-Delegation via ${other.appName}",
                            description = "Unprotected exported component ${inc.sourceExportedComponent} in ${other.packageName} (which holds $requiredPerm) invokes permission-protected component $targetComp.",
                            componentName = targetComp,
                            evidence = "${other.packageName}/${inc.sourceExportedComponent} -> $targetComp (perm=$requiredPerm)"
                        )
                    )
                }
            }

            // C. Outbound ContentProvider access: self -> other
            for (acc in self.providerAccesses) {
                if (acc.authority in other.exportedAuthorities) {
                    links.add(
                        CrossAppIpcLink(
                            otherPackage = other.packageName,
                            otherAppName = other.appName,
                            direction = "OUTBOUND_PROVIDER",
                            summary = "ContentResolver.${acc.operation} -> ${acc.authority}",
                            detail = "Accesses provider authority '${acc.authority}' in ${other.packageName} from ${shortClass(acc.sourceClass)}"
                        )
                    )
                }
            }

            // D. Inbound ContentProvider access: other -> self
            for (acc in other.providerAccesses) {
                if (acc.authority in self.exportedAuthorities) {
                    links.add(
                        CrossAppIpcLink(
                            otherPackage = other.packageName,
                            otherAppName = other.appName,
                            direction = "INBOUND_PROVIDER",
                            summary = "${other.packageName} ${acc.operation} -> ${acc.authority}",
                            detail = "${other.packageName} (${shortClass(acc.sourceClass)}) accesses provider authority '${acc.authority}'"
                        )
                    )
                    val prov = manifest.providers.firstOrNull {
                        it.isEnabled && it.authority?.split(';')?.any { a -> a.trim() == acc.authority } == true
                    }
                    val reqPerm = prov?.permission ?: prov?.readPermission ?: prov?.writePermission
                    if (acc.sourceExportedComponent != null && reqPerm != null && reqPerm in other.requestedPermissions && prov != null) {
                        addWarn(
                            SecurityWarning(
                                severity = Severity.HIGH,
                                category = "CROSS_APP_PERMISSION_BYPASS",
                                title = "Provider Permission Re-Delegation via ${other.appName}",
                                description = "Unprotected exported component ${acc.sourceExportedComponent} in ${other.packageName} queries permission-protected provider '${acc.authority}' ($reqPerm).",
                                componentName = prov.name,
                                evidence = "${other.packageName}/${acc.sourceExportedComponent} -> content://${acc.authority}"
                            )
                        )
                    }
                }
            }

            // E. Cross-App Task Hijacking (StrandHogg)
            for (aff in other.activityAffinities) {
                if (aff.taskAffinity == manifest.packageName &&
                    (aff.allowTaskReparenting || aff.launchMode == "singleTask") &&
                    (self.sharedUserId == null || self.sharedUserId != other.sharedUserId)
                ) {
                    addWarn(
                        SecurityWarning(
                            severity = Severity.HIGH,
                            category = "CROSS_APP_TASK_HIJACKING",
                            title = "Cross-App Task Affinity Collision with ${other.appName}",
                            description = "${other.packageName}/${aff.activityName} sets taskAffinity=\"${aff.taskAffinity}\" (launchMode=${aff.launchMode}, reparent=${aff.allowTaskReparenting}), matching this app's task.",
                            componentName = aff.activityName,
                            evidence = "${other.packageName}/${aff.activityName} taskAffinity=${aff.taskAffinity}"
                        )
                    )
                }
            }

            // F. Cross-App Custom Action Priority Interception
            for ((act, otherPri) in other.exportedActivityActionPriorities) {
                val selfPri = self.internalActivityActionPriorities[act] ?: continue
                if (otherPri > selfPri) {
                    addWarn(
                        SecurityWarning(
                            severity = Severity.MEDIUM,
                            category = "CROSS_APP_INTENT_HIJACKING",
                            title = "Higher-Priority Intent Filter in ${other.appName}",
                            description = "${other.packageName} registers exported priority=$otherPri for custom action '$act' (vs this app's priority=$selfPri).",
                            componentName = act,
                            evidence = "action=$act selfPri=$selfPri otherPri=$otherPri (${other.packageName})"
                        )
                    )
                }
            }
        }

        // Suppress unused-variable warning cleanly while validating exported components if needed
        @Suppress("UNUSED_EXPRESSION")
        selfExportedComps

        return CrossAppAnalysisResult(
            warnings = warnings.values.sortedWith(compareBy({ it.severity.ordinal }, { it.category })),
            ipcLinks = links.toList()
        )
    }

    private fun matchOutgoingIntentToTarget(out: CrossAppOutgoingIntent, target: CrossAppSummary): String? {
        // 1. Explicit package match
        if (out.targetPackage != null) {
            if (out.targetPackage != target.packageName) return null
            return if (out.targetComponent != null) {
                "Explicit target ${out.targetComponent}"
            } else if (out.action != null) {
                "Explicit package ${target.packageName} action=${out.action}"
            } else {
                "Explicit package ${target.packageName}"
            }
        }

        // 2. Explicit component class matching target package prefix
        if (out.targetComponent != null && out.targetComponent.startsWith("${target.packageName}.")) {
            return "Explicit component ${out.targetComponent}"
        }

        // 3. Custom (non-generic) action match
        val action = out.action ?: return null
        if (action in target.exportedCustomActions) {
            return "Action $action"
        }

        // 4. Generic standard action match ONLY when custom extra keys overlap AND MIME types are compatible
        if (out.extraKeys.isNotEmpty()) {
            val outExtras = out.extraKeys.toSet()
            for (gt in target.exportedGenericActionTargets) {
                if (action !in gt.actions) continue
                if (out.mimeType != null && gt.mimeTypes.isNotEmpty() && !mimeMatches(out.mimeType, gt.mimeTypes)) continue
                val overlap = outExtras intersect gt.customExtraKeys.toSet()
                if (overlap.isNotEmpty()) {
                    return "Action $action with shared extras ${overlap.joinToString()}"
                }
            }
        }
        return null
    }

    private fun mimeMatches(sentMime: String, accepted: List<String>): Boolean {
        val sentType = sentMime.substringBefore('/')
        for (a in accepted) {
            if (a == "*/*" || a.equals(sentMime, ignoreCase = true)) return true
            if (a.endsWith("/*") && a.substringBefore('/').equals(sentType, ignoreCase = true)) return true
        }
        return false
    }

    private fun buildProtectedComponentMap(manifest: ManifestAnalysis): Map<String, String> {
        val out = HashMap<String, String>()
        for (c in manifest.activities + manifest.services + manifest.receivers) {
            if (c.isEnabled && c.permission != null) out[c.name] = c.permission
        }
        return out
    }

    private fun shortClass(smali: String): String =
        smali.removePrefix("L").removeSuffix(";").substringAfterLast('/')

    companion object {
        private val IPC_ATTACKER_CATEGORIES = setOf(
            "INTENT_REDIRECTION",
            "INTENT_RESULT_PROXY",
            "URI_PERMISSION_GRANT_PROXY",
            "WEBVIEW_URL_INJECTION",
            "SQL_INJECTION",
            "CONTENT_PROVIDER_SQL_INJECTION",
            "PATH_TRAVERSAL",
            "COMMAND_INJECTION",
            "UNSAFE_DESERIALIZATION",
            "UNSAFE_REFLECTION",
            "PRIVILEGED_SMS_INJECTION"
        )
    }
}
