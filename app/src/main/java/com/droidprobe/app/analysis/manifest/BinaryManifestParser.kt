package com.droidprobe.app.analysis.manifest

import com.droidprobe.app.analysis.ArscParser
import com.droidprobe.app.analysis.AxmlParser
import com.droidprobe.app.data.model.PathPermissionInfo
import java.io.File
import java.util.zip.ZipFile

/**
 * Parses binary AndroidManifest.xml (AXML) from APK files to extract:
 * - Complete intent filters (including priority, host:port pairing, pathAdvancedPattern, pathSuffix)
 * - `<path-permission>` declarations per provider component
 * - `activity-alias` targets
 * - `<meta-data>` values (application & component level)
 * - `android.support.FILE_PROVIDER_PATHS` XML references per provider authority
 * - `android.app.shortcuts` XML references
 */
class BinaryManifestParser {

    data class RawIntentFilter(
        val actions: MutableList<String> = mutableListOf(),
        val categories: MutableList<String> = mutableListOf(),
        val dataSchemes: MutableList<String> = mutableListOf(),
        val dataHosts: MutableList<String> = mutableListOf(),
        val dataPorts: MutableList<String> = mutableListOf(),
        val dataAuthorities: MutableList<String> = mutableListOf(),
        val dataPaths: MutableList<String> = mutableListOf(),
        val dataMimeTypes: MutableList<String> = mutableListOf(),
        val priority: Int = 0
    )

    data class ProviderFilePathsRef(
        val providerName: String,
        val authorities: List<String>,
        val resourceRef: String,
        val resolvedZipPath: String?
    )

    data class ShortcutIntentInfo(
        val shortcutId: String?,
        val action: String?,
        val targetPackage: String?,
        val targetClass: String?,
        val dataUri: String?,
        val extras: Map<String, String> = emptyMap()
    )

    data class ParseResult(
        val filters: Map<String, List<RawIntentFilter>>,
        val aliasTargets: Map<String, String>, // alias name → target activity name
        val applicationMetaData: Map<String, String> = emptyMap(),
        val allMetaData: List<Pair<String, String>> = emptyList(), // (metaName, resolvedValue)
        val providerFilePaths: List<ProviderFilePathsRef> = emptyList(),
        val shortcutXmlPaths: List<String> = emptyList(),
        val shortcutIntents: List<ShortcutIntentInfo> = emptyList(),
        val targetSdkVersion: Int = 0,
        val requestedPermissions: List<String> = emptyList(),
        val permissionProtectionLevels: Map<String, String> = emptyMap(),
        val sharedUserId: String? = null,
        val disabledComponents: Set<String> = emptySet(),
        val applicationTaskAffinity: String? = null,
        val activityTaskAffinities: Map<String, String> = emptyMap(),
        val activityReparenting: Set<String> = emptySet(),
        val activityLaunchModes: Map<String, String> = emptyMap(),
        val providerPathPermissions: Map<String, List<PathPermissionInfo>> = emptyMap()
    )

    fun parseFromApk(apkPath: String, arscData: ArscParser.ArscData? = null): ParseResult {
        val resolvedArsc = arscData ?: ArscParser.parseFromApk(apkPath)
        return ZipFile(File(apkPath)).use { zip ->
            val entry = zip.getEntry("AndroidManifest.xml") ?: return ParseResult(emptyMap(), emptyMap())
            val bytes = zip.getInputStream(entry).use { it.readBytes() }
            val events = AxmlParser().parse(bytes) ?: return ParseResult(emptyMap(), emptyMap())
            val baseResult = buildParseResult(events, resolvedArsc)
            val shortcuts = parseShortcutXmls(zip, baseResult.shortcutXmlPaths, resolvedArsc)
            baseResult.copy(shortcutIntents = shortcuts)
        }
    }

    private fun buildParseResult(
        events: List<AxmlParser.XmlEvent>,
        arscData: ArscParser.ArscData
    ): ParseResult {
        var packageName = ""
        var sharedUserId: String? = null
        var targetSdkVersion = 0
        var applicationTaskAffinity: String? = null
        val requestedPermissions = linkedSetOf<String>()
        val permissionProtectionLevels = linkedMapOf<String, String>()
        val result = mutableMapOf<String, MutableList<RawIntentFilter>>()
        val aliasTargets = mutableMapOf<String, String>()
        val applicationMetaData = mutableMapOf<String, String>()
        val allMetaData = mutableListOf<Pair<String, String>>()
        val providerFilePaths = mutableListOf<ProviderFilePathsRef>()
        val shortcutXmlPaths = mutableSetOf<String>()
        val disabledComponents = mutableSetOf<String>()
        val activityTaskAffinities = mutableMapOf<String, String>()
        val activityReparenting = mutableSetOf<String>()
        val activityLaunchModes = mutableMapOf<String, String>()
        val providerPathPermissions = mutableMapOf<String, MutableList<PathPermissionInfo>>()

        var currentComponentName: String? = null
        var currentComponentTag: String? = null
        var currentProviderAuthorities: List<String> = emptyList()
        var currentFilter: RawIntentFilter? = null
        var inApplication = false

        val componentTags = setOf("activity", "activity-alias", "service", "receiver", "provider")

        fun resolveAttr(raw: String?): String? {
            if (raw == null) return null
            if (!raw.startsWith("@0x")) return raw
            return arscData.resolveReference(raw)
        }

        fun parseIntAttr(raw: String?): Int? {
            if (raw == null) return null
            return if (raw.startsWith("0x", ignoreCase = true)) {
                raw.substring(2).toIntOrNull(16)
            } else {
                raw.toIntOrNull()
            }
        }

        for (event in events) {
            when (event) {
                is AxmlParser.XmlEvent.StartElement -> {
                    when (event.name) {
                        "manifest" -> {
                            packageName = event.attributes["package"] ?: ""
                            sharedUserId = resolveAttr(event.attributes["sharedUserId"])?.takeIf { it.isNotEmpty() }
                        }
                        "uses-sdk" -> {
                            val parsedTarget = parseIntAttr(event.attributes["targetSdkVersion"])
                            val parsedMin = parseIntAttr(event.attributes["minSdkVersion"])
                            if (parsedTarget != null) {
                                targetSdkVersion = parsedTarget
                            } else if (parsedMin != null && targetSdkVersion == 0) {
                                targetSdkVersion = parsedMin
                            }
                        }
                        "uses-permission", "uses-permission-sdk-23" -> {
                            resolveAttr(event.attributes["name"])?.takeIf { it.isNotEmpty() }?.let {
                                requestedPermissions.add(it)
                            }
                        }
                        "permission" -> {
                            val permName = resolveAttr(event.attributes["name"])
                            if (!permName.isNullOrEmpty()) {
                                val rawLevel = event.attributes["protectionLevel"]
                                val intLevel = parseIntAttr(rawLevel)
                                permissionProtectionLevels[permName] = if (intLevel != null) {
                                    decodeProtectionLevel(intLevel)
                                } else {
                                    rawLevel?.lowercase() ?: "normal"
                                }
                            }
                        }
                        "application" -> {
                            inApplication = true
                            if ("taskAffinity" in event.attributes) {
                                applicationTaskAffinity = resolveAttr(event.attributes["taskAffinity"]) ?: ""
                            }
                        }
                        in componentTags -> {
                            if (inApplication) {
                                val rawName = event.attributes["name"] ?: ""
                                val resolvedName = resolveComponentName(rawName, packageName)
                                currentComponentName = resolvedName
                                currentComponentTag = event.name
                                val enabledAttr = resolveAttr(event.attributes["enabled"]) ?: event.attributes["enabled"]
                                if (enabledAttr != null &&
                                    (enabledAttr.equals("false", ignoreCase = true) || enabledAttr == "0" || enabledAttr == "0x0")
                                ) {
                                    disabledComponents.add(resolvedName)
                                }
                                if (event.name == "activity") {
                                    if ("taskAffinity" in event.attributes) {
                                        activityTaskAffinities[resolvedName] =
                                            resolveAttr(event.attributes["taskAffinity"]) ?: ""
                                    }
                                    val reparentAttr = resolveAttr(event.attributes["allowTaskReparenting"])
                                        ?: event.attributes["allowTaskReparenting"]
                                    if (reparentAttr != null &&
                                        (reparentAttr.equals("true", ignoreCase = true) || reparentAttr == "1" || reparentAttr == "-1")
                                    ) {
                                        activityReparenting.add(resolvedName)
                                    }
                                    val rawMode = event.attributes["launchMode"]
                                    val intMode = parseIntAttr(rawMode)
                                    val decodedMode = if (intMode != null) decodeLaunchMode(intMode) else rawMode?.takeIf { it.isNotEmpty() }
                                    if (decodedMode != null) {
                                        activityLaunchModes[resolvedName] = decodedMode
                                    }
                                }
                                if (event.name == "activity-alias") {
                                    val rawTarget = event.attributes["targetActivity"] ?: ""
                                    if (rawTarget.isNotEmpty()) {
                                        aliasTargets[resolvedName] =
                                            resolveComponentName(rawTarget, packageName)
                                    }
                                }
                                if (event.name == "provider") {
                                    val rawAuth = resolveAttr(event.attributes["authorities"])
                                        ?: event.attributes["authorities"]
                                    currentProviderAuthorities = rawAuth
                                        ?.split(";")
                                        ?.map { it.trim() }
                                        ?.filter { it.isNotEmpty() && !it.startsWith("@0x") }
                                        ?: emptyList()
                                } else {
                                    currentProviderAuthorities = emptyList()
                                }
                            }
                        }
                        "meta-data" -> {
                            if (inApplication) {
                                val metaName = resolveAttr(event.attributes["name"]) ?: event.attributes["name"]
                                val rawValue = event.attributes["value"]
                                val rawResource = event.attributes["resource"]
                                val resolvedVal = resolveAttr(rawValue) ?: resolveAttr(rawResource)

                                if (metaName != null && resolvedVal != null && !resolvedVal.startsWith("@0x")) {
                                    allMetaData.add(metaName to resolvedVal)
                                    if (currentComponentName == null) {
                                        applicationMetaData[metaName] = resolvedVal
                                    }
                                }

                                if (currentComponentTag == "provider" &&
                                    currentComponentName != null &&
                                    metaName == "android.support.FILE_PROVIDER_PATHS" &&
                                    rawResource != null
                                ) {
                                    providerFilePaths.add(
                                        ProviderFilePathsRef(
                                            providerName = currentComponentName!!,
                                            authorities = currentProviderAuthorities,
                                            resourceRef = rawResource,
                                            resolvedZipPath = arscData.resolveReference(rawResource)
                                        )
                                    )
                                }

                                if (metaName == "android.app.shortcuts" && rawResource != null) {
                                    arscData.resolveReference(rawResource)?.let { shortcutXmlPaths.add(it) }
                                }
                            }
                        }
                        "path-permission" -> {
                            val comp = currentComponentName
                            if (currentComponentTag == "provider" && comp != null) {
                                val perm = resolveAttr(event.attributes["permission"])?.takeIf { it.isNotEmpty() }
                                val readPerm = resolveAttr(event.attributes["readPermission"])?.takeIf { it.isNotEmpty() } ?: perm
                                val writePerm = resolveAttr(event.attributes["writePermission"])?.takeIf { it.isNotEmpty() } ?: perm
                                val pathEntries = listOfNotNull(
                                    resolveAttr(event.attributes["path"])?.let { it to "literal" },
                                    resolveAttr(event.attributes["pathPrefix"])?.let { it to "prefix" },
                                    resolveAttr(event.attributes["pathPattern"])?.let { it to "glob" },
                                    resolveAttr(event.attributes["pathAdvancedPattern"])?.let { it to "advanced_glob" },
                                    resolveAttr(event.attributes["pathSuffix"])?.let { it to "suffix" }
                                )
                                for ((p, t) in pathEntries) {
                                    providerPathPermissions.getOrPut(comp) { mutableListOf() }.add(
                                        PathPermissionInfo(
                                            path = p,
                                            type = t,
                                            readPermission = readPerm,
                                            writePermission = writePerm
                                        )
                                    )
                                }
                            }
                        }
                        "intent-filter" -> {
                            if (currentComponentName != null) {
                                val priority = parseIntAttr(
                                    resolveAttr(event.attributes["priority"]) ?: event.attributes["priority"]
                                ) ?: 0
                                currentFilter = RawIntentFilter(priority = priority)
                            }
                        }
                        "action" -> {
                            resolveAttr(event.attributes["name"])?.let { currentFilter?.actions?.add(it) }
                        }
                        "category" -> {
                            resolveAttr(event.attributes["name"])?.let { currentFilter?.categories?.add(it) }
                        }
                        "data" -> {
                            currentFilter?.let { filter ->
                                val scheme = resolveAttr(event.attributes["scheme"])
                                val host = resolveAttr(event.attributes["host"])
                                val port = resolveAttr(event.attributes["port"])
                                scheme?.let { filter.dataSchemes.add(it) }
                                if (host != null) {
                                    filter.dataHosts.add(host)
                                    filter.dataAuthorities.add(if (port != null) "$host:$port" else host)
                                }
                                port?.let { filter.dataPorts.add(it) }
                                resolveAttr(event.attributes["path"])?.let { filter.dataPaths.add(it) }
                                resolveAttr(event.attributes["pathPrefix"])?.let { filter.dataPaths.add(it) }
                                resolveAttr(event.attributes["pathPattern"])?.let { filter.dataPaths.add(it) }
                                resolveAttr(event.attributes["pathAdvancedPattern"])?.let { filter.dataPaths.add(it) }
                                resolveAttr(event.attributes["pathSuffix"])?.let { filter.dataPaths.add(it) }
                                resolveAttr(event.attributes["mimeType"])?.let { filter.dataMimeTypes.add(it) }
                            }
                        }
                    }
                }
                is AxmlParser.XmlEvent.EndElement -> {
                    when (event.name) {
                        "application" -> {
                            inApplication = false
                            currentComponentName = null
                            currentComponentTag = null
                            currentProviderAuthorities = emptyList()
                        }
                        in componentTags -> {
                            currentComponentName = null
                            currentComponentTag = null
                            currentProviderAuthorities = emptyList()
                            currentFilter = null
                        }
                        "intent-filter" -> {
                            val filter = currentFilter
                            val comp = currentComponentName
                            if (filter != null && comp != null) {
                                result.getOrPut(comp) { mutableListOf() }.add(filter)
                            }
                            currentFilter = null
                        }
                    }
                }
            }
        }

        return ParseResult(
            filters = result,
            aliasTargets = aliasTargets,
            applicationMetaData = applicationMetaData,
            allMetaData = allMetaData,
            providerFilePaths = providerFilePaths,
            shortcutXmlPaths = shortcutXmlPaths.toList(),
            targetSdkVersion = if (targetSdkVersion > 0) targetSdkVersion else if (packageName.isNotEmpty()) 1 else 0,
            requestedPermissions = requestedPermissions.toList(),
            permissionProtectionLevels = permissionProtectionLevels,
            sharedUserId = sharedUserId,
            disabledComponents = disabledComponents,
            applicationTaskAffinity = applicationTaskAffinity,
            activityTaskAffinities = activityTaskAffinities,
            activityReparenting = activityReparenting,
            activityLaunchModes = activityLaunchModes,
            providerPathPermissions = providerPathPermissions
        )
    }

    private fun decodeLaunchMode(mode: Int): String = when (mode) {
        0 -> "standard"
        1 -> "singleTop"
        2 -> "singleTask"
        3 -> "singleInstance"
        4 -> "singleInstancePerTask"
        else -> mode.toString()
    }

    private fun decodeProtectionLevel(level: Int): String {
        val base = when (level and 0x0f) {
            0 -> "normal"
            1 -> "dangerous"
            2 -> "signature"
            3 -> "signatureOrSystem"
            4 -> "internal"
            else -> "unknown"
        }
        return if ((level and 0x10) != 0) "$base|privileged" else base
    }

    private fun parseShortcutXmls(
        zip: ZipFile,
        shortcutPaths: List<String>,
        arscData: ArscParser.ArscData
    ): List<ShortcutIntentInfo> {
        if (shortcutPaths.isEmpty()) return emptyList()
        val parser = AxmlParser()
        val results = mutableListOf<ShortcutIntentInfo>()

        fun resolve(raw: String?): String? {
            if (raw == null) return null
            return if (raw.startsWith("@0x")) arscData.resolveReference(raw) else raw
        }

        for (xmlPath in shortcutPaths) {
            val entry = zip.getEntry(xmlPath) ?: continue
            val bytes = try {
                zip.getInputStream(entry).use { it.readBytes() }
            } catch (e: Exception) {
                android.util.Log.w("BinaryManifestParser", "Failed to read shortcut XML $xmlPath", e)
                continue
            }
            val events = parser.parse(bytes) ?: continue

            var currentShortcutId: String? = null
            var inIntent = false
            var intentAction: String? = null
            var intentPkg: String? = null
            var intentCls: String? = null
            var intentData: String? = null
            var intentExtras = mutableMapOf<String, String>()

            for (event in events) {
                when (event) {
                    is AxmlParser.XmlEvent.StartElement -> when (event.name) {
                        "shortcut" -> currentShortcutId = resolve(event.attributes["shortcutId"])
                        "intent" -> {
                            inIntent = true
                            intentAction = resolve(event.attributes["action"])
                            intentPkg = resolve(event.attributes["targetPackage"])
                            intentCls = resolve(event.attributes["targetClass"])
                            intentData = resolve(event.attributes["data"])
                            intentExtras = mutableMapOf()
                        }
                        "extra" -> if (inIntent) {
                            val k = resolve(event.attributes["name"])
                            val v = resolve(event.attributes["value"])
                            if (!k.isNullOrEmpty() && v != null) {
                                intentExtras[k] = v
                            }
                        }
                    }
                    is AxmlParser.XmlEvent.EndElement -> when (event.name) {
                        "intent" -> {
                            if (inIntent && (intentAction != null || intentCls != null || intentData != null)) {
                                results.add(
                                    ShortcutIntentInfo(
                                        shortcutId = currentShortcutId,
                                        action = intentAction,
                                        targetPackage = intentPkg,
                                        targetClass = intentCls,
                                        dataUri = intentData,
                                        extras = intentExtras.toMap()
                                    )
                                )
                            }
                            inIntent = false
                        }
                        "shortcut" -> currentShortcutId = null
                    }
                }
            }
        }
        return results
    }

    private fun resolveComponentName(name: String, packageName: String): String {
        return when {
            name.startsWith(".") -> "$packageName$name"
            !name.contains(".") -> "$packageName.$name"
            else -> name
        }
    }
}
