package com.droidprobe.app.analysis.observers

import android.util.Log
import com.droidprobe.app.analysis.ArscParser
import com.droidprobe.app.analysis.AxmlParser
import com.droidprobe.app.analysis.engine.HeapObj
import com.droidprobe.app.analysis.engine.PathCryptoState
import com.droidprobe.app.analysis.engine.PersistentIntMap
import com.droidprobe.app.analysis.engine.SymVal
import com.droidprobe.app.analysis.ir.CmpCond
import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.data.model.ExportedComponent
import com.droidprobe.app.data.model.FileProviderInfo
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.ProviderComponent
import java.io.File
import java.util.zip.ZipFile

/**
 * APK-level non-DEX resource context parsed once from `resources.arsc`, `AndroidManifest.xml`,
 * `res/xml/` FileProvider configs, and `res/layout/` password `EditText` views.
 */
class ApkResourceContext(
    val manifest: ManifestAnalysis,
    val arsc: ArscParser.ArscData,
    val passwordViewIds: Set<Int>,
    val xmlOnClickMethods: Set<String>,
    val xmlLayoutClassIds: Set<Int>,
    val xmlFileProviderPaths: List<FileProviderInfo>,
    val exportedByClassId: Map<Int, ExportedComponent>,
    val componentNameByClassId: Map<Int, String>,
    val manifestComponentHierarchyIds: Set<Int>,
    val providerByClassId: Map<Int, ProviderComponent>,
    val receiverActionsByClassId: Map<Int, Set<String>>,
    val hasManifestComponents: Boolean,
    val layoutFragmentsByResId: Map<Int, Set<Int>> = emptyMap(),
    val layoutFragmentsByViewId: Map<Int, Set<Int>> = emptyMap(),
    val layoutFragmentsByTag: Map<String, Set<Int>> = emptyMap(),
    val bundledEntryNames: Set<String> = emptySet(),
    val bundledTextResources: Map<String, String> = emptyMap(),
    val appVersionName: String? = null,
    val appVersionCode: Long? = null
) {
    fun resolveStringResource(resId: Int): String? = arsc.resolveId(resId)

    fun hasBundledEntry(path: String): Boolean {
        val norm = path.removePrefix("/")
        return norm in bundledEntryNames
    }

    fun resolveBundledTextResource(path: String): String? {
        val norm = path.removePrefix("/")
        return bundledTextResources[norm]
    }

    fun isExportedComponent(classId: Int): Boolean =
        classId in exportedByClassId || providerByClassId[classId]?.let { it.isExported && it.isEnabled } == true

    companion object {
        private const val TAG = "ApkResourceContext"
        private const val MAX_BUNDLED_TEXT_BYTES = 65_536L
        private val BUNDLED_TEXT_EXTENSIONS = setOf(
            ".properties", ".txt", ".cfg", ".conf", ".ini", ".json", ".sh", ".bat", ".yml", ".yaml"
        )
        private val FILE_PROVIDER_TAGS = setOf(
            "files-path", "cache-path", "external-path",
            "external-files-path", "external-cache-path", "external-media-path", "root-path"
        )
        private val LAYOUT_INTEREST_STRINGS = setOf("inputType", "password", "EditText", "onClick", "fragment")
        private val FILE_PROVIDER_STRINGS = setOf("paths") + FILE_PROVIDER_TAGS

        fun build(
            apkPaths: List<String>,
            manifest: ManifestAnalysis,
            source: DexBytecodeSource
        ): ApkResourceContext {
            val arsc = try {
                ArscParser.parseFromApks(apkPaths)
            } catch (e: Exception) {
                Log.w(TAG, "Failed to parse resources.arsc across $apkPaths", e)
                ArscParser.ArscData()
            }

            val exportedByClassId = HashMap<Int, ExportedComponent>()
            val componentNameByClassId = HashMap<Int, String>()
            val receiverActionsByClassId = HashMap<Int, MutableSet<String>>()
            fun indexComponents(list: List<ExportedComponent>, isReceiver: Boolean = false) {
                for (c in list) {
                    if (!c.isEnabled) continue
                    val cid = source.classIdOf(DexBytecodeSource.javaToSmali(c.name))
                    if (cid >= 0) {
                        componentNameByClassId[cid] = c.name
                        if (c.isExported) exportedByClassId[cid] = c
                        if (isReceiver) {
                            val acts = receiverActionsByClassId.getOrPut(cid) { LinkedHashSet() }
                            for (f in c.intentFilters) acts.addAll(f.actions)
                        }
                    }
                    c.targetActivity?.let { target ->
                        val tcid = source.classIdOf(DexBytecodeSource.javaToSmali(target))
                        if (tcid >= 0) {
                            componentNameByClassId.putIfAbsent(tcid, c.name)
                            if (c.isExported) exportedByClassId.putIfAbsent(tcid, c)
                        }
                    }
                }
            }
            indexComponents(manifest.activities)
            indexComponents(manifest.services)
            indexComponents(manifest.receivers, isReceiver = true)

            val providerByClassId = HashMap<Int, ProviderComponent>()
            for (p in manifest.providers) {
                if (!p.isEnabled) continue
                val cid = source.classIdOf(DexBytecodeSource.javaToSmali(p.name))
                if (cid >= 0) {
                    providerByClassId[cid] = p
                    componentNameByClassId[cid] = p.name
                }
            }

            // Include DEX-defined superclasses of manifest components (e.g. BaseActivity.onResume inherited by MainActivity)
            val manifestHierarchy = HashSet<Int>(componentNameByClassId.size * 2)
            for (cid in componentNameByClassId.keys) {
                manifestHierarchy.add(cid)
                for (anc in source.ancestorIds(cid)) {
                    if (source.isDefinedInDex(anc)) manifestHierarchy.add(anc)
                }
            }

            val passwordViewIds = HashSet<Int>()
            val xmlOnClickMethods = HashSet<String>()
            val xmlLayoutClassIds = HashSet<Int>()
            val layoutFragmentsByPath = HashMap<String, MutableSet<Int>>()
            val layoutFragmentsByBaseName = HashMap<String, MutableSet<Int>>()
            val layoutFragmentsByViewId = HashMap<Int, MutableSet<Int>>()
            val layoutFragmentsByTag = HashMap<String, MutableSet<Int>>()
            val xmlFpPaths = ArrayList<FileProviderInfo>()
            val bundledEntryNames = HashSet<String>()
            val bundledTextResources = HashMap<String, String>()
            var appVersionName: String? = null
            var appVersionCode: Long? = null
            val axml = AxmlParser()

            // Collect FileProvider authority -> xml resource path from AndroidManifest.xml metadata
            val fpXmlPathsByResource = HashMap<String, MutableList<String>>()
            val allFileProviderAuthorities = LinkedHashSet<String>()
            for (p in manifest.providers) {
                if (p.grantUriPermissions || p.name.contains("FileProvider", ignoreCase = true)) {
                    p.authority?.split(';')?.map { it.trim() }?.filter { it.isNotEmpty() }
                        ?.let { allFileProviderAuthorities.addAll(it) }
                }
            }

            for (path in apkPaths) {
                val file = File(path)
                if (!file.exists() || !file.canRead()) continue
                try {
                    ZipFile(file).use { zip ->
                        // Inspect AndroidManifest.xml for android.support.FILE_PROVIDER_PATHS metadata and manifest version
                        zip.getEntry("AndroidManifest.xml")?.let { me ->
                            val events = axml.parse(zip.getInputStream(me).use { it.readBytes() }).orEmpty()
                            var currentProviderAuth: String? = null
                            for (ev in events) {
                                when (ev) {
                                    is AxmlParser.XmlEvent.StartElement -> {
                                        if (ev.name == "manifest") {
                                            if (appVersionName == null) {
                                                appVersionName = arsc.resolveReference(ev.attributes["versionName"])
                                            }
                                            if (appVersionCode == null) {
                                                val vcRaw = ev.attributes["versionCode"]
                                                appVersionCode = vcRaw?.removePrefix("0x")
                                                    ?.toLongOrNull(if (vcRaw.startsWith("0x")) 16 else 10)
                                            }
                                        } else if (ev.name == "provider") {
                                            currentProviderAuth = arsc.resolveReference(ev.attributes["authorities"])
                                        } else if (ev.name == "meta-data" && currentProviderAuth != null) {
                                            val metaName = arsc.resolveReference(ev.attributes["name"])
                                            if (metaName == "android.support.FILE_PROVIDER_PATHS") {
                                                val resPath = arsc.resolveReference(ev.attributes["resource"])
                                                if (!resPath.isNullOrEmpty()) {
                                                    fpXmlPathsByResource.getOrPut(resPath) { ArrayList() }
                                                        .add(currentProviderAuth!!)
                                                }
                                            }
                                        }
                                    }
                                    is AxmlParser.XmlEvent.EndElement -> {
                                        if (ev.name == "provider") currentProviderAuth = null
                                    }
                                }
                            }
                        }

                        // Scan res/*.xml for FileProvider paths (including R8-shrunk res/XX.xml) and layouts,
                        // and index bundled classpath/asset text resources for ClassLoader/AssetManager models.
                        val entries = zip.entries()
                        while (entries.hasMoreElements()) {
                            val entry = entries.nextElement()
                            val name = entry.name
                            if (entry.isDirectory) continue
                            bundledEntryNames.add(name)
                            if (!name.startsWith("res/") && !name.startsWith("lib/") && !name.startsWith("META-INF/") &&
                                !name.endsWith(".dex") && entry.size in 0L..MAX_BUNDLED_TEXT_BYTES
                            ) {
                                val lower = name.lowercase()
                                val isTextRes = BUNDLED_TEXT_EXTENSIONS.any { lower.endsWith(it) } ||
                                    (name.startsWith("assets/") && !lower.endsWith(".png") && !lower.endsWith(".webp") &&
                                        !lower.endsWith(".jpg") && !lower.endsWith(".so") && !lower.endsWith(".bin") &&
                                        !lower.endsWith(".ttf") && !lower.endsWith(".otf") && !lower.endsWith(".db") &&
                                        !lower.endsWith(".zip") && !lower.endsWith(".gz") && !lower.endsWith(".mp3") &&
                                        !lower.endsWith(".ogg") && !lower.endsWith(".wav"))
                                if (isTextRes && name !in bundledTextResources) {
                                    val raw = zip.getInputStream(entry).use { it.readBytes() }
                                    if (raw.size <= MAX_BUNDLED_TEXT_BYTES) {
                                        bundledTextResources[name] = String(raw, Charsets.UTF_8)
                                    }
                                }
                            }
                            if (!name.endsWith(".xml")) continue
                            val isExplicitFpXml = name.startsWith("res/xml") || name in fpXmlPathsByResource
                            val isPotentialLayoutOrShrunk = name.startsWith("res/layout") ||
                                (name.startsWith("res/") && !name.startsWith("res/xml") && !name.startsWith("res/drawable") &&
                                    !name.startsWith("res/anim") && !name.startsWith("res/color") && !name.startsWith("res/menu"))
                            if (!isExplicitFpXml && !isPotentialLayoutOrShrunk) continue

                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            if (isExplicitFpXml) {
                                val events = axml.parseIfContainsAny(bytes, FILE_PROVIDER_STRINGS) ?: continue
                                val authorities = fpXmlPathsByResource[name]
                                    ?: allFileProviderAuthorities.toList().ifEmpty { listOf(manifest.packageName) }
                                for (ev in events) {
                                    if (ev !is AxmlParser.XmlEvent.StartElement) continue
                                    if (ev.name !in FILE_PROVIDER_TAGS) continue
                                    val pName = arsc.resolveReference(ev.attributes["name"]) ?: ""
                                    val pPath = arsc.resolveReference(ev.attributes["path"]) ?: ""
                                    for (auth in authorities) {
                                        xmlFpPaths.add(
                                            FileProviderInfo(
                                                authority = auth,
                                                pathType = ev.name,
                                                path = pPath,
                                                name = pName
                                            )
                                        )
                                    }
                                }
                            } else {
                                val events = axml.parse(bytes) ?: continue
                                var isFpFile = false
                                for (ev in events) {
                                    if (ev !is AxmlParser.XmlEvent.StartElement) continue
                                    if (ev.name == "paths" || ev.name in FILE_PROVIDER_TAGS) {
                                        if (ev.name in FILE_PROVIDER_TAGS) {
                                            isFpFile = true
                                            val authorities = allFileProviderAuthorities.toList().ifEmpty { listOf(manifest.packageName) }
                                            val pName = arsc.resolveReference(ev.attributes["name"]) ?: ""
                                            val pPath = arsc.resolveReference(ev.attributes["path"]) ?: ""
                                            for (auth in authorities) {
                                                xmlFpPaths.add(
                                                    FileProviderInfo(
                                                        authority = auth,
                                                        pathType = ev.name,
                                                        path = pPath,
                                                        name = pName
                                                    )
                                                )
                                            }
                                        }
                                        continue
                                    }
                                    if (isFpFile) continue
                                    if (isPasswordInputAttributes(ev.attributes)) {
                                        ev.attributes["id"]?.let { parseResId(it) }?.let { passwordViewIds.add(it) }
                                    }
                                    ev.attributes["onClick"]?.trim()?.takeIf { it.isNotEmpty() }?.let {
                                        arsc.resolveReference(it)?.let { resolved -> xmlOnClickMethods.add(resolved) }
                                            ?: xmlOnClickMethods.add(it)
                                    }
                                    if ('.' in ev.name) {
                                        val cid = source.classIdOf(DexBytecodeSource.javaToSmali(ev.name))
                                        if (cid >= 0 && source.isDefinedInDex(cid)) xmlLayoutClassIds.add(cid)
                                    }
                                    if (ev.name == "fragment" || ev.name.endsWith("FragmentContainerView")) {
                                        val fragCls = ev.attributes["name"] ?: ev.attributes["class"]
                                        if (!fragCls.isNullOrEmpty() && '.' in fragCls) {
                                            val cid = source.classIdOf(DexBytecodeSource.javaToSmali(fragCls))
                                            if (cid >= 0 && source.isDefinedInDex(cid)) {
                                                xmlLayoutClassIds.add(cid)
                                                layoutFragmentsByPath.getOrPut(name) { LinkedHashSet() }.add(cid)
                                                if (name.startsWith("res/layout")) {
                                                    layoutFragmentsByBaseName.getOrPut(name.substringAfterLast('/')) { LinkedHashSet() }.add(cid)
                                                }
                                                ev.attributes["id"]?.let { parseResId(it) }?.let { vid ->
                                                    layoutFragmentsByViewId.getOrPut(vid) { LinkedHashSet() }.add(cid)
                                                }
                                                ev.attributes["tag"]?.trim()?.takeIf { it.isNotEmpty() }?.let { rawTag ->
                                                    val resolvedTag = arsc.resolveReference(rawTag) ?: rawTag
                                                    layoutFragmentsByTag.getOrPut(resolvedTag) { LinkedHashSet() }.add(cid)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to scan XML resources in $path", e)
                }
            }

            val layoutFragmentsByResId = HashMap<Int, Set<Int>>()
            if (layoutFragmentsByPath.isNotEmpty()) {
                for ((resId, resPath) in arsc.idToString) {
                    val exact = layoutFragmentsByPath[resPath]
                    val byBase = if (resPath.startsWith("res/layout")) {
                        layoutFragmentsByBaseName[resPath.substringAfterLast('/')]
                    } else null
                    val merged = when {
                        exact != null && byBase != null -> exact + byBase
                        exact != null -> exact
                        byBase != null -> byBase
                        else -> null
                    }
                    if (!merged.isNullOrEmpty()) {
                        layoutFragmentsByResId[resId] = merged
                    }
                }
            }

            val hasComponents = manifest.activities.isNotEmpty() || manifest.services.isNotEmpty() ||
                manifest.receivers.isNotEmpty() || manifest.providers.isNotEmpty()

            return ApkResourceContext(
                manifest = manifest,
                arsc = arsc,
                passwordViewIds = passwordViewIds,
                xmlOnClickMethods = xmlOnClickMethods,
                xmlLayoutClassIds = xmlLayoutClassIds,
                xmlFileProviderPaths = xmlFpPaths.distinct(),
                exportedByClassId = exportedByClassId,
                componentNameByClassId = componentNameByClassId,
                manifestComponentHierarchyIds = manifestHierarchy,
                providerByClassId = providerByClassId,
                receiverActionsByClassId = receiverActionsByClassId,
                hasManifestComponents = hasComponents,
                layoutFragmentsByResId = layoutFragmentsByResId,
                layoutFragmentsByViewId = layoutFragmentsByViewId,
                layoutFragmentsByTag = layoutFragmentsByTag,
                bundledEntryNames = bundledEntryNames,
                bundledTextResources = bundledTextResources,
                appVersionName = appVersionName,
                appVersionCode = appVersionCode
            )
        }

        private fun isPasswordInputAttributes(attrs: Map<String, String>): Boolean {
            if (attrs["password"] == "true") return true
            val rawInput = attrs["inputType"] ?: return false
            val intVal = rawInput.removePrefix("0x").toIntOrNull(if (rawInput.startsWith("0x")) 16 else 10)
            if (intVal != null) {
                val cls = intVal and 0x0F
                val variation = intVal and 0x0FF0
                // TYPE_CLASS_TEXT (1) + VARIATION_PASSWORD (0x80) | VARIATION_VISIBLE_PASSWORD (0x90) | VARIATION_WEB_PASSWORD (0xE0)
                if (cls == 1 && (variation == 0x80 || variation == 0x90 || variation == 0xE0)) return true
                // TYPE_CLASS_NUMBER (2) + TYPE_NUMBER_VARIATION_PASSWORD (0x10)
                if (cls == 2 && variation == 0x10) return true
            }
            return rawInput.contains("Password", ignoreCase = true)
        }

        private fun parseResId(raw: String): Int? = when {
            raw.startsWith("@0x") -> raw.substring(3).toLongOrNull(16)?.toInt()
            raw.startsWith("0x") -> raw.substring(2).toLongOrNull(16)?.toInt()
            else -> raw.toIntOrNull()
        }
    }
}

/**
 * Typed semantic events emitted by the unified fair-BFS path engine to thin observers.
 */
sealed interface ObserverEvent {
    data class InvokeEvent(
        val callerMethodId: Int,
        val callerClassId: Int,
        val rootMethodId: Int,
        val rootClassId: Int,
        val instrIdx: Int,
        val calleeOwner: String,
        val calleeName: String,
        val paramDescriptors: Array<String>,
        val returnDescriptor: String,
        val args: List<SymVal>,
        val heap: PersistentIntMap<HeapObj>,
        val returnVal: SymVal,
        val emitSinks: Boolean,
        val cryptoState: PathCryptoState = PathCryptoState.EMPTY
    ) : ObserverEvent

    data class BranchCompareEvent(
        val callerMethodId: Int,
        val callerClassId: Int,
        val lhs: SymVal,
        val rhs: SymVal,
        val cond: CmpCond
    ) : ObserverEvent

    data class SwitchCompareEvent(
        val callerMethodId: Int,
        val callerClassId: Int,
        val keyVal: SymVal,
        val caseKeys: IntArray
    ) : ObserverEvent

    data class StringCompareEvent(
        val callerMethodId: Int,
        val callerClassId: Int,
        val lhs: SymVal,
        val rhs: SymVal
    ) : ObserverEvent

    data class PathFinishedEvent(
        val rootMethodId: Int,
        val rootClassId: Int,
        val returnVal: SymVal,
        val heap: PersistentIntMap<HeapObj>,
        val threwException: Boolean,
        val reachedReturn: Boolean,
        val cryptoState: PathCryptoState,
        val emitSinks: Boolean,
        val allPathsForRootDone: Boolean
    ) : ObserverEvent

    data class ClassScannedEvent(
        val classId: Int
    ) : ObserverEvent
}

interface AnalysisObserver {
    /** True if this observer inspects internal non-bootclasspath DEX-to-DEX STATIC/DIRECT calls. */
    val observesInternalDexInvokes: Boolean get() = false

    fun onEvent(event: ObserverEvent)
}
