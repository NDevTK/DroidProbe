package com.droidprobe.app.analysis.dex

import android.util.Log
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.droidprobe.app.analysis.ArscParser
import com.droidprobe.app.analysis.AxmlParser
import com.droidprobe.app.analysis.manifest.BinaryManifestParser
import com.droidprobe.app.data.model.FileProviderInfo
import com.droidprobe.app.data.model.ManifestAnalysis
import java.io.File
import java.util.zip.ZipFile

/**
 * Extracts FileProvider path configurations from:
 * 1. APK resources across base and split APKs via `android.support.FILE_PROVIDER_PATHS` metadata
 *    + `resources.arsc` (handles AAPT2 resource path shortening such as `res/zz.xml`) plus fallback
 *    scan of `res/xml/` and flattened `res/` XMLs.
 * 2. DEX bytecode (`FileProvider.getUriForFile()` calls, including custom subclasses), using CFG
 *    reaching definitions to resolve both the filename, storage-root hint (`files-path`, `cache-path`,
 *    etc.), and dynamically concatenated `packageName + ".fileprovider"` authorities.
 */
class FileProviderExtractor(
    private val manifestAnalysis: ManifestAnalysis,
    private val classHierarchy: Map<String, String> = emptyMap()
) {

    private val results = mutableListOf<FileProviderInfo>()
    private val seenPaths = mutableSetOf<String>()

    private val fileProviderAuthorities: Map<String, String> = run {
        val map = linkedMapOf<String, String>()
        for (provider in manifestAnalysis.providers) {
            val smaliType = "L${provider.name.replace('.', '/')};"
            val isFp = provider.name.contains("FileProvider", ignoreCase = true) ||
                isFileProviderClass(smaliType)
            if (isFp && !provider.authority.isNullOrBlank()) {
                for (auth in provider.authority.split(";").map { it.trim() }.filter { it.isNotEmpty() }) {
                    map[auth] = provider.name
                }
            }
        }
        map
    }

    private val providerNameToAuthorities: Map<String, List<String>> =
        manifestAnalysis.providers.associate { p ->
            val auths = p.authority?.split(";")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
            p.name to auths
        }

    /**
     * Parse FileProvider XML configs from all APKs belonging to the package (base + splits).
     */
    fun processApkResources(
        apkPaths: List<String>,
        arscData: ArscParser.ArscData? = null,
        binaryManifest: BinaryManifestParser.ParseResult? = null
    ) {
        val baseApk = apkPaths.firstOrNull() ?: return
        val resolvedArsc = arscData ?: ArscParser.parseFromApk(baseApk)
        val resolvedManifest = binaryManifest ?: BinaryManifestParser().parseFromApk(baseApk, resolvedArsc)
        val parser = AxmlParser()

        val resolvedAuthorities = mutableSetOf<String>()
        val parsedEntriesByApk = mutableMapOf<String, MutableSet<String>>()

        // Pass 1: Exact manifest metadata -> resources.arsc resolution across base and split APKs
        for (apkPath in apkPaths) {
            try {
                val parsedEntries = parsedEntriesByApk.getOrPut(apkPath) { mutableSetOf() }
                ZipFile(File(apkPath)).use { zipFile ->
                    for (ref in resolvedManifest.providerFilePaths) {
                        val zipPath = ref.resolvedZipPath ?: resolvedArsc.resolveReference(ref.resourceRef) ?: continue
                        val entry = zipFile.getEntry(zipPath) ?: continue
                        val authorities = ref.authorities.ifEmpty {
                            providerNameToAuthorities[ref.providerName].orEmpty()
                        }.ifEmpty {
                            listOf(fileProviderAuthorities.keys.firstOrNull() ?: "unknown")
                        }
                        try {
                            val bytes = zipFile.getInputStream(entry).use { it.readBytes() }
                            val events = parser.parse(bytes) ?: continue
                            parsedEntries.add(zipPath)
                            for (authority in authorities) {
                                resolvedAuthorities.add(authority)
                                extractPathElements(events, authority)
                            }
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed to parse FileProvider XML $zipPath in $apkPath", e)
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to open APK for FileProvider XML extraction: $apkPath", e)
            }
        }

        // Pass 2: Scan unreferenced res/xml/ and AAPT2-shortened top-level res/ XMLs ONLY for
        // manifest FileProvider authorities that were not resolved via metadata in Pass 1.
        val unresolvedAuthorities = fileProviderAuthorities.keys.filter { it !in resolvedAuthorities }
        val unlinkedAuthority = unresolvedAuthorities.firstOrNull() ?: return
        for (apkPath in apkPaths) {
            try {
                val parsedEntries = parsedEntriesByApk[apkPath].orEmpty()
                ZipFile(File(apkPath)).use { zipFile ->
                    val xmlEntries = zipFile.entries().asSequence()
                        .filter { entry ->
                            !entry.isDirectory &&
                                entry.name !in parsedEntries &&
                                entry.name.endsWith(".xml") &&
                                (entry.name.startsWith("res/xml/") ||
                                    (entry.name.startsWith("res/") && entry.name.count { it == '/' } == 1))
                        }

                    for (entry in xmlEntries) {
                        try {
                            val bytes = zipFile.getInputStream(entry).use { it.readBytes() }
                            val events = parser.parseIfContainsAny(bytes, PATH_TYPES) ?: continue
                            extractPathElements(events, unlinkedAuthority)
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed to scan XML ${entry.name} in $apkPath", e)
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to open APK for unlinked FileProvider XML scan: $apkPath", e)
            }
        }
    }

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue

            var hasTargetCall = false
            for (instr in instructions) {
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.name == "getUriForFile" && isFileProviderClass(ref.definingClass)) {
                    hasTargetCall = true
                    break
                }
            }
            if (!hasTargetCall) continue

            val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
            val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()
            scanForFileProviderUsage(instructions, cfg, cfgStrings)
        }
    }

    fun getResults(): List<FileProviderInfo> = results.toList()

    private fun isFileProviderClass(smaliType: String): Boolean {
        if (smaliType in FILE_PROVIDER_BASE_TYPES) return true
        var current: String? = smaliType
        val visited = mutableSetOf<String>()
        while (current != null && visited.add(current)) {
            val sup = classHierarchy[current] ?: break
            if (sup in FILE_PROVIDER_BASE_TYPES) return true
            current = sup
        }
        return false
    }

    private fun extractPathElements(events: List<AxmlParser.XmlEvent>, authority: String) {
        for (event in events) {
            if (event is AxmlParser.XmlEvent.StartElement && event.name in PATH_TYPES) {
                addResult(
                    authority = authority,
                    pathType = event.name,
                    path = event.attributes["path"] ?: ".",
                    name = event.attributes["name"] ?: event.name
                )
            }
        }
    }

    /**
     * Scan DEX for FileProvider.getUriForFile() calls using CFG reaching definitions.
     * getUriForFile is static: invoke-static {context, authority, file} (or 4-arg with displayName)
     */
    private fun scanForFileProviderUsage(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        for ((i, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue

            if (ref.name == "getUriForFile" && isFileProviderClass(ref.definingClass)) {
                val authorityReg = DexUtils.getArgReg(instr, 1) ?: continue
                val fileReg = DexUtils.getArgReg(instr, 2) ?: continue

                val providerJava = ref.definingClass.removePrefix("L").removeSuffix(";").replace('/', '.')
                val authority = cfgStrings[i]?.get(authorityReg)
                    ?: resolveDynamicAuthority(instructions, cfg, cfgStrings, i, authorityReg)
                    ?: providerNameToAuthorities[providerJava]?.firstOrNull()
                    ?: fileProviderAuthorities.keys.firstOrNull()
                    ?: continue

                val resolvedFile = resolveFileInfoFromCfg(instructions, cfg, cfgStrings, i, fileReg)

                addResult(
                    authority = authority,
                    pathType = "code-reference",
                    path = ".",
                    name = resolvedFile.filePath ?: "getUriForFile",
                    filePath = resolvedFile.filePath,
                    storageRootHint = resolvedFile.storageRootHint
                )
            }
        }
    }

    /**
     * Symbolically evaluate dynamically constructed authorities like
     * `context.getPackageName() + ".fileprovider"` via CFG reaching definitions.
     */
    private fun resolveDynamicAuthority(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        callIndex: Int,
        authorityReg: Int
    ): String? {
        val pkgName = manifestAnalysis.packageName
        if (pkgName.isEmpty()) return null

        val defs = cfg.findReachingDefs(callIndex, authorityReg)
        for (defIdx in defs) {
            val def = instructions[defIdx]
            if (def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                val invoke = instructions[defIdx - 1]
                val ref = (invoke as? ReferenceInstruction)?.reference as? MethodReference ?: continue

                // String.concat(suffix) on getPackageName()
                if (ref.definingClass == "Ljava/lang/String;" && ref.name == "concat" && ref.parameterTypes.size == 1) {
                    val baseReg = DexUtils.getArgReg(invoke, 0) ?: continue
                    val suffixReg = DexUtils.getArgReg(invoke, 1) ?: continue
                    val suffix = cfgStrings[defIdx - 1]?.get(suffixReg) ?: continue
                    val base = cfgStrings[defIdx - 1]?.get(baseReg)
                        ?: if (isPackageNameCall(instructions, cfg, defIdx - 1, baseReg)) pkgName else null
                    if (base != null) return base + suffix
                }

                // StringBuilder.toString() containing getPackageName() + constant parts
                if ((ref.definingClass == "Ljava/lang/StringBuilder;" || ref.definingClass == "Ljava/lang/StringBuffer;") &&
                    ref.name == "toString"
                ) {
                    val sbReg = DexUtils.getArgReg(invoke, 0) ?: continue
                    val assembled = assembleStringBuilder(instructions, cfg, cfgStrings, defIdx - 1, sbReg, pkgName)
                    if (!assembled.isNullOrBlank()) return assembled
                }
            }
        }
        return null
    }

    private fun isPackageNameCall(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        useIdx: Int,
        reg: Int
    ): Boolean {
        val defs = cfg.findReachingDefs(useIdx, reg)
        return defs.any { defIdx ->
            val def = instructions[defIdx]
            if (def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                val ref = (instructions[defIdx - 1] as? ReferenceInstruction)?.reference as? MethodReference
                ref?.name == "getPackageName" && ref.parameterTypes.isEmpty()
            } else false
        }
    }

    private data class SbState(
        val parts: List<String> = emptyList(),
        val sawPackageName: Boolean = false,
        val appliedSites: Set<Int> = emptySet(),
        val conflicted: Boolean = false
    )

    private fun joinSbState(a: SbState, b: SbState): SbState {
        if (a == b) return a
        if (a.conflicted || b.conflicted) {
            val common = commonPrefix(a.parts, b.parts)
            return SbState(
                parts = common,
                sawPackageName = a.sawPackageName && b.sawPackageName,
                appliedSites = a.appliedSites + b.appliedSites,
                conflicted = true
            )
        }
        if (a.appliedSites.size > b.appliedSites.size && a.appliedSites.containsAll(b.appliedSites)) return a
        if (b.appliedSites.size > a.appliedSites.size && b.appliedSites.containsAll(a.appliedSites)) return b
        val common = commonPrefix(a.parts, b.parts)
        return SbState(
            parts = common,
            sawPackageName = a.sawPackageName && b.sawPackageName,
            appliedSites = a.appliedSites + b.appliedSites,
            conflicted = true
        )
    }

    private fun commonPrefix(a: List<String>, b: List<String>): List<String> {
        val len = minOf(a.size, b.size)
        var k = 0
        while (k < len && a[k] == b[k]) k++
        return if (k == a.size) a else a.subList(0, k)
    }

    /**
     * Evaluate a `StringBuilder` / `StringBuffer` authority expression at [toStringIdx] using a
     * strictly monotone, allocation-ID-keyed forward CFG dataflow pass. Follows `move-object`,
     * `check-cast`, and fluent `append()` return-register reassignments, and refuses to merge
     * mutually exclusive `if`/`else` appends into a single corrupted string.
     */
    internal fun assembleStringBuilder(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        toStringIdx: Int,
        sbReg: Int,
        packageName: String
    ): String? {
        val n = instructions.size
        if (toStringIdx !in 0 until n) return null

        val statesAt = arrayOfNulls<MutableMap<Int, MutableMap<Int, SbState>>>(n)
        statesAt[0] = mutableMapOf()
        val worklist = ArrayDeque<Int>(n)
        worklist.add(0)
        val inWorklist = BooleanArray(n)
        inWorklist[0] = true

        while (worklist.isNotEmpty()) {
            val i = worklist.removeFirst()
            inWorklist[i] = false
            val pre = statesAt[i] ?: continue
            val instr = instructions[i]
            val op = instr.opcode

            fun copyPre(): MutableMap<Int, MutableMap<Int, SbState>> {
                val copy = HashMap<Int, MutableMap<Int, SbState>>(pre.size + 1)
                for ((r, map) in pre) copy[r] = map.toMutableMap()
                return copy
            }

            fun appendToIds(
                post: MutableMap<Int, MutableMap<Int, SbState>>,
                ids: Set<Int>,
                piece: String,
                isPkgName: Boolean
            ) {
                for ((_, regMap) in post) {
                    for (id in ids) {
                        val cur = regMap[id] ?: continue
                        if (!cur.conflicted && i !in cur.appliedSites) {
                            regMap[id] = cur.copy(
                                parts = cur.parts + piece,
                                sawPackageName = cur.sawPackageName || isPkgName,
                                appliedSites = cur.appliedSites + i
                            )
                        }
                    }
                }
            }

            val post: Map<Int, Map<Int, SbState>> = when {
                op == Opcode.NEW_INSTANCE && instr is OneRegisterInstruction && instr is ReferenceInstruction -> {
                    val typeName = (instr.reference as? TypeReference)?.type
                    if (typeName == "Ljava/lang/StringBuilder;" || typeName == "Ljava/lang/StringBuffer;") {
                        copyPre().apply { this[instr.registerA] = mutableMapOf(i to SbState()) }
                    } else if (instr.registerA in pre) {
                        copyPre().apply { remove(instr.registerA) }
                    } else pre
                }
                DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction -> {
                    val src = pre[instr.registerB]
                    val dst = instr.registerA
                    when {
                        !src.isNullOrEmpty() -> copyPre().apply { this[dst] = src.toMutableMap() }
                        dst in pre -> copyPre().apply { remove(dst) }
                        else -> pre
                    }
                }
                op == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                    var propagated: Map<Int, SbState>? = null
                    if (i > 0) {
                        val prev = instructions[i - 1]
                        val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                        if (prevRef != null &&
                            (prevRef.definingClass == "Ljava/lang/StringBuilder;" ||
                                prevRef.definingClass == "Ljava/lang/StringBuffer;") &&
                            prevRef.returnType == prevRef.definingClass
                        ) {
                            propagated = DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                        }
                    }
                    val dst = instr.registerA
                    when {
                        !propagated.isNullOrEmpty() -> copyPre().apply { this[dst] = propagated.toMutableMap() }
                        dst in pre -> copyPre().apply { remove(dst) }
                        else -> pre
                    }
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    if ((ref.definingClass == "Ljava/lang/StringBuilder;" ||
                            ref.definingClass == "Ljava/lang/StringBuffer;") &&
                        (ref.name == "<init>" || ref.name == "append") &&
                        ref.parameterTypes.size == 1
                    ) {
                        val recvReg = DexUtils.getArgReg(instr, 0)
                        val argReg = DexUtils.getArgReg(instr, 1)
                        val recvMap = recvReg?.let { pre[it] }
                        if (!recvMap.isNullOrEmpty() && argReg != null) {
                            val lit = cfgStrings[i]?.get(argReg)
                            val isPkg = lit == null && isPackageNameCall(instructions, cfg, i, argReg)
                            val piece = lit ?: if (isPkg) packageName else null
                            if (piece != null) {
                                copyPre().also { appendToIds(it, recvMap.keys.toSet(), piece, isPkg) }
                            } else {
                                // Unknown appended value invalidates exact reconstruction for this StringBuilder
                                copyPre().also { p ->
                                    for ((_, regMap) in p) {
                                        for (id in recvMap.keys) {
                                            val cur = regMap[id] ?: continue
                                            if (!cur.conflicted) {
                                                regMap[id] = cur.copy(conflicted = true, appliedSites = cur.appliedSites + i)
                                            }
                                        }
                                    }
                                }
                            }
                        } else pre
                    } else pre
                }
                DexUtils.writesNewValue(op) && instr is OneRegisterInstruction -> {
                    val reg = instr.registerA
                    val killLo = reg in pre
                    val killHi = op.setsWideRegister() && (reg + 1) in pre
                    if (killLo || killHi) {
                        copyPre().apply {
                            if (killLo) remove(reg)
                            if (killHi) remove(reg + 1)
                        }
                    } else pre
                }
                else -> pre
            }

            for (s in cfg.successors[i]) {
                val target = statesAt[s]
                if (target == null) {
                    val copy = HashMap<Int, MutableMap<Int, SbState>>(post.size)
                    for ((r, map) in post) if (map.isNotEmpty()) copy[r] = map.toMutableMap()
                    statesAt[s] = copy
                    if (!inWorklist[s]) {
                        worklist.add(s)
                        inWorklist[s] = true
                    }
                } else {
                    var changed = false
                    for ((r, map) in post) {
                        if (map.isEmpty()) continue
                        val existing = target.getOrPut(r) { mutableMapOf() }
                        for ((id, st) in map) {
                            val prev = existing[id]
                            if (prev == null) {
                                existing[id] = st
                                changed = true
                            } else {
                                val joined = joinSbState(prev, st)
                                if (joined != prev) {
                                    existing[id] = joined
                                    changed = true
                                }
                            }
                        }
                    }
                    if (changed && !inWorklist[s]) {
                        worklist.add(s)
                        inWorklist[s] = true
                    }
                }
            }
        }

        val candidates = statesAt[toStringIdx]?.get(sbReg)?.values.orEmpty()
            .filter { !it.conflicted && it.sawPackageName && it.parts.isNotEmpty() }
            .map { it.parts.joinToString("") }
            .distinct()
        return candidates.singleOrNull()
    }

    private data class ResolvedFile(
        val filePath: String?,
        val storageRootHint: String?
    )

    /**
     * Resolve filename and FileProvider storage root (`files-path`, `cache-path`, etc.)
     * using CFG reaching definitions from `File.<init>` and its parent `File` directory.
     */
    private fun resolveFileInfoFromCfg(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        useIndex: Int,
        fileReg: Int,
        depth: Int = 0
    ): ResolvedFile {
        if (depth > 4) return ResolvedFile(null, null)
        val defs = cfg.findReachingDefs(useIndex, fileReg)
        for (defIdx in defs) {
            val def = instructions[defIdx]

            // Case 1: Direct Context/Environment directory getter (when recursing on parent dir)
            if (def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                val ref = (instructions[defIdx - 1] as? ReferenceInstruction)?.reference as? MethodReference
                if (ref != null) {
                    val rootHint = STORAGE_ROOT_METHODS[ref.name]
                    if (rootHint != null) return ResolvedFile(null, rootHint)
                }
                continue
            }

            // Case 2: new-instance vFile, Ljava/io/File; -> locate matching File.<init> along CFG successors
            if (def.opcode == Opcode.NEW_INSTANCE && def is OneRegisterInstruction && def is ReferenceInstruction) {
                val type = (def.reference as? TypeReference)?.type
                if (type != "Ljava/io/File;") continue
                val initIdx = findFileInitForNewInstance(instructions, cfg, defIdx, def.registerA, useIndex)
                    ?: continue
                val initInstr = instructions[initIdx]
                val initRef = (initInstr as ReferenceInstruction).reference as MethodReference
                val arg1Reg = DexUtils.getArgReg(initInstr, 1)
                val arg2Reg = DexUtils.getArgReg(initInstr, 2)
                val state = cfgStrings[initIdx]
                val params = initRef.parameterTypes.map { it.toString() }

                return when (params) {
                    listOf("Ljava/io/File;", "Ljava/lang/String;") -> {
                        val child = arg2Reg?.let { state?.get(it) }
                        val parentInfo = arg1Reg?.let {
                            resolveFileInfoFromCfg(instructions, cfg, cfgStrings, initIdx, it, depth + 1)
                        }
                        ResolvedFile(
                            filePath = child,
                            storageRootHint = parentInfo?.storageRootHint
                        )
                    }
                    listOf("Ljava/lang/String;") -> {
                        ResolvedFile(
                            filePath = arg1Reg?.let { state?.get(it) },
                            storageRootHint = null
                        )
                    }
                    listOf("Ljava/lang/String;", "Ljava/lang/String;") -> {
                        val child = arg2Reg?.let { state?.get(it) }
                        val parent = arg1Reg?.let { state?.get(it) }
                        ResolvedFile(
                            filePath = child ?: parent,
                            storageRootHint = null
                        )
                    }
                    else -> ResolvedFile(null, null)
                }
            }
        }
        return ResolvedFile(null, null)
    }

    private fun findFileInitForNewInstance(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        newInstanceIdx: Int,
        fileReg: Int,
        stopIdx: Int
    ): Int? {
        val visited = HashSet<Long>()
        val queue = ArrayDeque<Long>()
        fun pack(idx: Int, reg: Int): Long = (idx.toLong() shl 32) or (reg.toLong() and 0xFFFFFFFFL)
        for (s in cfg.successors[newInstanceIdx]) {
            val st = pack(s, fileReg)
            if (visited.add(st)) queue.add(st)
        }
        while (queue.isNotEmpty()) {
            val st = queue.removeFirst()
            val cur = (st ushr 32).toInt()
            val reg = st.toInt()
            if (cur == stopIdx) continue
            val ins = instructions[cur]
            if (DexUtils.isMoveObject(ins.opcode) &&
                ins is TwoRegisterInstruction
            ) {
                when {
                    ins.registerB == reg -> {
                        for (s in cfg.successors[cur]) {
                            val a = pack(s, ins.registerA)
                            if (visited.add(a)) queue.add(a)
                            if (ins.registerA != reg) {
                                val b = pack(s, reg)
                                if (visited.add(b)) queue.add(b)
                            }
                        }
                    }
                    ins.registerA == reg -> {
                        // Tracked alias overwritten — kill this path
                    }
                    else -> {
                        for (s in cfg.successors[cur]) {
                            val next = pack(s, reg)
                            if (visited.add(next)) queue.add(next)
                        }
                    }
                }
                continue
            }
            if ((ins.opcode == Opcode.INVOKE_DIRECT || ins.opcode == Opcode.INVOKE_DIRECT_RANGE) &&
                ins is ReferenceInstruction
            ) {
                val ref = ins.reference as? MethodReference
                if (ref != null && ref.definingClass == "Ljava/io/File;" && ref.name == "<init>" &&
                    DexUtils.getArgReg(ins, 0) == reg
                ) {
                    return cur
                }
            }
            if (DexUtils.overwritesRegister(ins, reg)) continue
            for (s in cfg.successors[cur]) {
                val next = pack(s, reg)
                if (visited.add(next)) queue.add(next)
            }
        }
        return null
    }

    private fun addResult(
        authority: String,
        pathType: String,
        path: String,
        name: String,
        filePath: String? = null,
        storageRootHint: String? = null
    ) {
        val key = "$authority:$pathType:$path:$name:${filePath ?: ""}:${storageRootHint ?: ""}"
        if (key in seenPaths) return
        seenPaths.add(key)

        results.add(
            FileProviderInfo(
                authority = authority,
                pathType = pathType,
                path = path,
                name = name,
                filePath = filePath,
                storageRootHint = storageRootHint
            )
        )
    }

    companion object {
        private const val TAG = "FileProviderExtractor"

        private val FILE_PROVIDER_BASE_TYPES = setOf(
            "Landroidx/core/content/FileProvider;",
            "Landroid/support/v4/content/FileProvider;"
        )

        private val PATH_TYPES = setOf(
            "root-path", "files-path", "cache-path", "external-path",
            "external-files-path", "external-cache-path", "external-media-path"
        )

        private val STORAGE_ROOT_METHODS = mapOf(
            "getFilesDir" to "files-path",
            "getDir" to "files-path",
            "getCacheDir" to "cache-path",
            "getExternalFilesDir" to "external-files-path",
            "getExternalFilesDirs" to "external-files-path",
            "getExternalCacheDir" to "external-cache-path",
            "getExternalCacheDirs" to "external-cache-path",
            "getExternalMediaDirs" to "external-media-path",
            "getExternalStorageDirectory" to "external-path",
            "getExternalStoragePublicDirectory" to "external-path"
        )
    }
}
