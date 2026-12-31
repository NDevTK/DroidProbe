package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.droidprobe.app.data.model.ContentProviderCallInfo
import com.droidprobe.app.data.model.CrudOperationInfo
import com.droidprobe.app.data.model.ManifestAnalysis

/**
 * Detects ContentProvider / DocumentsProvider CRUD operations, query metadata,
 * match-code-scoped projection columns, and provider-side `call()` methods.
 */
class ContentProviderCrudExtractor(
    private val classHierarchy: Map<String, String>,
    private val manifestAnalysis: ManifestAnalysis? = null,
    private val classIndex: Map<String, DexBackedClassDef> = emptyMap(),
    private val sharedStaticStringArrays: MutableMap<String, List<String>> = mutableMapOf()
) {
    private val results = mutableListOf<CrudOperationInfo>()
    private val resultIndex = mutableMapOf<String, Int>() // "class:OP" -> index in results
    private val providerCallResults = mutableListOf<ContentProviderCallInfo>()
    private val seenProviderCalls = mutableSetOf<String>()

    /** `"${providerSmali}:${matchCode}"` -> columns belonging exclusively to that UriMatcher case. */
    private val columnsByMatchCode = mutableMapOf<String, MutableSet<String>>()

    private val providerAuthorityBySmali: Map<String, String> = run {
        val map = mutableMapOf<String, String>()
        manifestAnalysis?.providers?.forEach { p ->
            val auth = p.authority?.split(";")?.firstOrNull()?.trim()
            if (!auth.isNullOrEmpty()) {
                map["L${p.name.replace('.', '/')};"] = auth
            }
        }
        map
    }

    private val PROVIDER_BASE_CLASSES = setOf(
        "Landroid/content/ContentProvider;",
        "Landroid/provider/DocumentsProvider;",
        "Landroid/content/SearchRecentSuggestionsProvider;"
    )

    private val QUERY_METHOD_NAMES = setOf(
        "query", "queryRoots", "queryDocument", "queryChildDocuments", "querySearchDocuments"
    )

    private val OPEN_FILE_METHOD_NAMES = setOf(
        "openFile", "openDocument", "openAssetFile", "openTypedAssetFile"
    )

    private val SQLITE_QUERY_CLASSES = setOf(
        "Landroid/database/sqlite/SQLiteQueryBuilder;",
        "Landroid/database/sqlite/SQLiteDatabase;",
        "Landroidx/sqlite/db/SupportSQLiteDatabase;"
    )

    private val selectionPattern = Regex("""=\s*\?|LIKE\s+\?|IN\s*\(\s*\?""", RegexOption.IGNORE_CASE)
    private val sortOrderPattern = Regex("""\b\w+\s+(ASC|DESC)\b""", RegexOption.IGNORE_CASE)
    private val validOpenFileModes = setOf("r", "rw", "w", "rwt", "wa", "wt")

    /**
     * Pass 1.5: Pre-scan static `String[]` fields (e.g., `DEFAULT_PROJECTION`, `ALL_COLUMNS`).
     */
    fun preScanStaticArrays(classDef: DexBackedClassDef) {
        DexUtils.extractStaticStringArrayFields(classDef, sharedStaticStringArrays)
    }

    fun getStaticStringArrays(): Map<String, List<String>> = sharedStaticStringArrays

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        if (!isContentProviderClass(classDef.type)) return

        DexUtils.extractStaticStringArrayFields(classDef, sharedStaticStringArrays)

        // Pass A: Scan helper methods on this provider class first so query()/insert()/update()
        // can attribute each helper's columns and ContentValues keys to the exact calling method.
        val helperColumnsByMethodKey = mutableMapOf<String, Set<String>>()
        val helperCvKeysByMethodKey = mutableMapOf<String, Set<String>>()
        val helperQueryCols = mutableSetOf<String>()
        val helperSelections = mutableSetOf<String>()
        val helperSortOrders = mutableSetOf<String>()

        val queryMethods = mutableListOf<DexBackedMethod>()
        val writeMethods = mutableListOf<Pair<DexBackedMethod, String>>()
        var hasQueryMethod = false

        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue

            val methodName = method.name
            if (methodName == "call" && isProviderCallOverride(method)) {
                val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
                val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()
                processProviderCallOverride(classDef, method, impl.registerCount, instructions, cfgStrings, cfg.successors)
                continue
            }

            val operation = when (methodName) {
                "insert", "bulkInsert" -> {
                    writeMethods.add(method to "INSERT")
                    "INSERT"
                }
                "update" -> {
                    writeMethods.add(method to "UPDATE")
                    "UPDATE"
                }
                "delete" -> "DELETE"
                "getType" -> "GET_TYPE"
                in QUERY_METHOD_NAMES -> {
                    hasQueryMethod = true
                    queryMethods.add(method)
                    "QUERY"
                }
                in OPEN_FILE_METHOD_NAMES -> "OPEN_FILE"
                else -> null
            }

            if (operation == "QUERY" || operation == "INSERT" || operation == "UPDATE") continue

            val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
            val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()

            if (operation != null) {
                when (operation) {
                    "OPEN_FILE" -> processOpenFile(classDef, method, impl.registerCount, instructions, cfg, cfgStrings)
                    else -> processLegacy(classDef, methodName, operation, instructions, cfgStrings, emptyMap())
                }
            } else if (methodName != "<clinit>") {
                val mKey = MethodContext.keyFor(method)
                val mCols = mutableSetOf<String>()
                collectQuerySignals(
                    classDef = classDef,
                    instructions = instructions,
                    cfg = cfg,
                    cfgStrings = cfgStrings,
                    dispatch = null,
                    helperColumnsByMethodKey = emptyMap(),
                    projectionColumns = mCols,
                    selectionTemplates = helperSelections,
                    sortOrders = helperSortOrders
                )
                if (mCols.isNotEmpty()) {
                    helperColumnsByMethodKey[mKey] = mCols
                    helperQueryCols.addAll(mCols)
                }
                val mCvKeys = mutableSetOf<String>()
                collectContentValuesKeys(instructions, cfgStrings, mCvKeys)
                if (mCvKeys.isNotEmpty()) {
                    helperCvKeysByMethodKey[mKey] = mCvKeys
                }
            }
        }

        // Pass B: Process query() with UriMatcher match-code scoping and insert()/update() with helper attribution
        for (method in queryMethods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue
            val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
            val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()
            val cfgInts = ctx?.cfgInts ?: cfg.computeIntRegisters()
            processQuery(classDef, method.name, instructions, cfg, cfgStrings, cfgInts, helperColumnsByMethodKey)
        }

        for ((method, op) in writeMethods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue
            val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
            val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()
            processLegacy(classDef, method.name, op, instructions, cfgStrings, helperCvKeysByMethodKey)
        }

        // Merge helper-discovered query signals into the provider's aggregate QUERY op
        if (helperQueryCols.isNotEmpty() || helperSelections.isNotEmpty() || helperSortOrders.isNotEmpty()) {
            if (hasQueryMethod || helperQueryCols.isNotEmpty()) {
                mergeOrAddCrud(
                    CrudOperationInfo(
                        operation = "QUERY",
                        projectionColumns = helperQueryCols.toList(),
                        selectionTemplates = helperSelections.sorted(),
                        sortOrders = helperSortOrders.sorted(),
                        sourceClass = classDef.type,
                        sourceMethod = "query"
                    )
                )
            }
        }
    }

    private fun isProviderCallOverride(method: DexBackedMethod): Boolean {
        val params = method.parameterTypes.map { it.toString() }
        return params == listOf("Ljava/lang/String;", "Ljava/lang/String;", "Landroid/os/Bundle;") ||
            params == listOf("Ljava/lang/String;", "Ljava/lang/String;", "Ljava/lang/String;", "Landroid/os/Bundle;")
    }

    private fun processProviderCallOverride(
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        registerCount: Int,
        instructions: List<Instruction>,
        cfgStrings: Array<Map<Int, String>?>,
        successors: Array<IntArray>
    ) {
        val paramCount = method.parameterTypes.size
        val methodParamIdx = if (paramCount == 4) 1 else 0
        val totalWords = 1 + paramCount
        val methodParamReg = registerCount - totalWords + 1 + methodParamIdx
        if (methodParamReg < 0) return

        val scan = ForwardValueScanner.scanStringValues(instructions, 0, methodParamReg, cfgStrings, successors)
        val discoveredMethods = scan.values.toMutableSet()
        if (discoveredMethods.isEmpty()) {
            discoveredMethods.addAll(
                ForwardValueScanner.resolveStringEnumValues(
                    classIndex, instructions, 0, methodParamReg, cfgStrings, successors
                )
            )
        }

        val authority = providerAuthorityBySmali[classDef.type]
        for (mName in discoveredMethods) {
            if (mName.isBlank()) continue
            val key = "${authority ?: ""}:$mName:${classDef.type}"
            if (seenProviderCalls.add(key)) {
                providerCallResults.add(
                    ContentProviderCallInfo(
                        authority = authority,
                        methodName = mName,
                        arg = null,
                        sourceClass = classDef.type,
                        sourceMethod = method.name
                    )
                )
            }
        }
    }

    private fun processLegacy(
        classDef: DexBackedClassDef,
        methodName: String,
        operation: String,
        instructions: List<Instruction>,
        cfgStrings: Array<Map<Int, String>?>,
        helperCvKeysByMethodKey: Map<String, Set<String>>
    ) {
        val contentValuesKeys = mutableSetOf<String>()
        val mimeTypes = mutableSetOf<String>()
        val selectionTemplates = mutableSetOf<String>()

        for ((i, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            when (val ref = instr.reference) {
                is MethodReference -> {
                    if (ref.definingClass == "Landroid/content/ContentValues;" &&
                        (ref.name.startsWith("get") || ref.name == "containsKey" || ref.name == "put")
                    ) {
                        val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                        val key = cfgStrings[i]?.get(keyReg) ?: continue
                        if (key.isNotBlank()) contentValuesKeys.add(key)
                    } else if (ref.definingClass == classDef.type && helperCvKeysByMethodKey.isNotEmpty()) {
                        val key = "${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                        helperCvKeysByMethodKey[key]?.let { contentValuesKeys.addAll(it) }
                    }
                }
                is StringReference -> {
                    val str = ref.string
                    if (operation == "GET_TYPE" &&
                        (str.startsWith("vnd.android.cursor.") ||
                            (str.contains("/") && !str.contains(" ") && str.length < 100 &&
                                (str.startsWith("application/") || str.startsWith("text/") ||
                                    str.startsWith("image/") || str.startsWith("audio/") ||
                                    str.startsWith("video/"))))
                    ) {
                        mimeTypes.add(str)
                    }
                    if ((operation == "DELETE" || operation == "UPDATE") &&
                        str.length <= 200 && selectionPattern.containsMatchIn(str)
                    ) {
                        selectionTemplates.add(str)
                    }
                }
            }
        }

        val isNonStubDelete = operation == "DELETE" &&
            (instructions.size > 2 || instructions.any { it is ReferenceInstruction })
        if (contentValuesKeys.isEmpty() && mimeTypes.isEmpty() && selectionTemplates.isEmpty() && !isNonStubDelete) {
            return
        }

        mergeOrAddCrud(
            CrudOperationInfo(
                operation = operation,
                contentValuesKeys = contentValuesKeys.sorted(),
                mimeTypes = mimeTypes.sorted(),
                selectionTemplates = selectionTemplates.sorted(),
                sourceClass = classDef.type,
                sourceMethod = methodName
            )
        )
    }

    private fun collectContentValuesKeys(
        instructions: List<Instruction>,
        cfgStrings: Array<Map<Int, String>?>,
        contentValuesKeys: MutableSet<String>
    ) {
        for ((i, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/content/ContentValues;" &&
                (ref.name.startsWith("get") || ref.name == "containsKey" || ref.name == "put")
            ) {
                val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                val key = cfgStrings[i]?.get(keyReg) ?: continue
                if (key.isNotBlank()) contentValuesKeys.add(key)
            }
        }
    }

    private fun processQuery(
        classDef: DexBackedClassDef,
        methodName: String,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        helperColumnsByMethodKey: Map<String, Set<String>>
    ) {
        val projectionColumns = mutableSetOf<String>()
        val selectionTemplates = mutableSetOf<String>()
        val sortOrders = mutableSetOf<String>()
        val dispatch = DexUtils.detectUriMatcherDispatch(instructions, cfg, cfgInts)

        collectQuerySignals(
            classDef = classDef,
            instructions = instructions,
            cfg = cfg,
            cfgStrings = cfgStrings,
            dispatch = dispatch,
            helperColumnsByMethodKey = helperColumnsByMethodKey,
            projectionColumns = projectionColumns,
            selectionTemplates = selectionTemplates,
            sortOrders = sortOrders
        )

        if (projectionColumns.isEmpty() && selectionTemplates.isEmpty() && sortOrders.isEmpty()) return

        mergeOrAddCrud(
            CrudOperationInfo(
                operation = "QUERY",
                projectionColumns = projectionColumns.toList(),
                selectionTemplates = selectionTemplates.sorted(),
                sortOrders = sortOrders.sorted(),
                sourceClass = classDef.type,
                sourceMethod = methodName
            )
        )
    }

    private fun collectQuerySignals(
        classDef: DexBackedClassDef,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        dispatch: DexUtils.UriMatcherDispatch?,
        helperColumnsByMethodKey: Map<String, Set<String>>,
        projectionColumns: MutableSet<String>,
        selectionTemplates: MutableSet<String>,
        sortOrders: MutableSet<String>
    ) {
        fun recordColumns(instrIndex: Int, cols: Collection<String>) {
            if (cols.isEmpty()) return
            projectionColumns.addAll(cols)
            if (dispatch != null) {
                for (code in dispatch.matchCodesAt(instrIndex)) {
                    columnsByMatchCode.getOrPut("${classDef.type}:$code") { linkedSetOf() }.addAll(cols)
                }
            }
        }

        for ((i, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            when (val ref = instr.reference) {
                is MethodReference -> {
                    // MatrixCursor.<init>([Ljava/lang/String;...)
                    if (ref.definingClass == "Landroid/database/MatrixCursor;" &&
                        ref.name == "<init>" &&
                        ref.parameterTypes.isNotEmpty() &&
                        ref.parameterTypes[0].toString() == "[Ljava/lang/String;"
                    ) {
                        val arrayReg = DexUtils.getArgReg(instr, 1)
                        if (arrayReg != null) {
                            recordColumns(
                                i,
                                DexUtils.extractStringArray(instructions, cfg, cfgStrings, i, arrayReg, sharedStaticStringArrays)
                            )
                        }
                    }

                    // MatrixCursor$RowBuilder.add(String columnName, Object value)
                    if (ref.definingClass == "Landroid/database/MatrixCursor\$RowBuilder;" &&
                        ref.name == "add" &&
                        ref.parameterTypes.size == 2 &&
                        ref.parameterTypes[0].toString() == "Ljava/lang/String;"
                    ) {
                        val colReg = DexUtils.getArgReg(instr, 1)
                        val col = colReg?.let { cfgStrings[i]?.get(it) }
                        if (!col.isNullOrBlank()) recordColumns(i, listOf(col))
                    }

                    // SQLiteQueryBuilder / SQLiteDatabase query() static projection arrays
                    if (ref.definingClass in SQLITE_QUERY_CLASSES && ref.name == "query") {
                        val projParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "[Ljava/lang/String;" }
                        if (projParamIdx >= 0) {
                            val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic = false, paramIndex = projParamIdx)
                            val arrayReg = DexUtils.getArgReg(instr, wordPos)
                            if (arrayReg != null) {
                                recordColumns(
                                    i,
                                    DexUtils.extractStringArray(instructions, cfg, cfgStrings, i, arrayReg, sharedStaticStringArrays)
                                )
                            }
                        }
                    }

                    // Helper method invocation on this provider class inside a match-code branch
                    if (dispatch != null && ref.definingClass == classDef.type && helperColumnsByMethodKey.isNotEmpty()) {
                        val key = "${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                        helperColumnsByMethodKey[key]?.let { recordColumns(i, it) }
                    }
                }
                is StringReference -> {
                    val str = ref.string
                    if (str.length <= 200) {
                        if (selectionPattern.containsMatchIn(str)) {
                            selectionTemplates.add(str)
                        }
                        if (sortOrderPattern.matches(str.trim())) {
                            sortOrders.add(str.trim())
                        }
                    }
                }
            }
        }
    }

    private fun processOpenFile(
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        registerCount: Int,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        // openFile(Uri, String mode[, CancellationSignal]),
        // openDocument(String docId, String mode, CancellationSignal),
        // openAssetFile(Uri, String mode[, CancellationSignal]) all pass mode at paramIndex = 1.
        // openTypedAssetFile(Uri, String mimeTypeFilter, Bundle[, CancellationSignal]) does not take a mode.
        if (method.name == "openTypedAssetFile") return
        val params = method.parameterTypes
        if (params.size < 2 || params[1].toString() != "Ljava/lang/String;") return

        var totalWords = 1
        for (pt in params) {
            val s = pt.toString()
            totalWords += if (s == "J" || s == "D") 2 else 1
        }
        val modeParamReg = registerCount - totalWords +
            DexUtils.paramIndexToWordPos(params, isStatic = false, paramIndex = 1)
        if (modeParamReg < 0) return

        val modes = mutableSetOf<String>()

        // 1. CFG-tracked equality / switch / startsWith comparisons on the mode parameter register
        val scan = ForwardValueScanner.scanStringValues(instructions, 0, modeParamReg, cfgStrings, cfg.successors)
        for (v in scan.values) {
            if (v in validOpenFileModes) modes.add(v)
        }

        // 2. Also trace String.contains / StringsKt.contains on the mode parameter register via CFG
        val visited = mutableSetOf<Long>()
        val queue = ArrayDeque<Long>()
        fun pack(idx: Int, reg: Int): Long = (idx.toLong() shl 32) or (reg.toLong() and 0xFFFFFFFFL)
        if (instructions.isNotEmpty()) {
            val init = pack(0, modeParamReg)
            visited.add(init)
            queue.add(init)
        }
        while (queue.isNotEmpty()) {
            val st = queue.removeFirst()
            val idx = (st ushr 32).toInt()
            val reg = st.toInt()
            val instr = instructions[idx]

            if (DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction) {
                when {
                    instr.registerB == reg -> {
                        for (s in cfg.successors[idx]) {
                            val a = pack(s, instr.registerA)
                            if (visited.add(a)) queue.add(a)
                            if (instr.registerA != reg) {
                                val b = pack(s, reg)
                                if (visited.add(b)) queue.add(b)
                            }
                        }
                    }
                    instr.registerA == reg -> Unit
                    else -> for (s in cfg.successors[idx]) {
                        val n = pack(s, reg)
                        if (visited.add(n)) queue.add(n)
                    }
                }
                continue
            }
            if (DexUtils.overwritesRegister(instr, reg)) continue

            if (instr is ReferenceInstruction) {
                val ref = instr.reference as? MethodReference
                if (ref != null) {
                    val isContains = (ref.definingClass == "Ljava/lang/String;" &&
                        (ref.name == "contains" || ref.name == "indexOf")) ||
                        (ref.definingClass == "Lkotlin/text/StringsKt;" &&
                            (ref.name == "contains" || ref.name == "contains\$default"))
                    if (isContains && DexUtils.getArgReg(instr, 0) == reg) {
                        val needleReg = DexUtils.getArgReg(instr, 1)
                        val needle = needleReg?.let { cfgStrings[idx]?.get(it) }
                        if (needle != null && needle in validOpenFileModes) {
                            modes.add(needle)
                        }
                    }
                }
            }

            for (s in cfg.successors[idx]) {
                val n = pack(s, reg)
                if (visited.add(n)) queue.add(n)
            }
        }

        if (modes.isEmpty()) return

        mergeOrAddCrud(
            CrudOperationInfo(
                operation = "OPEN_FILE",
                openFileModes = modes.sorted(),
                sourceClass = classDef.type,
                sourceMethod = method.name
            )
        )
    }

    private fun mergeOrAddCrud(op: CrudOperationInfo) {
        val dedupKey = "${op.sourceClass}:${op.operation}"
        val existingIdx = resultIndex[dedupKey]
        if (existingIdx != null) {
            val ex = results[existingIdx]
            results[existingIdx] = ex.copy(
                contentValuesKeys = (ex.contentValuesKeys + op.contentValuesKeys).distinct().sorted(),
                mimeTypes = (ex.mimeTypes + op.mimeTypes).distinct().sorted(),
                projectionColumns = (ex.projectionColumns + op.projectionColumns).distinct(),
                selectionTemplates = (ex.selectionTemplates + op.selectionTemplates).distinct().sorted(),
                sortOrders = (ex.sortOrders + op.sortOrders).distinct().sorted(),
                openFileModes = (ex.openFileModes + op.openFileModes).distinct().sorted()
            )
            return
        }
        resultIndex[dedupKey] = results.size
        results.add(op)
    }

    fun getResults(): List<CrudOperationInfo> = results.toList()
    fun getProviderCallResults(): List<ContentProviderCallInfo> = providerCallResults.toList()
    fun getColumnsByMatchCode(): Map<String, List<String>> =
        columnsByMatchCode.mapValues { (_, cols) -> cols.toList() }

    private fun isContentProviderClass(className: String): Boolean {
        var current: String? = className
        val visited = mutableSetOf<String>()
        while (current != null && visited.add(current)) {
            if (current in PROVIDER_BASE_CLASSES) return true
            current = classHierarchy[current]
        }
        return false
    }
}
