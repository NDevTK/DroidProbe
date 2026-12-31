package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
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
    private val taintEngine: InterproceduralTaintEngine,
    private val manifestAnalysis: ManifestAnalysis? = null
) {
    private val classHierarchy: Map<String, String> get() = taintEngine.classHierarchy
    private val staticStringArrays: MutableMap<String, List<String>> get() = taintEngine.staticStringArrays

    private val preScannedClasses = HashSet<String>()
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
                map[DexUtils.javaToSmali(p.name)] = auth
            }
        }
        map
    }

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
        if (preScannedClasses.add(classDef.type)) {
            DexUtils.extractStaticStringArrayFields(classDef, staticStringArrays, taintEngine)
        }
    }

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        if (!DexUtils.isSubclassOfAny(classDef.type, DexUtils.PROVIDER_BASE_CLASSES, classHierarchy)) return

        if (preScannedClasses.add(classDef.type)) {
            DexUtils.extractStaticStringArrayFields(classDef, staticStringArrays, taintEngine)
        }

        val helperColumnsByMethodKey = mutableMapOf<String, Set<String>>()
        val helperCvKeysByMethodKey = mutableMapOf<String, Set<String>>()
        val helperQueryCols = mutableSetOf<String>()
        val helperSelections = mutableSetOf<String>()
        val helperSortOrders = mutableSetOf<String>()

        val queryMethods = mutableListOf<DexBackedMethod>()
        val writeMethods = mutableListOf<Pair<DexBackedMethod, String>>()
        var hasQueryMethod = false

        for (method in classDef.methods) {
            if (method.implementation == null) continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
                ?: taintEngine.getMethodContext(method)
                ?: continue
            val instructions = ctx.instructions
            if (instructions.isEmpty()) continue

            val methodName = method.name
            if (methodName == "call" && isProviderCallOverride(method)) {
                processProviderCallOverride(classDef, method, ctx)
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

            if (operation != null) {
                when (operation) {
                    "OPEN_FILE" -> processOpenFile(classDef, method, ctx)
                    else -> processLegacy(classDef, methodName, operation, ctx, emptyMap())
                }
            } else if (methodName != "<clinit>") {
                val mKey = MethodContext.keyFor(method)
                val mCols = mutableSetOf<String>()
                collectQuerySignals(
                    classDef = classDef,
                    ctx = ctx,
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
                collectContentValuesKeys(ctx, mCvKeys)
                if (mCvKeys.isNotEmpty()) {
                    helperCvKeysByMethodKey[mKey] = mCvKeys
                }
            }
        }

        for (method in queryMethods) {
            val ctx = methodContexts[MethodContext.keyFor(method)]
                ?: taintEngine.getMethodContext(method)
                ?: continue
            if (ctx.instructions.isEmpty()) continue
            processQuery(classDef, method.name, ctx, helperColumnsByMethodKey)
        }

        for ((method, op) in writeMethods) {
            val ctx = methodContexts[MethodContext.keyFor(method)]
                ?: taintEngine.getMethodContext(method)
                ?: continue
            if (ctx.instructions.isEmpty()) continue
            processLegacy(classDef, method.name, op, ctx, helperCvKeysByMethodKey)
        }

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
        ctx: MethodContext
    ) {
        val paramCount = method.parameterTypes.size
        val methodParamIdx = if (paramCount == 4) 1 else 0
        val firstReg = DexUtils.firstParamReg(
            method.parameterTypes, isStatic = false, registerCount = ctx.implementation.registerCount
        )
        val methodParamReg = firstReg + DexUtils.paramIndexToWordPos(
            method.parameterTypes, isStatic = false, paramIndex = methodParamIdx
        )
        if (firstReg < 0 || methodParamReg < 0) return

        val instructions = ctx.instructions
        val resolvedStrings = ctx.resolvedStrings
        val successors = ctx.feasibleSuccessors

        val scan = ForwardValueScanner.scanStringValues(instructions, 0, methodParamReg, resolvedStrings, successors)
        val discoveredMethods = scan.values.toMutableSet()
        if (discoveredMethods.isEmpty()) {
            discoveredMethods.addAll(
                ForwardValueScanner.resolveStringEnumValues(
                    taintEngine, instructions, 0, methodParamReg, successors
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

    private fun resolveString(ctx: MethodContext, idx: Int, reg: Int): String? =
        ctx.resolvedStrings[idx]?.get(reg) ?: DexUtils.resolveStringOrStaticField(
            ctx.instructions, ctx.cfg, ctx.resolvedStrings, idx, reg, taintEngine::resolveStaticStringField
        )

    private fun processLegacy(
        classDef: DexBackedClassDef,
        methodName: String,
        operation: String,
        ctx: MethodContext,
        helperCvKeysByMethodKey: Map<String, Set<String>>
    ) {
        val instructions = ctx.instructions
        val reachable = ctx.feasibleFlow.reachable
        val contentValuesKeys = mutableSetOf<String>()
        val mimeTypes = mutableSetOf<String>()
        val selectionTemplates = mutableSetOf<String>()

        for ((i, instr) in instructions.withIndex()) {
            if (!reachable[i]) continue
            if (instr !is ReferenceInstruction) continue
            when (val ref = instr.reference) {
                is MethodReference -> {
                    if (ref.definingClass == "Landroid/content/ContentValues;" &&
                        (ref.name.startsWith("get") || ref.name == "containsKey" || ref.name == "put")
                    ) {
                        val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                        val key = resolveString(ctx, i, keyReg) ?: continue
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
        ctx: MethodContext,
        contentValuesKeys: MutableSet<String>
    ) {
        val reachable = ctx.feasibleFlow.reachable
        for ((i, instr) in ctx.instructions.withIndex()) {
            if (!reachable[i]) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/content/ContentValues;" &&
                (ref.name.startsWith("get") || ref.name == "containsKey" || ref.name == "put")
            ) {
                val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                val key = resolveString(ctx, i, keyReg) ?: continue
                if (key.isNotBlank()) contentValuesKeys.add(key)
            }
        }
    }

    private fun processQuery(
        classDef: DexBackedClassDef,
        methodName: String,
        ctx: MethodContext,
        helperColumnsByMethodKey: Map<String, Set<String>>
    ) {
        val projectionColumns = mutableSetOf<String>()
        val selectionTemplates = mutableSetOf<String>()
        val sortOrders = mutableSetOf<String>()
        val dispatch = DexUtils.detectUriMatcherDispatch(ctx.instructions, ctx.cfg, ctx.cfgInts)

        collectQuerySignals(
            classDef = classDef,
            ctx = ctx,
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
        ctx: MethodContext,
        dispatch: DexUtils.UriMatcherDispatch?,
        helperColumnsByMethodKey: Map<String, Set<String>>,
        projectionColumns: MutableSet<String>,
        selectionTemplates: MutableSet<String>,
        sortOrders: MutableSet<String>
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val resolvedStrings = ctx.resolvedStrings
        val cfgInts = ctx.cfgInts
        val reachable = ctx.feasibleFlow.reachable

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
            if (!reachable[i]) continue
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
                                DexUtils.extractStringArray(
                                    instructions, cfg, resolvedStrings, i, arrayReg, staticStringArrays, cfgInts
                                )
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
                        val col = colReg?.let { resolveString(ctx, i, it) }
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
                                    DexUtils.extractStringArray(
                                        instructions, cfg, resolvedStrings, i, arrayReg, staticStringArrays, cfgInts
                                    )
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
        ctx: MethodContext
    ) {
        if (method.name == "openTypedAssetFile") return
        val params = method.parameterTypes
        if (params.size < 2 || params[1].toString() != "Ljava/lang/String;") return

        val firstReg = DexUtils.firstParamReg(
            params, isStatic = false, registerCount = ctx.implementation.registerCount
        )
        val modeParamReg = firstReg + DexUtils.paramIndexToWordPos(params, isStatic = false, paramIndex = 1)
        if (firstReg < 0 || modeParamReg < 0) return

        val scan = ForwardValueScanner.scanStringValues(
            instructions = ctx.instructions,
            startIndex = 0,
            resultReg = modeParamReg,
            cfgStrings = ctx.resolvedStrings,
            successors = ctx.feasibleSuccessors,
            includeContainsChecks = true
        )
        val modes = scan.values.filterTo(mutableSetOf()) { it in validOpenFileModes }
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
}
