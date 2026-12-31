package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.droidprobe.app.data.model.ContentProviderInfo
import com.droidprobe.app.data.model.DeepLinkInfo
import com.droidprobe.app.data.model.ManifestAnalysis

/**
 * Extracts content provider URI patterns from DEX bytecode using multiple strategies:
 * 1. `UriMatcher.addURI()` calls — including app-defined helper wrappers (Pass 1.5)
 * 2. `Uri.parse("content://...")` and `Uri.withAppendedPath()` calls
 * 3. `ContentUris.withAppendedId()` calls (resolving `Uri.parse` & static `CONTENT_URI` fields)
 * 4. Static fields named `CONTENT_URI` or `*_URI`
 * 5. Raw `"content://"` string constants as fallback
 * 6. `getQueryParameterNames()` + `Map.get("key")` — bulk param reader pattern
 * 7. Deep link URI from manual `getScheme`/`getHost`/`getPath`/`getPathSegments` validation
 * 8. `Uri.Builder().scheme().authority().appendPath().build()` chains
 */
class UriPatternExtractor(
    private val manifestAnalysis: ManifestAnalysis,
    private val classIndex: Map<String, DexBackedClassDef> = emptyMap(),
    private val staticUriFields: MutableMap<String, String> = mutableMapOf()
) {

    private val results = mutableListOf<ContentProviderInfo>()
    private val seenUris = mutableSetOf<String>()
    // For safe wildcard dedup: normalized URI → match code. Only dedup # vs * when match codes match.
    private val seenNormalizedByMatchCode = mutableMapOf<String, Int>()
    private val knownAuthorities: Set<String> = manifestAnalysis.providers
        .flatMap { it.authority?.split(";")?.map { a -> a.trim() }?.filter { a -> a.isNotEmpty() }.orEmpty() }
        .toSet()

    // Static final String fields collected during Pass 1.5 (for resolving UriMatcher authority fields)
    private val staticStringFields = mutableMapOf<String, String>()

    // Unscoped: params from methods without UriMatcher dispatch (helper methods)
    private val queryParamsByClass = mutableMapOf<String, MutableSet<String>>()
    private val queryParamValuesByClass = mutableMapOf<String, MutableMap<String, MutableSet<String>>>()
    // Scoped: params associated with specific UriMatcher match codes via CFG reachability.
    // Keyed by "className:matchCode" to prevent cross-class match code collisions.
    private val queryParamsByMatchCode = mutableMapOf<String, MutableSet<String>>()
    private val queryParamValuesByMatchCode = mutableMapOf<String, MutableMap<String, MutableSet<String>>>()
    // Inter-procedural: classes instantiated under specific match codes in dispatch methods.
    private val classesForMatchCode = mutableMapOf<String, MutableSet<String>>()

    private data class WrapperSummary(
        val keyArgWordPos: Int,
        val defaultArgWordPos: Int? = null,
        val isBooleanWrapper: Boolean = false
    )
    private val wrapperSummaries = mutableMapOf<String, WrapperSummary>()

    private data class UriMatcherWrapperSummary(
        val authorityArgWordPos: Int?,
        val hardcodedAuthority: String?,
        val pathArgWordPos: Int,
        val codeArgWordPos: Int?,
        val hardcodedCode: Int?
    )
    private val uriMatcherWrappers = mutableMapOf<String, UriMatcherWrapperSummary>()

    // Default values for query parameters (param name → default value string)
    private val queryParamDefaultsByMatchCode = mutableMapOf<String, MutableMap<String, String>>()
    private val queryParamDefaultsByClass = mutableMapOf<String, MutableMap<String, String>>()

    // Hosts validated via getHost() + equals("host") — used for host-based orphan matching
    private val validatedHostsByClass = mutableMapOf<String, MutableSet<String>>()

    // Deep link URI → params that are gated-BFS-reachable from that URI's path component
    private val queryParamsByDeepLinkUri = mutableMapOf<String, MutableSet<String>>()
    private val queryParamValuesByDeepLinkUri = mutableMapOf<String, MutableMap<String, MutableSet<String>>>()
    private val queryParamDefaultsByDeepLinkUri = mutableMapOf<String, MutableMap<String, String>>()
    // Classes where deep link param scoping was performed (use per-URI params instead of class-level)
    private val deepLinkScopedClasses = mutableSetOf<String>()

    /**
     * Strategy 6: Bulk param reader detection.
     */
    private data class BulkParamReaderInfo(
        val sourceClass: String,
        val reconstructedUri: String?,
        val sameMethodParams: MutableSet<String>,
        val associatedClasses: MutableSet<String>,
        val paramValues: MutableMap<String, MutableSet<String>> = mutableMapOf(),
        val paramTypes: MutableMap<String, String> = mutableMapOf()
    )
    private val bulkParamReaders = mutableListOf<BulkParamReaderInfo>()
    private val paramMapReceiverClasses = mutableSetOf<String>()
    // targetClass -> (methodKey -> set of 0-based explicit paramIndices receiving the query-param Map)
    private val paramMapReceiverMethods = mutableMapOf<String, MutableMap<String, MutableSet<Int>>>()
    // targetClass -> field keys ("Lcls;->name:type") storing a query-param Map
    private val paramMapReceiverFields = mutableMapOf<String, MutableSet<String>>()

    fun getStaticUriFields(): Map<String, String> = staticUriFields

    /**
     * Pass 1.5a: Pre-scan static `Uri` fields (`CONTENT_URI`, `*_URI`, etc.) and static `String`
     * fields initialized in `<clinit>` or via encoded initializers.
     */
    fun preScanStaticUris(classDef: DexBackedClassDef) {
        var hasStaticUriField = false
        var hasStaticStringField = false
        for (field in classDef.staticFields) {
            when (field.type) {
                "Landroid/net/Uri;" -> hasStaticUriField = true
                "Ljava/lang/String;" -> {
                    hasStaticStringField = true
                    val init = field.initialValue as? StringEncodedValue
                    if (init != null) {
                        staticStringFields["${classDef.type}->${field.name}"] = init.value
                    }
                }
            }
        }
        if (!hasStaticUriField && !hasStaticStringField) return

        val clinit = classDef.methods.find { it.name == "<clinit>" } ?: return
        val impl = clinit.implementation ?: return
        val instructions = impl.instructions.toList()
        if (instructions.isEmpty()) return

        // Fast check: must have SPUT_OBJECT
        if (instructions.none { it.opcode == Opcode.SPUT_OBJECT }) return

        val cfg = MethodCFG(instructions, impl.tryBlocks)
        val cfgStrings = cfg.computeStringRegisters()

        for ((i, instr) in instructions.withIndex()) {
            if (instr.opcode != Opcode.SPUT_OBJECT) continue
            if (instr !is OneRegisterInstruction || instr !is ReferenceInstruction) continue
            val fRef = instr.reference as? FieldReference ?: continue
            val fieldKey = "${fRef.definingClass}->${fRef.name}"
            when (fRef.type) {
                "Ljava/lang/String;" -> {
                    cfgStrings[i]?.get(instr.registerA)?.let { staticStringFields.putIfAbsent(fieldKey, it) }
                }
                "Landroid/net/Uri;" -> {
                    DexUtils.resolveUriString(instructions, cfg, cfgStrings, i, instr.registerA, staticUriFields)
                        ?.takeIf { it.contains("://") }
                        ?.let { staticUriFields[fieldKey] = it }
                }
            }
        }
    }

    /**
     * Pass 1.5b: Detect app-defined wrapper methods around `UriMatcher.addURI(authority, path, code)`
     * (e.g., `CardContentProvider.addUri(path, code)` that hardcodes the provider authority).
     */
    fun preScanForUriMatcherWrappers(classDef: DexBackedClassDef) {
        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val paramTypes = method.parameterTypes
            if (paramTypes.none { it.toString() == "Ljava/lang/String;" }) continue

            val instructions = impl.instructions.toList()
            if (instructions.isEmpty()) continue

            // Fast pre-check: must call UriMatcher.addURI
            var hasAddUri = false
            for (instr in instructions) {
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (isUriMatcherAddUri(ref)) {
                    hasAddUri = true
                    break
                }
            }
            if (!hasAddUri) continue

            val isStatic = (method.accessFlags and AccessFlags.STATIC.value) != 0
            val initialParams = buildParamRegisterMap(isStatic, paramTypes, impl.registerCount)

            val cfg = MethodCFG(instructions, impl.tryBlocks)
            val cfgParams = cfg.computeParamRegisters(initialParams)
            val cfgStrings = cfg.computeStringRegisters()
            val cfgInts by lazy(LazyThreadSafetyMode.NONE) { cfg.computeIntRegisters() }

            for ((i, instr) in instructions.withIndex()) {
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue
                if (!isUriMatcherAddUri(ref)) continue

                val paramsAt = cfgParams[i] ?: continue
                val authReg = DexUtils.getArgReg(instr, 1) ?: continue
                val pathReg = DexUtils.getArgReg(instr, 2) ?: continue
                val codeReg = DexUtils.getArgReg(instr, 3)

                val pathParamIdx = paramsAt[pathReg] ?: continue
                val pathWordPos = DexUtils.paramIndexToWordPos(paramTypes, isStatic, pathParamIdx)

                val authParamIdx = paramsAt[authReg]
                val authWordPos = authParamIdx?.let { DexUtils.paramIndexToWordPos(paramTypes, isStatic, it) }
                val hardcodedAuth = if (authWordPos == null) {
                    DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, i, authReg, ::resolveStaticStringField)
                } else null

                val codeParamIdx = codeReg?.let { paramsAt[it] }
                val codeWordPos = codeParamIdx?.let { DexUtils.paramIndexToWordPos(paramTypes, isStatic, it) }
                val hardcodedCode = if (codeWordPos == null && codeReg != null) cfgInts[i]?.get(codeReg) else null

                val sig = buildMethodSignature(method)
                uriMatcherWrappers[sig] = UriMatcherWrapperSummary(
                    authorityArgWordPos = authWordPos,
                    hardcodedAuthority = hardcodedAuth,
                    pathArgWordPos = pathWordPos,
                    codeArgWordPos = codeWordPos,
                    hardcodedCode = hardcodedCode
                )
                DexDebugLog.log("[UriMatcherWrapper] ${classDef.type}->${method.name}: " +
                    "authPos=$authWordPos hardcodedAuth=$hardcodedAuth pathPos=$pathWordPos codePos=$codeWordPos")
                break
            }
        }
    }

    private fun resolveStaticStringField(fRef: FieldReference): String? {
        val key = "${fRef.definingClass}->${fRef.name}"
        staticStringFields[key]?.let { return it }
        val def = classIndex[fRef.definingClass] ?: return null
        val field = def.staticFields.find { it.name == fRef.name && it.type == "Ljava/lang/String;" } ?: return null
        val init = (field.initialValue as? StringEncodedValue)?.value ?: return null
        staticStringFields[key] = init
        return init
    }

    /**
     * Pre-scan pass: detect methods that are wrappers around getQueryParameter /
     * getBooleanQueryParameter and record which argument carries the param key.
     * Must be called for all classes BEFORE the main process() pass.
     */
    fun preScanForWrappers(classDef: DexBackedClassDef) {
        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val paramTypes = method.parameterTypes.toList()
            if (!paramTypes.contains("Landroid/net/Uri;")) continue

            val instructions = impl.instructions.toList()
            if (instructions.isEmpty()) continue

            var hasQueryParamCall = false
            for (instr in instructions) {
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.definingClass == "Landroid/net/Uri;" &&
                    (ref.name == "getQueryParameter" ||
                        ref.name == "getQueryParameters" ||
                        ref.name == "getBooleanQueryParameter")
                ) {
                    hasQueryParamCall = true
                    break
                }
            }
            if (!hasQueryParamCall) continue

            val isStatic = (method.accessFlags and AccessFlags.STATIC.value) != 0
            val initialParams = buildParamRegisterMap(isStatic, paramTypes, impl.registerCount)
            val cfg = MethodCFG(instructions, impl.tryBlocks)
            val cfgParams = cfg.computeParamRegisters(initialParams)

            for ((i, instr) in instructions.withIndex()) {
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue

                val isGQP = ref.definingClass == "Landroid/net/Uri;" &&
                    (ref.name == "getQueryParameter" || ref.name == "getQueryParameters")
                val isBQP = ref.definingClass == "Landroid/net/Uri;" &&
                    ref.name == "getBooleanQueryParameter"

                if (!isGQP && !isBQP) continue

                val state = cfgParams[i] ?: continue
                val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                val paramIndex = state[keyReg] ?: continue
                val argWord = DexUtils.paramIndexToWordPos(paramTypes, isStatic, paramIndex)

                var defaultArgWord: Int? = null
                var isBooleanWrapper = false

                if (isBQP) {
                    isBooleanWrapper = true
                    val defReg = DexUtils.getArgReg(instr, 2)
                    val defaultParamIndex = defReg?.let { state[it] }
                    if (defaultParamIndex != null) {
                        defaultArgWord = DexUtils.paramIndexToWordPos(paramTypes, isStatic, defaultParamIndex)
                    }
                } else {
                    val uriParamIndex = paramTypes.indexOfFirst { it.toString() == "Landroid/net/Uri;" }
                    val otherIndices = paramTypes.indices.filter { it != uriParamIndex && it != paramIndex }
                    if (otherIndices.size == 1) {
                        defaultArgWord = DexUtils.paramIndexToWordPos(paramTypes, isStatic, otherIndices[0])
                    }
                }

                val sig = buildMethodSignature(method)
                wrapperSummaries[sig] = WrapperSummary(argWord, defaultArgWord, isBooleanWrapper)
                DexDebugLog.log("[WrapperSummary] ${classDef.type}->${method.name}: " +
                    "param[$paramIndex] is query key → argWord=$argWord, " +
                    "defaultArgWord=$defaultArgWord, boolean=$isBooleanWrapper")
                break
            }
        }
    }

    /**
     * Pre-scan pass: detect methods that call `Uri.getQueryParameterNames()` and collect
     * query parameters into a `Map` before reading individual keys via `Map.get("key")`
     * (either in the same method or in a downstream class/field receiving that exact `Map`).
     *
     * Uses CFG register taint from `getQueryParameterNames()` / `getQueryParameter()` combined
     * with [MethodCFG.computeObjectIds] so unrelated `Map`s and unrelated class instantiations
     * in the same method are ignored.
     *
     * Must be called for all classes BEFORE the main process() pass.
     */
    fun preScanForBulkParamReaders(classDef: DexBackedClassDef) {
        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val instructions = impl.instructions.toList()
            if (instructions.isEmpty()) continue

            // Check for getQueryParameterNames() call
            var hasGetQueryParamNames = false
            for (instr in instructions) {
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference
                if (ref is MethodReference &&
                    ref.definingClass == "Landroid/net/Uri;" &&
                    ref.name == "getQueryParameterNames"
                ) {
                    hasGetQueryParamNames = true
                    break
                }
            }
            if (!hasGetQueryParamNames) continue

            // Build CFG, string registers, lazy int registers, and tracked query-param Map IDs
            val cfg = MethodCFG(instructions, impl.tryBlocks)
            val cfgStrings = cfg.computeStringRegisters()
            val cfgInts by lazy(LazyThreadSafetyMode.NONE) { cfg.computeIntRegisters() }
            val (regObjectsAt, paramMapIds) = findQueryParamMapIds(instructions, cfg)

            // Detect URI validation: getScheme/getHost/getPath → equals comparison
            var detectedScheme: String? = null
            var detectedHost: String? = null
            var detectedPath: String? = null
            val mapGetKeys = mutableSetOf<String>()
            val mapGetParamValues = mutableMapOf<String, MutableSet<String>>()
            val mapGetParamTypes = mutableMapOf<String, String>()
            val mapGetFieldMap = mutableMapOf<String, String>() // field ref → param key
            val associatedClasses = mutableSetOf<String>()

            for ((i, instr) in instructions.withIndex()) {
                if (instr !is ReferenceInstruction) continue
                val regStrings = cfgStrings[i] ?: emptyMap()
                val preObjects = regObjectsAt[i]

                // Track field stores of the query-param Map so other methods on that class can read it
                if ((instr.opcode == Opcode.IPUT_OBJECT || instr.opcode == Opcode.SPUT_OBJECT) &&
                    instr is OneRegisterInstruction && paramMapIds.isNotEmpty()
                ) {
                    val fRef = instr.reference as? FieldReference
                    val valIds = preObjects?.get(instr.registerA)
                    if (fRef != null && valIds != null && valIds.any { it in paramMapIds }) {
                        val targetClass = fRef.definingClass
                        if (!DexUtils.isFrameworkClass(targetClass)) {
                            val fieldKey = "${fRef.definingClass}->${fRef.name}:${fRef.type}"
                            paramMapReceiverFields.getOrPut(targetClass) { mutableSetOf() }.add(fieldKey)
                            associatedClasses.add(targetClass)
                        }
                    }
                    continue
                }

                val ref = instr.reference as? MethodReference ?: continue

                // Detect Uri.getScheme/getHost/getPath followed by equals comparison via CFG forward scan
                if (ref.definingClass == "Landroid/net/Uri;" &&
                    (ref.name == "getScheme" || ref.name == "getHost" || ref.name == "getPath")
                ) {
                    val resultReg = getMoveResultRegister(instructions, i)
                    val compared = if (resultReg != null) {
                        ForwardValueScanner.scanStringValues(
                            instructions, i + 2, resultReg, cfgStrings, cfg.successors
                        ).values.firstOrNull()
                    } else null
                    if (compared != null) {
                        when (ref.name) {
                            "getScheme" -> detectedScheme = compared
                            "getHost" -> detectedHost = compared
                            "getPath" -> detectedPath = compared
                        }
                    }
                }

                // Detect Map.get("stringConstant") strictly on tracked query-param Map objects
                if (paramMapIds.isNotEmpty() &&
                    ref.name == "get" &&
                    ref.parameterTypes.size == 1 &&
                    ref.parameterTypes[0].toString() == "Ljava/lang/Object;" &&
                    ref.returnType == "Ljava/lang/Object;"
                ) {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { preObjects?.get(it) }
                    if (recvIds != null && recvIds.any { it in paramMapIds }) {
                        val keyReg = DexUtils.getArgReg(instr, 1)
                        val key = keyReg?.let { regStrings[it] }
                        if (key != null && key.isNotBlank() && !key.contains("://") && key.length < 50) {
                            mapGetKeys.add(key)
                            val resultReg = ForwardValueScanner.getMoveResultRegister(instructions, i)
                            if (resultReg != null) {
                                val scan = ForwardValueScanner.scanStringValues(instructions, i + 2, resultReg, cfgStrings, cfg.successors)
                                if (scan.detectedType != null) mapGetParamTypes[key] = scan.detectedType
                                if (scan.values.isNotEmpty()) mapGetParamValues.getOrPut(key) { mutableSetOf() }.addAll(scan.values)
                                if (scan.detectedType == "int" && scan.convertedResultReg != null && scan.convertedResultIndex != null) {
                                    val vals = mapGetParamValues.getOrPut(key) { mutableSetOf() }
                                    vals.addAll(ForwardValueScanner.scanIntValues(instructions, scan.convertedResultIndex, scan.convertedResultReg, cfg.successors, cfgInts))
                                    vals.addAll(ForwardValueScanner.resolveEnumValues(classIndex, instructions, scan.convertedResultIndex, scan.convertedResultReg, cfg.successors))
                                }
                                if (scan.storedToField != null) {
                                    mapGetFieldMap[scan.storedToField] = key
                                }
                            }
                        }
                    }
                }

                // Record non-framework constructors/methods that explicitly receive the query-param Map
                if (paramMapIds.isNotEmpty() &&
                    !DexUtils.isFrameworkClass(ref.definingClass) &&
                    ref.parameterTypes.isNotEmpty()
                ) {
                    val isStaticCall = instr.opcode == Opcode.INVOKE_STATIC ||
                        instr.opcode == Opcode.INVOKE_STATIC_RANGE
                    val targetClass = ref.definingClass
                    for (pIdx in ref.parameterTypes.indices) {
                        val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStaticCall, pIdx)
                        val argIds = DexUtils.getArgReg(instr, wordPos)?.let { preObjects?.get(it) } ?: continue
                        if (argIds.any { it in paramMapIds }) {
                            val methodKey = "${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                            paramMapReceiverMethods
                                .getOrPut(targetClass) { mutableMapOf() }
                                .getOrPut(methodKey) { mutableSetOf() }
                                .add(pIdx)
                            associatedClasses.add(targetClass)
                        }
                    }
                }
            }

            scanFieldReadsForValues(instructions, cfgStrings, mapGetFieldMap, mapGetParamValues, mapGetParamTypes, cfg.successors)

            val reconstructedUri = if (detectedScheme != null && detectedHost != null) {
                val path = detectedPath ?: ""
                "$detectedScheme://$detectedHost$path"
            } else null

            if (mapGetKeys.isEmpty() && associatedClasses.isEmpty()) continue

            val info = BulkParamReaderInfo(
                sourceClass = classDef.type,
                reconstructedUri = reconstructedUri,
                sameMethodParams = mapGetKeys,
                associatedClasses = associatedClasses,
                paramValues = mapGetParamValues,
                paramTypes = mapGetParamTypes
            )
            bulkParamReaders.add(info)
            paramMapReceiverClasses.addAll(associatedClasses)

            DexDebugLog.log("[BulkParamReader] ${classDef.type}::${method.name}: " +
                "uri=$reconstructedUri params=$mapGetKeys " +
                "associated=${associatedClasses.size} classes")
        }
    }

    /**
     * Identify logical object IDs of `Map` instances populated from `Uri.getQueryParameterNames()`
     * or `Uri.getQueryParameter*()` using forward CFG register taint + [MethodCFG.computeObjectIds].
     */
    internal fun findQueryParamMapIds(
        instructions: List<Instruction>,
        cfg: MethodCFG
    ): Pair<Array<Map<Int, Set<Int>>?>, Set<Int>> {
        val n = instructions.size
        val seedRegs = mutableSetOf<Int>()
        for (instr in instructions) {
            if (DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction) {
                seedRegs.add(instr.registerB)
            } else if (instr is ReferenceInstruction && instr.reference is MethodReference) {
                DexUtils.getArgReg(instr, 0)?.let { seedRegs.add(it) }
            }
        }

        val regObjectsAt = cfg.computeObjectIds(
            initialSeedRegs = seedRegs,
            allocateUnknownCallResults = true
        ) { _, prev, prevRef, pre ->
            if (isMapWrapperPassThrough(prevRef)) {
                val isStatic = prev.opcode == Opcode.INVOKE_STATIC || prev.opcode == Opcode.INVOKE_STATIC_RANGE
                DexUtils.getArgReg(prev, if (isStatic) 0 else 1)?.let { pre[it] }
            } else null
        }

        // Forward CFG register taint from Uri.getQueryParameterNames / getQueryParameter(s)
        val taintedAt = arrayOfNulls<MutableSet<Int>>(n)
        val worklist = ArrayDeque<Int>(n)
        val inWorklist = BooleanArray(n)
        taintedAt[0] = mutableSetOf()
        worklist.add(0)
        inWorklist[0] = true

        while (worklist.isNotEmpty()) {
            val i = worklist.removeFirst()
            inWorklist[i] = false
            val pre = taintedAt[i] ?: continue
            val instr = instructions[i]
            val op = instr.opcode
            val post = pre.toMutableSet()

            when {
                DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction -> {
                    if (instr.registerB in pre) post.add(instr.registerA)
                    else post.remove(instr.registerA)
                }
                op == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                    var taintedResult = false
                    if (i > 0) {
                        val prev = instructions[i - 1]
                        val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                        if (prevRef != null) {
                            val isDirectUriQuerySource = prevRef.definingClass == "Landroid/net/Uri;" &&
                                (prevRef.name == "getQueryParameterNames" ||
                                    prevRef.name == "getQueryParameter" ||
                                    prevRef.name == "getQueryParameters")
                            val isCollectionTraversal = (prevRef.name == "iterator" && prevRef.parameterTypes.isEmpty()) ||
                                (prevRef.name == "next" && prevRef.parameterTypes.isEmpty()) ||
                                (prevRef.name == "toArray" && prevRef.parameterTypes.isEmpty()) ||
                                (prevRef.definingClass == "Ljava/lang/String;" &&
                                    prevRef.name in setOf("trim", "toLowerCase", "toUpperCase", "toString"))
                            if (isDirectUriQuerySource) {
                                taintedResult = true
                            } else if (isCollectionTraversal) {
                                val recv = DexUtils.getArgReg(prev, 0)
                                if (recv != null && recv in pre) taintedResult = true
                            }
                        }
                    }
                    if (taintedResult) post.add(instr.registerA) else post.remove(instr.registerA)
                }
                op == Opcode.AGET_OBJECT && instr is com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction -> {
                    if (instr.registerB in pre) post.add(instr.registerA) else post.remove(instr.registerA)
                }
                DexUtils.writesNewValue(op) && instr is OneRegisterInstruction -> {
                    post.remove(instr.registerA)
                    if (op.setsWideRegister()) post.remove(instr.registerA + 1)
                }
            }

            for (s in cfg.successors[i]) {
                val target = taintedAt[s]
                if (target == null) {
                    taintedAt[s] = post.toMutableSet()
                    if (!inWorklist[s]) {
                        worklist.add(s)
                        inWorklist[s] = true
                    }
                } else if (target.addAll(post) && !inWorklist[s]) {
                    worklist.add(s)
                    inWorklist[s] = true
                }
            }
        }

        val paramMapIds = mutableSetOf<Int>()
        val mapCopyEdges = mutableMapOf<Int, MutableSet<Int>>() // srcMapId -> dstMapIds

        for ((i, instr) in instructions.withIndex()) {
            val preObjects = regObjectsAt[i] ?: continue
            val preTainted = taintedAt[i].orEmpty()
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue

            when {
                // Map.put(key, value) where either key or value is tainted from Uri query params
                isMapClass(ref.definingClass) && ref.name == "put" && ref.parameterTypes.size == 2 -> {
                    val keyReg = DexUtils.getArgReg(instr, 1)
                    val valReg = DexUtils.getArgReg(instr, 2)
                    if ((keyReg != null && keyReg in preTainted) || (valReg != null && valReg in preTainted)) {
                        DexUtils.getArgReg(instr, 0)?.let { preObjects[it] }?.let { paramMapIds.addAll(it) }
                    }
                }
                // Map.<init>(Map) / Map.putAll(Map) copy edge
                isMapClass(ref.definingClass) &&
                    (ref.name == "<init>" || ref.name == "putAll") &&
                    ref.parameterTypes.size == 1 &&
                    isMapClass(ref.parameterTypes[0].toString()) -> {
                    val dstIds = DexUtils.getArgReg(instr, 0)?.let { preObjects[it] } ?: continue
                    val srcIds = DexUtils.getArgReg(instr, 1)?.let { preObjects[it] } ?: continue
                    for (srcId in srcIds) {
                        mapCopyEdges.getOrPut(srcId) { mutableSetOf() }.addAll(dstIds)
                    }
                }
                // Helper returning a Map when passed a tainted query-param value/set
                isMapClass(ref.returnType) && i + 1 < n && instructions[i + 1].opcode == Opcode.MOVE_RESULT_OBJECT -> {
                    val isStaticCall = instr.opcode == Opcode.INVOKE_STATIC ||
                        instr.opcode == Opcode.INVOKE_STATIC_RANGE
                    val argCount = (if (isStaticCall) 0 else 1) + ref.parameterTypes.size
                    var hasTaintedArg = false
                    for (pos in 0 until argCount) {
                        val reg = DexUtils.getArgReg(instr, pos)
                        if (reg != null && reg in preTainted) {
                            hasTaintedArg = true
                            break
                        }
                    }
                    if (hasTaintedArg) {
                        paramMapIds.add(i + 1)
                    }
                }
            }
        }

        // Propagate param-map membership forward across Map(src) / dst.putAll(src)
        propagateObjectIds(paramMapIds, mapCopyEdges)
        return regObjectsAt to paramMapIds
    }

    private fun propagateObjectIds(
        ids: MutableSet<Int>,
        edges: Map<Int, Set<Int>>
    ) {
        val queue = ArrayDeque(ids)
        while (queue.isNotEmpty()) {
            val id = queue.removeFirst()
            for (next in edges[id].orEmpty()) {
                if (ids.add(next)) queue.add(next)
            }
        }
    }

    private fun isMapClass(type: String): Boolean =
        type == "Ljava/util/Map;" ||
            type == "Ljava/util/HashMap;" ||
            type == "Ljava/util/LinkedHashMap;" ||
            type == "Ljava/util/TreeMap;" ||
            type == "Ljava/util/Hashtable;" ||
            type == "Ljava/util/AbstractMap;" ||
            type == "Ljava/util/concurrent/ConcurrentHashMap;" ||
            type == "Ljava/util/concurrent/ConcurrentMap;" ||
            type == "Landroid/util/ArrayMap;" ||
            type == "Landroidx/collection/ArrayMap;" ||
            type == "Landroidx/collection/SimpleArrayMap;" ||
            type == "Landroid/support/v4/util/ArrayMap;" ||
            type == "Landroid/support/v4/util/SimpleArrayMap;"

    private fun isMapWrapperPassThrough(ref: MethodReference): Boolean =
        (ref.definingClass == "Ljava/util/Collections;" &&
            (ref.name == "unmodifiableMap" || ref.name == "synchronizedMap")) ||
            (ref.definingClass.startsWith("Lkotlin/collections/MapsKt") &&
                (ref.name == "toMap" || ref.name == "toMutableMap"))

    /** Maps register number → explicit parameter index (0-based, not counting `this`). */
    private fun buildParamRegisterMap(
        isStatic: Boolean,
        paramTypes: List<CharSequence>,
        registerCount: Int
    ): Map<Int, Int> {
        var totalParamWords = if (isStatic) 0 else 1
        for (type in paramTypes) {
            totalParamWords += if (type == "J" || type == "D") 2 else 1
        }

        val firstParamReg = registerCount - totalParamWords
        val map = mutableMapOf<Int, Int>()

        var reg = firstParamReg
        if (!isStatic) reg++ // skip `this`

        for (i in paramTypes.indices) {
            map[reg] = i
            reg += if (paramTypes[i] == "J" || paramTypes[i] == "D") 2 else 1
        }

        return map
    }

    private fun buildMethodSignature(method: DexBackedMethod): String {
        val params = method.parameterTypes.joinToString("")
        return "${method.definingClass}->${method.name}($params)${method.returnType}"
    }

    private fun buildMethodSignatureFromRef(ref: MethodReference): String {
        val params = ref.parameterTypes.joinToString("")
        return "${ref.definingClass}->${ref.name}($params)${ref.returnType}"
    }

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        checkStaticFields(classDef, methodContexts)
        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue
            if (!hasRelevantUriCalls(instructions)) continue
            scanMethod(classDef, method, impl, instructions, ctx)
        }

        // Cross-class Map.get() detection for param-map receiver classes
        if (classDef.type in paramMapReceiverClasses) {
            scanForMapGetKeys(classDef, methodContexts)
        }
    }

    private fun hasRelevantUriCalls(instructions: List<Instruction>): Boolean {
        for (instr in instructions) {
            if (instr.opcode == Opcode.NEW_INSTANCE && instr is ReferenceInstruction) {
                if (instr.reference.toString() == "Landroid/net/Uri\$Builder;") return true
            }
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val cls = ref.definingClass
            if (cls == "Landroid/content/UriMatcher;" ||
                cls == "Landroid/net/Uri;" ||
                cls == "Landroid/net/Uri\$Builder;" ||
                cls == "Landroid/content/ContentUris;"
            ) {
                return true
            }
            if (wrapperSummaries.isNotEmpty() || uriMatcherWrappers.isNotEmpty()) {
                val sig = buildMethodSignatureFromRef(ref)
                if (sig in wrapperSummaries || sig in uriMatcherWrappers) return true
            }
        }
        return false
    }

    private fun scanFieldReadsForValues(
        instructions: List<Instruction>,
        cfgStrings: Array<Map<Int, String>?>,
        fieldParamMap: Map<String, String>,
        paramValues: MutableMap<String, MutableSet<String>>,
        paramTypes: MutableMap<String, String>,
        successors: Array<IntArray>
    ) {
        if (fieldParamMap.isEmpty()) return
        for ((i, instr) in instructions.withIndex()) {
            if (instr.opcode != Opcode.IGET_OBJECT) continue
            if (instr !is TwoRegisterInstruction || instr !is ReferenceInstruction) continue
            val ref = instr.reference
            if (ref !is FieldReference) continue
            val fieldStr = "${ref.definingClass}->${ref.name}:${ref.type}"
            val paramKey = fieldParamMap[fieldStr] ?: continue

            val readReg = instr.registerA
            val scan = ForwardValueScanner.scanStringValues(
                instructions, i + 1, readReg, cfgStrings, successors
            )
            if (scan.values.isNotEmpty()) {
                paramValues.getOrPut(paramKey) { mutableSetOf() }.addAll(scan.values)
            }
            if (scan.detectedType != null) {
                paramTypes.putIfAbsent(paramKey, scan.detectedType)
            }
        }
    }

    private fun scanForMapGetKeys(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val keys = mutableSetOf<String>()
        val detectedParamValues = mutableMapOf<String, MutableSet<String>>()
        val detectedParamTypes = mutableMapOf<String, String>()

        val methodsByKey = classDef.methods.associateBy { MethodContext.keyFor(it) }
        val pendingMethods = ArrayDeque<String>()
        val methodParamIndices = mutableMapOf<String, MutableSet<Int>>()
        for ((mKey, pIndices) in paramMapReceiverMethods[classDef.type].orEmpty()) {
            methodParamIndices.getOrPut(mKey) { mutableSetOf() }.addAll(pIndices)
            pendingMethods.add(mKey)
        }
        val trackedFields = paramMapReceiverFields.getOrPut(classDef.type) { mutableSetOf() }

        fun scanMethodForTrackedMaps(
            method: DexBackedMethod,
            seedParamIndices: Set<Int>,
            allowedFields: Set<String>
        ) {
            val impl = method.implementation ?: return
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) return

            val isStatic = (method.accessFlags and AccessFlags.STATIC.value) != 0
            val paramRegToIndex = buildParamRegisterMap(isStatic, method.parameterTypes.toList(), impl.registerCount)
            val seededParamRegs = paramRegToIndex.entries
                .filter { (_, pIdx) -> pIdx in seedParamIndices }
                .map { it.key }
                .toSet()

            val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
            val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()
            val cfgInts by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgInts ?: cfg.computeIntRegisters() }

            val paramMapIds = mutableSetOf<Int>()
            for (r in seededParamRegs) paramMapIds.add(-(r + 1))

            val regObjectsAt = cfg.computeObjectIds(
                initialSeedRegs = seededParamRegs,
                allocateUnknownCallResults = true,
                resolveCallResult = { _, prev, prevRef, pre ->
                    if (isMapWrapperPassThrough(prevRef)) {
                        val isStaticCall = prev.opcode == Opcode.INVOKE_STATIC ||
                            prev.opcode == Opcode.INVOKE_STATIC_RANGE
                        DexUtils.getArgReg(prev, if (isStaticCall) 0 else 1)?.let { pre[it] }
                    } else null
                },
                resolveFieldLoad = { idx, fieldRef ->
                    val fieldKey = "${fieldRef.definingClass}->${fieldRef.name}:${fieldRef.type}"
                    if (fieldKey in allowedFields) {
                        paramMapIds.add(idx)
                        setOf(idx)
                    } else null
                }
            )

            // Propagate param-map membership across Map.<init>(Map) / Map.putAll(Map)
            val mapCopyEdges = mutableMapOf<Int, MutableSet<Int>>()
            for ((i, instr) in instructions.withIndex()) {
                val pre = regObjectsAt[i] ?: continue
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (isMapClass(ref.definingClass) &&
                    (ref.name == "<init>" || ref.name == "putAll") &&
                    ref.parameterTypes.size == 1 &&
                    isMapClass(ref.parameterTypes[0].toString())
                ) {
                    val dstIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val srcIds = DexUtils.getArgReg(instr, 1)?.let { pre[it] } ?: continue
                    for (srcId in srcIds) {
                        mapCopyEdges.getOrPut(srcId) { mutableSetOf() }.addAll(dstIds)
                    }
                }
            }
            propagateObjectIds(paramMapIds, mapCopyEdges)
            if (paramMapIds.isEmpty()) return

            val fieldParamMap = mutableMapOf<String, String>()
            for ((i, instr) in instructions.withIndex()) {
                if (instr !is ReferenceInstruction) continue
                val pre = regObjectsAt[i] ?: continue

                // Record field stores of tracked query-param Map for other methods on this class
                if ((instr.opcode == Opcode.IPUT_OBJECT || instr.opcode == Opcode.SPUT_OBJECT) &&
                    instr is OneRegisterInstruction
                ) {
                    val fRef = instr.reference as? FieldReference ?: continue
                    val valIds = pre[instr.registerA]
                    if (valIds != null && valIds.any { it in paramMapIds } && fRef.definingClass == classDef.type) {
                        trackedFields.add("${fRef.definingClass}->${fRef.name}:${fRef.type}")
                    }
                    continue
                }

                val ref = instr.reference as? MethodReference ?: continue

                // Intra-class delegation (e.g., Kotlin default-arg <init> forwarding to primary <init>)
                if (ref.definingClass == classDef.type && ref.parameterTypes.isNotEmpty()) {
                    val isStaticCall = instr.opcode == Opcode.INVOKE_STATIC ||
                        instr.opcode == Opcode.INVOKE_STATIC_RANGE
                    val calleeKey = "${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                    for (pIdx in ref.parameterTypes.indices) {
                        val wordPos = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStaticCall, pIdx)
                        val argIds = DexUtils.getArgReg(instr, wordPos)?.let { pre[it] } ?: continue
                        if (argIds.any { it in paramMapIds }) {
                            val existing = methodParamIndices.getOrPut(calleeKey) { mutableSetOf() }
                            if (existing.add(pIdx)) {
                                pendingMethods.add(calleeKey)
                            }
                        }
                    }
                }

                if (ref.name == "get" &&
                    ref.parameterTypes.size == 1 &&
                    ref.parameterTypes[0].toString() == "Ljava/lang/Object;" &&
                    ref.returnType == "Ljava/lang/Object;"
                ) {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    if (recvIds.none { it in paramMapIds }) continue
                    val regStrings = cfgStrings[i] ?: continue
                    val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                    val key = regStrings[keyReg]
                    if (key != null && key.isNotBlank() && !key.contains("://") && key.length < 50) {
                        keys.add(key)
                        val resultReg = ForwardValueScanner.getMoveResultRegister(instructions, i)
                        if (resultReg != null) {
                            val scan = ForwardValueScanner.scanStringValues(instructions, i + 2, resultReg, cfgStrings, cfg.successors)
                            if (scan.detectedType != null) detectedParamTypes[key] = scan.detectedType
                            if (scan.values.isNotEmpty()) detectedParamValues.getOrPut(key) { mutableSetOf() }.addAll(scan.values)
                            if (scan.detectedType == "int" && scan.convertedResultReg != null && scan.convertedResultIndex != null) {
                                val vals = detectedParamValues.getOrPut(key) { mutableSetOf() }
                                vals.addAll(ForwardValueScanner.scanIntValues(instructions, scan.convertedResultIndex, scan.convertedResultReg, cfg.successors, cfgInts))
                                vals.addAll(ForwardValueScanner.resolveEnumValues(classIndex, instructions, scan.convertedResultIndex, scan.convertedResultReg, cfg.successors))
                            }
                            if (scan.storedToField != null) {
                                fieldParamMap[scan.storedToField] = key
                            }
                        }
                    }
                }
            }

            scanFieldReadsForValues(instructions, cfgStrings, fieldParamMap, detectedParamValues, detectedParamTypes, cfg.successors)
        }

        // Pass 1: Trace methods receiving the query-param Map as an argument (plus intra-class delegation)
        val processedParamSnapshots = mutableMapOf<String, Set<Int>>()
        while (pendingMethods.isNotEmpty()) {
            val mKey = pendingMethods.removeFirst()
            val pIndices = methodParamIndices[mKey]?.toSet() ?: continue
            if (processedParamSnapshots[mKey] == pIndices) continue
            processedParamSnapshots[mKey] = pIndices
            val method = methodsByKey[mKey] ?: continue
            scanMethodForTrackedMaps(method, pIndices, trackedFields)
        }

        // Pass 2: Scan methods reading any field where the query-param Map was stored
        if (trackedFields.isNotEmpty()) {
            for (method in classDef.methods) {
                val impl = method.implementation ?: continue
                val ctx = methodContexts[MethodContext.keyFor(method)]
                val instructions = ctx?.instructions ?: impl.instructions.toList()
                var loadsTrackedField = false
                for (instr in instructions) {
                    if (instr.opcode != Opcode.IGET_OBJECT && instr.opcode != Opcode.SGET_OBJECT) continue
                    val fRef = (instr as? ReferenceInstruction)?.reference as? FieldReference ?: continue
                    if ("${fRef.definingClass}->${fRef.name}:${fRef.type}" in trackedFields) {
                        loadsTrackedField = true
                        break
                    }
                }
                if (loadsTrackedField) {
                    val mKey = MethodContext.keyFor(method)
                    scanMethodForTrackedMaps(method, methodParamIndices[mKey].orEmpty(), trackedFields)
                }
            }
        }

        if (keys.isEmpty()) return

        // Add these keys to the bulk reader(s) that reference this class
        for (reader in bulkParamReaders) {
            if (classDef.type in reader.associatedClasses) {
                reader.sameMethodParams.addAll(keys)
                detectedParamTypes.forEach { (k, v) -> reader.paramTypes.putIfAbsent(k, v) }
                detectedParamValues.forEach { (k, vals) ->
                    reader.paramValues.getOrPut(k) { mutableSetOf() }.addAll(vals)
                }
                DexDebugLog.log("[BulkParamReader] Cross-class Map.get() in ${classDef.type}: " +
                    "added keys=$keys types=$detectedParamTypes values=$detectedParamValues " +
                    "to reader ${reader.sourceClass} uri=${reader.reconstructedUri}")
            }
        }
    }

    data class ExtractionResults(
        val contentProviderUris: List<ContentProviderInfo>,
        val deepLinks: List<DeepLinkInfo>
    )

    fun getResults(): ExtractionResults {
        // First, produce URI entries from bulk param readers
        for (reader in bulkParamReaders) {
            if (reader.sameMethodParams.isEmpty()) continue
            val uri = reader.reconstructedUri ?: continue

            if (uri in seenUris) continue
            seenUris.add(uri)

            // Build queryParameterValues from detected values (real comparison constants only)
            val paramValuesMap = mutableMapOf<String, List<String>>()
            for (key in reader.sameMethodParams) {
                val vals = reader.paramValues[key]
                if (vals != null && vals.isNotEmpty()) {
                    paramValuesMap[key] = vals.toList().sorted()
                }
            }

            DexDebugLog.log("[BulkParamReader] Creating result: uri=$uri " +
                "params=${reader.sameMethodParams} types=${reader.paramTypes} " +
                "values=$paramValuesMap source=${reader.sourceClass}")

            results.add(
                ContentProviderInfo(
                    authority = extractAuthority(uri),
                    uriPattern = uri,
                    matchCode = null,
                    associatedColumns = emptyList(),
                    queryParameters = reader.sameMethodParams.toList().sorted(),
                    queryParameterValues = paramValuesMap,
                    sourceClass = reader.sourceClass,
                    sourceMethod = null
                )
            )
        }

        val enriched = results.map { info ->
            // Skip bulk-reader results that already have queryParameters set
            if (info.queryParameters.isNotEmpty()) return@map info

            val params = mutableSetOf<String>()
            val paramValues = mutableMapOf<String, MutableSet<String>>()
            val defaults = mutableMapOf<String, String>()

            // 1. Match-code-scoped params (from dispatch methods with UriMatcher)
            if (info.matchCode != null) {
                val scopeKey = "${info.sourceClass}:${info.matchCode}"
                queryParamsByMatchCode[scopeKey]?.let { params.addAll(it) }
                queryParamValuesByMatchCode[scopeKey]?.forEach { (param, vals) ->
                    paramValues.getOrPut(param) { mutableSetOf() }.addAll(vals)
                }
                queryParamDefaultsByMatchCode[scopeKey]?.let { defaults.putAll(it) }

                // 1b. Inter-procedural: params from classes instantiated under this match code.
                classesForMatchCode[scopeKey]?.forEach { assocClass ->
                    queryParamsByClass[assocClass]?.let { params.addAll(it) }
                    queryParamValuesByClass[assocClass]?.forEach { (param, vals) ->
                        paramValues.getOrPut(param) { mutableSetOf() }.addAll(vals)
                    }
                    queryParamDefaultsByClass[assocClass]?.let { defaults.putAll(it) }
                }
            }

            // 2. Class-level params (from helper methods without dispatch context)
            val isDeepLink = !info.uriPattern.startsWith("content://") &&
                info.sourceClass in deepLinkScopedClasses
            if (isDeepLink) {
                queryParamsByDeepLinkUri[info.uriPattern]?.let { params.addAll(it) }
                queryParamValuesByDeepLinkUri[info.uriPattern]?.forEach { (param, vals) ->
                    paramValues.getOrPut(param) { mutableSetOf() }.addAll(vals)
                }
                queryParamDefaultsByDeepLinkUri[info.uriPattern]?.let { defaults.putAll(it) }
            } else {
                queryParamsByClass[info.sourceClass]?.let { params.addAll(it) }
                queryParamValuesByClass[info.sourceClass]?.forEach { (param, vals) ->
                    paramValues.getOrPut(param) { mutableSetOf() }.addAll(vals)
                }
                queryParamDefaultsByClass[info.sourceClass]?.let { defaults.putAll(it) }
            }

            if (params.isNotEmpty()) {
                info.copy(
                    queryParameters = params.toList().sorted(),
                    queryParameterValues = paramValues
                        .mapValues { (_, values) -> values.toList().sorted() },
                    queryParameterDefaults = defaults
                )
            } else {
                info
            }
        }

        val providerUris = mutableListOf<ContentProviderInfo>()
        val deepLinks = mutableListOf<DeepLinkInfo>()
        for (item in enriched) {
            if (item.uriPattern.startsWith("content://")) {
                providerUris.add(item)
            } else {
                val schemeEnd = item.uriPattern.indexOf("://")
                val scheme = if (schemeEnd > 0) item.uriPattern.substring(0, schemeEnd) else ""
                val host = if (schemeEnd > 0) {
                    item.uriPattern.substring(schemeEnd + 3).substringBefore('/').substringBefore('?').ifEmpty { null }
                } else item.authority
                deepLinks.add(
                    DeepLinkInfo(
                        scheme = scheme,
                        host = host,
                        uriPattern = item.uriPattern,
                        queryParameters = item.queryParameters,
                        queryParameterValues = item.queryParameterValues,
                        queryParameterDefaults = item.queryParameterDefaults,
                        sourceClass = item.sourceClass,
                        sourceMethod = item.sourceMethod
                    )
                )
            }
        }

        return ExtractionResults(providerUris, deepLinks)
    }

    data class OrphanedParamInfo(
        val params: Set<String>,
        val values: Map<String, Set<String>>,
        val defaults: Map<String, String>
    )

    /**
     * Return query params for classes that have getQueryParameter() detections
     * but no corresponding URI result — "orphaned" params from helper classes.
     * Must be called AFTER getResults().
     */
    fun getOrphanedParamsByClass(): Map<String, OrphanedParamInfo> {
        val usedClasses = results.map { it.sourceClass }.toSet() +
            classesForMatchCode.values.flatten().toSet()

        return queryParamsByClass
            .filter { (cls, _) -> cls !in usedClasses }
            .mapValues { (cls, params) ->
                OrphanedParamInfo(
                    params = params.toSet(),
                    values = queryParamValuesByClass[cls]
                        ?.mapValues { (_, v) -> v.toSet() } ?: emptyMap(),
                    defaults = queryParamDefaultsByClass[cls] ?: emptyMap()
                )
            }
    }

    fun getValidatedHostsByClass(): Map<String, Set<String>> = validatedHostsByClass

    private fun checkStaticFields(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val hasUriField = classDef.staticFields.any { field ->
            (field.name.endsWith("URI") || field.name.endsWith("_URI") || field.name == "CONTENT_URI") &&
                field.type == "Landroid/net/Uri;"
        }
        if (!hasUriField) return
        findUriInClinit(classDef, methodContexts)
    }

    private fun findUriInClinit(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        val clinit = classDef.methods.find { it.name == "<clinit>" } ?: return
        val impl = clinit.implementation ?: return
        val ctx = methodContexts[MethodContext.keyFor(clinit)]
        val instructions = ctx?.instructions ?: impl.instructions.toList()
        if (instructions.isEmpty()) return

        val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
        val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()

        for ((i, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/net/Uri;" && ref.name == "parse" &&
                instr.opcode in listOf(Opcode.INVOKE_STATIC, Opcode.INVOKE_STATIC_RANGE)
            ) {
                val argReg = DexUtils.getArgReg(instr, 0) ?: continue
                val uri = cfgStrings[i]?.get(argReg)
                if (uri != null && uri.contains("://")) {
                    addResultWithInlineParams(uri, classDef, "<clinit>")
                }
            } else if (ref.definingClass == "Landroid/net/Uri;" && ref.name == "withAppendedPath" &&
                instr.opcode in listOf(Opcode.INVOKE_STATIC, Opcode.INVOKE_STATIC_RANGE)
            ) {
                val baseReg = DexUtils.getArgReg(instr, 0) ?: continue
                val segReg = DexUtils.getArgReg(instr, 1) ?: continue
                val base = DexUtils.resolveUriString(instructions, cfg, cfgStrings, i, baseReg, staticUriFields)
                val seg = cfgStrings[i]?.get(segReg)
                if (base != null && seg != null && base.contains("://")) {
                    addResultWithInlineParams("${base.trimEnd('/')}/${seg.trimStart('/')}", classDef, "<clinit>")
                }
            }
        }
    }

    private fun scanMethod(
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        impl: MethodImplementation,
        instructions: List<Instruction>,
        ctx: MethodContext?
    ) {
        val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
        val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()
        val cfgInts by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgInts ?: cfg.computeIntRegisters() }

        val matchDispatch = DexUtils.detectUriMatcherDispatch(instructions, cfg, cfgInts)

        // Local per-method map of paramName -> call indices (prevents cross-method index corruption!)
        val methodParamCallIndices = mutableMapOf<String, MutableSet<Int>>()

        // Strategy 7: Deep link URI detection from manual getScheme/getHost/getPath/getPathSegments validation
        val deepLinkSchemes = mutableListOf<DeepLinkComponent>()
        val deepLinkHosts = mutableListOf<DeepLinkComponent>()
        val deepLinkPaths = mutableListOf<DeepLinkComponent>()

        for ((i, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue

            val regStrings = cfgStrings[i] ?: emptyMap()

            when {
                isUriMatcherAddUri(ref) -> handleAddUri(
                    instructions, i, cfg, cfgStrings, cfgInts[i] ?: emptyMap(), instr, classDef, method
                )
                isUriParse(ref) -> handleUriParse(regStrings, instr, classDef, method)
                isUriWithAppendedPath(ref) -> handleUriWithAppendedPath(instructions, i, regStrings, cfg, cfgStrings, instr, classDef, method)
                isContentUrisWithAppendedId(ref) -> handleContentUris(instructions, i, cfg, cfgStrings, instr, classDef, method)
                isGetQueryParameter(ref) -> handleGetQueryParameter(
                    ref, regStrings, instr, instructions, i, classDef, cfgStrings,
                    matchDispatch, cfg.successors, methodParamCallIndices
                )
                isGetBooleanQueryParameter(ref) -> handleGetBooleanQueryParameter(
                    regStrings, cfgInts[i] ?: emptyMap(), instr, i, classDef, matchDispatch, methodParamCallIndices
                )
                else -> {
                    val hasWrapper = uriMatcherWrappers.isNotEmpty() || wrapperSummaries.isNotEmpty()
                    if (hasWrapper) {
                        val regIntsAt = cfgInts[i] ?: emptyMap()
                        if (!handleUriMatcherWrapperCallSite(ref, instructions, i, cfg, cfgStrings, regIntsAt, instr, classDef, method)) {
                            handleWrapperCallSite(
                                ref, regStrings, regIntsAt, instr, i, classDef, matchDispatch, methodParamCallIndices
                            )
                        }
                    }
                }
            }

            // Detect Uri.getPath/getHost/getScheme → equals comparisons for deep link URIs
            if (ref.definingClass == "Landroid/net/Uri;" &&
                ref.name in DEEP_LINK_COMPONENT_METHODS && ref.parameterTypes.isEmpty()
            ) {
                val resultReg = ForwardValueScanner.getMoveResultRegister(instructions, i)
                if (resultReg != null) {
                    val components = collectDeepLinkComponents(instructions, i + 2, resultReg, cfgStrings, cfg.successors)
                    when (ref.name) {
                        "getPath" -> deepLinkPaths.addAll(components)
                        "getHost" -> {
                            deepLinkHosts.addAll(components)
                            validatedHostsByClass.getOrPut(classDef.type) { mutableSetOf() }.addAll(components.map { it.value })
                        }
                        "getScheme" -> deepLinkSchemes.addAll(components)
                    }
                }
            }

            // Detect Uri.getPathSegments() → list.get(0).equals("segment")
            if (ref.definingClass == "Landroid/net/Uri;" &&
                ref.name == "getPathSegments" && ref.parameterTypes.isEmpty()
            ) {
                val listReg = ForwardValueScanner.getMoveResultRegister(instructions, i)
                if (listReg != null) {
                    collectPathSegmentComponents(instructions, i + 2, listReg, cfgStrings, cfgInts, cfg.successors, deepLinkPaths)
                }
            }

            // Inter-procedural: track classes instantiated under specific match codes
            if (matchDispatch != null && ref.name == "<init>" &&
                instr.opcode in listOf(Opcode.INVOKE_DIRECT, Opcode.INVOKE_DIRECT_RANGE)
            ) {
                val targetClass = ref.definingClass
                if (ref.parameterTypes.any { it.toString() == "Landroid/net/Uri;" }) {
                    val matchCodes = matchDispatch.matchCodesAt(i)
                    if (matchCodes.isNotEmpty()) {
                        for (code in matchCodes) {
                            classesForMatchCode.getOrPut("${classDef.type}:$code") { mutableSetOf() }.add(targetClass)
                        }
                        DexDebugLog.log("[UriParam] Constructor association: $targetClass " +
                            "instantiated under matchCodes=$matchCodes")
                    }
                }
            }
        }

        // Strategy 8: Uri.Builder chain detection
        detectUriBuilderChains(instructions, cfg.successors, cfgStrings, classDef, method)

        // Construct deep link URIs from detected scheme/host/path validation.
        // For scheme→host and host→path pairing, block entering any competing scheme/host's
        // matchedContinuation (false-branch bypass) so sibling `else if` branches at the same
        // level stay reachable without leaking across mutually-exclusive scheme/host checks.
        if (deepLinkHosts.isNotEmpty() && deepLinkPaths.isNotEmpty()) {
            val allGatingMap = mutableMapOf<Int, Int>()
            for (comp in deepLinkSchemes) {
                if (comp.ifIndex >= 0) allGatingMap[comp.ifIndex] = comp.matchedContinuation
            }
            for (comp in deepLinkHosts) {
                if (comp.ifIndex >= 0) allGatingMap[comp.ifIndex] = comp.matchedContinuation
            }
            for (comp in deepLinkPaths) {
                if (comp.ifIndex >= 0) allGatingMap[comp.ifIndex] = comp.matchedContinuation
            }

            for (scheme in deepLinkSchemes.ifEmpty { listOf(DeepLinkComponent("https", -1, -1, -1)) }) {
                val otherSchemeBlocked = mutableMapOf<Int, Int>()
                for (other in deepLinkSchemes) {
                    if (other !== scheme && other.ifIndex >= 0 && other.matchedContinuation >= 0) {
                        otherSchemeBlocked[other.ifIndex] = other.matchedContinuation
                    }
                }
                val associatedHosts = if (scheme.matchedContinuation >= 0) {
                    deepLinkHosts.filter { host ->
                        bfsAvoidingBranches(
                            scheme.matchedContinuation,
                            host.comparisonIndex,
                            cfg.successors,
                            otherSchemeBlocked
                        )
                    }.ifEmpty { deepLinkHosts }
                } else {
                    deepLinkHosts
                }

                for (host in associatedHosts) {
                    if (!host.value.contains('.') && (scheme.value == "http" || scheme.value == "https")) continue

                    val otherSchemeAndHostBlocked = HashMap(otherSchemeBlocked)
                    for (other in deepLinkHosts) {
                        if (other !== host && other.ifIndex >= 0 && other.matchedContinuation >= 0) {
                            otherSchemeAndHostBlocked[other.ifIndex] = other.matchedContinuation
                        }
                    }
                    val associatedPaths = if (host.matchedContinuation >= 0) {
                        deepLinkPaths.filter { path ->
                            bfsAvoidingBranches(
                                host.matchedContinuation,
                                path.comparisonIndex,
                                cfg.successors,
                                otherSchemeAndHostBlocked
                            )
                        }.ifEmpty { deepLinkPaths }
                    } else {
                        deepLinkPaths
                    }

                    for (path in associatedPaths) {
                        if (!path.value.startsWith('/')) continue
                        addResult("${scheme.value}://${host.value}${path.value}", null, classDef, method.name)
                    }
                }
            }

            // Scope this method's getQueryParameter calls to specific deep link URIs via gated BFS
            if (methodParamCallIndices.isNotEmpty()) {
                deepLinkScopedClasses.add(classDef.type)
                for (path in deepLinkPaths) {
                    if (path.matchedContinuation < 0) continue
                    val matchingUris = results.filter {
                        it.sourceClass == classDef.type &&
                            !it.uriPattern.startsWith("content://") &&
                            it.uriPattern.endsWith(path.value)
                    }
                    if (matchingUris.isEmpty()) continue
                    for ((paramName, callIndices) in methodParamCallIndices) {
                        for (callIdx in callIndices) {
                            if (gatedBfsReachable(path.matchedContinuation, callIdx, cfg.successors, allGatingMap)) {
                                for (uri in matchingUris) {
                                    queryParamsByDeepLinkUri.getOrPut(uri.uriPattern) { mutableSetOf() }.add(paramName)
                                    queryParamValuesByClass[classDef.type]?.get(paramName)?.let { vals ->
                                        queryParamValuesByDeepLinkUri
                                            .getOrPut(uri.uriPattern) { mutableMapOf() }
                                            .getOrPut(paramName) { mutableSetOf() }
                                            .addAll(vals)
                                    }
                                    queryParamDefaultsByClass[classDef.type]?.get(paramName)?.let { default ->
                                        queryParamDefaultsByDeepLinkUri
                                            .getOrPut(uri.uriPattern) { mutableMapOf() }[paramName] = default
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * BFS from [source] to [target] that refuses to enter the matched (true) branch of any
     * competing condition in [blockedTrueBranches] (`ifIndex -> matchedContinuation`).
     */
    private fun bfsAvoidingBranches(
        source: Int,
        target: Int,
        successors: Array<IntArray>,
        blockedTrueBranches: Map<Int, Int>
    ): Boolean {
        if (source == target) return true
        val visited = mutableSetOf(source)
        val queue = ArrayDeque<Int>()
        queue.add(source)
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            val blockedNext = blockedTrueBranches[current]
            for (next in successors[current]) {
                if (next == blockedNext) continue
                if (next == target) return true
                if (visited.add(next)) queue.add(next)
            }
        }
        return false
    }

    private fun gatedBfsReachable(
        source: Int, target: Int,
        successors: Array<IntArray>,
        gatingMap: Map<Int, Int>
    ): Boolean {
        if (source == target) return true
        val visited = mutableSetOf(source)
        val queue = ArrayDeque<Int>()
        queue.add(source)
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            val gatedSuccessor = gatingMap[current]
            if (gatedSuccessor != null) {
                if (gatedSuccessor == target) return true
                if (visited.add(gatedSuccessor)) queue.add(gatedSuccessor)
            } else {
                for (next in successors[current]) {
                    if (next == target) return true
                    if (visited.add(next)) queue.add(next)
                }
            }
        }
        return false
    }

    // --- Strategy 8: Uri.Builder chain detection ---

    private data class UriBuilderState(
        val schemes: Set<String> = emptySet(),
        val authorities: Set<String> = emptySet(),
        val pathSegments: List<String> = emptyList(),
        val appliedPathSites: Set<Int> = emptySet(),
        val pathConflicted: Boolean = false,
        val queryParams: Set<Pair<String, String>> = emptySet()
    )

    internal fun detectUriBuilderChains(
        instructions: List<Instruction>,
        successors: Array<IntArray>,
        cfgStrings: Array<Map<Int, String>?>,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ) {
        // Fast pre-check: only run CFG builder analysis when Uri$Builder is referenced
        var hasBuilder = false
        for (instr in instructions) {
            val ref = (instr as? ReferenceInstruction)?.reference
            if (ref is MethodReference && ref.definingClass == "Landroid/net/Uri\$Builder;") {
                hasBuilder = true
                break
            }
        }
        if (!hasBuilder) return

        fun commonPrefix(a: List<String>, b: List<String>): List<String> {
            val minLen = minOf(a.size, b.size)
            var k = 0
            while (k < minLen && a[k] == b[k]) k++
            return if (k == a.size) a else a.subList(0, k)
        }

        fun joinState(a: UriBuilderState, b: UriBuilderState): UriBuilderState {
            if (a == b) return a
            val mergedParams = a.queryParams + b.queryParams
            val unionSites = a.appliedPathSites + b.appliedPathSites
            val mergedPaths: List<String>
            val mergedConflicted: Boolean
            when {
                a.pathConflicted || b.pathConflicted -> {
                    mergedPaths = commonPrefix(a.pathSegments, b.pathSegments)
                    mergedConflicted = true
                }
                a.pathSegments == b.pathSegments -> {
                    mergedPaths = a.pathSegments
                    mergedConflicted = false
                }
                b.appliedPathSites.size > a.appliedPathSites.size && b.appliedPathSites.containsAll(a.appliedPathSites) -> {
                    mergedPaths = b.pathSegments
                    mergedConflicted = false
                }
                a.appliedPathSites.size > b.appliedPathSites.size && a.appliedPathSites.containsAll(b.appliedPathSites) -> {
                    mergedPaths = a.pathSegments
                    mergedConflicted = false
                }
                else -> {
                    mergedPaths = commonPrefix(a.pathSegments, b.pathSegments)
                    mergedConflicted = true
                }
            }
            return UriBuilderState(
                schemes = a.schemes + b.schemes,
                authorities = a.authorities + b.authorities,
                pathSegments = mergedPaths,
                appliedPathSites = unionSites,
                pathConflicted = mergedConflicted,
                queryParams = mergedParams
            )
        }

        val n = instructions.size
        val stateAt = arrayOfNulls<MutableMap<Int, MutableMap<Int, UriBuilderState>>>(n)
        stateAt[0] = mutableMapOf()
        val worklist = ArrayDeque<Int>(n)
        worklist.add(0)
        val inWorklist = BooleanArray(n)
        inWorklist[0] = true

        while (worklist.isNotEmpty()) {
            val i = worklist.removeFirst()
            inWorklist[i] = false
            val pre = stateAt[i] ?: continue
            val instr = instructions[i]
            val op = instr.opcode
            val post = mutableMapOf<Int, MutableMap<Int, UriBuilderState>>()
            for ((r, map) in pre) post[r] = map.toMutableMap()

            fun updateAllocIds(ids: Set<Int>, transform: (UriBuilderState) -> UriBuilderState) {
                for ((_, regMap) in post) {
                    for (id in ids) {
                        val cur = regMap[id] ?: continue
                        regMap[id] = transform(cur)
                    }
                }
            }

            when {
                DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction -> {
                    val src = pre[instr.registerB]
                    if (!src.isNullOrEmpty()) post[instr.registerA] = src.toMutableMap()
                    else post.remove(instr.registerA)
                }
                op == Opcode.NEW_INSTANCE && instr is ReferenceInstruction && instr is OneRegisterInstruction -> {
                    if (instr.reference.toString() == "Landroid/net/Uri\$Builder;") {
                        post[instr.registerA] = mutableMapOf(i to UriBuilderState())
                    } else {
                        post.remove(instr.registerA)
                    }
                }
                op == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                    var propagated: Map<Int, UriBuilderState>? = null
                    if (i > 0) {
                        val prev = instructions[i - 1]
                        val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                        if (prevRef != null && prevRef.definingClass == "Landroid/net/Uri\$Builder;" &&
                            prevRef.returnType == "Landroid/net/Uri\$Builder;"
                        ) {
                            val calledOn = DexUtils.getArgReg(prev, 0)
                            propagated = calledOn?.let { pre[it] }
                        }
                    }
                    if (!propagated.isNullOrEmpty()) post[instr.registerA] = propagated.toMutableMap()
                    else post.remove(instr.registerA)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    if (ref.definingClass == "Landroid/net/Uri\$Builder;") {
                        val receiverReg = DexUtils.getArgReg(instr, 0)
                        val targetIds = receiverReg?.let { pre[it]?.keys }
                        val regStrings = cfgStrings[i] ?: emptyMap()
                        if (!targetIds.isNullOrEmpty()) {
                            when (ref.name) {
                                "scheme" -> DexUtils.getArgReg(instr, 1)?.let { regStrings[it] }?.let { v ->
                                    updateAllocIds(targetIds) { it.copy(schemes = setOf(v)) }
                                }
                                "authority" -> DexUtils.getArgReg(instr, 1)?.let { regStrings[it] }?.let { v ->
                                    updateAllocIds(targetIds) { it.copy(authorities = setOf(v)) }
                                }
                                "appendPath", "appendEncodedPath" -> DexUtils.getArgReg(instr, 1)?.let { regStrings[it] }?.let { v ->
                                    updateAllocIds(targetIds) { st ->
                                        if (st.pathConflicted || i in st.appliedPathSites) st
                                        else st.copy(pathSegments = st.pathSegments + v, appliedPathSites = st.appliedPathSites + i)
                                    }
                                }
                                "path", "encodedPath" -> DexUtils.getArgReg(instr, 1)?.let { regStrings[it] }?.let { v ->
                                    updateAllocIds(targetIds) { st ->
                                        if (st.pathConflicted || i in st.appliedPathSites) st
                                        else st.copy(pathSegments = listOf(v.removePrefix("/")), appliedPathSites = st.appliedPathSites + i)
                                    }
                                }
                                "appendQueryParameter" -> {
                                    val key = DexUtils.getArgReg(instr, 1)?.let { regStrings[it] }
                                    val value = DexUtils.getArgReg(instr, 2)?.let { regStrings[it] }
                                    if (key != null) {
                                        updateAllocIds(targetIds) { st ->
                                            st.copy(queryParams = st.queryParams + (key to (value ?: "")))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                DexUtils.writesNewValue(op) && instr is OneRegisterInstruction -> {
                    post.remove(instr.registerA)
                    if (op.setsWideRegister()) post.remove(instr.registerA + 1)
                }
            }

            for (s in successors[i]) {
                val target = stateAt[s]
                if (target == null) {
                    val copy = mutableMapOf<Int, MutableMap<Int, UriBuilderState>>()
                    for ((r, map) in post) if (map.isNotEmpty()) copy[r] = map.toMutableMap()
                    stateAt[s] = copy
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
                            val prevSt = existing[id]
                            if (prevSt == null) {
                                existing[id] = st
                                changed = true
                            } else {
                                val joined = joinState(prevSt, st)
                                if (joined != prevSt) {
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

        // Emit at Uri.Builder.build() call sites from converged CFG states
        for ((i, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            if (ref.definingClass != "Landroid/net/Uri\$Builder;" || ref.name != "build") continue
            val receiverReg = DexUtils.getArgReg(instr, 0) ?: continue
            val states = stateAt[i]?.get(receiverReg)?.values ?: continue
            for (state in states) {
                if (state.schemes.isEmpty() || state.authorities.isEmpty()) continue
                val path = if (state.pathSegments.isNotEmpty()) {
                    "/" + state.pathSegments.joinToString("/")
                } else ""
                val queryString = if (state.queryParams.isNotEmpty()) {
                    "?" + state.queryParams.joinToString("&") { (k, v) ->
                        if (v.isNotEmpty()) "$k=$v" else k
                    }
                } else ""
                for (scheme in state.schemes) {
                    for (authority in state.authorities) {
                        val uri = "$scheme://$authority$path$queryString"
                        DexDebugLog.log("[UriBuilder] Detected builder URI: $uri in ${classDef.type}::${method.name}")
                        if (state.queryParams.isNotEmpty()) {
                            addResultWithInlineParams(uri, classDef, method.name)
                        } else {
                            addResult(uri, null, classDef, method.name)
                        }
                    }
                }
            }
        }
    }

    // --- Strategy 7: Deep link URI from manual scheme/host/path validation ---

    private val DEEP_LINK_COMPONENT_METHODS = setOf("getPath", "getHost", "getScheme")

    private data class DeepLinkComponent(
        val value: String,
        val comparisonIndex: Int,
        val ifIndex: Int,
        val matchedContinuation: Int
    )

    private data class RegState(val index: Int, val reg: Int)

    private fun collectPathSegmentComponents(
        instructions: List<Instruction>,
        startIndex: Int,
        listReg: Int,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        successors: Array<IntArray>,
        outPaths: MutableList<DeepLinkComponent>
    ) {
        val visited = mutableSetOf<RegState>()
        val queue = ArrayDeque<RegState>()
        if (startIndex in instructions.indices) {
            val init = RegState(startIndex, listReg)
            visited.add(init)
            queue.add(init)
        }
        while (queue.isNotEmpty()) {
            val (i, curListReg) = queue.removeFirst()
            val instr = instructions[i]
            if (DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction) {
                when {
                    instr.registerB == curListReg -> {
                        for (s in successors[i]) {
                            val st = RegState(s, instr.registerA)
                            if (visited.add(st)) queue.add(st)
                            if (instr.registerA != curListReg) {
                                val orig = RegState(s, curListReg)
                                if (visited.add(orig)) queue.add(orig)
                            }
                        }
                    }
                    instr.registerA == curListReg -> Unit
                    else -> for (s in successors[i]) {
                        val st = RegState(s, curListReg)
                        if (visited.add(st)) queue.add(st)
                    }
                }
                continue
            }
            if (DexUtils.overwritesRegister(instr, curListReg)) continue
            if (instr is ReferenceInstruction) {
                val ref = instr.reference as? MethodReference
                if (ref != null && ref.definingClass == "Ljava/util/List;" && ref.name == "get" && ref.parameterTypes.size == 1) {
                    val recv = DexUtils.getArgReg(instr, 0)
                    val idxReg = DexUtils.getArgReg(instr, 1)
                    if (recv == curListReg && idxReg != null) {
                        val segIndex = cfgInts[i]?.get(idxReg)
                        if (segIndex == 0) {
                            val segReg = ForwardValueScanner.getMoveResultRegister(instructions, i)
                            if (segReg != null) {
                                val comps = collectDeepLinkComponents(instructions, i + 2, segReg, cfgStrings, successors)
                                for (c in comps) {
                                    if (c.value.isNotEmpty() && !c.value.contains(' ')) {
                                        val normalized = "/" + c.value.trimStart('/')
                                        outPaths.add(c.copy(value = normalized))
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for (s in successors[i]) {
                val st = RegState(s, curListReg)
                if (visited.add(st)) queue.add(st)
            }
        }
    }

    /**
     * Forward-scan via per-path RegState CFG BFS for string comparisons (equals/areEqual)
     * on a URI component result register.
     */
    private fun collectDeepLinkComponents(
        instructions: List<Instruction>,
        startIndex: Int,
        componentReg: Int,
        cfgStrings: Array<Map<Int, String>?>,
        successors: Array<IntArray>
    ): List<DeepLinkComponent> {
        val components = mutableListOf<DeepLinkComponent>()
        val seenComparisons = mutableSetOf<Int>()
        val visited = mutableSetOf<RegState>()
        val queue = ArrayDeque<RegState>()
        if (startIndex in instructions.indices) {
            val initial = RegState(startIndex, componentReg)
            visited.add(initial)
            queue.add(initial)
        }

        while (queue.isNotEmpty()) {
            val (i, reg) = queue.removeFirst()
            val instr = instructions[i]

            if (DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction) {
                when {
                    instr.registerB == reg -> {
                        for (s in successors[i]) {
                            val st = RegState(s, instr.registerA)
                            if (visited.add(st)) queue.add(st)
                            if (instr.registerA != reg) {
                                val stOrig = RegState(s, reg)
                                if (visited.add(stOrig)) queue.add(stOrig)
                            }
                        }
                    }
                    instr.registerA == reg -> Unit // overwritten
                    else -> {
                        for (s in successors[i]) {
                            val st = RegState(s, reg)
                            if (visited.add(st)) queue.add(st)
                        }
                    }
                }
                continue
            }

            if (instr.opcode == Opcode.CHECK_CAST) {
                for (s in successors[i]) {
                    val st = RegState(s, reg)
                    if (visited.add(st)) queue.add(st)
                }
                continue
            }

            if (DexUtils.overwritesRegister(instr, reg)) {
                continue
            }

            if (instr is ReferenceInstruction) {
                val ref = instr.reference as? MethodReference
                if (ref != null) {
                    val isComparison = (ref.definingClass == "Lkotlin/jvm/internal/Intrinsics;" &&
                            ref.name == "areEqual" && ref.parameterTypes.size == 2) ||
                        (ref.definingClass == "Ljava/lang/String;" &&
                            (ref.name == "equals" || ref.name == "equalsIgnoreCase")) ||
                        (ref.definingClass == "Landroid/text/TextUtils;" && ref.name == "equals") ||
                        (ref.name == "equals" && ref.parameterTypes.size == 2 &&
                            ref.definingClass.endsWith("/Objects;"))

                    if (isComparison && seenComparisons.add(i)) {
                        val regStrings = cfgStrings[i] ?: emptyMap()
                        val arg0 = DexUtils.getArgReg(instr, 0)
                        val arg1 = DexUtils.getArgReg(instr, 1)
                        val value = when {
                            arg0 == reg && arg1 != null -> regStrings[arg1]
                            arg1 == reg && arg0 != null -> regStrings[arg0]
                            else -> null
                        }
                        if (value != null) {
                            val ifInfo = findMatchedContinuation(i, instructions, successors)
                            components.add(
                                DeepLinkComponent(
                                    value = value,
                                    comparisonIndex = i,
                                    ifIndex = ifInfo?.first ?: -1,
                                    matchedContinuation = ifInfo?.second ?: -1
                                )
                            )
                        }
                    }
                }
            }

            for (s in successors[i]) {
                val st = RegState(s, reg)
                if (visited.add(st)) queue.add(st)
            }
        }
        return components
    }

    private fun findMatchedContinuation(
        comparisonIndex: Int,
        instructions: List<Instruction>,
        successors: Array<IntArray>
    ): Pair<Int, Int>? {
        if (comparisonIndex + 1 >= instructions.size) return null
        val moveResult = instructions[comparisonIndex + 1]
        if (moveResult.opcode != Opcode.MOVE_RESULT) return null
        val resultReg = (moveResult as? OneRegisterInstruction)?.registerA ?: return null

        val visited = mutableSetOf<Int>()
        val queue = ArrayDeque<Int>()
        val start = comparisonIndex + 2
        if (start < instructions.size) {
            visited.add(start)
            queue.add(start)
        }
        while (queue.isNotEmpty()) {
            val j = queue.removeFirst()
            val instr = instructions[j]

            if (instr is OneRegisterInstruction && instr.registerA == resultReg) {
                when (instr.opcode) {
                    Opcode.IF_EQZ -> {
                        return if (j + 1 < instructions.size) j to (j + 1) else null
                    }
                    Opcode.IF_NEZ -> {
                        val jumpTarget = successors[j].firstOrNull { it != j + 1 }
                        return if (jumpTarget != null) j to jumpTarget else null
                    }
                    else -> {
                        if (DexUtils.overwritesRegister(instr, resultReg)) continue
                    }
                }
            } else if (DexUtils.overwritesRegister(instr, resultReg)) {
                continue
            }

            for (s in successors[j]) {
                if (visited.add(s)) queue.add(s)
            }
        }
        return null
    }

    // --- Strategy 1: UriMatcher.addURI (and summarized wrappers) ---

    private fun isUriMatcherAddUri(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/UriMatcher;" && ref.name == "addURI"

    private fun handleAddUri(
        instructions: List<Instruction>,
        callIdx: Int,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        regInts: Map<Int, Int>,
        instr: Instruction,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ) {
        val authReg = DexUtils.getArgReg(instr, 1)
        val pathReg = DexUtils.getArgReg(instr, 2)
        val codeReg = DexUtils.getArgReg(instr, 3)

        val authority = authReg?.let {
            DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, callIdx, it, ::resolveStaticStringField)
        }
        val path = pathReg?.let {
            DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, callIdx, it, ::resolveStaticStringField)
        }
        val code = codeReg?.let { regInts[it] }

        emitAddUriResult(authority, path, code, classDef, method.name)
    }

    private fun handleUriMatcherWrapperCallSite(
        ref: MethodReference,
        instructions: List<Instruction>,
        callIdx: Int,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        regInts: Map<Int, Int>,
        instr: Instruction,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ): Boolean {
        if (uriMatcherWrappers.isEmpty()) return false
        val summary = uriMatcherWrappers[buildMethodSignatureFromRef(ref)] ?: return false

        val pathReg = DexUtils.getArgReg(instr, summary.pathArgWordPos) ?: return true
        val path = DexUtils.resolveStringOrStaticField(
            instructions, cfg, cfgStrings, callIdx, pathReg, ::resolveStaticStringField
        ) ?: return true

        val authority = summary.authorityArgWordPos?.let { pos ->
            DexUtils.getArgReg(instr, pos)?.let {
                DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, callIdx, it, ::resolveStaticStringField)
            }
        } ?: summary.hardcodedAuthority

        val code = summary.codeArgWordPos?.let { pos ->
            DexUtils.getArgReg(instr, pos)?.let { regInts[it] }
        } ?: summary.hardcodedCode

        emitAddUriResult(authority, path, code, classDef, method.name)
        return true
    }

    private fun emitAddUriResult(
        authority: String?,
        path: String?,
        code: Int?,
        classDef: DexBackedClassDef,
        methodName: String
    ) {
        if (authority != null && path != null) {
            val cleanPath = path.trimStart('/')
            val uri = when {
                authority.contains("://") ->
                    if (cleanPath.isEmpty()) authority.trimEnd('/') else "${authority.trimEnd('/')}/$cleanPath"
                else ->
                    if (cleanPath.isEmpty()) "content://$authority" else "content://$authority/$cleanPath"
            }
            addResult(uri, code, classDef, methodName)
        } else if (path != null) {
            val cleanPath = path.trimStart('/')
            for (knownAuth in knownAuthorities) {
                val uri = if (cleanPath.isEmpty()) "content://$knownAuth" else "content://$knownAuth/$cleanPath"
                addResult(uri, code, classDef, methodName)
            }
        }
    }

    // --- Strategy 2: Uri.parse & Uri.withAppendedPath ---

    private fun isUriParse(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/net/Uri;" && ref.name == "parse"

    private fun isUriWithAppendedPath(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/net/Uri;" && ref.name == "withAppendedPath" && ref.parameterTypes.size == 2

    private fun handleUriParse(
        regStrings: Map<Int, String>,
        instr: Instruction,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ) {
        val argReg = DexUtils.getArgReg(instr, 0) ?: return
        val uri = regStrings[argReg]
        if (uri != null && uri.contains("://")) {
            addResultWithInlineParams(uri, classDef, method.name)
        }
    }

    private fun handleUriWithAppendedPath(
        instructions: List<Instruction>,
        callIndex: Int,
        regStrings: Map<Int, String>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        instr: Instruction,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ) {
        val baseReg = DexUtils.getArgReg(instr, 0) ?: return
        val segReg = DexUtils.getArgReg(instr, 1) ?: return
        val seg = regStrings[segReg] ?: return
        val base = DexUtils.resolveUriString(instructions, cfg, cfgStrings, callIndex, baseReg, staticUriFields) ?: return
        if (base.contains("://")) {
            val combined = "${base.trimEnd('/')}/${seg.trimStart('/')}"
            addResultWithInlineParams(combined, classDef, method.name)
        }
    }

    private fun addResultWithInlineParams(
        uri: String,
        classDef: DexBackedClassDef,
        methodName: String
    ) {
        val parsed = parseUrlQueryParams(uri)
        if (parsed != null) {
            val (baseUrl, paramMap) = parsed
            addResult(
                baseUrl, null, classDef, methodName,
                queryParameters = paramMap.keys.toList().sorted(),
                queryParameterValues = paramMap
                    .filter { it.value.any { v -> v.isNotEmpty() } }
                    .mapValues { (_, values) -> values.filter { it.isNotEmpty() }.sorted() }
            )
        } else {
            addResult(uri, null, classDef, methodName)
        }
    }

    // --- Strategy 3: ContentUris.withAppendedId ---

    private fun isContentUrisWithAppendedId(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/ContentUris;" && ref.name == "withAppendedId"

    private fun handleContentUris(
        instructions: List<Instruction>,
        callIndex: Int,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        instr: Instruction,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ) {
        val uriReg = DexUtils.getArgReg(instr, 0) ?: return
        val uri = cfgStrings[callIndex]?.get(uriReg)
            ?: DexUtils.resolveUriString(instructions, cfg, cfgStrings, callIndex, uriReg, staticUriFields)
            ?: return
        if (uri.contains("://")) {
            addResult("${uri.trimEnd('/')}/#", null, classDef, method.name)
        }
    }

    // --- Strategy 4: Uri.getQueryParameter / getQueryParameters / getBooleanQueryParameter ---

    private fun isGetQueryParameter(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/net/Uri;" &&
            (ref.name == "getQueryParameter" || ref.name == "getQueryParameters")

    private fun isGetBooleanQueryParameter(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/net/Uri;" && ref.name == "getBooleanQueryParameter"

    private fun handleGetQueryParameter(
        ref: MethodReference,
        regStrings: Map<Int, String>,
        instr: Instruction,
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        cfgStrings: Array<Map<Int, String>?>,
        matchDispatch: DexUtils.UriMatcherDispatch?,
        successors: Array<IntArray>,
        methodParamCallIndices: MutableMap<String, MutableSet<Int>>
    ) {
        val paramReg = DexUtils.getArgReg(instr, 1) ?: return
        val paramName = regStrings[paramReg] ?: return
        if (paramName.isBlank()) return

        val resultReg = getMoveResultRegister(instructions, callIndex) ?: return
        val isPlural = ref.name == "getQueryParameters"

        val matchCodes = matchDispatch?.matchCodesAt(callIndex) ?: emptySet()

        DexDebugLog.logFiltered(classDef.type, paramName,
            "[UriParam] ${ref.name}(\"$paramName\") at index=$callIndex " +
            "resultReg=v$resultReg plural=$isPlural matchCodes=$matchCodes class=${classDef.type}")

        val values = if (isPlural) {
            scanForwardForListElementValues(instructions, callIndex + 2, resultReg, cfgStrings, successors)
        } else {
            scanForwardForStringValues(instructions, callIndex + 2, resultReg, cfgStrings, successors).values
        }

        if (matchCodes.isNotEmpty()) {
            for (code in matchCodes) {
                val scopeKey = "${classDef.type}:$code"
                queryParamsByMatchCode.getOrPut(scopeKey) { mutableSetOf() }.add(paramName)
                if (values.isNotEmpty()) {
                    queryParamValuesByMatchCode
                        .getOrPut(scopeKey) { mutableMapOf() }
                        .getOrPut(paramName) { mutableSetOf() }
                        .addAll(values)
                }
            }
        } else {
            queryParamsByClass.getOrPut(classDef.type) { mutableSetOf() }.add(paramName)
            if (values.isNotEmpty()) {
                queryParamValuesByClass
                    .getOrPut(classDef.type) { mutableMapOf() }
                    .getOrPut(paramName) { mutableSetOf() }
                    .addAll(values)
            }
            methodParamCallIndices.getOrPut(paramName) { mutableSetOf() }.add(callIndex)
        }

        if (values.isNotEmpty()) {
            DexDebugLog.logFiltered(classDef.type, paramName,
                "[UriParam] FINAL values for \"$paramName\": $values (matchCodes=$matchCodes)")
        }
    }

    private fun handleGetBooleanQueryParameter(
        regStrings: Map<Int, String>,
        regInts: Map<Int, Int>,
        instr: Instruction,
        callIndex: Int,
        classDef: DexBackedClassDef,
        matchDispatch: DexUtils.UriMatcherDispatch?,
        methodParamCallIndices: MutableMap<String, MutableSet<Int>>
    ) {
        val paramReg = DexUtils.getArgReg(instr, 1) ?: return
        val paramName = regStrings[paramReg] ?: return
        if (paramName.isBlank()) return

        val defReg = DexUtils.getArgReg(instr, 2)
        val defaultInt = defReg?.let { regInts[it] }
        val defaultStr = if (defaultInt != null) (defaultInt != 0).toString() else null

        val matchCodes = matchDispatch?.matchCodesAt(callIndex) ?: emptySet()

        DexDebugLog.logFiltered(classDef.type, paramName,
            "[UriParam] getBooleanQueryParameter(\"$paramName\", default=$defaultStr) at index=$callIndex " +
            "matchCodes=$matchCodes class=${classDef.type}")

        if (matchCodes.isNotEmpty()) {
            for (code in matchCodes) {
                val scopeKey = "${classDef.type}:$code"
                queryParamsByMatchCode.getOrPut(scopeKey) { mutableSetOf() }.add(paramName)
                if (defaultStr != null) {
                    queryParamDefaultsByMatchCode
                        .getOrPut(scopeKey) { mutableMapOf() }[paramName] = defaultStr
                }
            }
        } else {
            queryParamsByClass.getOrPut(classDef.type) { mutableSetOf() }.add(paramName)
            if (defaultStr != null) {
                queryParamDefaultsByClass
                    .getOrPut(classDef.type) { mutableMapOf() }[paramName] = defaultStr
            }
            methodParamCallIndices.getOrPut(paramName) { mutableSetOf() }.add(callIndex)
        }
    }

    // --- Strategy 5: Wrapper method call sites (inter-procedural) ---

    private fun handleWrapperCallSite(
        ref: MethodReference,
        regStrings: Map<Int, String>,
        regInts: Map<Int, Int>,
        instr: Instruction,
        callIndex: Int,
        classDef: DexBackedClassDef,
        matchDispatch: DexUtils.UriMatcherDispatch?,
        methodParamCallIndices: MutableMap<String, MutableSet<Int>>
    ) {
        if (wrapperSummaries.isEmpty()) return
        val sig = buildMethodSignatureFromRef(ref)
        val summary = wrapperSummaries[sig] ?: return

        val keyReg = DexUtils.getArgReg(instr, summary.keyArgWordPos) ?: return
        val paramName = regStrings[keyReg] ?: return
        if (paramName.isBlank()) return

        var defaultStr: String? = null
        if (summary.defaultArgWordPos != null) {
            val defaultReg = DexUtils.getArgReg(instr, summary.defaultArgWordPos)
            if (defaultReg != null) {
                defaultStr = regStrings[defaultReg]
                if (defaultStr == null) {
                    val intVal = regInts[defaultReg]
                    if (intVal != null) {
                        defaultStr = if (summary.isBooleanWrapper) (intVal != 0).toString() else intVal.toString()
                    }
                }
            }
        }

        val matchCodes = matchDispatch?.matchCodesAt(callIndex) ?: emptySet()

        DexDebugLog.logFiltered(classDef.type, paramName,
            "[UriParam] wrapper ${ref.definingClass}->${ref.name}(\"$paramName\", default=$defaultStr) " +
            "at index=$callIndex matchCodes=$matchCodes class=${classDef.type}")

        if (matchCodes.isNotEmpty()) {
            for (code in matchCodes) {
                val scopeKey = "${classDef.type}:$code"
                queryParamsByMatchCode.getOrPut(scopeKey) { mutableSetOf() }.add(paramName)
                if (defaultStr != null) {
                    queryParamDefaultsByMatchCode
                        .getOrPut(scopeKey) { mutableMapOf() }[paramName] = defaultStr
                }
            }
        } else {
            queryParamsByClass.getOrPut(classDef.type) { mutableSetOf() }.add(paramName)
            if (defaultStr != null) {
                queryParamDefaultsByClass
                    .getOrPut(classDef.type) { mutableMapOf() }[paramName] = defaultStr
            }
            methodParamCallIndices.getOrPut(paramName) { mutableSetOf() }.add(callIndex)
        }
    }

    private fun getMoveResultRegister(instructions: List<Instruction>, callIndex: Int): Int? =
        ForwardValueScanner.getMoveResultRegister(instructions, callIndex)

    private fun scanForwardForStringValues(
        instructions: List<Instruction>,
        startIndex: Int,
        resultReg: Int,
        cfgStrings: Array<Map<Int, String>?>,
        successors: Array<IntArray>
    ): ForwardValueScanner.ValueScanResult =
        ForwardValueScanner.scanStringValues(instructions, startIndex, resultReg, cfgStrings, successors)

    /**
     * CFG forward dataflow tracking `List<String>` elements extracted from `getQueryParameters()`
     * through `List.get`, `Iterable.iterator` → `Iterator.next`, `move-object`, and `check-cast`
     * into string equality comparisons.
     */
    private fun scanForwardForListElementValues(
        instructions: List<Instruction>,
        startIndex: Int,
        listReg: Int,
        cfgStrings: Array<Map<Int, String>?>,
        successors: Array<IntArray>
    ): List<String> {
        val n = instructions.size
        if (startIndex !in 0 until n) return emptyList()

        val values = mutableSetOf<String>()
        val listAt = arrayOfNulls<MutableSet<Int>>(n)
        val iterAt = arrayOfNulls<MutableSet<Int>>(n)
        val elemAt = arrayOfNulls<MutableSet<Int>>(n)

        listAt[startIndex] = mutableSetOf(listReg)
        val worklist = ArrayDeque<Int>()
        worklist.add(startIndex)
        val inWorklist = BooleanArray(n)
        inWorklist[startIndex] = true

        fun mergeState(target: Int, lSet: Set<Int>, iSet: Set<Int>, eSet: Set<Int>) {
            if (lSet.isEmpty() && iSet.isEmpty() && eSet.isEmpty()) return
            var changed = false
            if (lSet.isNotEmpty()) {
                val cur = listAt[target]
                if (cur == null) { listAt[target] = lSet.toMutableSet(); changed = true }
                else if (cur.addAll(lSet)) changed = true
            }
            if (iSet.isNotEmpty()) {
                val cur = iterAt[target]
                if (cur == null) { iterAt[target] = iSet.toMutableSet(); changed = true }
                else if (cur.addAll(iSet)) changed = true
            }
            if (eSet.isNotEmpty()) {
                val cur = elemAt[target]
                if (cur == null) { elemAt[target] = eSet.toMutableSet(); changed = true }
                else if (cur.addAll(eSet)) changed = true
            }
            if (changed && !inWorklist[target]) {
                worklist.add(target)
                inWorklist[target] = true
            }
        }

        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            inWorklist[idx] = false

            val preList = listAt[idx] ?: emptySet()
            val preIter = iterAt[idx] ?: emptySet()
            val preElem = elemAt[idx] ?: emptySet()
            if (preList.isEmpty() && preIter.isEmpty() && preElem.isEmpty()) continue

            val instr = instructions[idx]
            val op = instr.opcode
            val postList = preList.toMutableSet()
            val postIter = preIter.toMutableSet()
            val postElem = preElem.toMutableSet()

            if (DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction) {
                val src = instr.registerB
                val dst = instr.registerA
                if (src in preList) postList.add(dst) else postList.remove(dst)
                if (src in preIter) postIter.add(dst) else postIter.remove(dst)
                if (src in preElem) postElem.add(dst) else postElem.remove(dst)
            } else if (instr is ReferenceInstruction) {
                val ref = instr.reference as? MethodReference
                if (ref != null) {
                    val arg0 = DexUtils.getArgReg(instr, 0)
                    val arg1 = DexUtils.getArgReg(instr, 1)

                    if (ref.name == "get" && ref.definingClass == "Ljava/util/List;" &&
                        arg0 != null && arg0 in preList
                    ) {
                        val resReg = getMoveResultRegister(instructions, idx)
                        if (resReg != null && idx + 2 < n) {
                            mergeState(idx + 2, postList, postIter, postElem + resReg)
                        }
                    } else if (ref.name == "iterator" && arg0 != null && arg0 in preList) {
                        val resReg = getMoveResultRegister(instructions, idx)
                        if (resReg != null && idx + 2 < n) {
                            mergeState(idx + 2, postList, postIter + resReg, postElem)
                        }
                    } else if (ref.name == "next" && arg0 != null && arg0 in preIter) {
                        val resReg = getMoveResultRegister(instructions, idx)
                        if (resReg != null && idx + 2 < n) {
                            mergeState(idx + 2, postList, postIter, postElem + resReg)
                        }
                    } else if (preElem.isNotEmpty()) {
                        val isEquals = (ref.definingClass == "Ljava/lang/String;" &&
                            (ref.name == "equals" || ref.name == "equalsIgnoreCase")) ||
                            (ref.definingClass == "Landroid/text/TextUtils;" && ref.name == "equals") ||
                            (ref.name == "equals" && ref.parameterTypes.size == 2 && ref.definingClass.endsWith("/Objects;")) ||
                            (ref.name == "areEqual" && ref.parameterTypes.size == 2 &&
                                ref.definingClass == "Lkotlin/jvm/internal/Intrinsics;")
                        if (isEquals) {
                            val strings = cfgStrings[idx]
                            if (strings != null) {
                                if (arg0 != null && arg0 in preElem && arg1 != null) {
                                    strings[arg1]?.let { values.add(it) }
                                } else if (arg1 != null && arg1 in preElem && arg0 != null) {
                                    strings[arg0]?.let { values.add(it) }
                                }
                            }
                        }
                    }
                }
            }

            if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && instr is OneRegisterInstruction) {
                val a = instr.registerA
                postList.remove(a)
                postIter.remove(a)
                postElem.remove(a)
                if (op.setsWideRegister()) {
                    postList.remove(a + 1)
                    postIter.remove(a + 1)
                    postElem.remove(a + 1)
                }
            }

            for (s in successors[idx]) {
                mergeState(s, postList, postIter, postElem)
            }
        }

        return values.toList()
    }

    // --- Result management ---

    private fun addResult(
        uri: String,
        matchCode: Int?,
        classDef: DexBackedClassDef,
        methodName: String,
        queryParameters: List<String> = emptyList(),
        queryParameterValues: Map<String, List<String>> = emptyMap()
    ) {
        // Exact string dedup — merge or replace in-place rather than inserting duplicates
        if (uri in seenUris) {
            val existingIdx = results.indexOfFirst { it.uriPattern == uri }
            if (existingIdx >= 0) {
                val ex = results[existingIdx]
                val mergedCode = ex.matchCode ?: matchCode
                val mergedParams = (ex.queryParameters + queryParameters).distinct().sorted()
                val mergedValues = if (queryParameterValues.isEmpty()) {
                    ex.queryParameterValues
                } else {
                    val map = ex.queryParameterValues.mapValues { it.value.toMutableSet() }.toMutableMap()
                    queryParameterValues.forEach { (k, v) -> map.getOrPut(k) { mutableSetOf() }.addAll(v) }
                    map.mapValues { it.value.toList().sorted() }
                }
                val newSourceClass = if (ex.matchCode == null && matchCode != null) classDef.type else ex.sourceClass
                val newSourceMethod = if (ex.matchCode == null && matchCode != null) methodName else ex.sourceMethod
                results[existingIdx] = ex.copy(
                    matchCode = mergedCode,
                    queryParameters = mergedParams,
                    queryParameterValues = mergedValues,
                    sourceClass = newSourceClass,
                    sourceMethod = newSourceMethod
                )
            }
            return
        }

        // Safe wildcard dedup: only when both URIs share the same non-null match code
        if (matchCode != null) {
            val normalized = normalizeWildcards(uri)
            val existingCode = seenNormalizedByMatchCode[normalized]
            if (existingCode == matchCode) return
            seenNormalizedByMatchCode[normalized] = matchCode
        }

        seenUris.add(uri)

        DexDebugLog.logFiltered(classDef.type, null,
            "[UriPattern] Found URI \"$uri\" matchCode=$matchCode " +
            "class=${classDef.type} method=$methodName" +
            if (queryParameters.isNotEmpty()) " inlineParams=$queryParameters" else "")

        results.add(
            ContentProviderInfo(
                authority = extractAuthority(uri),
                uriPattern = uri,
                matchCode = matchCode,
                associatedColumns = emptyList(),
                queryParameters = queryParameters,
                queryParameterValues = queryParameterValues,
                sourceClass = classDef.type,
                sourceMethod = methodName
            )
        )
    }

    /** Replace both # and * with a common placeholder for wildcard dedup comparison. */
    private fun normalizeWildcards(uri: String): String {
        return uri.split('/').joinToString("/") { segment ->
            if (segment == "#" || segment == "*") "?" else segment
        }
    }

    private fun extractAuthority(uri: String): String? {
        val schemeIndex = uri.indexOf("://")
        if (schemeIndex >= 0) {
            val afterScheme = uri.substring(schemeIndex + 3)
            return afterScheme.substringBefore('/')
        }
        // No scheme — authority/path format from UriMatcher
        return uri.substringBefore('/')
    }

    /**
     * Parse query parameters from a URL string containing '?key=value&key2=value2'.
     * Returns (baseUrl, paramMap) or null if no query string present.
     */
    private fun parseUrlQueryParams(url: String): Pair<String, Map<String, List<String>>>? {
        val urlNoFragment = url.substringBefore('#')
        val queryIndex = urlNoFragment.indexOf('?')
        if (queryIndex < 0) return null

        val baseUrl = urlNoFragment.substring(0, queryIndex)
        val queryString = urlNoFragment.substring(queryIndex + 1)
        if (queryString.isBlank()) return null

        val params = mutableMapOf<String, MutableList<String>>()
        for (pair in queryString.split('&')) {
            val eqIdx = pair.indexOf('=')
            if (eqIdx > 0) {
                val key = decodeUrlComponent(pair.substring(0, eqIdx))
                val value = decodeUrlComponent(pair.substring(eqIdx + 1))
                params.getOrPut(key) { mutableListOf() }.add(value)
            } else if (pair.isNotBlank()) {
                params.getOrPut(decodeUrlComponent(pair)) { mutableListOf() }
            }
        }

        return if (params.isNotEmpty()) baseUrl to params.mapValues { it.value.toList() } else null
    }

    private fun decodeUrlComponent(s: String): String = try {
        java.net.URLDecoder.decode(s, "UTF-8")
    } catch (_: IllegalArgumentException) { s }
}
