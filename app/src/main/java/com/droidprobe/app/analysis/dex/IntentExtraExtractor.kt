package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.droidprobe.app.analysis.manifest.BinaryManifestParser
import com.droidprobe.app.data.model.IntentInfo

/**
 * Extracts intent extra keys, types, default values, and possible values from DEX bytecode.
 *
 * Detection patterns:
 * - `Intent.putExtra(key, value)` — extracts key, literal value, and outgoing target component
 * - `Intent.getXxxExtra(key)` / `Intent.hasExtra(key)` — extracts key, default value, and
 *   forward-scanned comparisons/switches/enums
 * - `Bundle` / `BaseBundle` / `PersistableBundle` `get*` / `put*` / `containsKey`
 * - `IntentCompat.get*Extra`, `BundleCompat.get*`, `SavedStateHandle.get`/`contains`
 * - App-defined wrapper helpers summarized in Pass 1.5 (`preScanForWrappers`)
 * - `Intent.<init>(action)`, `setAction`, `addCategory`, `setData`, `setDataAndType`
 * - Static `shortcuts.xml` intents & extras
 */
class IntentExtraExtractor(
    private val classHierarchy: Map<String, String>,
    private val componentClasses: Set<String>,
    private val classIndex: Map<String, DexBackedClassDef> = emptyMap(),
    private val actionToComponents: Map<String, List<String>> = emptyMap(),
    private val staticUriFields: Map<String, String> = emptyMap()
) {

    data class ExtraWrapperSummary(
        val keyParamWordOffset: Int,
        val inferredType: String,
        val isWrite: Boolean,
        val intentParamWordOffset: Int? = null
    )

    private data class IntentTargetInfo(
        val targetComponentSmali: String? = null,
        val action: String? = null
    )

    private val results = mutableListOf<IntentInfo>()
    // Maps dedup key -> index in results list, for merging values
    private val resultIndex = mutableMapOf<String, Int>()
    private val discoveredActions = mutableSetOf<String>()
    private val discoveredCategories = mutableSetOf<String>()
    private val discoveredDataUris = mutableSetOf<String>()
    private val discoveredDataMimeTypes = mutableMapOf<String, String>() // uri -> mimeType

    private val componentResolutionCache = mutableMapOf<String, String?>()

    // Pass 1.5 wrapper summaries: "Lcls;->name(params)" -> ExtraWrapperSummary
    private val extraWrappers = mutableMapOf<String, ExtraWrapperSummary>()

    private val BUNDLE_CLASSES = setOf(
        "Landroid/os/Bundle;",
        "Landroid/os/BaseBundle;",
        "Landroid/os/PersistableBundle;"
    )

    private val INTENT_COMPAT_METHODS = mapOf(
        "getParcelableExtra" to "Parcelable",
        "getParcelableArrayExtra" to "Parcelable[]",
        "getParcelableArrayListExtra" to "ArrayList<Parcelable>",
        "getSerializableExtra" to "Serializable"
    )

    private val BUNDLE_COMPAT_METHODS = mapOf(
        "getParcelable" to "Parcelable",
        "getParcelableArray" to "Parcelable[]",
        "getParcelableArrayList" to "ArrayList<Parcelable>",
        "getSparseParcelableArray" to "SparseArray<Parcelable>",
        "getSerializable" to "Serializable",
        "getBinder" to "IBinder"
    )

    private val SAVED_STATE_HANDLE_METHODS = setOf("get", "contains", "getStateFlow", "getLiveData")

    private val getExtraTypeMap = mapOf(
        "getStringExtra" to "String",
        "getCharSequenceExtra" to "CharSequence",
        "getIntExtra" to "Int",
        "getLongExtra" to "Long",
        "getBooleanExtra" to "Boolean",
        "getFloatExtra" to "Float",
        "getDoubleExtra" to "Double",
        "getByteExtra" to "Byte",
        "getShortExtra" to "Short",
        "getCharExtra" to "Char",
        "getStringArrayExtra" to "String[]",
        "getCharSequenceArrayExtra" to "CharSequence[]",
        "getIntArrayExtra" to "Int[]",
        "getLongArrayExtra" to "Long[]",
        "getBooleanArrayExtra" to "Boolean[]",
        "getByteArrayExtra" to "Byte[]",
        "getShortArrayExtra" to "Short[]",
        "getFloatArrayExtra" to "Float[]",
        "getDoubleArrayExtra" to "Double[]",
        "getCharArrayExtra" to "Char[]",
        "getStringArrayListExtra" to "ArrayList<String>",
        "getCharSequenceArrayListExtra" to "ArrayList<CharSequence>",
        "getIntegerArrayListExtra" to "ArrayList<Int>",
        "getParcelableExtra" to "Parcelable",
        "getParcelableArrayExtra" to "Parcelable[]",
        "getParcelableArrayListExtra" to "ArrayList<Parcelable>",
        "getSerializableExtra" to "Serializable",
        "getBundleExtra" to "Bundle"
    )

    // String return types that support equals comparison scanning
    private val stringResultTypes = setOf(
        "getStringExtra", "getSerializableExtra", "getCharSequenceExtra"
    )

    // Int return types that support switch scanning
    private val intResultTypes = setOf(
        "getIntExtra", "getShortExtra", "getByteExtra"
    )

    private val putExtraTypeMap = mapOf(
        "(Ljava/lang/String;Ljava/lang/String;)" to "String",
        "(Ljava/lang/String;Ljava/lang/CharSequence;)" to "CharSequence",
        "(Ljava/lang/String;I)" to "Int",
        "(Ljava/lang/String;J)" to "Long",
        "(Ljava/lang/String;Z)" to "Boolean",
        "(Ljava/lang/String;F)" to "Float",
        "(Ljava/lang/String;D)" to "Double",
        "(Ljava/lang/String;B)" to "Byte",
        "(Ljava/lang/String;S)" to "Short",
        "(Ljava/lang/String;C)" to "Char",
        "(Ljava/lang/String;Landroid/os/Parcelable;)" to "Parcelable",
        "(Ljava/lang/String;[Landroid/os/Parcelable;)" to "Parcelable[]",
        "(Ljava/lang/String;Ljava/io/Serializable;)" to "Serializable",
        "(Ljava/lang/String;Landroid/os/Bundle;)" to "Bundle",
        "(Ljava/lang/String;[Ljava/lang/String;)" to "String[]",
        "(Ljava/lang/String;[Ljava/lang/CharSequence;)" to "CharSequence[]",
        "(Ljava/lang/String;[I)" to "Int[]",
        "(Ljava/lang/String;[J)" to "Long[]",
        "(Ljava/lang/String;[Z)" to "Boolean[]",
        "(Ljava/lang/String;[B)" to "Byte[]",
        "(Ljava/lang/String;[S)" to "Short[]",
        "(Ljava/lang/String;[F)" to "Float[]",
        "(Ljava/lang/String;[D)" to "Double[]",
        "(Ljava/lang/String;[C)" to "Char[]"
    )

    /**
     * Pass 1.5: Summarize app-defined helper/wrapper methods that forward a `String`
     * parameter as the key to `Intent.get*Extra`, `Intent.putExtra`, `Intent.hasExtra`,
     * `Bundle`/`BaseBundle` `get*`/`put*`/`containsKey`, or `IntentCompat`/`BundleCompat`.
     */
    fun preScanForWrappers(classDef: DexBackedClassDef) {
        if (DexUtils.isFrameworkClass(classDef.type)) return

        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val paramTypes = method.parameterTypes
            if (paramTypes.isEmpty()) continue

            // Quick filter: must take at least one String parameter (for the key)
            val hasStringParam = paramTypes.any { it.toString() == "Ljava/lang/String;" }
            if (!hasStringParam) continue

            val instructions = impl.instructions.toList()
            if (instructions.isEmpty()) continue

            // Fast pre-check before building CFG
            var hasTargetCall = false
            for (instr in instructions) {
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (isIntentGetExtra(ref) || isIntentHasExtra(ref) || isIntentPutExtra(ref) ||
                    isBundleGet(ref) || isBundlePut(ref) || isBundleContainsKey(ref) ||
                    isIntentCompatGet(ref) || isBundleCompatGet(ref)
                ) {
                    hasTargetCall = true
                    break
                }
            }
            if (!hasTargetCall) continue

            val isStatic = (method.accessFlags and 0x0008) != 0
            var totalParamWords = if (isStatic) 0 else 1
            for (pt in paramTypes) {
                val s = pt.toString()
                totalParamWords += if (s == "J" || s == "D") 2 else 1
            }
            val firstParamReg = impl.registerCount - totalParamWords
            if (firstParamReg < 0) continue

            val initialStringParams = mutableMapOf<Int, Int>()
            val initialIntentParams = mutableMapOf<Int, Int>()
            var wordOff = if (isStatic) 0 else 1
            for (pt in paramTypes) {
                val s = pt.toString()
                val reg = firstParamReg + wordOff
                when (s) {
                    "Ljava/lang/String;" -> initialStringParams[reg] = wordOff
                    "Landroid/content/Intent;" -> initialIntentParams[reg] = wordOff
                }
                wordOff += if (s == "J" || s == "D") 2 else 1
            }
            if (initialStringParams.isEmpty()) continue

            val cfg = MethodCFG(instructions, impl.tryBlocks)
            val cfgStringParams = cfg.computeParamRegisters(initialStringParams)
            val cfgIntentParams by lazy(LazyThreadSafetyMode.NONE) {
                if (initialIntentParams.isEmpty()) null else cfg.computeParamRegisters(initialIntentParams)
            }

            var bestSummary: ExtraWrapperSummary? = null

            for ((i, instr) in instructions.withIndex()) {
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue

                val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                val keyWordOffset = cfgStringParams[i]?.get(keyReg) ?: continue

                val candidate: ExtraWrapperSummary? = when {
                    isIntentGetExtra(ref) -> ExtraWrapperSummary(
                        keyParamWordOffset = keyWordOffset,
                        inferredType = getExtraTypeMap[ref.name] ?: "Unknown",
                        isWrite = false
                    )
                    isIntentHasExtra(ref) -> ExtraWrapperSummary(
                        keyParamWordOffset = keyWordOffset,
                        inferredType = "Unknown",
                        isWrite = false
                    )
                    isIntentPutExtra(ref) -> {
                        val recvReg = DexUtils.getArgReg(instr, 0)
                        ExtraWrapperSummary(
                            keyParamWordOffset = keyWordOffset,
                            inferredType = inferPutExtraType(ref),
                            isWrite = true,
                            intentParamWordOffset = recvReg?.let { cfgIntentParams?.get(i)?.get(it) }
                        )
                    }
                    isBundleGet(ref) -> ExtraWrapperSummary(
                        keyParamWordOffset = keyWordOffset,
                        inferredType = inferTypeFromBundleMethodName(ref.name, "get"),
                        isWrite = false
                    )
                    isBundlePut(ref) -> ExtraWrapperSummary(
                        keyParamWordOffset = keyWordOffset,
                        inferredType = inferTypeFromBundleMethodName(ref.name, "put"),
                        isWrite = true
                    )
                    isBundleContainsKey(ref) -> ExtraWrapperSummary(
                        keyParamWordOffset = keyWordOffset,
                        inferredType = "Unknown",
                        isWrite = false
                    )
                    isIntentCompatGet(ref) -> ExtraWrapperSummary(
                        keyParamWordOffset = keyWordOffset,
                        inferredType = INTENT_COMPAT_METHODS[ref.name] ?: "Unknown",
                        isWrite = false
                    )
                    isBundleCompatGet(ref) -> ExtraWrapperSummary(
                        keyParamWordOffset = keyWordOffset,
                        inferredType = BUNDLE_COMPAT_METHODS[ref.name] ?: "Unknown",
                        isWrite = false
                    )
                    else -> null
                }

                if (candidate != null) {
                    // Prefer a concrete typed read/write over "Unknown" (e.g. hasExtra check followed by getStringExtra)
                    if (bestSummary == null ||
                        (bestSummary.inferredType == "Unknown" && candidate.inferredType != "Unknown")
                    ) {
                        bestSummary = candidate
                    }
                }
            }

            if (bestSummary != null) {
                extraWrappers[methodSignatureKey(classDef.type, method.name, method.parameterTypes)] = bestSummary
            }
        }
    }

    /**
     * Ingest static shortcut intents & extras parsed from `shortcuts.xml`.
     */
    fun addShortcutIntents(shortcuts: List<BinaryManifestParser.ShortcutIntentInfo>) {
        for (sc in shortcuts) {
            sc.action?.let { discoveredActions.add(it) }
            sc.dataUri?.let { discoveredDataUris.add(it) }
            val compJava = sc.targetClass?.takeIf { it.isNotEmpty() }
            for ((k, v) in sc.extras) {
                val uniqueKey = "${compJava ?: "shortcuts.xml"}:$k:String"
                val existingIdx = resultIndex[uniqueKey]
                if (existingIdx != null) {
                    val existing = results[existingIdx]
                    val merged = (existing.possibleValues + v).distinct()
                    val mergedAction = existing.associatedAction ?: sc.action
                    results[existingIdx] = existing.copy(
                        possibleValues = merged,
                        associatedAction = mergedAction
                    )
                } else {
                    resultIndex[uniqueKey] = results.size
                    results.add(
                        IntentInfo(
                            extraKey = k,
                            extraType = "String",
                            possibleValues = listOf(v),
                            defaultValue = null,
                            associatedAction = sc.action,
                            associatedComponent = compJava,
                            sourceClass = "shortcuts.xml",
                            sourceMethod = sc.shortcutId ?: "shortcut"
                        )
                    )
                }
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
            if (!hasRelevantCalls(instructions)) continue
            scanMethod(classDef, method, impl, instructions, ctx)
        }
    }

    fun getResults(): List<IntentInfo> = results.toList()
    fun getDiscoveredActions(): Set<String> = discoveredActions.toSet()
    fun getDiscoveredCategories(): Set<String> = discoveredCategories.toSet()
    fun getDiscoveredDataUris(): Set<String> = discoveredDataUris.toSet()
    fun getDiscoveredDataMimeTypes(): Map<String, String> = discoveredDataMimeTypes.toMap()

    fun resolveComponent(smaliType: String): String? {
        if (smaliType in componentResolutionCache) {
            return componentResolutionCache[smaliType]
        }

        if (smaliType in componentClasses) {
            componentResolutionCache[smaliType] = smaliType
            return smaliType
        }

        // Progressive inner-class stripping (Outer$InnerComponent$1 -> Outer$InnerComponent -> Outer)
        var stripped = smaliType
        while (true) {
            val dollarIdx = stripped.lastIndexOf('$')
            if (dollarIdx <= 0) break
            stripped = stripped.substring(0, dollarIdx) + ";"
            val resolved = resolveComponent(stripped)
            if (resolved != null) {
                componentResolutionCache[smaliType] = resolved
                return resolved
            }
        }

        var current: String? = smaliType
        val visited = mutableSetOf<String>()
        while (current != null && visited.add(current)) {
            if (current in componentClasses) {
                componentResolutionCache[smaliType] = current
                return current
            }
            current = classHierarchy[current]
        }

        componentResolutionCache[smaliType] = null
        return null
    }

    fun resolveSuperclassExtras(): List<IntentInfo> {
        val subclassMap = mutableMapOf<String, MutableSet<String>>()
        for (compClass in componentClasses) {
            var current: String? = classHierarchy[compClass]
            val visited = mutableSetOf(compClass)
            while (current != null && visited.add(current)) {
                subclassMap.getOrPut(current) { mutableSetOf() }.add(compClass)
                current = classHierarchy[current]
            }
        }

        val additional = mutableListOf<IntentInfo>()
        val toRemove = mutableSetOf<Int>()

        for ((idx, result) in results.withIndex()) {
            if (result.associatedComponent != null) continue

            // Check direct sourceClass AND outer classes (e.g. BaseActivity$onCreate$1 -> BaseActivity)
            var descendants = subclassMap[result.sourceClass]
            if (descendants.isNullOrEmpty()) {
                var outer = result.sourceClass
                while (true) {
                    val dollar = outer.lastIndexOf('$')
                    if (dollar <= 0) break
                    outer = outer.substring(0, dollar) + ";"
                    descendants = subclassMap[outer]
                    if (!descendants.isNullOrEmpty()) break
                }
            }

            if (!descendants.isNullOrEmpty()) {
                toRemove.add(idx)
                for (comp in descendants) {
                    val compJava = smaliToJava(comp)
                    additional.add(result.copy(associatedComponent = compJava))
                }
            }
        }

        if (toRemove.isNotEmpty()) {
            val kept = results.filterIndexed { idx, _ -> idx !in toRemove }
            results.clear()
            resultIndex.clear()
            for (item in kept + additional) {
                val mergeKey = "${item.associatedComponent ?: item.sourceClass}:${item.extraKey}:${item.extraType}"
                val existingIdx = resultIndex[mergeKey]
                if (existingIdx != null) {
                    val existing = results[existingIdx]
                    val mergedVals = (existing.possibleValues + item.possibleValues).distinct()
                    val mergedDefault = existing.defaultValue ?: item.defaultValue
                    val mergedAction = existing.associatedAction ?: item.associatedAction
                    results[existingIdx] = existing.copy(
                        possibleValues = mergedVals,
                        defaultValue = mergedDefault,
                        associatedAction = mergedAction
                    )
                } else {
                    resultIndex[mergeKey] = results.size
                    results.add(item)
                }
            }
        }

        return results.toList()
    }

    private fun hasRelevantCalls(instructions: List<Instruction>): Boolean {
        for (instr in instructions) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue
            val cls = ref.definingClass
            if (cls == "Landroid/content/Intent;" ||
                cls in BUNDLE_CLASSES ||
                cls == "Landroidx/core/content/IntentCompat;" ||
                cls == "Landroidx/core/os/BundleCompat;" ||
                cls == "Landroidx/lifecycle/SavedStateHandle;"
            ) {
                return true
            }
            if (extraWrappers.isNotEmpty() &&
                methodSignatureKey(cls, ref.name, ref.parameterTypes) in extraWrappers
            ) {
                return true
            }
        }
        return false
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
        val cfgClasses by lazy(LazyThreadSafetyMode.NONE) { ctx?.cfgClasses ?: cfg.computeClassRegisters() }

        // Lazily compute CFG-scoped Intent target metadata only if method configures outgoing Intents
        val hasIntentTargetOps = instructions.any { ins ->
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: return@any false
            (ref.definingClass == "Landroid/content/Intent;" &&
                (ref.name == "<init>" || ref.name == "setClass" || ref.name == "setClassName" ||
                    ref.name == "setComponent" || ref.name == "setAction")) ||
                (ref.definingClass == "Landroid/content/ComponentName;" && ref.name == "<init>")
        }
        val intentTargetsAt = if (hasIntentTargetOps) {
            computeIntentTargets(instructions, cfg, cfgStrings, cfgClasses)
        } else {
            null
        }

        for ((i, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue

            when {
                isIntentGetExtra(ref) -> handleGetExtra(ref, instructions, i, classDef, method, cfgStrings, cfgInts, cfg.successors)
                isIntentHasExtra(ref) -> handleKeyPresenceCheck(instructions, i, classDef, method, cfgStrings)
                isIntentPutExtra(ref) -> handlePutExtra(ref, instructions, i, classDef, method, cfgStrings, cfgInts, intentTargetsAt)
                isBundleGet(ref) -> handleBundleGet(ref, instructions, i, classDef, method, cfgStrings, cfgInts, cfg.successors)
                isBundlePut(ref) -> handleBundlePut(ref, instructions, i, classDef, method, cfgStrings, cfgInts)
                isBundleContainsKey(ref) -> handleKeyPresenceCheck(instructions, i, classDef, method, cfgStrings)
                isIntentCompatGet(ref) -> handleCompatGet(INTENT_COMPAT_METHODS[ref.name] ?: "Unknown", instructions, i, classDef, method, cfgStrings)
                isBundleCompatGet(ref) -> handleCompatGet(BUNDLE_COMPAT_METHODS[ref.name] ?: "Unknown", instructions, i, classDef, method, cfgStrings)
                isSavedStateHandleAccess(ref) -> handleSavedStateHandle(ref, instructions, i, classDef, method, cfgStrings, cfgInts, cfg.successors)
                isSetAction(ref) -> handleSetAction(instructions, i, cfgStrings)
                isAddCategory(ref) -> handleAddCategory(instructions, i, cfgStrings)
                isSetData(ref) -> handleSetData(instructions, i, cfg, cfgStrings)
                isSetDataAndType(ref) -> handleSetDataAndType(instructions, i, cfg, cfgStrings)
                else -> {
                    val wrapper = extraWrappers[methodSignatureKey(ref.definingClass, ref.name, ref.parameterTypes)]
                    if (wrapper != null) {
                        handleWrapperCall(wrapper, instructions, i, classDef, method, cfgStrings, cfgInts, cfg.successors, intentTargetsAt)
                    }
                }
            }
        }
    }

    /**
     * Forward CFG dataflow tracking outgoing `Intent` and `ComponentName` target metadata
     * (`targetComponentSmali` and `action`) per logical allocation ID across branches, merges,
     * `move-object`, `check-cast`, and fluent `Intent` methods returning `this`.
     */
    private fun computeIntentTargets(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        cfgClasses: Array<Map<Int, String>?>
    ): Array<Map<Int, Set<IntentTargetInfo>>?> {
        val n = instructions.size
        // Instruction index -> (register -> (allocId -> IntentTargetInfo))
        val intentStateAt = arrayOfNulls<MutableMap<Int, MutableMap<Int, IntentTargetInfo>>>(n)
        // Instruction index -> (register -> (allocId -> targetSmali)) for ComponentName instances
        val compNameStateAt = arrayOfNulls<MutableMap<Int, MutableMap<Int, String>>>(n)

        val initIntents = mutableMapOf<Int, MutableMap<Int, IntentTargetInfo>>()
        for (instr in instructions) {
            if (instr is ReferenceInstruction) {
                val ref = instr.reference as? MethodReference ?: continue
                if (ref.definingClass == "Landroid/content/Intent;") {
                    DexUtils.getArgReg(instr, 0)?.let { r ->
                        initIntents.getOrPut(r) { mutableMapOf(-(r + 1) to IntentTargetInfo()) }
                    }
                }
            }
        }
        intentStateAt[0] = initIntents
        compNameStateAt[0] = mutableMapOf()

        fun joinIntentInfo(a: IntentTargetInfo, b: IntentTargetInfo): IntentTargetInfo {
            if (a == b) return a
            return IntentTargetInfo(
                targetComponentSmali = if (a.targetComponentSmali == b.targetComponentSmali) a.targetComponentSmali else a.targetComponentSmali ?: b.targetComponentSmali,
                action = if (a.action == b.action) a.action else a.action ?: b.action
            )
        }

        val worklist = ArrayDeque<Int>(n)
        worklist.add(0)
        val inWorklist = BooleanArray(n)
        inWorklist[0] = true

        while (worklist.isNotEmpty()) {
            val i = worklist.removeFirst()
            inWorklist[i] = false
            val preInt = intentStateAt[i] ?: continue
            val preCn = compNameStateAt[i] ?: emptyMap()
            val instr = instructions[i]
            val op = instr.opcode

            val postInt = mutableMapOf<Int, MutableMap<Int, IntentTargetInfo>>()
            for ((r, map) in preInt) postInt[r] = map.toMutableMap()
            val postCn = mutableMapOf<Int, MutableMap<Int, String>>()
            for ((r, map) in preCn) postCn[r] = map.toMutableMap()

            fun updateIntentIds(ids: Set<Int>, transform: (IntentTargetInfo) -> IntentTargetInfo) {
                for ((_, regMap) in postInt) {
                    for (id in ids) {
                        val cur = regMap[id] ?: continue
                        regMap[id] = transform(cur)
                    }
                }
            }

            when {
                op == Opcode.NEW_INSTANCE && instr is OneRegisterInstruction && instr is ReferenceInstruction -> {
                    val typeName = instr.reference.toString()
                    postInt.remove(instr.registerA)
                    postCn.remove(instr.registerA)
                    if (typeName == "Landroid/content/Intent;") {
                        postInt[instr.registerA] = mutableMapOf(i to IntentTargetInfo())
                    }
                }
                DexUtils.isMoveObject(op) && instr is TwoRegisterInstruction -> {
                    val srcInt = preInt[instr.registerB]
                    if (!srcInt.isNullOrEmpty()) postInt[instr.registerA] = srcInt.toMutableMap()
                    else postInt.remove(instr.registerA)
                    val srcCn = preCn[instr.registerB]
                    if (!srcCn.isNullOrEmpty()) postCn[instr.registerA] = srcCn.toMutableMap()
                    else postCn.remove(instr.registerA)
                }
                op == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                    var propagated: Map<Int, IntentTargetInfo>? = null
                    if (i > 0) {
                        val prev = instructions[i - 1]
                        val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                        if (prevRef != null &&
                            prevRef.definingClass == "Landroid/content/Intent;" &&
                            prevRef.returnType == "Landroid/content/Intent;"
                        ) {
                            val recvReg = DexUtils.getArgReg(prev, 0)
                            propagated = recvReg?.let { preInt[it] }
                        }
                    }
                    postCn.remove(instr.registerA)
                    if (!propagated.isNullOrEmpty()) postInt[instr.registerA] = propagated.toMutableMap()
                    else postInt.remove(instr.registerA)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    when {
                        ref.definingClass == "Landroid/content/ComponentName;" && ref.name == "<init>" -> {
                            val thisReg = DexUtils.getArgReg(instr, 0)
                            val arg2 = DexUtils.getArgReg(instr, 2)
                            if (thisReg != null && arg2 != null && ref.parameterTypes.size == 2) {
                                val targetSmali = when (ref.parameterTypes[1].toString()) {
                                    "Ljava/lang/Class;" -> cfgClasses[i]?.get(arg2)
                                    "Ljava/lang/String;" -> cfgStrings[i]?.get(arg2)?.let { javaToSmali(it) }
                                    else -> null
                                }
                                if (targetSmali != null) {
                                    postCn[thisReg] = mutableMapOf(i to targetSmali)
                                }
                            }
                        }
                        ref.definingClass == "Landroid/content/Intent;" -> {
                            val thisReg = DexUtils.getArgReg(instr, 0)
                            if (thisReg != null) {
                                when (ref.name) {
                                    "<init>" -> {
                                        val params = ref.parameterTypes.map { it.toString() }
                                        when (params) {
                                            listOf("Ljava/lang/String;") -> {
                                                val action = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                                                if (action != null) {
                                                    discoveredActions.add(action)
                                                    val ids = postInt.getOrPut(thisReg) { mutableMapOf(i to IntentTargetInfo()) }.keys.toSet()
                                                    updateIntentIds(ids) { it.copy(action = action) }
                                                }
                                            }
                                            listOf("Ljava/lang/String;", "Landroid/net/Uri;") -> {
                                                val action = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                                                val uriReg = DexUtils.getArgReg(instr, 2)
                                                if (action != null) {
                                                    discoveredActions.add(action)
                                                    val ids = postInt.getOrPut(thisReg) { mutableMapOf(i to IntentTargetInfo()) }.keys.toSet()
                                                    updateIntentIds(ids) { it.copy(action = action) }
                                                }
                                                if (uriReg != null) {
                                                    DexUtils.resolveUriString(instructions, cfg, cfgStrings, i, uriReg, staticUriFields)
                                                        ?.let { discoveredDataUris.add(it) }
                                                }
                                            }
                                            listOf("Landroid/content/Context;", "Ljava/lang/Class;") -> {
                                                val targetSmali = DexUtils.getArgReg(instr, 2)?.let { cfgClasses[i]?.get(it) }
                                                if (targetSmali != null) {
                                                    val ids = postInt.getOrPut(thisReg) { mutableMapOf(i to IntentTargetInfo()) }.keys.toSet()
                                                    updateIntentIds(ids) { it.copy(targetComponentSmali = targetSmali) }
                                                }
                                            }
                                            listOf("Ljava/lang/String;", "Landroid/net/Uri;", "Landroid/content/Context;", "Ljava/lang/Class;") -> {
                                                val action = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                                                val targetSmali = DexUtils.getArgReg(instr, 4)?.let { cfgClasses[i]?.get(it) }
                                                if (action != null) discoveredActions.add(action)
                                                if (action != null || targetSmali != null) {
                                                    val ids = postInt.getOrPut(thisReg) { mutableMapOf(i to IntentTargetInfo()) }.keys.toSet()
                                                    updateIntentIds(ids) {
                                                        IntentTargetInfo(
                                                            targetComponentSmali = targetSmali ?: it.targetComponentSmali,
                                                            action = action ?: it.action
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    "setClass" -> {
                                        val targetSmali = DexUtils.getArgReg(instr, 2)?.let { cfgClasses[i]?.get(it) }
                                        if (targetSmali != null) {
                                            val ids = postInt.getOrPut(thisReg) { mutableMapOf(i to IntentTargetInfo()) }.keys.toSet()
                                            updateIntentIds(ids) { it.copy(targetComponentSmali = targetSmali) }
                                        }
                                    }
                                    "setClassName" -> {
                                        val clsName = DexUtils.getArgReg(instr, 2)?.let { cfgStrings[i]?.get(it) }
                                        if (!clsName.isNullOrEmpty()) {
                                            val targetSmali = javaToSmali(clsName)
                                            val ids = postInt.getOrPut(thisReg) { mutableMapOf(i to IntentTargetInfo()) }.keys.toSet()
                                            updateIntentIds(ids) { it.copy(targetComponentSmali = targetSmali) }
                                        }
                                    }
                                    "setComponent" -> {
                                        val cnReg = DexUtils.getArgReg(instr, 1)
                                        val targetSmali = cnReg?.let { preCn[it]?.values?.firstOrNull() }
                                        if (targetSmali != null) {
                                            val ids = postInt.getOrPut(thisReg) { mutableMapOf(i to IntentTargetInfo()) }.keys.toSet()
                                            updateIntentIds(ids) { it.copy(targetComponentSmali = targetSmali) }
                                        }
                                    }
                                    "setAction" -> {
                                        val action = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                                        if (action != null) {
                                            val ids = postInt.getOrPut(thisReg) { mutableMapOf(i to IntentTargetInfo()) }.keys.toSet()
                                            updateIntentIds(ids) { it.copy(action = action) }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                DexUtils.writesNewValue(op) && instr is OneRegisterInstruction -> {
                    val a = instr.registerA
                    postInt.remove(a)
                    postCn.remove(a)
                    if (op.setsWideRegister()) {
                        postInt.remove(a + 1)
                        postCn.remove(a + 1)
                    }
                }
            }

            for (s in cfg.successors[i]) {
                var changed = false
                val targetInt = intentStateAt[s]
                if (targetInt == null) {
                    val copy = mutableMapOf<Int, MutableMap<Int, IntentTargetInfo>>()
                    for ((r, map) in postInt) if (map.isNotEmpty()) copy[r] = map.toMutableMap()
                    intentStateAt[s] = copy
                    changed = true
                } else {
                    for ((r, map) in postInt) {
                        if (map.isEmpty()) continue
                        val existing = targetInt.getOrPut(r) { mutableMapOf() }
                        for ((id, info) in map) {
                            val prev = existing[id]
                            if (prev == null) {
                                existing[id] = info
                                changed = true
                            } else {
                                val joined = joinIntentInfo(prev, info)
                                if (joined != prev) {
                                    existing[id] = joined
                                    changed = true
                                }
                            }
                        }
                    }
                }

                val targetCn = compNameStateAt[s]
                if (targetCn == null) {
                    val copy = mutableMapOf<Int, MutableMap<Int, String>>()
                    for ((r, map) in postCn) if (map.isNotEmpty()) copy[r] = map.toMutableMap()
                    compNameStateAt[s] = copy
                    changed = true
                } else {
                    for ((r, map) in postCn) {
                        if (map.isEmpty()) continue
                        val existing = targetCn.getOrPut(r) { mutableMapOf() }
                        for ((id, smali) in map) {
                            if (existing[id] != smali) {
                                existing[id] = smali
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

        return Array(n) { idx ->
            intentStateAt[idx]?.mapValues { (_, idMap) ->
                idMap.values.filterTo(linkedSetOf()) { it.targetComponentSmali != null || it.action != null }
            }?.filterValues { it.isNotEmpty() }
        }
    }

    // --- Detection methods ---

    private fun isIntentGetExtra(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/Intent;" && ref.name in getExtraTypeMap

    private fun isIntentHasExtra(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/Intent;" &&
            ref.name == "hasExtra" &&
            ref.parameterTypes.size == 1 &&
            ref.parameterTypes[0] == "Ljava/lang/String;"

    private fun isIntentPutExtra(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/Intent;" && ref.name == "putExtra"

    private fun isBundleGet(ref: MethodReference): Boolean =
        ref.definingClass in BUNDLE_CLASSES &&
            ref.name.startsWith("get") &&
            ref.parameterTypes.isNotEmpty() &&
            ref.parameterTypes[0] == "Ljava/lang/String;"

    private fun isBundlePut(ref: MethodReference): Boolean =
        ref.definingClass in BUNDLE_CLASSES &&
            ref.name.startsWith("put") &&
            ref.parameterTypes.isNotEmpty() &&
            ref.parameterTypes[0] == "Ljava/lang/String;"

    private fun isBundleContainsKey(ref: MethodReference): Boolean =
        ref.definingClass in BUNDLE_CLASSES &&
            ref.name == "containsKey" &&
            ref.parameterTypes.size == 1 &&
            ref.parameterTypes[0] == "Ljava/lang/String;"

    private fun isIntentCompatGet(ref: MethodReference): Boolean =
        ref.definingClass == "Landroidx/core/content/IntentCompat;" &&
            ref.name in INTENT_COMPAT_METHODS &&
            ref.parameterTypes.size >= 2 &&
            ref.parameterTypes[1] == "Ljava/lang/String;"

    private fun isBundleCompatGet(ref: MethodReference): Boolean =
        ref.definingClass == "Landroidx/core/os/BundleCompat;" &&
            ref.name in BUNDLE_COMPAT_METHODS &&
            ref.parameterTypes.size >= 2 &&
            ref.parameterTypes[1] == "Ljava/lang/String;"

    private fun isSavedStateHandleAccess(ref: MethodReference): Boolean =
        ref.definingClass == "Landroidx/lifecycle/SavedStateHandle;" &&
            ref.name in SAVED_STATE_HANDLE_METHODS &&
            ref.parameterTypes.isNotEmpty() &&
            ref.parameterTypes[0] == "Ljava/lang/String;"

    private fun isSetAction(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/Intent;" && ref.name == "setAction"

    private fun isAddCategory(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/Intent;" &&
            ref.name == "addCategory" &&
            ref.parameterTypes.size == 1 &&
            ref.parameterTypes[0] == "Ljava/lang/String;"

    private fun isSetData(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/Intent;" &&
            ref.name == "setData" &&
            ref.parameterTypes.size == 1 &&
            ref.parameterTypes[0] == "Landroid/net/Uri;"

    private fun isSetDataAndType(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/Intent;" &&
            ref.name == "setDataAndType" &&
            ref.parameterTypes.size == 2 &&
            ref.parameterTypes[0] == "Landroid/net/Uri;" &&
            ref.parameterTypes[1] == "Ljava/lang/String;"

    // --- Handlers ---

    private fun handleGetExtra(
        ref: MethodReference,
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        successors: Array<IntArray>
    ) {
        val type = getExtraTypeMap[ref.name] ?: "Unknown"
        val instr = instructions[callIndex]
        val keyReg = DexUtils.getArgReg(instr, 1) ?: return
        val key = cfgStrings[callIndex]?.get(keyReg) ?: return

        val defaultValue = extractDefaultValue(ref.name, callIndex, instr, cfgInts)

        val values = mutableListOf<String>()
        val resultReg = ForwardValueScanner.getMoveResultRegister(instructions, callIndex)

        DexDebugLog.logFiltered(classDef.type, key,
            "[IntentExtra] ${ref.name}(\"$key\") type=$type default=$defaultValue at index=$callIndex " +
            "resultReg=${resultReg?.let { "v$it" } ?: "none"} " +
            "class=${classDef.type} method=${method.name}")

        if (resultReg != null) {
            if (ref.name in stringResultTypes) {
                scanForwardStringExtra(instructions, callIndex, resultReg, cfgStrings, cfgInts, successors, values)
            } else if (ref.name in intResultTypes) {
                values.addAll(ForwardValueScanner.scanIntValues(instructions, callIndex + 2, resultReg, successors, cfgInts))
                values.addAll(ForwardValueScanner.resolveEnumValues(classIndex, instructions, callIndex + 2, resultReg, successors))
            }
        }

        addResult(key, type, classDef, method, values, defaultValue)
    }

    private fun extractDefaultValue(
        methodName: String,
        callIndex: Int,
        instr: Instruction,
        cfgInts: Array<Map<Int, Int>?>
    ): String? {
        val defaultReg = DexUtils.getArgReg(instr, 2) ?: return null
        val intVal = cfgInts[callIndex]?.get(defaultReg) ?: return null
        return when (methodName) {
            "getIntExtra", "getShortExtra", "getByteExtra", "getCharExtra", "getLongExtra" -> intVal.toString()
            "getBooleanExtra" -> if (intVal == 0) "false" else "true"
            else -> null
        }
    }

    private fun handlePutExtra(
        ref: MethodReference,
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        intentTargetsAt: Array<Map<Int, Set<IntentTargetInfo>>?>?
    ) {
        val type = inferPutExtraType(ref)
        val instr = instructions[callIndex]
        val recvReg = DexUtils.getArgReg(instr, 0)
        val keyReg = DexUtils.getArgReg(instr, 1) ?: return
        val valReg = DexUtils.getArgReg(instr, 2)
        val regState = cfgStrings[callIndex] ?: return
        val key = regState[keyReg] ?: return

        val value = if (valReg != null) {
            when (type) {
                "String", "CharSequence" -> regState[valReg]
                "Int", "Short", "Byte" -> cfgInts[callIndex]?.get(valReg)?.toString()
                "Boolean" -> cfgInts[callIndex]?.get(valReg)?.let { if (it == 0) "false" else "true" }
                else -> null
            }
        } else null
        val values = if (value != null) listOf(value) else emptyList()

        val targets = recvReg?.let { intentTargetsAt?.get(callIndex)?.get(it) }.orEmpty()
        if (targets.isEmpty()) {
            addPutExtraResult(key, type, classDef, method, values, null)
        } else {
            for (targetInfo in targets) {
                addPutExtraResult(key, type, classDef, method, values, targetInfo)
            }
        }
    }

    private fun handleBundleGet(
        ref: MethodReference,
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        successors: Array<IntArray>
    ) {
        val type = inferTypeFromBundleMethodName(ref.name, "get")
        val instr = instructions[callIndex]
        val keyReg = DexUtils.getArgReg(instr, 1) ?: return
        val key = cfgStrings[callIndex]?.get(keyReg) ?: return

        val defaultValue = if (ref.parameterTypes.size >= 2) {
            val defReg = DexUtils.getArgReg(instr, 2)
            if (defReg != null) {
                when (type) {
                    "Int", "Short", "Byte", "Long" -> cfgInts[callIndex]?.get(defReg)?.toString()
                    "Boolean" -> cfgInts[callIndex]?.get(defReg)?.let { if (it == 0) "false" else "true" }
                    "String" -> cfgStrings[callIndex]?.get(defReg)
                    else -> null
                }
            } else null
        } else null

        val values = mutableListOf<String>()
        val resultReg = ForwardValueScanner.getMoveResultRegister(instructions, callIndex)
        if (resultReg != null) {
            if (type == "String" || type == "CharSequence") {
                scanForwardStringExtra(instructions, callIndex, resultReg, cfgStrings, cfgInts, successors, values)
            } else if (type == "Int" || type == "Short" || type == "Byte") {
                values.addAll(ForwardValueScanner.scanIntValues(instructions, callIndex + 2, resultReg, successors, cfgInts))
                values.addAll(ForwardValueScanner.resolveEnumValues(classIndex, instructions, callIndex + 2, resultReg, successors))
            }
        }

        addResult(key, type, classDef, method, values, defaultValue)
    }

    private fun handleBundlePut(
        ref: MethodReference,
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>
    ) {
        val type = inferTypeFromBundleMethodName(ref.name, "put")
        val instr = instructions[callIndex]
        val keyReg = DexUtils.getArgReg(instr, 1) ?: return
        val valReg = DexUtils.getArgReg(instr, 2)
        val regState = cfgStrings[callIndex] ?: return
        val key = regState[keyReg] ?: return

        val value = if (valReg != null) {
            when (type) {
                "String", "CharSequence" -> regState[valReg]
                "Int", "Short", "Byte" -> cfgInts[callIndex]?.get(valReg)?.toString()
                "Boolean" -> cfgInts[callIndex]?.get(valReg)?.let { if (it == 0) "false" else "true" }
                else -> null
            }
        } else null

        addResult(key, type, classDef, method, if (value != null) listOf(value) else emptyList())
    }

    private fun handleCompatGet(
        type: String,
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val keyReg = DexUtils.getArgReg(instructions[callIndex], 1) ?: return
        val key = cfgStrings[callIndex]?.get(keyReg) ?: return
        addResult(key, type, classDef, method)
    }

    private fun handleSavedStateHandle(
        ref: MethodReference,
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        successors: Array<IntArray>
    ) {
        val keyReg = DexUtils.getArgReg(instructions[callIndex], 1) ?: return
        val key = cfgStrings[callIndex]?.get(keyReg) ?: return
        val values = mutableListOf<String>()
        val resultReg = ForwardValueScanner.getMoveResultRegister(instructions, callIndex)
        if (ref.name == "get" && resultReg != null) {
            scanForwardStringExtra(instructions, callIndex, resultReg, cfgStrings, cfgInts, successors, values)
        }
        addResult(key, "Unknown", classDef, method, values)
    }

    private fun handleKeyPresenceCheck(
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val keyReg = DexUtils.getArgReg(instructions[callIndex], 1) ?: return
        val key = cfgStrings[callIndex]?.get(keyReg) ?: return
        addResult(key, "Unknown", classDef, method)
    }

    private fun handleWrapperCall(
        wrapper: ExtraWrapperSummary,
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        successors: Array<IntArray>,
        intentTargetsAt: Array<Map<Int, Set<IntentTargetInfo>>?>?
    ) {
        val instr = instructions[callIndex]
        val keyReg = DexUtils.getArgReg(instr, wrapper.keyParamWordOffset) ?: return
        val key = cfgStrings[callIndex]?.get(keyReg) ?: return

        if (wrapper.isWrite) {
            val targets = wrapper.intentParamWordOffset?.let { off ->
                DexUtils.getArgReg(instr, off)?.let { intentTargetsAt?.get(callIndex)?.get(it) }
            }.orEmpty()
            if (targets.isEmpty()) {
                addPutExtraResult(key, wrapper.inferredType, classDef, method, emptyList(), null)
            } else {
                for (targetInfo in targets) {
                    addPutExtraResult(key, wrapper.inferredType, classDef, method, emptyList(), targetInfo)
                }
            }
            return
        }

        val values = mutableListOf<String>()
        val resultReg = ForwardValueScanner.getMoveResultRegister(instructions, callIndex)
        if (resultReg != null) {
            if (wrapper.inferredType == "String" || wrapper.inferredType == "CharSequence") {
                scanForwardStringExtra(instructions, callIndex, resultReg, cfgStrings, cfgInts, successors, values)
            } else if (wrapper.inferredType == "Int" || wrapper.inferredType == "Short" || wrapper.inferredType == "Byte") {
                values.addAll(ForwardValueScanner.scanIntValues(instructions, callIndex + 2, resultReg, successors, cfgInts))
                values.addAll(ForwardValueScanner.resolveEnumValues(classIndex, instructions, callIndex + 2, resultReg, successors))
            }
        }
        addResult(key, wrapper.inferredType, classDef, method, values)
    }

    private fun handleSetAction(
        instructions: List<Instruction>,
        callIndex: Int,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val instr = instructions[callIndex]
        val actionReg = DexUtils.getArgReg(instr, 1) ?: return
        val action = cfgStrings[callIndex]?.get(actionReg) ?: return
        discoveredActions.add(action)
    }

    private fun handleAddCategory(instructions: List<Instruction>, callIndex: Int, cfgStrings: Array<Map<Int, String>?>) {
        val catReg = DexUtils.getArgReg(instructions[callIndex], 1) ?: return
        cfgStrings[callIndex]?.get(catReg)?.let { discoveredCategories.add(it) }
    }

    private fun handleSetData(
        instructions: List<Instruction>,
        callIndex: Int,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val uriReg = DexUtils.getArgReg(instructions[callIndex], 1) ?: return
        DexUtils.resolveUriString(instructions, cfg, cfgStrings, callIndex, uriReg, staticUriFields)
            ?.let { discoveredDataUris.add(it) }
    }

    private fun handleSetDataAndType(
        instructions: List<Instruction>,
        callIndex: Int,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        val instr = instructions[callIndex]
        val uriReg = DexUtils.getArgReg(instr, 1) ?: return
        val mimeTypeReg = DexUtils.getArgReg(instr, 2)
        val uriString = DexUtils.resolveUriString(instructions, cfg, cfgStrings, callIndex, uriReg, staticUriFields)
        val mimeType = mimeTypeReg?.let { cfgStrings[callIndex]?.get(it) }
        if (uriString != null) {
            discoveredDataUris.add(uriString)
            if (mimeType != null) {
                discoveredDataMimeTypes[uriString] = mimeType
            }
        }
    }

    // --- Helpers ---

    private fun scanForwardStringExtra(
        instructions: List<Instruction>,
        callIndex: Int,
        resultReg: Int,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        successors: Array<IntArray>,
        values: MutableList<String>
    ) {
        val scan = ForwardValueScanner.scanStringValues(instructions, callIndex + 2, resultReg, cfgStrings, successors)
        values.addAll(scan.values)
        if (scan.detectedType == "int" && scan.convertedResultReg != null && scan.convertedResultIndex != null) {
            values.addAll(ForwardValueScanner.scanIntValues(instructions, scan.convertedResultIndex, scan.convertedResultReg, successors, cfgInts))
            values.addAll(ForwardValueScanner.resolveEnumValues(classIndex, instructions, scan.convertedResultIndex, scan.convertedResultReg, successors))
        }
        if (values.isEmpty()) {
            values.addAll(
                ForwardValueScanner.resolveStringEnumValues(
                    classIndex, instructions, callIndex + 2, resultReg, cfgStrings, successors
                )
            )
        }
    }

    private fun inferPutExtraType(ref: MethodReference): String {
        val paramSig = ref.parameterTypes.joinToString("", "(", ")")
        return putExtraTypeMap[paramSig] ?: "Unknown"
    }

    private fun inferTypeFromBundleMethodName(methodName: String, prefix: String): String {
        val suffix = methodName.removePrefix(prefix)
        return when (suffix) {
            "String" -> "String"
            "CharSequence" -> "CharSequence"
            "Int", "Integer" -> "Int"
            "Long" -> "Long"
            "Boolean" -> "Boolean"
            "Float" -> "Float"
            "Double" -> "Double"
            "Byte" -> "Byte"
            "Short" -> "Short"
            "Char" -> "Char"
            "Bundle" -> "Bundle"
            "Parcelable" -> "Parcelable"
            "Serializable" -> "Serializable"
            "Binder", "IBinder" -> "IBinder"
            "Size" -> "Size"
            "SizeF" -> "SizeF"
            "StringArrayList" -> "ArrayList<String>"
            "IntegerArrayList" -> "ArrayList<Int>"
            "ParcelableArrayList" -> "ArrayList<Parcelable>"
            "CharSequenceArrayList" -> "ArrayList<CharSequence>"
            "SparseParcelableArray" -> "SparseArray<Parcelable>"
            else -> when {
                suffix.endsWith("Array") -> "${suffix.removeSuffix("Array")}[]"
                else -> suffix.ifEmpty { "Unknown" }
            }
        }
    }

    private fun addPutExtraResult(
        key: String,
        type: String,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        values: List<String>,
        targetInfo: IntentTargetInfo?
    ) {
        val callerComp = resolveComponent(classDef.type)

        // 1. Explicit target component (Intent(ctx, Target::class.java) / setClass / setClassName / setComponent)
        val explicitTarget = targetInfo?.targetComponentSmali?.let { targetSmali ->
            if (targetSmali in componentClasses) targetSmali else resolveComponent(targetSmali)
        }
        if (explicitTarget != null) {
            addResult(
                key = key,
                type = type,
                classDef = classDef,
                method = method,
                values = values,
                overrideComponentJava = smaliToJava(explicitTarget),
                associatedAction = targetInfo.action
            )
            return
        }

        // 2. Implicit action target when caller is a non-component helper/factory class
        val action = targetInfo?.action
        if (callerComp == null && action != null) {
            val matchedComponents = actionToComponents[action]
            if (!matchedComponents.isNullOrEmpty()) {
                for (compJava in matchedComponents) {
                    addResult(
                        key = key,
                        type = type,
                        classDef = classDef,
                        method = method,
                        values = values,
                        overrideComponentJava = compJava,
                        associatedAction = action
                    )
                }
                return
            }
        }

        // 3. Default attribution to caller component (only keep outgoing action for non-component helpers)
        addResult(
            key = key,
            type = type,
            classDef = classDef,
            method = method,
            values = values,
            associatedAction = if (callerComp == null) action else null
        )
    }

    private fun addResult(
        key: String,
        type: String,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        values: List<String> = emptyList(),
        defaultValue: String? = null,
        overrideComponentJava: String? = null,
        associatedAction: String? = null
    ) {
        val componentJava = overrideComponentJava
            ?: resolveComponent(classDef.type)?.let { smaliToJava(it) }

        val uniqueKey = "${componentJava ?: classDef.type}:$key:$type"

        val existingIdx = resultIndex[uniqueKey]
        if (existingIdx != null) {
            val existing = results[existingIdx]
            val merged = if (values.isNotEmpty()) (existing.possibleValues + values).distinct() else existing.possibleValues
            val mergedDefault = existing.defaultValue ?: defaultValue
            val mergedAction = existing.associatedAction ?: associatedAction
            if (merged != existing.possibleValues ||
                mergedDefault != existing.defaultValue ||
                mergedAction != existing.associatedAction
            ) {
                results[existingIdx] = existing.copy(
                    possibleValues = merged,
                    defaultValue = mergedDefault,
                    associatedAction = mergedAction
                )
                DexDebugLog.logFiltered(classDef.type, key,
                    "[IntentExtra] MERGE extra \"$key\" ($type): +$values default=$mergedDefault → merged=$merged")
            }
            return
        }

        DexDebugLog.logFiltered(classDef.type, key,
            "[IntentExtra] ADD extra \"$key\" ($type) values=$values default=$defaultValue " +
            "component=$componentJava source=${classDef.type}::${method.name}")

        resultIndex[uniqueKey] = results.size
        results.add(
            IntentInfo(
                extraKey = key,
                extraType = type,
                possibleValues = values.distinct(),
                defaultValue = defaultValue,
                associatedAction = associatedAction,
                associatedComponent = componentJava,
                sourceClass = classDef.type,
                sourceMethod = method.name
            )
        )
    }

    private fun methodSignatureKey(cls: String, name: String, paramTypes: List<CharSequence>): String =
        "$cls->$name(${paramTypes.joinToString("")})"

    private fun smaliToJava(smali: String): String =
        smali.removePrefix("L").removeSuffix(";").replace('/', '.')

    private fun javaToSmali(javaName: String): String =
        if (javaName.startsWith("L") && javaName.endsWith(";")) javaName
        else "L${javaName.replace('.', '/')};"
}
