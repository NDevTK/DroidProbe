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
import com.droidprobe.app.analysis.dex.DexUtils.BUNDLE_CLASSES
import com.droidprobe.app.analysis.dex.DexUtils.firstParamReg
import com.droidprobe.app.analysis.dex.DexUtils.getMoveResultRegister
import com.droidprobe.app.analysis.dex.DexUtils.javaToSmali
import com.droidprobe.app.analysis.dex.DexUtils.methodSignatureKey
import com.droidprobe.app.analysis.dex.DexUtils.smaliToJava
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
 * - Multi-hop app-defined wrapper helpers summarized in Pass 1.5 (`preScanForWrappers`)
 * - `Intent.<init>(action)`, `setAction`, `addCategory`, `setData`, `setDataAndType`
 * - Reflective `Intent` calls resolved via [ReflectionResolver]
 * - Static `shortcuts.xml` intents & extras
 */
class IntentExtraExtractor(
    private val taintEngine: InterproceduralTaintEngine,
    private val componentClasses: Set<String>,
    private val actionToComponents: Map<String, List<String>> = emptyMap()
) {
    private val classHierarchy: Map<String, String> get() = taintEngine.classHierarchy
    private val classIndex: Map<String, DexBackedClassDef> get() = taintEngine.classIndex
    private val staticUriFields: Map<String, String> get() = taintEngine.staticUriFields

    data class ExtraWrapperSummary(
        val keyParamWordOffset: Int,
        val inferredType: String,
        val isWrite: Boolean,
        val intentParamWordOffset: Int? = null,
        val isIntentApi: Boolean = false
    )

    internal data class IntentTargetInfo(
        val targetComponentSmali: String? = null,
        val action: String? = null
    )

    private val results = mutableListOf<IntentInfo>()
    // Maps dedup key -> index in results list, for merging values
    private val resultIndex = mutableMapOf<String, Int>()
    // Tracks "sourceClass:extraKey:extraType" for READ extras coming strictly from Intent APIs
    // (excludes Bundle/SavedStateHandle so Fragment arguments are not misattributed to Activities)
    private val intentReadExtraKeys = mutableSetOf<String>()
    private val discoveredActions = mutableSetOf<String>()
    // Smali class -> actions observed via Intent.getAction() comparisons in that class
    private val componentActionsByClass = mutableMapOf<String, MutableSet<String>>()
    private val discoveredCategories = mutableSetOf<String>()
    private val discoveredDataUris = mutableSetOf<String>()
    private val discoveredDataMimeTypes = mutableMapOf<String, String>() // uri -> mimeType

    private val componentResolutionCache = mutableMapOf<String, String?>()

    // Pass 1.5 wrapper summaries: "Lcls;->name(params)" -> ExtraWrapperSummary
    private val extraWrappers = mutableMapOf<String, ExtraWrapperSummary>()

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
     * Pass 1.5: Multi-hop monotone fixed-point (up to 3 hops) summarizing app-defined
     * helper/wrapper methods that forward a `String` parameter as the key to `Intent.get*Extra`,
     * `Intent.putExtra`, `Intent.hasExtra`, `Bundle`/`BaseBundle` `get*`/`put*`/`containsKey`,
     * or `IntentCompat`/`BundleCompat`.
     */
    fun preScanForWrappers() {
        val candidateMethods = mutableListOf<Pair<DexBackedClassDef, DexBackedMethod>>()
        for (classDef in classIndex.values) {
            if (DexUtils.isFrameworkClass(classDef.type)) continue
            for (method in classDef.methods) {
                if (method.implementation == null) continue
                if (method.parameterTypes.any { it.toString() == "Ljava/lang/String;" }) {
                    candidateMethods.add(classDef to method)
                }
            }
        }
        if (candidateMethods.isEmpty()) return

        for (round in 0 until 3) {
            var discoveredAny = false
            for ((classDef, method) in candidateMethods) {
                val sig = methodSignatureKey(classDef.type, method.name, method.parameterTypes)
                if (sig in extraWrappers) continue
                val impl = method.implementation ?: continue

                // Fast pre-check before building MethodContext / CFG
                var hasTargetCall = false
                for (instr in impl.instructions) {
                    val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (round == 0) {
                        if (isIntentGetExtra(ref) || isIntentHasExtra(ref) || isIntentPutExtra(ref) ||
                            isBundleGet(ref) || isBundlePut(ref) || isBundleContainsKey(ref) ||
                            isIntentCompatGet(ref) || isBundleCompatGet(ref)
                        ) {
                            hasTargetCall = true
                            break
                        }
                    } else if (extraWrappers.isNotEmpty() &&
                        methodSignatureKey(ref.definingClass, ref.name, ref.parameterTypes) in extraWrappers
                    ) {
                        hasTargetCall = true
                        break
                    }
                }
                if (!hasTargetCall) continue

                val firstReg = firstParamReg(method, impl)
                if (firstReg < 0) continue

                val isStatic = (method.accessFlags and 0x0008) != 0
                val initialStringParams = mutableMapOf<Int, Int>()
                val initialIntentParams = mutableMapOf<Int, Int>()
                var wordOff = if (isStatic) 0 else 1
                for (pt in method.parameterTypes) {
                    val s = pt.toString()
                    val reg = firstReg + wordOff
                    when (s) {
                        "Ljava/lang/String;" -> initialStringParams[reg] = wordOff
                        "Landroid/content/Intent;" -> initialIntentParams[reg] = wordOff
                    }
                    wordOff += if (s == "J" || s == "D") 2 else 1
                }
                if (initialStringParams.isEmpty()) continue

                val ctx = taintEngine.getMethodContext(method) ?: continue
                val instructions = ctx.instructions
                if (instructions.isEmpty()) continue
                val feasible = ctx.feasibleFlow
                val cfgStringParams = ctx.cfg.computeParamRegisters(initialStringParams)
                val cfgIntentParams by lazy(LazyThreadSafetyMode.NONE) {
                    if (initialIntentParams.isEmpty()) null else ctx.cfg.computeParamRegisters(initialIntentParams)
                }

                var bestSummary: ExtraWrapperSummary? = null

                for ((i, instr) in instructions.withIndex()) {
                    if (!feasible.reachable[i]) continue
                    if (instr !is ReferenceInstruction) continue
                    val ref = instr.reference as? MethodReference ?: continue

                    val candidate: ExtraWrapperSummary? = if (round == 0) {
                        val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                        val keyWordOffset = cfgStringParams[i]?.get(keyReg) ?: continue
                        when {
                            isIntentGetExtra(ref) -> ExtraWrapperSummary(
                                keyParamWordOffset = keyWordOffset,
                                inferredType = getExtraTypeMap[ref.name] ?: "Unknown",
                                isWrite = false,
                                isIntentApi = true
                            )
                            isIntentHasExtra(ref) -> ExtraWrapperSummary(
                                keyParamWordOffset = keyWordOffset,
                                inferredType = "Unknown",
                                isWrite = false,
                                isIntentApi = true
                            )
                            isIntentPutExtra(ref) -> {
                                val recvReg = DexUtils.getArgReg(instr, 0)
                                ExtraWrapperSummary(
                                    keyParamWordOffset = keyWordOffset,
                                    inferredType = inferPutExtraType(ref),
                                    isWrite = true,
                                    intentParamWordOffset = recvReg?.let { cfgIntentParams?.get(i)?.get(it) },
                                    isIntentApi = true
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
                                isWrite = false,
                                isIntentApi = true
                            )
                            isBundleCompatGet(ref) -> ExtraWrapperSummary(
                                keyParamWordOffset = keyWordOffset,
                                inferredType = BUNDLE_COMPAT_METHODS[ref.name] ?: "Unknown",
                                isWrite = false
                            )
                            else -> null
                        }
                    } else {
                        val inner = extraWrappers[methodSignatureKey(ref.definingClass, ref.name, ref.parameterTypes)]
                            ?: continue
                        val keyReg = DexUtils.getArgReg(instr, inner.keyParamWordOffset) ?: continue
                        val keyWordOffset = cfgStringParams[i]?.get(keyReg) ?: continue
                        val mappedIntentOff = inner.intentParamWordOffset?.let { off ->
                            DexUtils.getArgReg(instr, off)?.let { cfgIntentParams?.get(i)?.get(it) }
                        }
                        ExtraWrapperSummary(
                            keyParamWordOffset = keyWordOffset,
                            inferredType = inner.inferredType,
                            isWrite = inner.isWrite,
                            intentParamWordOffset = mappedIntentOff,
                            isIntentApi = inner.isIntentApi
                        )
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
                    extraWrappers[sig] = bestSummary
                    discoveredAny = true
                }
            }
            if (!discoveredAny) break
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

    fun resolveSuperclassExtras(
        helperToExportedComponents: Map<String, Set<String>> = emptyMap()
    ): List<IntentInfo> {
        val subclassMap = buildComponentSubclassMap()

        val additional = mutableListOf<IntentInfo>()
        val toRemove = mutableSetOf<Int>()

        for ((idx, result) in results.withIndex()) {
            val ownComponentJava = resolveComponent(result.sourceClass)?.let { smaliToJava(it) }
            // Skip extras explicitly attributed to a different target component (e.g. outgoing putExtra)
            if (result.associatedComponent != null && result.associatedComponent != ownComponentJava) continue

            // 1. Check direct sourceClass AND outer classes in component superclass hierarchy.
            //    A base component may itself be declared in AndroidManifest.xml (non-exported or exported)
            //    while also having manifest-declared subclasses that inherit its extras.
            val descendants = findComponentDescendants(result.sourceClass, subclassMap)
            if (!descendants.isNullOrEmpty()) {
                if (result.associatedComponent == null) {
                    toRemove.add(idx)
                }
                for (comp in descendants) {
                    val compJava = smaliToJava(comp)
                    if (compJava != result.associatedComponent) {
                        additional.add(result.copy(associatedComponent = compJava))
                    }
                }
                continue
            }

            if (result.associatedComponent != null) continue

            // 2. For READ extras coming strictly from Intent APIs in helper classes reached from
            //    exported components via directed IPC call graph, attribute to calling component(s)
            if (helperToExportedComponents.isNotEmpty() &&
                "${result.sourceClass}:${result.extraKey}:${result.extraType}" in intentReadExtraKeys
            ) {
                val callers = findHelperCallers(result.sourceClass, helperToExportedComponents)
                if (!callers.isNullOrEmpty()) {
                    toRemove.add(idx)
                    for (compJava in callers) {
                        additional.add(result.copy(associatedComponent = compJava))
                    }
                }
            }
        }

        if (toRemove.isNotEmpty() || additional.isNotEmpty()) {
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

    /**
     * Resolve bytecode-discovered `Intent.getAction()` comparisons to component names
     * (direct component, superclass descendants, and directed IPC helper callers).
     */
    fun resolveComponentActions(
        helperToExportedComponents: Map<String, Set<String>> = emptyMap()
    ): Map<String, List<String>> {
        if (componentActionsByClass.isEmpty()) return emptyMap()
        val subclassMap = buildComponentSubclassMap()
        val resolved = mutableMapOf<String, MutableSet<String>>()

        for ((cls, actions) in componentActionsByClass) {
            if (actions.isEmpty()) continue
            val direct = resolveComponent(cls)
            if (direct != null) {
                resolved.getOrPut(smaliToJava(direct)) { linkedSetOf() }.addAll(actions)
            }
            val descendants = findComponentDescendants(cls, subclassMap)
            if (!descendants.isNullOrEmpty()) {
                for (comp in descendants) {
                    resolved.getOrPut(smaliToJava(comp)) { linkedSetOf() }.addAll(actions)
                }
            }
            if (direct == null && descendants.isNullOrEmpty()) {
                val callers = findHelperCallers(cls, helperToExportedComponents)
                if (!callers.isNullOrEmpty()) {
                    for (compJava in callers) {
                        resolved.getOrPut(compJava) { linkedSetOf() }.addAll(actions)
                    }
                }
            }
        }

        return resolved.mapValues { (_, acts) -> acts.sorted() }
    }

    private fun buildComponentSubclassMap(): Map<String, Set<String>> {
        val subclassMap = mutableMapOf<String, MutableSet<String>>()
        for (compClass in componentClasses) {
            var current: String? = classHierarchy[compClass]
            val visited = mutableSetOf(compClass)
            while (current != null && visited.add(current)) {
                subclassMap.getOrPut(current) { mutableSetOf() }.add(compClass)
                current = classHierarchy[current]
            }
        }
        return subclassMap
    }

    private fun findComponentDescendants(
        smaliClass: String,
        subclassMap: Map<String, Set<String>>
    ): Set<String>? {
        subclassMap[smaliClass]?.takeIf { it.isNotEmpty() }?.let { return it }
        var outer = smaliClass
        while (true) {
            val dollar = outer.lastIndexOf('$')
            if (dollar <= 0) break
            outer = outer.substring(0, dollar) + ";"
            subclassMap[outer]?.takeIf { it.isNotEmpty() }?.let { return it }
        }
        return null
    }

    private fun findHelperCallers(
        smaliClass: String,
        helperToExportedComponents: Map<String, Set<String>>
    ): Set<String>? {
        helperToExportedComponents[smaliClass]?.takeIf { it.isNotEmpty() }?.let { return it }
        var outer = smaliClass
        while (true) {
            val dollar = outer.lastIndexOf('$')
            if (dollar <= 0) break
            outer = outer.substring(0, dollar) + ";"
            helperToExportedComponents[outer]?.takeIf { it.isNotEmpty() }?.let { return it }
        }
        return null
    }

    private fun hasRelevantCalls(instructions: List<Instruction>): Boolean {
        var hasReflectInvoke = false
        var mentionsIntent = false
        for (instr in instructions) {
            if (instr !is ReferenceInstruction) continue
            when (val ref = instr.reference) {
                is MethodReference -> {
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
                    if (cls == "Ljava/lang/reflect/Method;" && ref.name == "invoke") {
                        hasReflectInvoke = true
                    }
                }
                is TypeReference -> {
                    if (ref.type == "Landroid/content/Intent;") mentionsIntent = true
                }
                is com.android.tools.smali.dexlib2.iface.reference.StringReference -> {
                    if (ref.string == "android.content.Intent") mentionsIntent = true
                }
            }
            if (hasReflectInvoke && mentionsIntent) return true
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
        val effectiveCtx = ctx ?: taintEngine.getMethodContext(method) ?: MethodContext(method, impl, taintEngine, instructions)
        val cfg = effectiveCtx.cfg
        val feasibleFlow = effectiveCtx.feasibleFlow
        val cfgStrings = effectiveCtx.resolvedStrings
        val cfgInts by lazy(LazyThreadSafetyMode.NONE) { effectiveCtx.cfgInts }
        val cfgClasses by lazy(LazyThreadSafetyMode.NONE) { effectiveCtx.resolvedClasses }
        val successors = feasibleFlow.feasibleSuccessors

        // Lazily compute CFG-scoped Intent target metadata only if method configures outgoing Intents
        val hasIntentTargetOps = instructions.any { ins ->
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: return@any false
            (ref.definingClass == "Landroid/content/Intent;" &&
                (ref.name == "<init>" || ref.name == "setClass" || ref.name == "setClassName" ||
                    ref.name == "setComponent" || ref.name == "setAction")) ||
                (ref.definingClass == "Landroid/content/ComponentName;" && ref.name == "<init>")
        }
        val intentTargetsAt = if (hasIntentTargetOps) {
            computeIntentTargets(instructions, cfg, cfgStrings, cfgClasses, feasibleFlow)
        } else {
            null
        }

        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue

            when {
                isIntentGetExtra(ref) -> handleGetExtra(ref, instructions, i, classDef, method, cfgStrings, cfgInts, feasibleFlow, successors)
                isIntentHasExtra(ref) -> handleKeyPresenceCheck(instructions, i, classDef, method, cfgStrings, isIntentApiRead = true)
                isIntentPutExtra(ref) -> handlePutExtra(ref, instructions, i, classDef, method, cfgStrings, cfgInts, feasibleFlow, intentTargetsAt)
                isBundleGet(ref) -> handleBundleGet(ref, instructions, i, classDef, method, cfgStrings, cfgInts, feasibleFlow, successors)
                isBundlePut(ref) -> handleBundlePut(ref, instructions, i, classDef, method, cfgStrings, cfgInts, feasibleFlow)
                isBundleContainsKey(ref) -> handleKeyPresenceCheck(instructions, i, classDef, method, cfgStrings, isIntentApiRead = false)
                isIntentCompatGet(ref) -> handleCompatGet(INTENT_COMPAT_METHODS[ref.name] ?: "Unknown", instructions, i, classDef, method, cfgStrings, isIntentApiRead = true)
                isBundleCompatGet(ref) -> handleCompatGet(BUNDLE_COMPAT_METHODS[ref.name] ?: "Unknown", instructions, i, classDef, method, cfgStrings, isIntentApiRead = false)
                isSavedStateHandleAccess(ref) -> handleSavedStateHandle(ref, instructions, i, classDef, method, cfgStrings, cfgInts, successors)
                isGetAction(ref) -> handleGetAction(instructions, i, classDef, cfgStrings, successors)
                isSetAction(ref) -> handleSetAction(instructions, i, cfgStrings)
                isAddCategory(ref) -> handleAddCategory(instructions, i, cfgStrings)
                isSetData(ref) -> handleSetData(instructions, i, cfg, cfgStrings)
                isSetDataAndType(ref) -> handleSetDataAndType(instructions, i, cfg, cfgStrings)
                else -> {
                    val wrapper = extraWrappers[methodSignatureKey(ref.definingClass, ref.name, ref.parameterTypes)]
                    if (wrapper != null) {
                        handleWrapperCall(wrapper, instructions, i, classDef, method, cfgStrings, cfgInts, successors, intentTargetsAt)
                    }
                }
            }
        }

        // Extract reflective Intent API calls resolved by ReflectionResolver
        val reflectionInfo = effectiveCtx.reflectionInfo
        if (reflectionInfo != null && reflectionInfo.invokeSites.isNotEmpty()) {
            for ((idx, rSite) in reflectionInfo.invokeSites) {
                if (!feasibleFlow.reachable[idx]) continue
                if (rSite.ownerClass != "Landroid/content/Intent;") continue
                val arg0Str = rSite.argSlots.getOrNull(0)?.let { slot ->
                    slot.constStr ?: slot.srcReg?.let { cfgStrings[idx]?.get(it) }
                }
                when {
                    rSite.methodName == "setAction" && arg0Str != null -> discoveredActions.add(arg0Str)
                    rSite.methodName == "addCategory" && arg0Str != null -> discoveredCategories.add(arg0Str)
                    rSite.methodName == "hasExtra" && arg0Str != null ->
                        addResult(arg0Str, "Unknown", classDef, method, isIntentApiRead = true)
                    rSite.methodName in getExtraTypeMap && arg0Str != null -> {
                        val type = getExtraTypeMap[rSite.methodName] ?: "Unknown"
                        addResult(arg0Str, type, classDef, method, isIntentApiRead = true)
                    }
                    rSite.methodName == "putExtra" && arg0Str != null -> {
                        val valSlot = rSite.argSlots.getOrNull(1)
                        val valStr = valSlot?.constStr ?: valSlot?.srcReg?.let { cfgStrings[idx]?.get(it) }
                        val inferredType = when (rSite.paramTypes?.getOrNull(1)) {
                            "Ljava/lang/String;" -> "String"
                            "Ljava/lang/CharSequence;" -> "CharSequence"
                            "I" -> "Int"
                            "J" -> "Long"
                            "Z" -> "Boolean"
                            else -> if (valStr != null) "String" else "Unknown"
                        }
                        val targets = rSite.receiverReg?.let { intentTargetsAt?.get(idx)?.get(it) }.orEmpty()
                        val vals = if (valStr != null) listOf(valStr) else emptyList()
                        if (targets.isEmpty()) {
                            addPutExtraResult(arg0Str, inferredType, classDef, method, vals, null)
                        } else {
                            for (t in targets) addPutExtraResult(arg0Str, inferredType, classDef, method, vals, t)
                        }
                    }
                }
            }
        }
    }

    /**
     * Forward CFG object-identity tracking for outgoing `Intent` and `ComponentName` instances
     * via [MethodCFG.computeObjectIds].
     *
     * Collects target components and actions in commutative per-object sets so diamond branches
     * setting different actions/targets are never dropped, `putExtra()` before or after
     * `setClass()`/`setAction()` on the same `Intent` links cleanly, and `Intent(Intent)` copy
     * constructors propagate target metadata.
     */
    internal fun computeIntentTargets(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        cfgClasses: Array<Map<Int, String>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult = taintEngine.computeFeasibleFlow(instructions, cfg)
    ): Array<Map<Int, Set<IntentTargetInfo>>?> {
        val n = instructions.size
        val seedRegs = mutableSetOf<Int>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            when {
                DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction -> {
                    seedRegs.add(instr.registerB)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    if (ref.definingClass == "Landroid/content/Intent;" ||
                        ref.definingClass == "Landroid/content/ComponentName;"
                    ) {
                        DexUtils.getArgReg(instr, 0)?.let { seedRegs.add(it) }
                        DexUtils.getArgReg(instr, 1)?.let { seedRegs.add(it) }
                    }
                }
            }
        }

        val regObjectsAt = cfg.computeObjectIds(
            initialSeedRegs = seedRegs,
            allocateUnknownCallResults = true,
            feasibleFlow = feasibleFlow
        ) { _, prev, prevRef, pre ->
            if (prevRef.definingClass == "Landroid/content/Intent;" &&
                prevRef.returnType == "Landroid/content/Intent;"
            ) {
                DexUtils.getArgReg(prev, 0)?.let { pre[it] }
            } else null
        }

        val cnTargetsById = mutableMapOf<Int, MutableSet<String>>()
        val componentsByIntentId = mutableMapOf<Int, MutableSet<String>>()
        val actionsByIntentId = mutableMapOf<Int, MutableSet<String>>()
        val intentCopyEdges = mutableMapOf<Int, MutableSet<Int>>() // srcIntentId -> dstIntentIds

        // Pass 1: Collect ComponentName targets and direct Intent target/action mutations
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            when {
                ref.definingClass == "Landroid/content/ComponentName;" && ref.name == "<init>" -> {
                    val cnIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val arg2 = DexUtils.getArgReg(instr, 2) ?: continue
                    if (ref.parameterTypes.size == 2) {
                        val targetSmali = when (ref.parameterTypes[1].toString()) {
                            "Ljava/lang/Class;" -> cfgClasses[i]?.get(arg2)
                            "Ljava/lang/String;" -> cfgStrings[i]?.get(arg2)?.let { javaToSmali(it) }
                            else -> null
                        }
                        if (targetSmali != null) {
                            for (id in cnIds) cnTargetsById.getOrPut(id) { linkedSetOf() }.add(targetSmali)
                        }
                    }
                }
                ref.definingClass == "Landroid/content/Intent;" -> {
                    val intentIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    when (ref.name) {
                        "<init>" -> {
                            val params = ref.parameterTypes.map { it.toString() }
                            when (params) {
                                listOf("Landroid/content/Intent;") -> {
                                    val srcIds = DexUtils.getArgReg(instr, 1)?.let { pre[it] }
                                    if (!srcIds.isNullOrEmpty()) {
                                        for (srcId in srcIds) {
                                            intentCopyEdges.getOrPut(srcId) { mutableSetOf() }.addAll(intentIds)
                                        }
                                    }
                                }
                                listOf("Ljava/lang/String;") -> {
                                    val action = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                                    if (action != null) {
                                        discoveredActions.add(action)
                                        for (id in intentIds) actionsByIntentId.getOrPut(id) { linkedSetOf() }.add(action)
                                    }
                                }
                                listOf("Ljava/lang/String;", "Landroid/net/Uri;") -> {
                                    val action = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                                    val uriReg = DexUtils.getArgReg(instr, 2)
                                    if (action != null) {
                                        discoveredActions.add(action)
                                        for (id in intentIds) actionsByIntentId.getOrPut(id) { linkedSetOf() }.add(action)
                                    }
                                    if (uriReg != null) {
                                        DexUtils.resolveUriString(
                                            instructions, cfg, cfgStrings, i, uriReg,
                                            staticUriFields, taintEngine::resolveStaticStringField
                                        )?.let { discoveredDataUris.add(it) }
                                    }
                                }
                                listOf("Landroid/content/Context;", "Ljava/lang/Class;") -> {
                                    val targetSmali = DexUtils.getArgReg(instr, 2)?.let { cfgClasses[i]?.get(it) }
                                    if (targetSmali != null) {
                                        for (id in intentIds) componentsByIntentId.getOrPut(id) { linkedSetOf() }.add(targetSmali)
                                    }
                                }
                                listOf("Ljava/lang/String;", "Landroid/net/Uri;", "Landroid/content/Context;", "Ljava/lang/Class;") -> {
                                    val action = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                                    val targetSmali = DexUtils.getArgReg(instr, 4)?.let { cfgClasses[i]?.get(it) }
                                    if (action != null) {
                                        discoveredActions.add(action)
                                        for (id in intentIds) actionsByIntentId.getOrPut(id) { linkedSetOf() }.add(action)
                                    }
                                    if (targetSmali != null) {
                                        for (id in intentIds) componentsByIntentId.getOrPut(id) { linkedSetOf() }.add(targetSmali)
                                    }
                                }
                            }
                        }
                        "setClass" -> {
                            val targetSmali = DexUtils.getArgReg(instr, 2)?.let { cfgClasses[i]?.get(it) }
                            if (targetSmali != null) {
                                for (id in intentIds) componentsByIntentId.getOrPut(id) { linkedSetOf() }.add(targetSmali)
                            }
                        }
                        "setClassName" -> {
                            val clsName = DexUtils.getArgReg(instr, 2)?.let { cfgStrings[i]?.get(it) }
                            if (!clsName.isNullOrEmpty()) {
                                val targetSmali = javaToSmali(clsName)
                                for (id in intentIds) componentsByIntentId.getOrPut(id) { linkedSetOf() }.add(targetSmali)
                            }
                        }
                        "setAction" -> {
                            val action = DexUtils.getArgReg(instr, 1)?.let { cfgStrings[i]?.get(it) }
                            if (action != null) {
                                for (id in intentIds) actionsByIntentId.getOrPut(id) { linkedSetOf() }.add(action)
                            }
                        }
                    }
                }
            }
        }

        // Pass 2: Link Intent.setComponent(ComponentName) independently of instruction order
        if (cnTargetsById.isNotEmpty()) {
            for ((i, instr) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                val pre = regObjectsAt[i] ?: continue
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.definingClass == "Landroid/content/Intent;" && ref.name == "setComponent") {
                    val intentIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val cnIds = DexUtils.getArgReg(instr, 1)?.let { pre[it] } ?: continue
                    for (cnId in cnIds) {
                        val targets = cnTargetsById[cnId] ?: continue
                        for (intentId in intentIds) {
                            componentsByIntentId.getOrPut(intentId) { linkedSetOf() }.addAll(targets)
                        }
                    }
                }
            }
        }

        // Propagate target metadata across Intent(Intent) copy constructors
        if (intentCopyEdges.isNotEmpty()) {
            val queue = ArrayDeque<Int>(componentsByIntentId.keys + actionsByIntentId.keys)
            val queued = queue.toMutableSet()
            while (queue.isNotEmpty()) {
                val srcId = queue.removeFirst()
                queued.remove(srcId)
                val srcComps = componentsByIntentId[srcId]
                val srcActs = actionsByIntentId[srcId]
                for (dstId in intentCopyEdges[srcId].orEmpty()) {
                    var changed = false
                    if (!srcComps.isNullOrEmpty() && componentsByIntentId.getOrPut(dstId) { linkedSetOf() }.addAll(srcComps)) {
                        changed = true
                    }
                    if (!srcActs.isNullOrEmpty() && actionsByIntentId.getOrPut(dstId) { linkedSetOf() }.addAll(srcActs)) {
                        changed = true
                    }
                    if (changed && queued.add(dstId)) queue.add(dstId)
                }
            }
        }

        if (componentsByIntentId.isEmpty() && actionsByIntentId.isEmpty()) {
            return arrayOfNulls(n)
        }

        // Build per-object resolved IntentTargetInfo sets once
        val infoByIntentId = HashMap<Int, Set<IntentTargetInfo>>()
        for (id in componentsByIntentId.keys + actionsByIntentId.keys) {
            val comps = componentsByIntentId[id].orEmpty()
            val acts = actionsByIntentId[id].orEmpty()
            val infos = linkedSetOf<IntentTargetInfo>()
            when {
                comps.isNotEmpty() && acts.isNotEmpty() -> {
                    for (c in comps) for (a in acts) infos.add(IntentTargetInfo(c, a))
                }
                comps.isNotEmpty() -> {
                    for (c in comps) infos.add(IntentTargetInfo(c, null))
                }
                acts.isNotEmpty() -> {
                    for (a in acts) infos.add(IntentTargetInfo(null, a))
                }
            }
            if (infos.isNotEmpty()) infoByIntentId[id] = infos
        }

        return Array(n) { idx ->
            val pre = regObjectsAt[idx] ?: return@Array null
            val resolved = HashMap<Int, Set<IntentTargetInfo>>()
            for ((r, ids) in pre) {
                val combined = linkedSetOf<IntentTargetInfo>()
                for (id in ids) infoByIntentId[id]?.let { combined.addAll(it) }
                if (combined.isNotEmpty()) resolved[r] = combined
            }
            if (resolved.isEmpty()) null else resolved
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

    private fun isGetAction(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/Intent;" &&
            ref.name == "getAction" &&
            ref.parameterTypes.isEmpty()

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

    private fun resolveIntValue(
        callIndex: Int,
        reg: Int,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        cfgInts: Array<Map<Int, Int>?>
    ): Int? = feasibleFlow.intervals.getOrNull(callIndex)?.get(reg)?.constVal() ?: cfgInts[callIndex]?.get(reg)

    private fun handleGetExtra(
        ref: MethodReference,
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        successors: Array<IntArray>
    ) {
        val type = getExtraTypeMap[ref.name] ?: "Unknown"
        val instr = instructions[callIndex]
        val keyReg = DexUtils.getArgReg(instr, 1) ?: return
        val key = cfgStrings[callIndex]?.get(keyReg) ?: return

        val defaultValue = extractDefaultValue(ref.name, callIndex, instr, feasibleFlow, cfgInts)

        val values = mutableListOf<String>()
        val resultReg = getMoveResultRegister(instructions, callIndex)

        DexDebugLog.logFiltered(classDef.type, key,
            "[IntentExtra] ${ref.name}(\"$key\") type=$type default=$defaultValue at index=$callIndex " +
            "resultReg=${resultReg?.let { "v$it" } ?: "none"} " +
            "class=${classDef.type} method=${method.name}")

        if (resultReg != null) {
            if (ref.name in stringResultTypes) {
                scanForwardStringExtra(instructions, callIndex, resultReg, cfgStrings, cfgInts, successors, values)
            } else if (ref.name in intResultTypes) {
                values.addAll(ForwardValueScanner.scanIntValues(instructions, callIndex + 2, resultReg, successors, cfgInts))
                values.addAll(ForwardValueScanner.resolveEnumValues(taintEngine, instructions, callIndex + 2, resultReg, successors))
            }
        }

        addResult(key, type, classDef, method, values, defaultValue, isIntentApiRead = true)
    }

    private fun extractDefaultValue(
        methodName: String,
        callIndex: Int,
        instr: Instruction,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        cfgInts: Array<Map<Int, Int>?>
    ): String? {
        val defaultReg = DexUtils.getArgReg(instr, 2) ?: return null
        val intVal = resolveIntValue(callIndex, defaultReg, feasibleFlow, cfgInts) ?: return null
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
        feasibleFlow: MethodCFG.FeasibleFlowResult,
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
                "Int", "Short", "Byte" -> resolveIntValue(callIndex, valReg, feasibleFlow, cfgInts)?.toString()
                "Boolean" -> resolveIntValue(callIndex, valReg, feasibleFlow, cfgInts)?.let { if (it == 0) "false" else "true" }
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
        feasibleFlow: MethodCFG.FeasibleFlowResult,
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
                    "Int", "Short", "Byte", "Long" -> resolveIntValue(callIndex, defReg, feasibleFlow, cfgInts)?.toString()
                    "Boolean" -> resolveIntValue(callIndex, defReg, feasibleFlow, cfgInts)?.let { if (it == 0) "false" else "true" }
                    "String" -> cfgStrings[callIndex]?.get(defReg)
                    else -> null
                }
            } else null
        } else null

        val values = mutableListOf<String>()
        val resultReg = getMoveResultRegister(instructions, callIndex)
        if (resultReg != null) {
            if (type == "String" || type == "CharSequence") {
                scanForwardStringExtra(instructions, callIndex, resultReg, cfgStrings, cfgInts, successors, values)
            } else if (type == "Int" || type == "Short" || type == "Byte") {
                values.addAll(ForwardValueScanner.scanIntValues(instructions, callIndex + 2, resultReg, successors, cfgInts))
                values.addAll(ForwardValueScanner.resolveEnumValues(taintEngine, instructions, callIndex + 2, resultReg, successors))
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
        cfgInts: Array<Map<Int, Int>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult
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
                "Int", "Short", "Byte" -> resolveIntValue(callIndex, valReg, feasibleFlow, cfgInts)?.toString()
                "Boolean" -> resolveIntValue(callIndex, valReg, feasibleFlow, cfgInts)?.let { if (it == 0) "false" else "true" }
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
        cfgStrings: Array<Map<Int, String>?>,
        isIntentApiRead: Boolean = false
    ) {
        val keyReg = DexUtils.getArgReg(instructions[callIndex], 1) ?: return
        val key = cfgStrings[callIndex]?.get(keyReg) ?: return
        addResult(key, type, classDef, method, isIntentApiRead = isIntentApiRead)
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
        val resultReg = getMoveResultRegister(instructions, callIndex)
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
        cfgStrings: Array<Map<Int, String>?>,
        isIntentApiRead: Boolean = false
    ) {
        val keyReg = DexUtils.getArgReg(instructions[callIndex], 1) ?: return
        val key = cfgStrings[callIndex]?.get(keyReg) ?: return
        addResult(key, "Unknown", classDef, method, isIntentApiRead = isIntentApiRead)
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
        val resultReg = getMoveResultRegister(instructions, callIndex)
        if (resultReg != null) {
            if (wrapper.inferredType == "String" || wrapper.inferredType == "CharSequence") {
                scanForwardStringExtra(instructions, callIndex, resultReg, cfgStrings, cfgInts, successors, values)
            } else if (wrapper.inferredType == "Int" || wrapper.inferredType == "Short" || wrapper.inferredType == "Byte") {
                values.addAll(ForwardValueScanner.scanIntValues(instructions, callIndex + 2, resultReg, successors, cfgInts))
                values.addAll(ForwardValueScanner.resolveEnumValues(taintEngine, instructions, callIndex + 2, resultReg, successors))
            }
        }
        addResult(key, wrapper.inferredType, classDef, method, values, isIntentApiRead = wrapper.isIntentApi)
    }

    private fun handleGetAction(
        instructions: List<Instruction>,
        callIndex: Int,
        classDef: DexBackedClassDef,
        cfgStrings: Array<Map<Int, String>?>,
        successors: Array<IntArray>
    ) {
        val resultReg = getMoveResultRegister(instructions, callIndex) ?: return
        val scan = ForwardValueScanner.scanStringValues(instructions, callIndex + 2, resultReg, cfgStrings, successors)
        val actions = scan.values.filter { act ->
            act.length in 3..200 && act.none { it.isWhitespace() }
        }
        if (actions.isEmpty()) return
        discoveredActions.addAll(actions)
        componentActionsByClass.getOrPut(classDef.type) { linkedSetOf() }.addAll(actions)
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
        DexUtils.resolveUriString(
            instructions, cfg, cfgStrings, callIndex, uriReg,
            staticUriFields, taintEngine::resolveStaticStringField
        )?.let { discoveredDataUris.add(it) }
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
        val uriString = DexUtils.resolveUriString(
            instructions, cfg, cfgStrings, callIndex, uriReg,
            staticUriFields, taintEngine::resolveStaticStringField
        )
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
            values.addAll(ForwardValueScanner.resolveEnumValues(taintEngine, instructions, scan.convertedResultIndex, scan.convertedResultReg, successors))
        }
        if (values.isEmpty()) {
            values.addAll(
                ForwardValueScanner.resolveStringEnumValues(
                    taintEngine, instructions, callIndex + 2, resultReg, successors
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
        associatedAction: String? = null,
        isIntentApiRead: Boolean = false
    ) {
        if (isIntentApiRead) {
            intentReadExtraKeys.add("${classDef.type}:$key:$type")
        }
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
}
