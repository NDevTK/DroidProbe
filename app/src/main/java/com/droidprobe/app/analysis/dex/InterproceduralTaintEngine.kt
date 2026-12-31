package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.iface.value.IntEncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.droidprobe.app.analysis.dex.DexUtils.getMoveResultRegister
import com.droidprobe.app.analysis.dex.DexUtils.hasAnyRegIn
import com.droidprobe.app.analysis.dex.DexUtils.isAgetOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isAputOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isIgetOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isIputOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isMoveWide
import com.droidprobe.app.analysis.dex.DexUtils.isNumericCastOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isReturnValueOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isSgetOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isSputOpcode
import com.droidprobe.app.analysis.dex.DexUtils.mergeIntSet
import com.droidprobe.app.analysis.dex.DexUtils.methodRefKey
import com.droidprobe.app.analysis.dex.DexUtils.shortClassName

/**
 * Unified multi-hop inter-procedural CFG dataflow and method-summary engine.
 *
 * Replaces ad-hoc single-hop linear scans and arbitrary method-size cutoffs with:
 * - One CFG forward taint propagation core handling object, int, and wide (`J`/`D`) moves & results,
 *   arrays (`APUT*`/`AGET*`), `StringBuilder`/`String`/numeric-to-string conversions, collections
 *   (`List`/`Map`/`Bundle`/`ContentValues`), `Gson`/`Jackson` serialization bridges, `File`/`Uri`
 *   wrappers, and recursive multi-hop parameter-to-return app helpers.
 * - Cycle-safe memoized inter-procedural method summaries (bounded only by [MAX_CALL_DEPTH] to guard
 *   pathological chains, with no instruction-count cutoffs).
 * - Compiled layout XML + DataBinding + ViewBinding + `findViewById` + `setInputType` password-input
 *   provenance that survives R8/ProGuard obfuscation without relying on identifier names.
 */
class InterproceduralTaintEngine(
    val classHierarchy: Map<String, String>,
    val classIndex: Map<String, DexBackedClassDef>,
    val staticUriFields: MutableMap<String, String> = mutableMapOf(),
    val staticStringArrays: MutableMap<String, List<String>> = mutableMapOf(),
    val passwordViewIds: Set<Int> = emptySet(),
    val resourceStringsById: Map<Int, String> = emptyMap()
) {
    /** Fields proven to hold a password-input View (from layout XML, DataBinding, ViewBinding, `findViewById`, or `setInputType`). */
    val passwordViewFields: MutableSet<String> = mutableSetOf()

    /** Constant string-expression & `java.lang.reflect` resolver sharing this engine's class/resource tables. */
    val reflectionResolver: ReflectionResolver = ReflectionResolver(this)

    /** Shared reverse hierarchy index: supertype/interface -> direct concrete subclasses in [classIndex]. */
    private val allDirectSubtypeClasses: Map<String, List<DexBackedClassDef>> by lazy(LazyThreadSafetyMode.NONE) {
        val map = mutableMapOf<String, MutableList<DexBackedClassDef>>()
        for (cls in classIndex.values) {
            cls.superclass?.let { map.getOrPut(it) { mutableListOf() }.add(cls) }
            for (iface in cls.interfaces) {
                map.getOrPut(iface) { mutableListOf() }.add(cls)
            }
        }
        map
    }

    /** Direct subclasses/implementors of [type] present in [classIndex]. */
    fun getDirectSubtypeClasses(type: String): List<DexBackedClassDef> =
        allDirectSubtypeClasses[type].orEmpty()

    /** Map of app supertype/interface -> direct concrete app subclass names for unique-implementor devirtualization. */
    private val directSubtypes: Map<String, List<String>> by lazy(LazyThreadSafetyMode.NONE) {
        val map = mutableMapOf<String, List<String>>()
        for ((sup, subs) in allDirectSubtypeClasses) {
            if (DexUtils.isFrameworkClass(sup)) continue
            val appSubs = subs.mapNotNull { if (!DexUtils.isFrameworkClass(it.type)) it.type else null }
            if (appSubs.isNotEmpty()) map[sup] = appSubs
        }
        map
    }

    // Active Pass 2 class contexts + bounded LRU cache so MethodCFG / feasibleFlow / resolvedStrings
    // are never rebuilt redundantly across extractors or interprocedural summaries.
    private var activeClassType: String? = null
    private var activeClassContexts: Map<String, MethodContext> = emptyMap()
    private val methodContextLru = object : LinkedHashMap<String, MethodContext>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, MethodContext>): Boolean =
            size > METHOD_CONTEXT_CACHE_LIMIT
    }

    /** Register Pass 2 [MethodContext]s for [classType] while [block] runs so summaries reuse them directly. */
    fun <T> withActiveClassContexts(
        classType: String,
        contexts: Map<String, MethodContext>,
        block: () -> T
    ): T {
        val prevType = activeClassType
        val prevMap = activeClassContexts
        activeClassType = classType
        activeClassContexts = contexts
        return try {
            block()
        } finally {
            activeClassType = prevType
            activeClassContexts = prevMap
        }
    }

    /** Return the shared [MethodContext] for [method], checking Pass 2 active contexts then bounded LRU cache. */
    fun getMethodContext(method: DexBackedMethod): MethodContext? {
        val impl = method.implementation ?: return null
        val mKey = MethodContext.keyFor(method)
        if (method.definingClass == activeClassType) {
            activeClassContexts[mKey]?.let { return it }
        }
        val cacheKey = "${method.definingClass}->$mKey"
        methodContextLru[cacheKey]?.let { return it }
        val created = MethodContext(method, impl, this)
        methodContextLru[cacheKey] = created
        return created
    }

    // Memoized resolution & summary caches (all cycle-safe via per-summary inProgress sets)
    private val staticStringFieldCache = mutableMapOf<String, String?>()
    private val staticStringFieldInProgress = mutableSetOf<String>()
    private val staticIntFieldCache = mutableMapOf<String, Int?>()
    private val staticConstByteArrayFieldCache = mutableMapOf<String, Boolean>()
    private val instanceConstByteArrayFieldCache = mutableMapOf<String, Boolean>()
    private val instanceConstStringFieldCache = mutableMapOf<String, String?>()
    private val callerConstArgCache = mutableMapOf<String, Boolean>()
    private val callerConstArgInProgress = mutableSetOf<String>()

    /** Lazy reverse call-site index for non-framework methods taking `byte[]` or `String` arguments. */
    private val byteOrStringMethodCallers: Map<String, List<DexBackedMethod>> by lazy(LazyThreadSafetyMode.NONE) {
        val map = mutableMapOf<String, MutableList<DexBackedMethod>>()
        for (cls in classIndex.values) {
            if (DexUtils.isFrameworkClass(cls.type)) continue
            for (m in cls.methods) {
                val impl = m.implementation ?: continue
                var seenInMethod: MutableSet<String>? = null
                for (ins in impl.instructions) {
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (DexUtils.isFrameworkClass(ref.definingClass)) continue
                    if (ref.parameterTypes.none { it.toString() == "[B" || it.toString() == "Ljava/lang/String;" }) continue
                    val k = methodRefKey(ref)
                    val seen = seenInMethod ?: mutableSetOf<String>().also { seenInMethod = it }
                    if (seen.add(k)) {
                        map.getOrPut(k) { mutableListOf() }.add(m)
                    }
                }
            }
        }
        map
    }

    private val paramToReturnCache = mutableMapOf<String, Set<Int>>()
    private val paramToReturnInProgress = mutableSetOf<String>()

    private val pathParamToReturnCache = mutableMapOf<String, Set<Int>>()
    private val pathParamToReturnInProgress = mutableSetOf<String>()

    private val stringPrefixCheckCache = mutableMapOf<String, Set<Int>>()
    private val stringPrefixCheckInProgress = mutableSetOf<String>()

    private val fieldGetterCache = mutableMapOf<String, Set<String>>()
    private val fieldGetterInProgress = mutableSetOf<String>()

    private val fieldWritesCache = mutableMapOf<String, Map<Int, Set<String>>>()
    private val fieldWritesInProgress = mutableSetOf<String>()

    private val sourceHelperCache = mutableMapOf<String, Pair<Int, String>?>()
    private val sourceHelperInProgress = mutableSetOf<String>()

    private val fileSinkHelperCache = mutableMapOf<String, Pair<Int, String>?>()
    private val fileSinkHelperInProgress = mutableSetOf<String>()

    private val extCopyHelperCache = mutableMapOf<String, Int?>()
    private val extCopyHelperInProgress = mutableSetOf<String>()

    private val prefSetterCache = mutableMapOf<String, Map<Int, Set<String>>>()
    private val prefSetterInProgress = mutableSetOf<String>()

    private val prefGetterCache = mutableMapOf<String, Set<String>>()
    private val prefGetterInProgress = mutableSetOf<String>()

    enum class SensitivityTier { CREDENTIAL, DEVICE_ID, LOCATION }

    data class SensitiveSourceInfo(
        val tier: SensitivityTier,
        val label: String
    )

    private val sensitiveGetterCache = mutableMapOf<String, SensitiveSourceInfo?>()
    private val sensitiveGetterInProgress = mutableSetOf<String>()

    private val constByteArrayGetterCache = mutableMapOf<String, Boolean>()
    private val constByteArrayGetterInProgress = mutableSetOf<String>()

    private val objectInputReadParamCache = mutableMapOf<String, Set<Int>>()
    private val objectInputReadParamInProgress = mutableSetOf<String>()

    private val constStringMapCache = mutableMapOf<String, List<Pair<String, String>>>()
    private val constStringMapInProgress = mutableSetOf<String>()

    private val sigCheckParamCache = mutableMapOf<String, Set<Int>>()
    private val sigCheckParamInProgress = mutableSetOf<String>()

    private val logSinkParamCache = mutableMapOf<String, Map<Int, String>>()
    private val logSinkParamInProgress = mutableSetOf<String>()

    private val smsSinkParamCache = mutableMapOf<String, Map<Int, String>>()
    private val smsSinkParamInProgress = mutableSetOf<String>()

    private val extWriteSinkParamCache = mutableMapOf<String, Map<Int, String>>()
    private val extWriteSinkParamInProgress = mutableSetOf<String>()

    private val hardcodedConstCompareCache = mutableMapOf<String, Map<Int, String>>()
    private val hardcodedConstCompareInProgress = mutableSetOf<String>()

    private val weakHashSinkCache = mutableMapOf<String, Map<Int, String>>()
    private val weakHashSinkInProgress = mutableSetOf<String>()

    private val rawSqlSinkCache = mutableMapOf<String, Map<Int, String>>()
    private val rawSqlSinkInProgress = mutableSetOf<String>()

    private val insecureRandomReturnCache = mutableMapOf<String, Boolean>()
    private val insecureRandomReturnInProgress = mutableSetOf<String>()

    private val retrofitUrlParamsCache = mutableMapOf<String, Set<Int>>()

    private val canonicalFieldKeyCache = mutableMapOf<String, String>()
    private val staticFieldKeyCache = mutableMapOf<String, Boolean>()

    private val constIntReturnCache = mutableMapOf<String, IntInterval?>()
    private val constIntReturnInProgress = mutableSetOf<String>()

    private val thrownExceptionsCache = mutableMapOf<String, Set<String>>()
    private val thrownExceptionsInProgress = mutableSetOf<String>()

    private val thrownSensitiveExCache = mutableMapOf<String, SensitiveSourceInfo?>()
    private val thrownSensitiveExInProgress = mutableSetOf<String>()

    private val intentExtraGetterCache = mutableMapOf<String, Map<Int, Set<String>>>()
    private val intentExtraGetterInProgress = mutableSetOf<String>()

    data class ImplicitIntentLaunchInfo(
        val payloadParamWord: Int,
        val extraKey: String,
        val constAction: String?,
        val actionParamWord: Int?,
        val isExplicit: Boolean
    )

    private val implicitIntentLaunchCache = mutableMapOf<String, List<ImplicitIntentLaunchInfo>>()
    private val implicitIntentLaunchInProgress = mutableSetOf<String>()

    private val fieldConcreteTypesCache = mutableMapOf<String, Set<String>>()
    private val fieldConcreteTypesInProgress = mutableSetOf<String>()

    /**
     * Immutable constructor-initialized discriminant tag field on a leaf class (e.g. R8 horizontal
     * class merging `Lcd3;->n:B` switched on in `run()`).
     */
    data class DiscriminantFieldInfo(
        val definingClass: String,
        val fieldName: String,
        val fieldKey: String,
        val knownTags: Set<Int>
    )

    data class DiscriminantInitInfo(
        val fieldInfo: DiscriminantFieldInfo,
        val constTag: Int?,
        val paramWord: Int?
    )

    private val discriminantFieldCache = mutableMapOf<String, DiscriminantFieldInfo?>()
    private val discriminantInitCache = mutableMapOf<String, DiscriminantInitInfo?>()

    /** Types (classes and interfaces) that have at least one app subclass/implementor in [classIndex]. */
    private val typesWithAppSubclasses: Set<String> by lazy(LazyThreadSafetyMode.NONE) {
        val out = HashSet<String>()
        for ((_, cls) in classIndex) {
            var cur: String? = cls.superclass
            var steps = 0
            while (cur != null && cur != "Ljava/lang/Object;" && steps++ < 16) {
                out.add(cur)
                cur = classHierarchy[cur]
            }
            for (iface in cls.interfaces) {
                out.add(iface)
            }
        }
        out
    }

    /** Flow-/object-/field-/index-/key-sensitive local heap taint engine. */
    val heapEngine: LocalHeapTaintEngine = LocalHeapTaintEngine(this)

    /**
     * Normalize a DEX field reference `(definingClass, fieldName)` to its actual declaring class
     * by walking [classHierarchy], matching JVM/Dalvik field resolution so subclass accesses
     * (`MainActivity->imei`) match superclass accesses (`GeneralActivity->imei`).
     */
    fun canonicalFieldKey(definingClass: String, fieldName: String): String {
        val rawKey = "$definingClass->$fieldName"
        canonicalFieldKeyCache[rawKey]?.let { return it }
        var cur: String? = definingClass
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            val cls = classIndex[cur]
            if (cls != null && cls.fields.any { it.name == fieldName }) {
                return "$cur->$fieldName".also { canonicalFieldKeyCache[rawKey] = it }
            }
            cur = classHierarchy[cur]
        }
        return rawKey.also { canonicalFieldKeyCache[rawKey] = it }
    }

    /** Returns true if the canonical `"Lcls;->fld"` key refers to a static field in [classIndex]. */
    fun isStaticFieldKey(canonicalKey: String): Boolean {
        staticFieldKeyCache[canonicalKey]?.let { return it }
        val sep = canonicalKey.indexOf("->")
        if (sep < 0) return false
        val clsName = canonicalKey.substring(0, sep)
        val fldName = canonicalKey.substring(sep + 2).substringBefore('#')
        val isStatic = classIndex[clsName]?.staticFields?.any { it.name == fldName } == true
        return isStatic.also { staticFieldKeyCache[canonicalKey] = it }
    }

    // ==================== Password View Provenance (Pass 1.5) ====================

    /**
     * Pre-scan [classDef] before Pass 2 to discover all fields proven to hold password-input Views:
     * 1. Android DataBinding (`ViewDataBinding` subclasses): `<clinit>` `SparseIntArray.put(passwordViewId, idx)`
     *    → `<init>(..., Object[] bindings)` `AGET_OBJECT bindings[idx]` → `super.<init>` → `IPUT_OBJECT` field.
     * 2. Direct `findViewById(passwordViewId)` / `requireViewById` / `ViewBindings.findChildViewById(_, passwordViewId)`
     *    → `IPUT_OBJECT` or lambda/ViewBinding constructor capture (`ConstructorFieldCaptureSummary`).
     * 3. Dynamic `TextView.setInputType(flags)` / `EditText.setInputType(flags)` with password `InputType` bits
     *    → `IPUT_OBJECT` / reaching-def field.
     */
    fun preScanPasswordViews(classDef: DexBackedClassDef) {
        val classType = classDef.type

        // 1. DataBinding subclasses: resolve sViewsWithIds SparseIntArray indices mapped from passwordViewIds
        val dataBindingIndices = if (passwordViewIds.isNotEmpty() && isSubclassOf(classType, "Landroidx/databinding/ViewDataBinding;")) {
            extractDataBindingPasswordIndices(classDef)
        } else emptySet()

        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val instructions = impl.instructions.toList()
            if (instructions.isEmpty()) continue

            var hasFindView = false
            var hasSetInputType = false
            if (passwordViewIds.isNotEmpty()) {
                for (ins in instructions) {
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    val mn = ref.name
                    if (mn == "findViewById" || mn == "requireViewById" || mn == "findChildViewById") {
                        hasFindView = true
                        break
                    }
                }
            }
            for (ins in instructions) {
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.name == "setInputType" && ref.parameterTypes.size == 1 &&
                    ref.parameterTypes[0].toString() == "I"
                ) {
                    hasSetInputType = true
                    break
                }
            }
            val isDataBindingCtor = dataBindingIndices.isNotEmpty() && method.name == "<init>" &&
                method.parameterTypes.any { it.toString() == "[Ljava/lang/Object;" }

            if (!hasFindView && !hasSetInputType && !isDataBindingCtor) continue

            val mCtx = getMethodContext(method) ?: continue
            val cfg = mCtx.cfg
            val cfgInts = mCtx.cfgInts

            val seedAt = mutableListOf<Pair<Int, Int>>() // (startIdx, reg)

            if (hasFindView) {
                for ((i, ins) in instructions.withIndex()) {
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    val idWord = when (ref.name) {
                        "findViewById", "requireViewById" -> if (ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "I") 1 else continue
                        "findChildViewById" -> if (ref.parameterTypes.size == 2 && ref.parameterTypes[1].toString() == "I") 1 else continue
                        else -> continue
                    }
                    val idReg = DexUtils.getArgReg(ins, idWord) ?: continue
                    val idVal = resolveIntAt(instructions, cfg, cfgInts, i, idReg) ?: continue
                    if (idVal in passwordViewIds) {
                        val res = getMoveResultRegister(instructions, i) ?: continue
                        if (i + 2 < instructions.size) seedAt.add((i + 2) to res)
                    }
                }
            }

            if (hasSetInputType) {
                for ((i, ins) in instructions.withIndex()) {
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (ref.name != "setInputType" || ref.parameterTypes.size != 1 ||
                        ref.parameterTypes[0].toString() != "I"
                    ) continue
                    val recvReg = DexUtils.getArgReg(ins, 0) ?: continue
                    val flagsReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val flags = resolveIntAt(instructions, cfg, cfgInts, i, flagsReg) ?: continue
                    if (LayoutInputAnalyzer.isPasswordInputType(flags)) {
                        for (s in cfg.successors[i]) seedAt.add(s to recvReg)
                        // Also mark any field this receiver was loaded from
                        for (defIdx in cfg.findReachingDefs(i, recvReg)) {
                            val def = instructions[defIdx]
                            if ((def.opcode == Opcode.IGET_OBJECT || def.opcode == Opcode.SGET_OBJECT) &&
                                def is ReferenceInstruction
                            ) {
                                val fRef = def.reference as? FieldReference ?: continue
                                if (!DexUtils.isFrameworkClass(fRef.definingClass)) {
                                    passwordViewFields.add(canonicalFieldKey(fRef.definingClass, fRef.name))
                                }
                            }
                        }
                    }
                }
            }

            if (isDataBindingCtor) {
                val wordToReg = parameterWordToReg(method, impl)
                val bindingsParamRegs = mutableSetOf<Int>()
                val mStatic = (method.accessFlags and 0x0008) != 0
                var word = if (mStatic) 0 else 1
                for (pt in method.parameterTypes) {
                    val s = pt.toString()
                    if (s == "[Ljava/lang/Object;") wordToReg[word]?.let { bindingsParamRegs.add(it) }
                    word += if (s == "J" || s == "D") 2 else 1
                }
                val bindingsTaint = computeSimpleMoveTaint(instructions, cfg, bindingsParamRegs)
                for ((i, ins) in instructions.withIndex()) {
                    if (ins.opcode == Opcode.AGET_OBJECT && ins is ThreeRegisterInstruction) {
                        if (bindingsTaint[i]?.contains(ins.registerB) == true) {
                            val idxVal = resolveIntAt(instructions, cfg, cfgInts, i, ins.registerC)
                            if (idxVal != null && idxVal in dataBindingIndices) {
                                for (s in cfg.successors[i]) seedAt.add(s to ins.registerA)
                            }
                        }
                    }
                }
            }

            if (seedAt.isEmpty()) continue

            // Propagate proven password View registers forward through moves, IPUT_OBJECT, and constructor captures
            val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
            val wl = ArrayDeque<Int>()
            val inWl = BooleanArray(instructions.size)
            for ((idx, reg) in seedAt) mergeIntSet(taintedAt, wl, inWl, idx, setOf(reg))

            while (wl.isNotEmpty()) {
                val idx = wl.removeFirst()
                inWl[idx] = false
                val pre = taintedAt[idx] ?: continue
                val ins = instructions[idx]
                val op = ins.opcode
                val post = pre.toMutableSet()

                when {
                    DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction -> {
                        if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
                    }
                    (op == Opcode.IPUT_OBJECT || op == Opcode.SPUT_OBJECT) &&
                        ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                        val fRef = ins.reference as? FieldReference
                        if (fRef != null && ins.registerA in pre && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                            passwordViewFields.add(canonicalFieldKey(fRef.definingClass, fRef.name))
                        }
                    }
                    ins is ReferenceInstruction && ins.reference is MethodReference -> {
                        val ref = ins.reference as MethodReference
                        if (ref.name == "<init>" && !DexUtils.isFrameworkClass(ref.definingClass)) {
                            val captures = summarizeFieldWrites(ref)
                            for ((paramWord, capturedFields) in captures) {
                                val argReg = DexUtils.getArgReg(ins, paramWord)
                                if (argReg != null && argReg in pre) {
                                    passwordViewFields.addAll(capturedFields)
                                }
                            }
                        } else if (!DexUtils.isFrameworkClass(ref.definingClass) && ref.returnType != "V") {
                            val retWords = summarizeParamToReturn(ref)
                            if (retWords.any { w -> DexUtils.getArgReg(ins, w)?.let { it in pre } == true }) {
                                val res = getMoveResultRegister(instructions, idx)
                                if (res != null && idx + 2 < instructions.size) {
                                    mergeIntSet(taintedAt, wl, inWl, idx + 2, post + res)
                                }
                            }
                        }
                    }
                }

                if (!DexUtils.isMoveObject(op) && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                    post.remove(ins.registerA)
                }
                if (post.isEmpty()) continue
                for (s in cfg.successors[idx]) mergeIntSet(taintedAt, wl, inWl, s, post)
            }
        }
    }

    private fun extractDataBindingPasswordIndices(classDef: DexBackedClassDef): Set<Int> {
        val clinit = classDef.methods.firstOrNull { it.name == "<clinit>" } ?: return emptySet()
        val impl = clinit.implementation ?: return emptySet()
        val instructions = impl.instructions.toList()
        if (instructions.isEmpty()) return emptySet()

        val hasSparsePut = instructions.any { ins ->
            val r = (ins as? ReferenceInstruction)?.reference as? MethodReference
            r?.definingClass == "Landroid/util/SparseIntArray;" && r.name == "put"
        }
        if (!hasSparsePut) return emptySet()

        val cCtx = getMethodContext(clinit) ?: return emptySet()
        val cfg = cCtx.cfg
        val cfgInts = cCtx.cfgInts
        val result = mutableSetOf<Int>()
        for ((i, ins) in instructions.withIndex()) {
            val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (r.definingClass == "Landroid/util/SparseIntArray;" && r.name == "put" && r.parameterTypes.size == 2) {
                val idReg = DexUtils.getArgReg(ins, 1) ?: continue
                val idxReg = DexUtils.getArgReg(ins, 2) ?: continue
                val idVal = resolveIntAt(instructions, cfg, cfgInts, i, idReg) ?: continue
                val idxVal = resolveIntAt(instructions, cfg, cfgInts, i, idxReg) ?: continue
                if (idVal in passwordViewIds) result.add(idxVal)
            }
        }
        return result
    }

    /**
     * Collect all proven password-input registers seeded inside [instructions] from:
     * - `findViewById(passwordViewId)` / `requireViewById` / `ViewBindings.findChildViewById`
     * - `IGET_OBJECT` / `SGET_OBJECT` reading a field in [passwordViewFields]
     * - `setInputType(passwordFlags)`
     * - `AccountManager.getPassword` / `PasswordAuthentication.getPassword`
     *
     * Returns a list of `(startInstrIdx, register)` seeds representing the View or credential text.
     */
    fun collectPasswordViewSeeds(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgInts: Array<Map<Int, Int>?>
    ): Pair<List<Pair<Int, Int>>, List<Pair<Int, Int>>> {
        val viewSeeds = mutableListOf<Pair<Int, Int>>()
        val directTextSeeds = mutableListOf<Pair<Int, Int>>()

        for ((i, ins) in instructions.withIndex()) {
            when {
                (ins.opcode == Opcode.IGET_OBJECT || ins.opcode == Opcode.SGET_OBJECT) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val fRef = ins.reference as? FieldReference ?: continue
                    if (canonicalFieldKey(fRef.definingClass, fRef.name) in passwordViewFields) {
                        for (s in cfg.successors[i]) viewSeeds.add(s to ins.registerA)
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val dc = ref.definingClass
                    val mn = ref.name
                    when {
                        passwordViewIds.isNotEmpty() &&
                            ((mn == "findViewById" || mn == "requireViewById") &&
                                ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "I") -> {
                            val idReg = DexUtils.getArgReg(ins, 1) ?: continue
                            val idVal = resolveIntAt(instructions, cfg, cfgInts, i, idReg) ?: continue
                            if (idVal in passwordViewIds) {
                                val res = getMoveResultRegister(instructions, i) ?: continue
                                if (i + 2 < instructions.size) viewSeeds.add((i + 2) to res)
                            }
                        }
                        passwordViewIds.isNotEmpty() && mn == "findChildViewById" &&
                            ref.parameterTypes.size == 2 && ref.parameterTypes[1].toString() == "I" -> {
                            val idReg = DexUtils.getArgReg(ins, 1) ?: continue
                            val idVal = resolveIntAt(instructions, cfg, cfgInts, i, idReg) ?: continue
                            if (idVal in passwordViewIds) {
                                val res = getMoveResultRegister(instructions, i) ?: continue
                                if (i + 2 < instructions.size) viewSeeds.add((i + 2) to res)
                            }
                        }
                        mn == "setInputType" && ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "I" -> {
                            val recvReg = DexUtils.getArgReg(ins, 0) ?: continue
                            val flagsReg = DexUtils.getArgReg(ins, 1) ?: continue
                            val flags = resolveIntAt(instructions, cfg, cfgInts, i, flagsReg) ?: continue
                            if (LayoutInputAnalyzer.isPasswordInputType(flags)) {
                                for (s in cfg.successors[i]) viewSeeds.add(s to recvReg)
                            }
                        }
                        (dc == "Landroid/accounts/AccountManager;" && mn == "getPassword") ||
                            (dc == "Ljava/net/PasswordAuthentication;" && mn == "getPassword") -> {
                            val res = getMoveResultRegister(instructions, i) ?: continue
                            if (i + 2 < instructions.size) directTextSeeds.add((i + 2) to res)
                        }
                    }
                }
            }
        }
        return viewSeeds to directTextSeeds
    }

    // ==================== Unified Forward CFG Taint Engine ====================

    /**
     * Configuration hooks for [propagateTaint] so callers share one CFG worklist engine while
     * customizing domain-specific sanitizers, sink checks, or extra call propagation.
     */
    data class TaintConfig(
        val propagateStringsAndBuilders: Boolean = true,
        val propagateNumericToString: Boolean = true,
        val propagateArraysAndCollections: Boolean = true,
        val propagateFilesAndUris: Boolean = false,
        val propagateJsonSerialization: Boolean = true,
        val propagateConstructorsToInstance: Boolean = false,
        val propagateFieldReadsFromTaintedReceiver: Boolean = false,
        val propagateViewGetText: Boolean = false,
        val propagateMultiHopHelpers: Boolean = true,
        val killOnCanonicalPathCheck: Boolean = false,
        val killOnCheckCastNotIn: Set<String> = emptySet(),
        val killReceiverOnMethods: Map<String, Set<String>> = emptyMap(),
        val excludeImplicitExceptionEdges: Boolean = false,
        val maxHelperDepth: Int = MAX_CALL_DEPTH,
        /**
         * Optional per-instruction callback executed before standard transfer:
         * returns `true` if the taint loop should stop early (e.g., sink hit).
         * May mutate [post] directly (e.g., to apply a sanitizer kill or extra taint) and invoke
         * [taintMoveResult] to taint the register written by the immediately following `MOVE_RESULT*`.
         */
        val onInstruction: ((idx: Int, ins: Instruction, pre: Set<Int>, post: MutableSet<Int>, taintMoveResult: () -> Unit) -> Boolean)? = null
    )

    /**
     * Run forward CFG taint propagation from [initialSeeds] (`(instructionIndex, register)` pairs)
     * across [instructions] using [cfg] and [config].
     *
     * Returns an array indexed by instruction index containing the set of tainted registers
     * entering each instruction (or null if no register is tainted at that instruction).
     */
    fun propagateTaint(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        initialSeeds: List<Pair<Int, Int>>,
        config: TaintConfig = TaintConfig(),
        depth: Int = 0,
        feasibleFlow: MethodCFG.FeasibleFlowResult? = null
    ): Array<Set<Int>?> {
        if (instructions.isEmpty() || initialSeeds.isEmpty()) return arrayOfNulls(instructions.size)

        val succEdges = when {
            feasibleFlow != null && config.excludeImplicitExceptionEdges -> feasibleFlow.feasibleNormalSuccessors
            feasibleFlow != null -> feasibleFlow.feasibleSuccessors
            config.excludeImplicitExceptionEdges -> cfg.normalSuccessors
            else -> cfg.successors
        }
        val canonPathRegs: Array<Set<Int>?>? by lazy(LazyThreadSafetyMode.NONE) {
            if (!config.killOnCanonicalPathCheck) null
            else computeCallResultTaint(instructions, cfg) { r ->
                (r.definingClass == "Ljava/io/File;" && (r.name == "getCanonicalPath" || r.name == "getCanonicalFile")) ||
                    (r.definingClass == "Ljava/nio/file/Path;" && (r.name == "normalize" || r.name == "toRealPath"))
            }
        }

        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)
        for ((idx, reg) in initialSeeds) {
            if (idx in instructions.indices && (feasibleFlow == null || feasibleFlow.reachable[idx])) {
                mergeIntSet(taintedAt, wl, inWl, idx, setOf(reg))
            }
        }

        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            val pre = taintedAt[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()

            var callbackTaintedMoveResult = false
            val preDestTainted = ins is OneRegisterInstruction && ins.registerA in post
            if (config.onInstruction?.invoke(idx, ins, pre, post) { callbackTaintedMoveResult = true } == true) {
                return Array(instructions.size) { taintedAt[it] }
            }
            val callbackAddedDest = ins is OneRegisterInstruction && !preDestTainted && ins.registerA in post

            when {
                // Moves: object, int/float, and wide (long/double)
                (DexUtils.isMoveObject(op) || DexUtils.isMoveInt(op) || isMoveWide(op)) &&
                    ins is TwoRegisterInstruction -> {
                    if (ins.registerB in pre) {
                        post.add(ins.registerA)
                    } else {
                        post.remove(ins.registerA)
                    }
                    if (isMoveWide(op)) post.remove(ins.registerA + 1)
                }

                // Numeric primitive casts (e.g. long-to-int, int-to-float, float-to-double)
                config.propagateNumericToString && isNumericCastOpcode(op) && ins is TwoRegisterInstruction -> {
                    if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
                    if (op.setsWideRegister()) post.remove(ins.registerA + 1)
                }

                // Field reads on tainted data-object receivers (e.g. loginData.password, point.x, msg.arg1)
                config.propagateFieldReadsFromTaintedReceiver &&
                    isIgetOpcode(op) && ins is TwoRegisterInstruction -> {
                    if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
                    if (op == Opcode.IGET_WIDE) post.remove(ins.registerA + 1)
                }

                // Message.obj / arg1 / arg2 field writes propagate taint onto the Message object
                isIputOpcode(op) && ins is TwoRegisterInstruction && ins is ReferenceInstruction -> {
                    val fRef = ins.reference as? FieldReference
                    if (fRef != null && fRef.definingClass == "Landroid/os/Message;" &&
                        (fRef.name == "obj" || fRef.name == "arg1" || fRef.name == "arg2") &&
                        ins.registerA in pre
                    ) {
                        post.add(ins.registerB)
                    }
                }

                // Array store: APUT* vVal, vArr, vIdx -> taint array container register
                config.propagateArraysAndCollections && isAputOpcode(op) && ins is ThreeRegisterInstruction -> {
                    if (ins.registerA in pre) post.add(ins.registerB)
                }

                // Array load: AGET* vDst, vArr, vIdx -> propagate array OR tainted-index lookup-table taint
                config.propagateArraysAndCollections && isAgetOpcode(op) && ins is ThreeRegisterInstruction -> {
                    if (ins.registerB in pre || ins.registerC in pre) post.add(ins.registerA) else post.remove(ins.registerA)
                    if (op == Opcode.AGET_WIDE) post.remove(ins.registerA + 1)
                }

                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val dc = ref.definingClass
                    val mn = ref.name
                    val isSt = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                    // Canonical-path prefix check sanitizer (handles direct String.startsWith/regionMatches,
                    // Path.startsWith, AND R8-obfuscated Kotlin StringsKt.startsWith wrappers)
                    if (config.killOnCanonicalPathCheck) {
                        val canonHere = canonPathRegs?.get(idx)
                        if (canonHere != null && canonHere.isNotEmpty()) {
                            val isPrefixCheckOnCanon = when {
                                (dc == "Ljava/lang/String;" && (mn == "startsWith" || mn == "regionMatches")) ||
                                    (dc == "Ljava/nio/file/Path;" && mn == "startsWith") ->
                                    DexUtils.getArgReg(ins, 0)?.let { it in canonHere } == true
                                !DexUtils.isFrameworkClass(dc) && ref.returnType == "Z" && depth < config.maxHelperDepth -> {
                                    val prefixParams = summarizeStringPrefixCheckParams(ref, depth + 1)
                                    prefixParams.any { w -> DexUtils.getArgReg(ins, w)?.let { it in canonHere } == true }
                                }
                                else -> false
                            }
                            if (isPrefixCheckOnCanon) {
                                post.clear()
                                continue
                            }
                        }
                    }

                    var propagatedResult = callbackTaintedMoveResult

                    // Object/Collection/Array.clone()
                    if (!propagatedResult && mn == "clone" && ref.parameterTypes.isEmpty() && !isSt &&
                        DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                    ) {
                        propagatedResult = true
                    }

                    // ByteArrayOutputStream / StringWriter / CharArrayWriter
                    if (config.propagateStringsAndBuilders &&
                        (dc == "Ljava/io/ByteArrayOutputStream;" || dc == "Ljava/io/StringWriter;" ||
                            dc == "Ljava/io/CharArrayWriter;")
                    ) {
                        val recv = DexUtils.getArgReg(ins, 0)
                        if (recv != null) {
                            when (mn) {
                                "write", "append" -> if (hasAnyRegIn(ins, pre, 1)) post.add(recv)
                                "toString", "toByteArray", "toCharArray" -> if (recv in pre) propagatedResult = true
                            }
                        }
                    }

                    // Pattern.matcher(input) -> Matcher.group(...) & Formatter.format(...)
                    if (config.propagateStringsAndBuilders) {
                        if (dc == "Ljava/util/regex/Pattern;" && mn == "matcher" &&
                            DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                        ) {
                            propagatedResult = true
                        } else if (dc == "Ljava/util/regex/Matcher;" &&
                            (mn == "group" || mn == "replaceAll" || mn == "replaceFirst") &&
                            DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                        ) {
                            propagatedResult = true
                        } else if (dc == "Ljava/util/Formatter;" && mn == "format" && hasAnyRegIn(ins, pre, 1)) {
                            DexUtils.getArgReg(ins, 0)?.let { post.add(it) }
                            propagatedResult = true
                        }
                    }

                    // Throwable.<init>(msg/cause) & Throwable.getMessage()/getLocalizedMessage()/getCause()
                    if (mn == "<init>" && isThrowableClass(dc) && hasAnyRegIn(ins, pre, 1)) {
                        DexUtils.getArgReg(ins, 0)?.let { post.add(it) }
                    } else if (!propagatedResult &&
                        (mn == "getMessage" || mn == "getLocalizedMessage" || mn == "getCause") &&
                        ref.parameterTypes.isEmpty() && !isSt &&
                        DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                    ) {
                        propagatedResult = true
                    }

                    // System.arraycopy & Arrays.toString / deepToString
                    if (config.propagateArraysAndCollections) {
                        if (dc == "Ljava/lang/System;" && mn == "arraycopy" && ref.parameterTypes.size == 5) {
                            val srcReg = DexUtils.getArgReg(ins, 0)
                            val dstReg = DexUtils.getArgReg(ins, 2)
                            if (srcReg != null && dstReg != null && srcReg in pre) post.add(dstReg)
                        } else if (!propagatedResult && dc == "Ljava/util/Arrays;" &&
                            (mn == "toString" || mn == "deepToString") &&
                            DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                        ) {
                            propagatedResult = true
                        }
                    }

                    // StringBuilder / StringBuffer
                    if (config.propagateStringsAndBuilders &&
                        (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;")
                    ) {
                        when (mn) {
                            "<init>", "append", "insert" -> {
                                val recv = DexUtils.getArgReg(ins, 0)
                                if (recv != null && hasAnyRegIn(ins, pre, 0)) {
                                    post.add(recv)
                                    if (mn != "<init>") propagatedResult = true
                                }
                            }
                            "toString", "reverse", "substring", "subSequence" -> {
                                if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) {
                                    propagatedResult = true
                                }
                            }
                        }
                    }

                    // String / CharSequence / Editable / View.getText operations
                    if (!propagatedResult && config.propagateStringsAndBuilders) {
                        when {
                            dc == "Ljava/lang/String;" && mn == "<init>" -> {
                                val recv = DexUtils.getArgReg(ins, 0)
                                if (recv != null && hasAnyRegIn(ins, pre, 1)) post.add(recv)
                            }
                            dc == "Ljava/lang/String;" && mn == "getChars" && ref.parameterTypes.size == 4 -> {
                                val recv = DexUtils.getArgReg(ins, 0)
                                val dst = DexUtils.getArgReg(ins, 3)
                                if (recv != null && dst != null && recv in pre) post.add(dst)
                            }
                            dc == "Ljava/lang/String;" && (mn in STRING_PROPAGATING_METHODS || mn == "copyValueOf") -> {
                                if (hasAnyRegIn(ins, pre, 0)) propagatedResult = true
                            }
                            (dc == "Ljava/lang/CharSequence;" || dc == "Landroid/text/Editable;" ||
                                dc == "Landroid/text/SpannableStringBuilder;") &&
                                (mn == "toString" || mn == "subSequence") -> {
                                if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) propagatedResult = true
                            }
                            config.propagateViewGetText && mn == "getText" && ref.parameterTypes.isEmpty() && !isSt &&
                                (dc == "Landroid/widget/EditText;" || dc == "Landroid/widget/TextView;" ||
                                    dc == "Lcom/google/android/material/textfield/TextInputEditText;" ||
                                    dc == "Landroidx/appcompat/widget/AppCompatEditText;" ||
                                    isSubclassOf(dc, "Landroid/widget/EditText;")) -> {
                                if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) propagatedResult = true
                            }
                            mn == "toString" && ref.parameterTypes.isEmpty() && !isSt -> {
                                if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) propagatedResult = true
                            }
                        }
                    }

                    // Numeric-to-string / string-to-numeric / boxing / unboxing conversions
                    if (!propagatedResult && config.propagateNumericToString) {
                        if ((dc in BOXED_NUMBER_CLASSES &&
                                (mn == "toString" || mn == "valueOf" || mn.endsWith("Value") || mn.startsWith("parse") ||
                                    mn == "toHexString" || mn == "toOctalString" || mn == "toBinaryString" ||
                                    mn == "toUnsignedString")) ||
                            (dc == "Ljava/lang/String;" && mn == "valueOf")
                        ) {
                            if (hasAnyRegIn(ins, pre, 0)) propagatedResult = true
                        }
                    }

                    // Collections / Maps / Bundles / ContentValues / Iterators / Parcel / Intent / Message / InputStream
                    if (!propagatedResult && config.propagateArraysAndCollections) {
                        when {
                            dc in COLLECTION_CONTAINER_CLASSES && mn in COLLECTION_MUTATE_METHODS -> {
                                val recv = DexUtils.getArgReg(ins, 0)
                                if (recv != null && hasAnyRegIn(ins, pre, 1)) post.add(recv)
                            }
                            dc in COLLECTION_CONTAINER_CLASSES && mn in COLLECTION_READ_METHODS -> {
                                if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) propagatedResult = true
                            }
                            dc == "Ljava/util/Iterator;" && mn == "next" -> {
                                if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) propagatedResult = true
                            }
                            dc in MAP_BUNDLE_CONTAINER_CLASSES && mn in MAP_MUTATE_METHODS -> {
                                val recv = DexUtils.getArgReg(ins, 0)
                                val startArg = if (mn == "putAll") 1 else 2
                                if (recv != null && hasAnyRegIn(ins, pre, startArg)) post.add(recv)
                            }
                            dc in MAP_BUNDLE_CONTAINER_CLASSES && mn in MAP_READ_METHODS -> {
                                if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) propagatedResult = true
                            }
                            dc == "Landroid/content/Intent;" &&
                                (mn == "setAction" || mn == "setData" || mn == "setType" || mn == "setDataAndType" || mn == "putExtra" || mn == "putExtras") -> {
                                val recv = DexUtils.getArgReg(ins, 0)
                                val startArg = if (mn == "putExtra") 2 else 1
                                if (recv != null && hasAnyRegIn(ins, pre, startArg)) {
                                    post.add(recv)
                                    if (ref.returnType == "Landroid/content/Intent;") propagatedResult = true
                                }
                            }
                            dc == "Landroid/content/Intent;" &&
                                (mn == "getAction" || mn == "getData" || mn == "getDataString" || mn == "getType" ||
                                    mn == "getExtras" || (mn.startsWith("get") && mn.endsWith("Extra"))) -> {
                                if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) propagatedResult = true
                            }
                            dc == "Landroid/os/Message;" && mn == "obtain" -> {
                                if (hasAnyRegIn(ins, pre, 0)) propagatedResult = true
                            }
                            mn == "obtainMessage" &&
                                (dc == "Landroid/os/Handler;" || isSubclassOf(dc, "Landroid/os/Handler;")) -> {
                                if (hasAnyRegIn(ins, pre, 1)) propagatedResult = true
                            }
                            dc == "Landroid/os/Message;" && mn == "setData" -> {
                                val recv = DexUtils.getArgReg(ins, 0)
                                if (recv != null && hasAnyRegIn(ins, pre, 1)) post.add(recv)
                            }
                            dc == "Landroid/os/Message;" && mn == "getData" -> {
                                if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) propagatedResult = true
                            }
                            dc == "Landroid/os/Parcel;" && mn.startsWith("write") -> {
                                val recv = DexUtils.getArgReg(ins, 0)
                                if (recv != null && hasAnyRegIn(ins, pre, 1)) post.add(recv)
                            }
                            dc == "Landroid/os/Parcel;" && (mn.startsWith("read") || mn == "marshall" || mn == "unmarshall") -> {
                                if (mn == "unmarshall") {
                                    val recv = DexUtils.getArgReg(ins, 0)
                                    if (recv != null && hasAnyRegIn(ins, pre, 1)) post.add(recv)
                                } else if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) {
                                    propagatedResult = true
                                }
                            }
                            (dc == "Ljava/io/FileInputStream;" || dc == "Ljava/io/InputStream;" ||
                                dc == "Ljava/io/BufferedInputStream;" || dc == "Ljava/io/DataInputStream;" ||
                                dc == "Ljava/io/Reader;" || dc == "Ljava/io/BufferedReader;" || dc == "Ljava/io/InputStreamReader;") -> {
                                when (mn) {
                                    "<init>" -> {
                                        val recv = DexUtils.getArgReg(ins, 0)
                                        if (recv != null && hasAnyRegIn(ins, pre, 1)) post.add(recv)
                                    }
                                    "read" -> {
                                        if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) {
                                            // fis.read(byte[] buf) taints buf!
                                            if (ref.parameterTypes.isNotEmpty() &&
                                                (ref.parameterTypes[0].toString() == "[B" || ref.parameterTypes[0].toString() == "[C")
                                            ) {
                                                DexUtils.getArgReg(ins, 1)?.let { post.add(it) }
                                            }
                                            propagatedResult = true
                                        }
                                    }
                                    "readLine", "readUTF" -> {
                                        if (DexUtils.getArgReg(ins, 0)?.let { it in pre } == true) propagatedResult = true
                                    }
                                }
                            }
                        }
                    }

                    // java.net.URL.<init>(...) -> taints URL receiver
                    if (dc == "Ljava/net/URL;" && mn == "<init>" && hasAnyRegIn(ins, pre, 1)) {
                        DexUtils.getArgReg(ins, 0)?.let { post.add(it) }
                    }

                    // File / Uri wrappers
                    if (!propagatedResult && config.propagateFilesAndUris) {
                        when {
                            dc == "Ljava/io/File;" && mn == "<init>" -> {
                                val recv = DexUtils.getArgReg(ins, 0)
                                if (recv != null && hasAnyRegIn(ins, pre, 1)) post.add(recv)
                            }
                            (dc == "Ljava/io/File;" && mn in setOf("getPath", "getAbsolutePath", "getCanonicalPath", "toString")) ||
                                (dc == "Landroid/net/Uri;" && mn in setOf("fromFile", "parse", "toString", "getPath", "getEncodedPath", "getLastPathSegment", "getQueryParameter")) -> {
                                if (hasAnyRegIn(ins, pre, 0)) propagatedResult = true
                            }
                        }
                    }

                    // JSON serialization bridges (e.g. Gson.toJson / Gson.fromJson / Jackson)
                    if (!propagatedResult && config.propagateJsonSerialization) {
                        if ((dc == "Lcom/google/gson/Gson;" && (mn == "toJson" || mn == "fromJson")) ||
                            (dc == "Lcom/fasterxml/jackson/databind/ObjectMapper;" &&
                                (mn == "writeValueAsString" || mn == "readValue")) ||
                            (dc == "Lorg/json/JSONObject;" && (mn == "put" || mn == "toString" || mn == "getString" || mn == "optString"))
                        ) {
                            if (dc == "Lorg/json/JSONObject;" && mn == "put") {
                                val recv = DexUtils.getArgReg(ins, 0)
                                if (recv != null && hasAnyRegIn(ins, pre, 2)) post.add(recv)
                            } else if (hasAnyRegIn(ins, pre, if (isSt) 0 else 1) ||
                                (dc == "Lorg/json/JSONObject;" && DexUtils.getArgReg(ins, 0)?.let { it in pre } == true)
                            ) {
                                propagatedResult = true
                            }
                        }
                    }

                    // Data-object constructors: new LoginData(email, taintedPassword) -> taints constructed object
                    if (config.propagateConstructorsToInstance && mn == "<init>" &&
                        (!DexUtils.isFrameworkClass(dc) || dc == "Landroid/graphics/PointF;" || dc == "Landroid/graphics/Point;")
                    ) {
                        val recv = DexUtils.getArgReg(ins, 0)
                        if (recv != null && hasAnyRegIn(ins, pre, 1)) {
                            post.add(recv)
                        }
                    }

                    // Multi-hop app helper propagation via cached ParamToReturnSummary (path-sanitized when killOnCanonicalPathCheck)
                    if (!propagatedResult && config.propagateMultiHopHelpers &&
                        depth < config.maxHelperDepth &&
                        !DexUtils.isFrameworkClass(dc) && mn != "<init>" && ref.returnType != "V"
                    ) {
                        val retWords = if (config.killOnCanonicalPathCheck) {
                            summarizePathParamToReturn(ref, depth + 1)
                        } else {
                            summarizeParamToReturn(ref, depth + 1)
                        }
                        if (retWords.any { w -> DexUtils.getArgReg(ins, w)?.let { it in pre } == true }) {
                            propagatedResult = true
                        }
                    }

                    if (propagatedResult) {
                        val res = getMoveResultRegister(instructions, idx)
                        if (res != null && idx + 2 < instructions.size) {
                            mergeIntSet(taintedAt, wl, inWl, idx + 2, post + res)
                        }
                    }
                }
            }

            // Kill overwritten register unless explicitly handled above
            val handledWrite = DexUtils.isMoveObject(op) || DexUtils.isMoveInt(op) || isMoveWide(op) ||
                (config.propagateNumericToString && isNumericCastOpcode(op)) ||
                (config.propagateArraysAndCollections && isAgetOpcode(op)) ||
                (config.propagateFieldReadsFromTaintedReceiver && isIgetOpcode(op))
            if (!handledWrite && !callbackAddedDest && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
                if (op.setsWideRegister()) post.remove(ins.registerA + 1)
            }

            if (post.isEmpty()) continue
            if (op == Opcode.THROW && ins is OneRegisterInstruction && ins.registerA in pre) {
                for (s in succEdges[idx]) {
                    val hIns = if (s in instructions.indices) instructions[s] else null
                    if (hIns != null && hIns.opcode == Opcode.MOVE_EXCEPTION && hIns is OneRegisterInstruction) {
                        for (afterMoveEx in succEdges[s]) {
                            mergeIntSet(taintedAt, wl, inWl, afterMoveEx, post + hIns.registerA)
                        }
                    } else {
                        mergeIntSet(taintedAt, wl, inWl, s, post)
                    }
                }
                continue
            }
            for (s in succEdges[idx]) {
                mergeIntSet(taintedAt, wl, inWl, s, post)
            }
        }

        return Array(instructions.size) { taintedAt[it] }
    }

    // ==================== Recursive Multi-Hop Method Summaries ====================

    /**
     * Summarize which parameter words of [ref] flow into a `RETURN*` instruction via CFG dataflow
     * (recursively across app callees, cycle-safe, no method-size cutoff).
     */
    fun summarizeParamToReturn(ref: MethodReference, depth: Int = 0): Set<Int> {
        if (depth > MAX_CALL_DEPTH) return emptySet()
        val key = methodRefKey(ref)
        paramToReturnCache[key]?.let { return it }
        if (!paramToReturnInProgress.add(key)) return emptySet()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptySet<Int>().also { paramToReturnCache[key] = it }
            val impl = method.implementation
                ?: return emptySet<Int>().also { paramToReturnCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty() || method.returnType == "V") {
                return emptySet<Int>().also { paramToReturnCache[key] = it }
            }

            val wordToReg = parameterWordToReg(method, impl)
            if (wordToReg.isEmpty()) return emptySet<Int>().also { paramToReturnCache[key] = it }
            val cfg = getMethodContext(method)!!.cfg
            val flowingWords = linkedSetOf<Int>()

            for ((word, reg) in wordToReg) {
                var reachedReturn = false
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to reg),
                    config = TaintConfig(
                        propagateFilesAndUris = true,
                        propagateConstructorsToInstance = true,
                        maxHelperDepth = MAX_CALL_DEPTH,
                        onInstruction = { _, ins, pre, _, _ ->
                            if (isReturnValueOpcode(ins.opcode) && ins is OneRegisterInstruction && ins.registerA in pre) {
                                reachedReturn = true
                                true
                            } else false
                        }
                    ),
                    depth = depth
                )
                if (reachedReturn) flowingWords.add(word)
            }
            return flowingWords.also { paramToReturnCache[key] = it }
        } finally {
            paramToReturnInProgress.remove(key)
        }
    }

    /**
     * Path-traversal-aware variant of [summarizeParamToReturn]: kills propagation along any CFG path
     * that validates `File.getCanonicalPath()` / `Path.normalize()` against a prefix via `startsWith`
     * / `regionMatches` (directly or through R8-obfuscated Kotlin `StringsKt.startsWith` helpers).
     */
    fun summarizePathParamToReturn(ref: MethodReference, depth: Int = 0): Set<Int> {
        if (depth > MAX_CALL_DEPTH) return emptySet()
        val key = methodRefKey(ref)
        pathParamToReturnCache[key]?.let { return it }
        if (!pathParamToReturnInProgress.add(key)) return emptySet()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptySet<Int>().also { pathParamToReturnCache[key] = it }
            val impl = method.implementation
                ?: return emptySet<Int>().also { pathParamToReturnCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty() || method.returnType == "V") {
                return emptySet<Int>().also { pathParamToReturnCache[key] = it }
            }

            val wordToReg = parameterWordToReg(method, impl)
            if (wordToReg.isEmpty()) return emptySet<Int>().also { pathParamToReturnCache[key] = it }
            val cfg = getMethodContext(method)!!.cfg
            val flowingWords = linkedSetOf<Int>()

            for ((word, reg) in wordToReg) {
                var reachedReturn = false
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to reg),
                    config = TaintConfig(
                        propagateFilesAndUris = true,
                        propagateConstructorsToInstance = true,
                        killOnCanonicalPathCheck = true,
                        maxHelperDepth = MAX_CALL_DEPTH,
                        onInstruction = { _, ins, pre, _, _ ->
                            if (isReturnValueOpcode(ins.opcode) && ins is OneRegisterInstruction && ins.registerA in pre) {
                                reachedReturn = true
                                true
                            } else false
                        }
                    ),
                    depth = depth
                )
                if (reachedReturn) flowingWords.add(word)
            }
            return flowingWords.also { pathParamToReturnCache[key] = it }
        } finally {
            pathParamToReturnInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary identifying which `String` parameter words of a boolean helper [ref]
     * flow into `String.startsWith` / `String.regionMatches` / `Path.startsWith` (e.g. Kotlin's
     * `StringsKt.startsWith`, even when R8-obfuscated to `Lms7;->Q(String, String, Z)Z`).
     */
    fun summarizeStringPrefixCheckParams(ref: MethodReference, depth: Int = 0): Set<Int> {
        if (depth > MAX_CALL_DEPTH || ref.returnType != "Z") return emptySet()
        val key = methodRefKey(ref)
        stringPrefixCheckCache[key]?.let { return it }
        if (!stringPrefixCheckInProgress.add(key)) return emptySet()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptySet<Int>().also { stringPrefixCheckCache[key] = it }
            val impl = method.implementation
                ?: return emptySet<Int>().also { stringPrefixCheckCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptySet<Int>().also { stringPrefixCheckCache[key] = it }

            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val stringParams = mutableListOf<Pair<Int, Int>>()
            var w = if (mStatic) 0 else 1
            for (pt in method.parameterTypes) {
                val s = pt.toString()
                if (s == "Ljava/lang/String;" || s == "Ljava/lang/CharSequence;") {
                    wordToReg[w]?.let { stringParams.add(w to it) }
                }
                w += if (s == "J" || s == "D") 2 else 1
            }
            if (stringParams.isEmpty()) return emptySet<Int>().also { stringPrefixCheckCache[key] = it }

            val cfg = getMethodContext(method)!!.cfg
            val result = linkedSetOf<Int>()
            for ((word, reg) in stringParams) {
                var matched = false
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to reg),
                    config = TaintConfig(
                        propagateStringsAndBuilders = false,
                        propagateNumericToString = false,
                        propagateArraysAndCollections = false,
                        propagateJsonSerialization = false,
                        propagateMultiHopHelpers = false,
                        onInstruction = { _, ins, pre, _, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            val dc = mRef.definingClass
                            val mn = mRef.name
                            if (((dc == "Ljava/lang/String;" && (mn == "startsWith" || mn == "regionMatches")) ||
                                    (dc == "Ljava/nio/file/Path;" && mn == "startsWith")) &&
                                DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                            ) {
                                matched = true
                                return@TaintConfig true
                            }
                            if (!DexUtils.isFrameworkClass(dc) && mRef.returnType == "Z" && depth < MAX_CALL_DEPTH) {
                                val sub = summarizeStringPrefixCheckParams(mRef, depth + 1)
                                if (sub.any { sw -> DexUtils.getArgReg(ins, sw)?.let { it in pre } == true }) {
                                    matched = true
                                    return@TaintConfig true
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
                if (matched) result.add(word)
            }
            return result.also { stringPrefixCheckCache[key] = it }
        } finally {
            stringPrefixCheckInProgress.remove(key)
        }
    }

    /**
     * Recursive CFG summary identifying which app instance/static fields (`"Lcls;->fld"`) read inside
     * [ref] (directly via `IGET*`/`SGET*` or through nested field-getter helpers such as
     * `user.getPwd().getPassword()`) flow to a `RETURN*` instruction.
     */
    fun summarizeFieldGetter(ref: MethodReference, depth: Int = 0): Set<String> {
        if (depth > MAX_CALL_DEPTH || ref.returnType == "V") return emptySet()
        val key = methodRefKey(ref)
        fieldGetterCache[key]?.let { return it }
        if (!fieldGetterInProgress.add(key)) return emptySet()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptySet<String>().also { fieldGetterCache[key] = it }
            val impl = method.implementation
                ?: return emptySet<String>().also { fieldGetterCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptySet<String>().also { fieldGetterCache[key] = it }

            val cfg = getMethodContext(method)!!.cfg
            val seedsByField = mutableMapOf<String, MutableList<Pair<Int, Int>>>()

            for ((i, ins) in instrs.withIndex()) {
                when {
                    (isIgetOpcode(ins.opcode) || isSgetOpcode(ins.opcode)) &&
                        ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                        val fRef = ins.reference as? FieldReference ?: continue
                        if (!DexUtils.isFrameworkClass(fRef.definingClass)) {
                            val fKey = canonicalFieldKey(fRef.definingClass, fRef.name)
                            for (s in cfg.successors[i]) {
                                seedsByField.getOrPut(fKey) { mutableListOf() }.add(s to ins.registerA)
                            }
                        }
                    }
                    ins is ReferenceInstruction && ins.reference is MethodReference -> {
                        val mRef = ins.reference as MethodReference
                        if (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.returnType != "V" && depth < MAX_CALL_DEPTH) {
                            val subFields = summarizeFieldGetter(mRef, depth + 1)
                            if (subFields.isNotEmpty()) {
                                val res = getMoveResultRegister(instrs, i) ?: continue
                                if (i + 2 < instrs.size) {
                                    for (fk in subFields) {
                                        seedsByField.getOrPut(fk) { mutableListOf() }.add((i + 2) to res)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (seedsByField.isEmpty()) return emptySet<String>().also { fieldGetterCache[key] = it }

            val returnedFields = linkedSetOf<String>()
            for ((fKey, seeds) in seedsByField) {
                var reachedReturn = false
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = seeds,
                    config = TaintConfig(
                        propagateFieldReadsFromTaintedReceiver = true,
                        propagateConstructorsToInstance = true,
                        onInstruction = { _, ins, pre, _, _ ->
                            if (isReturnValueOpcode(ins.opcode) && ins is OneRegisterInstruction && ins.registerA in pre) {
                                reachedReturn = true
                                true
                            } else false
                        }
                    ),
                    depth = depth
                )
                if (reachedReturn) returnedFields.add(fKey)
            }
            return returnedFields.also { fieldGetterCache[key] = it }
        } finally {
            fieldGetterInProgress.remove(key)
        }
    }

    /**
     * Summarize which parameters of app method [ref] (constructor `<init>`, javac synthetic
     * `access$*` setter, or field-setter helper) flow into `IPUT*`/`SPUT*` fields directly or
     * recursively through nested constructors and app setter callees.
     *
     * Enables tracking captured password Views & sensitive values across D8 synthetic lambdas
     * (`f$0`, `f$1`), anonymous inner classes (javac `access$002`), ViewBinding, DataBinding,
     * data objects (`LoginData` / `User`), and setter helpers.
     */
    fun summarizeFieldWrites(ref: MethodReference, depth: Int = 0): Map<Int, Set<String>> {
        if (depth > MAX_CALL_DEPTH) return emptyMap()
        val key = methodRefKey(ref)
        fieldWritesCache[key]?.let { return it }
        if (!fieldWritesInProgress.add(key)) return emptyMap()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptyMap<Int, Set<String>>().also { fieldWritesCache[key] = it }
            val impl = method.implementation
                ?: return emptyMap<Int, Set<String>>().also { fieldWritesCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptyMap<Int, Set<String>>().also { fieldWritesCache[key] = it }

            val hasFieldWriteOrAppCall = instrs.any { ins ->
                isIputOpcode(ins.opcode) || isSputOpcode(ins.opcode) ||
                    (ins is ReferenceInstruction && ins.reference is MethodReference &&
                        !DexUtils.isFrameworkClass((ins.reference as MethodReference).definingClass))
            }
            if (!hasFieldWriteOrAppCall) return emptyMap<Int, Set<String>>().also { fieldWritesCache[key] = it }

            val isStatic = (method.accessFlags and 0x0008) != 0
            val wordToReg = parameterWordToReg(method, impl)
            val mCtx = getMethodContext(method) ?: return emptyMap<Int, Set<String>>().also { fieldWritesCache[key] = it }
            val cfg = mCtx.cfg
            val cfgStrings = mCtx.cfgStrings
            val feasibleFlow = if (depth == 0) mCtx.feasibleFlow else computeFeasibleFlow(instrs, cfg, depth)
            val selfTagConst = if (!isStatic && method.name == "<init>") {
                summarizeDiscriminantInit(ref)?.let { di ->
                    di.constTag?.let { normalizeDiscriminantTag(di.fieldInfo, it) }
                }
            } else null
            val selfTagAtInstr = if (!isStatic && method.name != "<init>") {
                mCtx.thisDiscriminant?.thisTagAtInstr
            } else null

            val result = mutableMapOf<Int, MutableSet<String>>()
            for ((word, reg) in wordToReg) {
                if (!isStatic && word == 0) continue // skip `this`
                val heapRes = heapEngine.propagate(
                    method = method,
                    impl = impl,
                    instructions = instrs,
                    cfg = cfg,
                    cfgStrings = cfgStrings,
                    feasibleFlow = feasibleFlow,
                    initialSeeds = listOf(0 to reg),
                    config = TaintConfig(
                        propagateStringsAndBuilders = true,
                        propagateNumericToString = true,
                        propagateArraysAndCollections = true,
                        propagateConstructorsToInstance = true,
                        propagateFieldReadsFromTaintedReceiver = true
                    ),
                    depth = depth,
                    thisTagConst = selfTagConst,
                    thisTagAtInstr = selfTagAtInstr
                )
                if (heapRes.fieldWrites.isNotEmpty()) {
                    val bucket = result.getOrPut(word) { linkedSetOf() }
                    for (fw in heapRes.fieldWrites) {
                        bucket.add(fw.fieldKey)
                    }
                }
            }
            return result.also { fieldWritesCache[key] = it }
        } finally {
            fieldWritesInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary of a source helper taking an `Intent`, `Uri`, or `Bundle` parameter
     * and returning tainted `String` or `File` data extracted from it (killed by `File.getName()`
     * or canonical-path prefix validation).
     */
    fun summarizeSourceHelper(ref: MethodReference, depth: Int = 0): Pair<Int, String>? {
        if (depth > MAX_CALL_DEPTH) return null
        val key = methodRefKey(ref)
        if (key in sourceHelperCache) return sourceHelperCache[key]
        if (!sourceHelperInProgress.add(key)) return null

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return null.also { sourceHelperCache[key] = null }
            val impl = method.implementation ?: return null.also { sourceHelperCache[key] = null }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return null.also { sourceHelperCache[key] = null }

            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val candidateParams = mutableListOf<Pair<Int, Int>>() // (word, reg)
            var w = if (mStatic) 0 else 1
            for (pt in method.parameterTypes) {
                val s = pt.toString()
                if (s == "Landroid/content/Intent;" || s == "Landroid/net/Uri;" ||
                    s == "Landroid/os/Bundle;" || s == "Landroid/os/BaseBundle;"
                ) {
                    wordToReg[w]?.let { candidateParams.add(w to it) }
                }
                w += if (s == "J" || s == "D") 2 else 1
            }
            if (candidateParams.isEmpty()) return null.also { sourceHelperCache[key] = null }

            val cfg = getMethodContext(method)!!.cfg
            for ((callerWord, pReg) in candidateParams) {
                // Stage 1: track the Intent/Uri/Bundle parameter to any extractor call (direct or recursive)
                val carrierAt = propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateStringsAndBuilders = false,
                        propagateNumericToString = false,
                        propagateArraysAndCollections = true,
                        propagateFilesAndUris = false,
                        propagateJsonSerialization = false,
                        propagateMultiHopHelpers = true,
                        onInstruction = { _, ins, pre, _, taintMoveResult ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                            if (mRef != null) {
                                val dc = mRef.definingClass
                                val mn = mRef.name
                                if ((dc == "Landroid/content/Intent;" && (mn == "getData" || mn == "getExtras" || mn == "getParcelableExtra")) ||
                                    (dc == "Landroid/content/ContentResolver;" && mn == "query")
                                ) {
                                    if (hasAnyRegIn(ins, pre, 0)) taintMoveResult()
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )

                // Seed extracted value registers
                val extractedSeeds = mutableListOf<Pair<Int, Int>>()
                for ((i, ins) in instrs.withIndex()) {
                    val cPre = carrierAt[i] ?: continue
                    val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    val dc = mRef.definingClass
                    val mn = mRef.name
                    val isDirectExtractor = (
                        (dc == "Landroid/content/Intent;" && mn in INTENT_DATA_SOURCES) ||
                            ((dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                                mn in setOf("get", "getString", "getCharSequence", "getParcelable", "getSerializable")) ||
                            (dc == "Landroid/net/Uri;" && mn in URI_INCOMING_SOURCES) ||
                            (dc == "Landroid/database/Cursor;" && mn == "getString")
                        ) && hasAnyRegIn(ins, cPre, 0)

                    val isRecursiveExtractor = !isDirectExtractor && !DexUtils.isFrameworkClass(dc) &&
                        (mRef.returnType == "Ljava/lang/String;" || mRef.returnType == "Ljava/io/File;") &&
                        summarizeSourceHelper(mRef, depth + 1)?.let { sub ->
                            DexUtils.getArgReg(ins, sub.first)?.let { it in cPre } == true
                        } == true

                    if (isDirectExtractor || isRecursiveExtractor) {
                        val res = getMoveResultRegister(instrs, i) ?: continue
                        if (i + 2 < instrs.size) extractedSeeds.add((i + 2) to res)
                    }
                }
                if (extractedSeeds.isEmpty()) continue

                // Stage 2: verify extracted value actually flows to RETURN_OBJECT (killed by File.getName or canonical check)
                var returnsTainted = false
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = extractedSeeds,
                    config = TaintConfig(
                        propagateFilesAndUris = true,
                        killOnCanonicalPathCheck = true,
                        onInstruction = { _, ins, pre, _, _ ->
                            if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction && ins.registerA in pre) {
                                returnsTainted = true
                                return@TaintConfig true
                            }
                            false
                        }
                    ),
                    depth = depth
                )
                if (returnsTainted) {
                    return (callerWord to ref.name).also { sourceHelperCache[key] = it }
                }
            }
            return null.also { sourceHelperCache[key] = null }
        } finally {
            sourceHelperInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary of a file-write sink helper taking a `File`, `String`, or `Uri` parameter.
     * Uses exact CFG canonical-path sanitization (including R8-obfuscated prefix checks) and `cfgInts`
     * `MODE_READ_ONLY` filtering.
     */
    fun summarizeFileSinkHelper(ref: MethodReference, depth: Int = 0): Pair<Int, String>? {
        if (depth > MAX_CALL_DEPTH) return null
        val key = methodRefKey(ref)
        if (key in fileSinkHelperCache) return fileSinkHelperCache[key]
        if (!fileSinkHelperInProgress.add(key)) return null

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return null.also { fileSinkHelperCache[key] = null }
            val impl = method.implementation ?: return null.also { fileSinkHelperCache[key] = null }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return null.also { fileSinkHelperCache[key] = null }

            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val candidateParams = mutableListOf<Pair<Int, Int>>()
            var w = if (mStatic) 0 else 1
            for (pt in method.parameterTypes) {
                val s = pt.toString()
                if (s == "Ljava/io/File;" || s == "Ljava/lang/String;" || s == "Landroid/net/Uri;") {
                    wordToReg[w]?.let { candidateParams.add(w to it) }
                }
                w += if (s == "J" || s == "D") 2 else 1
            }
            if (candidateParams.isEmpty()) return null.also { fileSinkHelperCache[key] = null }

            val mCtx = getMethodContext(method)!!
            val cfg = mCtx.cfg
            val helperCfgInts by lazy(LazyThreadSafetyMode.NONE) { mCtx.cfgInts }

            for ((callerWord, pReg) in candidateParams) {
                var hitSink: String? = null
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateFilesAndUris = true,
                        killOnCanonicalPathCheck = true,
                        onInstruction = { idx, ins, pre, _, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            val dc = mRef.definingClass
                            val mn = mRef.name
                            val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE

                            val intsHere = if (dc == "Landroid/os/ParcelFileDescriptor;" && mn == "open") {
                                helperCfgInts[idx]
                            } else null
                            val direct = checkDirectFileWriteSink(ins, mRef, isSt, pre, intsHere)
                            if (direct != null) {
                                hitSink = direct
                                return@TaintConfig true
                            }

                            if (!DexUtils.isFrameworkClass(dc) && depth < MAX_CALL_DEPTH) {
                                val sub = summarizeFileSinkHelper(mRef, depth + 1)
                                if (sub != null && DexUtils.getArgReg(ins, sub.first)?.let { it in pre } == true) {
                                    hitSink = sub.second
                                    return@TaintConfig true
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
                if (hitSink != null) {
                    return (callerWord to hitSink!!).also { fileSinkHelperCache[key] = it }
                }
            }
            return null.also { fileSinkHelperCache[key] = null }
        } finally {
            fileSinkHelperInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary proving a `Uri` parameter flows unsanitized (without `Uri.getScheme()` /
     * `Uri.getAuthority()` validation on that `Uri`) into `ContentResolver.openInputStream(uri)` AND
     * an external storage directory (`getExternalCacheDir` / `getExternalFilesDir` / `Environment.getExternalStorage*`)
     * flows into `FileOutputStream` / `ContentResolver.openOutputStream` in the same method (or recursive callee).
     */
    fun summarizeExternalCopyHelper(ref: MethodReference, depth: Int = 0): Int? {
        if (depth > MAX_CALL_DEPTH) return null
        val key = methodRefKey(ref)
        if (key in extCopyHelperCache) return extCopyHelperCache[key]
        if (!extCopyHelperInProgress.add(key)) return null

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return null.also { extCopyHelperCache[key] = null }
            val impl = method.implementation ?: return null.also { extCopyHelperCache[key] = null }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return null.also { extCopyHelperCache[key] = null }

            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val uriParams = mutableListOf<Pair<Int, Int>>()
            var w = if (mStatic) 0 else 1
            for (pt in method.parameterTypes) {
                val s = pt.toString()
                if (s == "Landroid/net/Uri;") wordToReg[w]?.let { uriParams.add(w to it) }
                w += if (s == "J" || s == "D") 2 else 1
            }
            if (uriParams.isEmpty()) return null.also { extCopyHelperCache[key] = null }

            val cfg = getMethodContext(method)!!.cfg

            // Check whether external storage dir actually flows via CFG into FileOutputStream / openOutputStream
            val extDirSeeds = mutableListOf<Pair<Int, Int>>()
            for ((i, ins) in instrs.withIndex()) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (isExternalStorageApi(mRef.definingClass, mRef.name)) {
                    val res = getMoveResultRegister(instrs, i) ?: continue
                    if (i + 2 < instrs.size) extDirSeeds.add((i + 2) to res)
                }
            }
            var extDirReachesOutputStream = false
            if (extDirSeeds.isNotEmpty()) {
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = extDirSeeds,
                    config = TaintConfig(
                        propagateFilesAndUris = true,
                        onInstruction = { _, ins, pre, _, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            if ((mRef.definingClass == "Ljava/io/FileOutputStream;" && mRef.name == "<init>" && hasAnyRegIn(ins, pre, 1)) ||
                                (mRef.definingClass == "Landroid/content/ContentResolver;" && mRef.name == "openOutputStream" && hasAnyRegIn(ins, pre, 1))
                            ) {
                                extDirReachesOutputStream = true
                                true
                            } else false
                        }
                    ),
                    depth = depth
                )
            }

            // Now trace each Uri param via CFG (killed if Uri.getScheme/getAuthority is called on that Uri)
            for ((callerWord, pReg) in uriParams) {
                var uriReachesOpenInput = false
                var delegatedHit = false
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateFilesAndUris = true,
                        onInstruction = { _, ins, pre, post, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            val dc = mRef.definingClass
                            val mn = mRef.name
                            if (dc == "Landroid/net/Uri;" && (mn == "getScheme" || mn == "getAuthority") &&
                                DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                            ) {
                                post.clear()
                                return@TaintConfig false
                            }
                            if (dc == "Landroid/content/ContentResolver;" && mn == "openInputStream" &&
                                DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                            ) {
                                uriReachesOpenInput = true
                                return@TaintConfig true
                            }
                            if (!DexUtils.isFrameworkClass(dc) && depth < MAX_CALL_DEPTH) {
                                val subWord = summarizeExternalCopyHelper(mRef, depth + 1)
                                if (subWord != null && DexUtils.getArgReg(ins, subWord)?.let { it in pre } == true) {
                                    delegatedHit = true
                                    return@TaintConfig true
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
                if (delegatedHit || (uriReachesOpenInput && extDirReachesOutputStream)) {
                    return callerWord.also { extCopyHelperCache[key] = it }
                }
            }
            return null.also { extCopyHelperCache[key] = null }
        } finally {
            extCopyHelperInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary mapping `paramWord -> Set<prefKey>` for any method that stores a parameter
     * (directly or via Gson/String/nested helper) into `SharedPreferences.Editor.putString(prefKey, value)`.
     */
    fun summarizePrefSetter(ref: MethodReference, depth: Int = 0): Map<Int, Set<String>> {
        if (depth > MAX_CALL_DEPTH) return emptyMap()
        val key = methodRefKey(ref)
        prefSetterCache[key]?.let { return it }
        if (!prefSetterInProgress.add(key)) return emptyMap()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptyMap<Int, Set<String>>().also { prefSetterCache[key] = it }
            val impl = method.implementation ?: return emptyMap<Int, Set<String>>().also { prefSetterCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptyMap<Int, Set<String>>().also { prefSetterCache[key] = it }

            val wordToReg = parameterWordToReg(method, impl)
            val mCtx = getMethodContext(method)!!
            val cfg = mCtx.cfg
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { mCtx.cfgStrings }
            val result = mutableMapOf<Int, MutableSet<String>>()

            val mStatic = (method.accessFlags and 0x0008) != 0
            for ((word, pReg) in wordToReg) {
                if (!mStatic && word == 0) continue
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateJsonSerialization = true,
                        propagateConstructorsToInstance = true,
                        propagateFieldReadsFromTaintedReceiver = true,
                        propagateViewGetText = true,
                        onInstruction = { idx, ins, pre, _, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            if (mRef.definingClass == "Landroid/content/SharedPreferences\$Editor;" && mRef.name == "putString") {
                                val keyReg = DexUtils.getArgReg(ins, 1)
                                val valReg = DexUtils.getArgReg(ins, 2)
                                if (keyReg != null && valReg != null && valReg in pre) {
                                    val prefKey = DexUtils.resolveStringOrStaticField(
                                        instrs, cfg, cfgStrings, idx, keyReg, ::resolveStaticStringField
                                    )
                                    if (!prefKey.isNullOrEmpty()) {
                                        result.getOrPut(word) { linkedSetOf() }.add(prefKey)
                                    }
                                }
                            } else if (!DexUtils.isFrameworkClass(mRef.definingClass) && depth < MAX_CALL_DEPTH) {
                                val sub = summarizePrefSetter(mRef, depth + 1)
                                for ((subWord, keys) in sub) {
                                    if (DexUtils.getArgReg(ins, subWord)?.let { it in pre } == true) {
                                        result.getOrPut(word) { linkedSetOf() }.addAll(keys)
                                    }
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
            }
            return result.also { prefSetterCache[key] = it }
        } finally {
            prefSetterInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary proving which `SharedPreferences` keys read via `SharedPreferences.getString(key, ...)`
     * actually flow (directly, via Gson.fromJson, or via nested getters) to `RETURN_OBJECT`.
     */
    fun summarizePrefGetter(ref: MethodReference, depth: Int = 0): Set<String> {
        if (depth > MAX_CALL_DEPTH) return emptySet()
        val key = methodRefKey(ref)
        prefGetterCache[key]?.let { return it }
        if (!prefGetterInProgress.add(key)) return emptySet()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptySet<String>().also { prefGetterCache[key] = it }
            val impl = method.implementation ?: return emptySet<String>().also { prefGetterCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty() || method.returnType == "V") {
                return emptySet<String>().also { prefGetterCache[key] = it }
            }

            // Fast check: must touch SharedPreferences.getString or an app helper
            var hasDirectOrHelper = false
            for (ins in instrs) {
                val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if ((r.definingClass == "Landroid/content/SharedPreferences;" && r.name == "getString") ||
                    (!DexUtils.isFrameworkClass(r.definingClass) && r.returnType != "V")
                ) {
                    hasDirectOrHelper = true
                    break
                }
            }
            if (!hasDirectOrHelper) return emptySet<String>().also { prefGetterCache[key] = it }

            val mCtx = getMethodContext(method)!!
            val cfg = mCtx.cfg
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { mCtx.cfgStrings }
            val seedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()

            for ((i, ins) in instrs.withIndex()) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (mRef.definingClass == "Landroid/content/SharedPreferences;" && mRef.name == "getString") {
                    val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val prefKey = DexUtils.resolveStringOrStaticField(
                        instrs, cfg, cfgStrings, i, keyReg, ::resolveStaticStringField
                    ) ?: continue
                    val res = getMoveResultRegister(instrs, i) ?: continue
                    if (i + 2 < instrs.size) seedsByKey.getOrPut(prefKey) { mutableListOf() }.add((i + 2) to res)
                } else if (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.returnType != "V" && depth < MAX_CALL_DEPTH) {
                    val subKeys = summarizePrefGetter(mRef, depth + 1)
                    if (subKeys.isNotEmpty()) {
                        val res = getMoveResultRegister(instrs, i) ?: continue
                        if (i + 2 < instrs.size) {
                            for (pk in subKeys) seedsByKey.getOrPut(pk) { mutableListOf() }.add((i + 2) to res)
                        }
                    }
                }
            }
            if (seedsByKey.isEmpty()) return emptySet<String>().also { prefGetterCache[key] = it }

            val returnedKeys = linkedSetOf<String>()
            for ((pk, seeds) in seedsByKey) {
                var reachedReturn = false
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = seeds,
                    config = TaintConfig(
                        propagateJsonSerialization = true,
                        propagateConstructorsToInstance = true,
                        onInstruction = { _, ins, pre, _, _ ->
                            if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction && ins.registerA in pre) {
                                reachedReturn = true
                                true
                            } else false
                        }
                    ),
                    depth = depth
                )
                if (reachedReturn) returnedKeys.add(pk)
            }
            return returnedKeys.also { prefGetterCache[key] = it }
        } finally {
            prefGetterInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary proving a method returns a genuine sensitive framework source
     * (`TelephonyManager.getDeviceId`/`getImei`/etc., `LocationManager.getLastKnownLocation`,
     * `Location.getLatitude`/`getLongitude`, `Settings$Secure.getString(..., "android_id")`,
     * `AccountManager.getPassword`, `PasswordAuthentication.getPassword`, or a proven password View's text).
     *
     * Verifies via CFG that the sensitive value actually flows to `RETURN*` (never `instrs.any`).
     * When [concreteReceiverClass] is known (e.g. from `DexClassLoader.loadClass().newInstance()`),
     * dispatches directly to that concrete subclass implementation.
     */
    fun summarizeSensitiveGetter(
        ref: MethodReference,
        depth: Int = 0,
        concreteReceiverClass: String? = null,
        concreteArgTypes: Map<Int, String> = emptyMap()
    ): SensitiveSourceInfo? {
        if (depth > MAX_CALL_DEPTH) return null
        val targetClass = concreteReceiverClass ?: ref.definingClass
        val argKey = if (concreteArgTypes.isEmpty()) "" else {
            concreteArgTypes.entries.sortedBy { it.key }.joinToString(",", "[", "]") { "${it.key}:${it.value}" }
        }
        val key = "$targetClass->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}$argKey"
        if (key in sensitiveGetterCache) return sensitiveGetterCache[key]
        if (!sensitiveGetterInProgress.add(key)) return null

        try {
            val method = resolveMethod(targetClass, ref.name, ref.parameterTypes)
                ?: return null.also { sensitiveGetterCache[key] = null }
            val impl = method.implementation ?: return null.also { sensitiveGetterCache[key] = null }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty() || method.returnType == "V") {
                return null.also { sensitiveGetterCache[key] = null }
            }

            val mCtx = getMethodContext(method) ?: return null.also { sensitiveGetterCache[key] = null }
            val cfg = mCtx.cfg
            val feasibleFlow = if (depth == 0) mCtx.feasibleFlow else computeFeasibleFlow(instrs, cfg, depth)
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { mCtx.cfgStrings }
            val cfgInts by lazy(LazyThreadSafetyMode.NONE) { mCtx.cfgInts }
            val concreteTypes by lazy(LazyThreadSafetyMode.NONE) {
                val initInst = HashMap<Int, String>()
                val w2r = parameterWordToReg(method, impl)
                val isSt = (method.accessFlags and 0x0008) != 0
                if (!isSt) w2r[0]?.let { initInst[it] = targetClass }
                for ((pw, ct) in concreteArgTypes) {
                    w2r[pw]?.let { initInst[it] = ct }
                }
                computeConcreteReceiverTypes(instrs, cfg, cfgStrings, feasibleFlow, initInst)
            }

            val seeds = mutableListOf<Pair<Int, Int>>()
            var sourceInfo: SensitiveSourceInfo? = null
            fun recordInfo(info: SensitiveSourceInfo) {
                val cur = sourceInfo
                if (cur == null || info.tier.ordinal < cur.tier.ordinal) sourceInfo = info
            }

            for ((i, ins) in instrs.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = mRef.definingClass
                val mn = mRef.name
                val hit: SensitiveSourceInfo? = when {
                    dc == "Landroid/provider/Settings\$Secure;" && mn == "getString" -> {
                        val keyReg = DexUtils.getArgReg(ins, 1)
                        val keyStr = keyReg?.let {
                            DexUtils.resolveStringOrStaticField(instrs, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                        }
                        if (keyStr == "android_id") SensitiveSourceInfo(SensitivityTier.DEVICE_ID, "Settings.Secure.ANDROID_ID") else null
                    }
                    dc == "Landroid/accounts/AccountManager;" && mn == "getPassword" ->
                        SensitiveSourceInfo(SensitivityTier.CREDENTIAL, "AccountManager.getPassword()")
                    dc == "Ljava/net/PasswordAuthentication;" && mn == "getPassword" ->
                        SensitiveSourceInfo(SensitivityTier.CREDENTIAL, "PasswordAuthentication.getPassword()")
                    (dc == "Landroid/location/LocationManager;" && mn == "getLastKnownLocation") ||
                        (dc == "Landroid/location/Location;" && (mn == "getLatitude" || mn == "getLongitude")) ->
                        SensitiveSourceInfo(SensitivityTier.LOCATION, "${shortClassName(dc)}.$mn()")
                    isFrameworkSensitiveSourceCall(dc, mn) ->
                        SensitiveSourceInfo(SensitivityTier.DEVICE_ID, "${shortClassName(dc)}.$mn()")
                    !DexUtils.isFrameworkClass(dc) && mRef.returnType != "V" && depth < MAX_CALL_DEPTH -> {
                        val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
                        val instHere = concreteTypes.instanceTypes[i]
                        val subConc = if (!isSt) {
                            DexUtils.getArgReg(ins, 0)?.let { instHere?.get(it) }
                                ?.takeIf { it != dc && it in classIndex }
                        } else null
                        val subArgs = mutableMapOf<Int, String>()
                        if (instHere != null) {
                            var pw = if (isSt) 0 else 1
                            for (pt in mRef.parameterTypes) {
                                val pts = pt.toString()
                                if (pts.startsWith("L") && pts.endsWith(";")) {
                                    val cType = DexUtils.getArgReg(ins, pw)?.let { instHere[it] }
                                    if (cType != null && cType != pts && cType in classIndex) {
                                        subArgs[pw] = cType
                                    }
                                }
                                pw += if (pts == "J" || pts == "D") 2 else 1
                            }
                        }
                        summarizeSensitiveGetter(mRef, depth + 1, concreteReceiverClass = subConc, concreteArgTypes = subArgs)
                    }
                    else -> null
                }
                if (hit != null) {
                    val res = getMoveResultRegister(instrs, i) ?: continue
                    recordInfo(hit)
                    if (i + 2 < instrs.size) seeds.add((i + 2) to res)
                }
            }

            // Also seed proven password views if present in this helper
            val (pwViewSeedsRaw, pwTextSeedsRaw) = collectPasswordViewSeeds(instrs, cfg, cfgInts)
            val pwViewSeeds = pwViewSeedsRaw.filter { (idx, _) -> idx in instrs.indices && feasibleFlow.reachable[idx] }
            val pwTextSeeds = pwTextSeedsRaw.filter { (idx, _) -> idx in instrs.indices && feasibleFlow.reachable[idx] }
            if (pwTextSeeds.isNotEmpty()) {
                recordInfo(SensitiveSourceInfo(SensitivityTier.CREDENTIAL, "password credential"))
                seeds.addAll(pwTextSeeds)
            }
            if (pwViewSeeds.isNotEmpty()) {
                val viewTaint = propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = pwViewSeeds,
                    config = TaintConfig(
                        propagateStringsAndBuilders = false,
                        propagateNumericToString = false,
                        propagateArraysAndCollections = false
                    ),
                    depth = depth,
                    feasibleFlow = feasibleFlow
                )
                for ((i, ins) in instrs.withIndex()) {
                    if (!feasibleFlow.reachable[i]) continue
                    val vPre = viewTaint[i] ?: continue
                    val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (mRef.name == "getText" && DexUtils.getArgReg(ins, 0)?.let { it in vPre } == true) {
                        val res = getMoveResultRegister(instrs, i) ?: continue
                        recordInfo(SensitiveSourceInfo(SensitivityTier.CREDENTIAL, "password input"))
                        if (i + 2 < instrs.size) seeds.add((i + 2) to res)
                    }
                }
            }

            if (seeds.isEmpty()) return null.also { sensitiveGetterCache[key] = null }

            var reachesReturn = false
            propagateTaint(
                instructions = instrs,
                cfg = cfg,
                initialSeeds = seeds,
                config = TaintConfig(
                    propagateNumericToString = true,
                    propagateJsonSerialization = true,
                    propagateConstructorsToInstance = true,
                    onInstruction = { _, ins, pre, _, _ ->
                        if (isReturnValueOpcode(ins.opcode) && ins is OneRegisterInstruction && ins.registerA in pre) {
                            reachesReturn = true
                            return@TaintConfig true
                        }
                        false
                    }
                ),
                depth = depth,
                feasibleFlow = feasibleFlow
            )
            val result = if (reachesReturn) sourceInfo else null
            return result.also { sensitiveGetterCache[key] = it }
        } finally {
            sensitiveGetterInProgress.remove(key)
        }
    }

    /**
     * Interprocedural summary proving whether app method [ref] throws an uncaught `Throwable`
     * whose message/cause carries a sensitive source (e.g. `throw new RuntimeException(imei)`).
     */
    fun summarizeThrownSensitiveException(
        ref: MethodReference,
        depth: Int = 0,
        concreteReceiverClass: String? = null
    ): SensitiveSourceInfo? {
        if (depth > MAX_CALL_DEPTH) return null
        val targetClass = concreteReceiverClass ?: ref.definingClass
        val key = "$targetClass->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
        if (key in thrownSensitiveExCache) return thrownSensitiveExCache[key]
        if (!thrownSensitiveExInProgress.add(key)) return null

        try {
            val method = resolveMethod(targetClass, ref.name, ref.parameterTypes)
                ?: return null.also { thrownSensitiveExCache[key] = null }
            val impl = method.implementation ?: return null.also { thrownSensitiveExCache[key] = null }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return null.also { thrownSensitiveExCache[key] = null }

            val hasThrowOrAppCall = instrs.any { ins ->
                ins.opcode == Opcode.THROW ||
                    (ins is ReferenceInstruction && ins.reference is MethodReference &&
                        !DexUtils.isFrameworkClass((ins.reference as MethodReference).definingClass))
            }
            if (!hasThrowOrAppCall) return null.also { thrownSensitiveExCache[key] = null }

            val mCtx = getMethodContext(method) ?: return null.also { thrownSensitiveExCache[key] = null }
            val cfg = mCtx.cfg
            val feasibleFlow = if (depth == 0) mCtx.feasibleFlow else computeFeasibleFlow(instrs, cfg, depth)
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { mCtx.cfgStrings }

            val seeds = mutableListOf<Pair<Int, Int>>()
            var sourceInfo: SensitiveSourceInfo? = null
            fun recordInfo(info: SensitiveSourceInfo) {
                val cur = sourceInfo
                if (cur == null || info.tier.ordinal < cur.tier.ordinal) sourceInfo = info
            }

            for ((i, ins) in instrs.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = mRef.definingClass
                val mn = mRef.name
                val hit: SensitiveSourceInfo? = when {
                    dc == "Landroid/provider/Settings\$Secure;" && mn == "getString" -> {
                        val keyStr = DexUtils.getArgReg(ins, 1)?.let {
                            DexUtils.resolveStringOrStaticField(instrs, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                        }
                        if (keyStr == "android_id") SensitiveSourceInfo(SensitivityTier.DEVICE_ID, "Settings.Secure.ANDROID_ID") else null
                    }
                    dc == "Landroid/accounts/AccountManager;" && mn == "getPassword" ->
                        SensitiveSourceInfo(SensitivityTier.CREDENTIAL, "AccountManager.getPassword()")
                    dc == "Ljava/net/PasswordAuthentication;" && mn == "getPassword" ->
                        SensitiveSourceInfo(SensitivityTier.CREDENTIAL, "PasswordAuthentication.getPassword()")
                    isFrameworkSensitiveSourceCall(dc, mn) ->
                        SensitiveSourceInfo(SensitivityTier.DEVICE_ID, "${shortClassName(dc)}.$mn()")
                    !DexUtils.isFrameworkClass(dc) && depth < MAX_CALL_DEPTH -> {
                        val subThrown = summarizeThrownSensitiveException(mRef, depth + 1)
                        if (subThrown != null) {
                            if (cfg.handlersAtInstruction[i].isEmpty()) {
                                return subThrown.also { thrownSensitiveExCache[key] = it }
                            } else {
                                recordInfo(subThrown)
                                for (s in feasibleFlow.feasibleSuccessors[i]) {
                                    if (s !in feasibleFlow.feasibleNormalSuccessors[i] &&
                                        s in instrs.indices && instrs[s].opcode == Opcode.MOVE_EXCEPTION &&
                                        instrs[s] is OneRegisterInstruction
                                    ) {
                                        val exReg = (instrs[s] as OneRegisterInstruction).registerA
                                        for (after in feasibleFlow.feasibleSuccessors[s]) seeds.add(after to exReg)
                                    }
                                }
                            }
                        }
                        if (mRef.returnType != "V") summarizeSensitiveGetter(mRef, depth + 1) else null
                    }
                    else -> null
                }
                if (hit != null) {
                    val res = getMoveResultRegister(instrs, i) ?: continue
                    recordInfo(hit)
                    if (i + 2 < instrs.size) seeds.add((i + 2) to res)
                }
            }

            if (seeds.isEmpty()) return null.also { thrownSensitiveExCache[key] = null }

            var throwsUncaught = false
            propagateTaint(
                instructions = instrs,
                cfg = cfg,
                initialSeeds = seeds,
                config = TaintConfig(
                    propagateNumericToString = true,
                    propagateJsonSerialization = true,
                    propagateConstructorsToInstance = true,
                    onInstruction = { idx, ins, pre, _, _ ->
                        if (ins.opcode == Opcode.THROW && ins is OneRegisterInstruction && ins.registerA in pre) {
                            val caughtLocally = feasibleFlow.feasibleSuccessors[idx].any { s ->
                                s in instrs.indices && instructionsIsMoveEx(instrs[s])
                            }
                            if (!caughtLocally) {
                                throwsUncaught = true
                                return@TaintConfig true
                            }
                        }
                        false
                    }
                ),
                depth = depth,
                feasibleFlow = feasibleFlow
            )
            val result = if (throwsUncaught) sourceInfo else null
            return result.also { thrownSensitiveExCache[key] = it }
        } finally {
            thrownSensitiveExInProgress.remove(key)
        }
    }

    private fun instructionsIsMoveEx(ins: Instruction): Boolean = ins.opcode == Opcode.MOVE_EXCEPTION

    /**
     * Multi-hop CFG summary mapping `intentParamWord -> Set<extraKey>` for app helpers that
     * extract an extra from an `Intent` parameter (`getStringExtra`/`getCharSequenceExtra`/
     * `getExtras().getString`) and return it.
     */
    fun summarizeIntentExtraGetter(ref: MethodReference, depth: Int = 0): Map<Int, Set<String>> {
        if (depth > MAX_CALL_DEPTH || ref.returnType == "V") return emptyMap()
        val key = methodRefKey(ref)
        intentExtraGetterCache[key]?.let { return it }
        if (!intentExtraGetterInProgress.add(key)) return emptyMap()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptyMap<Int, Set<String>>().also { intentExtraGetterCache[key] = it }
            val impl = method.implementation ?: return emptyMap<Int, Set<String>>().also { intentExtraGetterCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptyMap<Int, Set<String>>().also { intentExtraGetterCache[key] = it }

            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val intentParams = mutableListOf<Pair<Int, Int>>()
            var w = if (mStatic) 0 else 1
            for (pt in method.parameterTypes) {
                val s = pt.toString()
                if (s == "Landroid/content/Intent;") wordToReg[w]?.let { intentParams.add(w to it) }
                w += if (s == "J" || s == "D") 2 else 1
            }
            if (intentParams.isEmpty()) return emptyMap<Int, Set<String>>().also { intentExtraGetterCache[key] = it }

            val mCtx = getMethodContext(method)!!
            val cfg = mCtx.cfg
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { mCtx.cfgStrings }
            val result = mutableMapOf<Int, MutableSet<String>>()

            for ((word, pReg) in intentParams) {
                val intentAt = computeSimpleMoveTaint(instrs, cfg, setOf(pReg))
                val extrasBundleSeeds = mutableListOf<Pair<Int, Int>>()
                for ((i, ins) in instrs.withIndex()) {
                    val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (mRef.definingClass == "Landroid/content/Intent;" && mRef.name == "getExtras" &&
                        DexUtils.getArgReg(ins, 0)?.let { intentAt[i]?.contains(it) } == true
                    ) {
                        val res = getMoveResultRegister(instrs, i) ?: continue
                        if (i + 2 < instrs.size) extrasBundleSeeds.add((i + 2) to res)
                    }
                }
                val bundleAt = if (extrasBundleSeeds.isNotEmpty()) {
                    computeSimpleMoveTaint(instrs, cfg, emptySet(), extrasBundleSeeds)
                } else null

                val seedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()
                for ((i, ins) in instrs.withIndex()) {
                    val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    val dc = mRef.definingClass
                    val mn = mRef.name
                    when {
                        dc == "Landroid/content/Intent;" &&
                            (mn == "getStringExtra" || mn == "getCharSequenceExtra") &&
                            DexUtils.getArgReg(ins, 0)?.let { intentAt[i]?.contains(it) } == true -> {
                            val ek = DexUtils.getArgReg(ins, 1)?.let {
                                DexUtils.resolveStringOrStaticField(instrs, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                            } ?: "*"
                            val res = getMoveResultRegister(instrs, i) ?: continue
                            if (i + 2 < instrs.size) seedsByKey.getOrPut(ek) { mutableListOf() }.add((i + 2) to res)
                        }
                        (dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                            (mn == "getString" || mn == "get" || mn == "getCharSequence") &&
                            DexUtils.getArgReg(ins, 0)?.let { bundleAt?.get(i)?.contains(it) } == true -> {
                            val ek = DexUtils.getArgReg(ins, 1)?.let {
                                DexUtils.resolveStringOrStaticField(instrs, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                            } ?: "*"
                            val res = getMoveResultRegister(instrs, i) ?: continue
                            if (i + 2 < instrs.size) seedsByKey.getOrPut(ek) { mutableListOf() }.add((i + 2) to res)
                        }
                        !DexUtils.isFrameworkClass(dc) && mRef.returnType != "V" && depth < MAX_CALL_DEPTH -> {
                            val sub = summarizeIntentExtraGetter(mRef, depth + 1)
                            for ((sw, keys) in sub) {
                                if (DexUtils.getArgReg(ins, sw)?.let { intentAt[i]?.contains(it) } == true) {
                                    val res = getMoveResultRegister(instrs, i) ?: continue
                                    if (i + 2 < instrs.size) {
                                        for (ek in keys) seedsByKey.getOrPut(ek) { mutableListOf() }.add((i + 2) to res)
                                    }
                                }
                            }
                        }
                    }
                }
                for ((ek, seeds) in seedsByKey) {
                    var reachesRet = false
                    propagateTaint(
                        instructions = instrs,
                        cfg = cfg,
                        initialSeeds = seeds,
                        config = TaintConfig(
                            onInstruction = { _, ins, pre, _, _ ->
                                if (isReturnValueOpcode(ins.opcode) && ins is OneRegisterInstruction && ins.registerA in pre) {
                                    reachesRet = true
                                    true
                                } else false
                            }
                        ),
                        depth = depth
                    )
                    if (reachesRet) result.getOrPut(word) { linkedSetOf() }.add(ek)
                }
            }
            return result.also { intentExtraGetterCache[key] = it }
        } finally {
            intentExtraGetterInProgress.remove(key)
        }
    }

    /**
     * Interprocedural summary for helper methods that construct a local `Intent`, attach a parameter
     * payload via `putExtra(extraKey, payload)`, and launch it (`startActivity`/`sendBroadcast`/etc.).
     */
    fun summarizeImplicitIntentLaunchParams(
        ref: MethodReference,
        depth: Int = 0
    ): List<ImplicitIntentLaunchInfo> {
        if (depth > MAX_CALL_DEPTH) return emptyList()
        val key = methodRefKey(ref)
        implicitIntentLaunchCache[key]?.let { return it }
        if (!implicitIntentLaunchInProgress.add(key)) return emptyList()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptyList<ImplicitIntentLaunchInfo>().also { implicitIntentLaunchCache[key] = it }
            val impl = method.implementation
                ?: return emptyList<ImplicitIntentLaunchInfo>().also { implicitIntentLaunchCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptyList<ImplicitIntentLaunchInfo>().also { implicitIntentLaunchCache[key] = it }

            val localIntentIds = mutableSetOf<Int>()
            var hasLaunch = false
            for ((i, ins) in instrs.withIndex()) {
                if (ins.opcode == Opcode.NEW_INSTANCE && ins is ReferenceInstruction &&
                    (ins.reference as? TypeReference)?.type == "Landroid/content/Intent;"
                ) {
                    localIntentIds.add(i)
                } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                    if ((ins.reference as MethodReference).name in INTENT_LAUNCH_METHODS) hasLaunch = true
                }
            }
            if (localIntentIds.isEmpty() || !hasLaunch) {
                return emptyList<ImplicitIntentLaunchInfo>().also { implicitIntentLaunchCache[key] = it }
            }

            val mCtx = getMethodContext(method)!!
            val cfg = mCtx.cfg
            val cfgStrings = mCtx.cfgStrings
            val regObjs = cfg.computeObjectIds(allocateUnknownCallResults = true) { _, prev, prevRef, pre ->
                if (prevRef.definingClass == "Landroid/content/Intent;" && prevRef.returnType == "Landroid/content/Intent;") {
                    DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                } else null
            }

            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val paramTaints = mutableMapOf<Int, Array<Set<Int>?>>()
            for ((w, pReg) in wordToReg) {
                if (!mStatic && w == 0) continue
                paramTaints[w] = propagateTaint(instrs, cfg, listOf(0 to pReg), depth = depth)
            }

            val explicitIds = mutableSetOf<Int>()
            val constActionById = mutableMapOf<Int, String>()
            val actionParamById = mutableMapOf<Int, Int>()
            val extrasById = mutableMapOf<Int, MutableList<Pair<Int, String>>>() // id -> (payloadParamWord, extraKey)

            for ((i, ins) in instrs.withIndex()) {
                val pre = regObjs[i] ?: continue
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (mRef.definingClass != "Landroid/content/Intent;") continue
                val ids = DexUtils.getArgReg(ins, 0)?.let { pre[it] } ?: continue
                when (mRef.name) {
                    "<init>" -> {
                        val pts = mRef.parameterTypes.map { it.toString() }
                        if ("Ljava/lang/Class;" in pts) {
                            explicitIds.addAll(ids)
                        } else if (pts.firstOrNull() == "Ljava/lang/String;") {
                            val actReg = DexUtils.getArgReg(ins, 1)
                            if (actReg != null) {
                                val cAct = DexUtils.resolveStringOrStaticField(instrs, cfg, cfgStrings, i, actReg, ::resolveStaticStringField)
                                if (!cAct.isNullOrEmpty()) {
                                    for (id in ids) constActionById[id] = cAct
                                } else {
                                    val pWord = paramTaints.entries.firstOrNull { it.value[i]?.contains(actReg) == true }?.key
                                    if (pWord != null) for (id in ids) actionParamById[id] = pWord
                                }
                            }
                        }
                    }
                    "setAction" -> {
                        val actReg = DexUtils.getArgReg(ins, 1)
                        if (actReg != null) {
                            val cAct = DexUtils.resolveStringOrStaticField(instrs, cfg, cfgStrings, i, actReg, ::resolveStaticStringField)
                            if (!cAct.isNullOrEmpty()) {
                                for (id in ids) constActionById[id] = cAct
                            } else {
                                val pWord = paramTaints.entries.firstOrNull { it.value[i]?.contains(actReg) == true }?.key
                                if (pWord != null) for (id in ids) actionParamById[id] = pWord
                            }
                        }
                    }
                    "setClass", "setClassName", "setComponent", "setPackage", "setSelector" -> explicitIds.addAll(ids)
                    "putExtra" -> {
                        val keyReg = DexUtils.getArgReg(ins, 1)
                        val valReg = DexUtils.getArgReg(ins, 2) ?: continue
                        val ek = keyReg?.let {
                            DexUtils.resolveStringOrStaticField(instrs, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                        } ?: "*"
                        for ((pw, pAt) in paramTaints) {
                            if (pAt[i]?.contains(valReg) == true) {
                                for (id in ids) extrasById.getOrPut(id) { mutableListOf() }.add(pw to ek)
                            }
                        }
                    }
                }
            }

            val results = mutableListOf<ImplicitIntentLaunchInfo>()
            for ((i, ins) in instrs.withIndex()) {
                val pre = regObjs[i] ?: continue
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (mRef.name !in INTENT_LAUNCH_METHODS) continue
                val intentParamIdx = mRef.parameterTypes.indexOfFirst { it.toString() == "Landroid/content/Intent;" }
                if (intentParamIdx < 0) continue
                val isSt = ins.opcode == Opcode.INVOKE_STATIC || ins.opcode == Opcode.INVOKE_STATIC_RANGE
                val word = DexUtils.paramIndexToWordPos(mRef.parameterTypes, isSt, intentParamIdx)
                val intentReg = DexUtils.getArgReg(ins, word) ?: continue
                val ids = pre[intentReg] ?: continue
                for (id in ids) {
                    if (id !in localIntentIds) continue
                    val extras = extrasById[id] ?: continue
                    val isExp = id in explicitIds
                    for ((pw, ek) in extras) {
                        results.add(
                            ImplicitIntentLaunchInfo(
                                payloadParamWord = pw,
                                extraKey = ek,
                                constAction = constActionById[id],
                                actionParamWord = actionParamById[id],
                                isExplicit = isExp
                            )
                        )
                    }
                }
            }
            return results.distinct().also { implicitIntentLaunchCache[key] = it }
        } finally {
            implicitIntentLaunchInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary proving a method returns a `Map` allocated in the method (or callee)
     * that is populated with constant `(String, String)` pairs via `Map.put` and returned.
     */
    fun summarizeConstantStringMap(ref: MethodReference, depth: Int = 0): List<Pair<String, String>> {
        if (depth > MAX_CALL_DEPTH) return emptyList()
        val key = methodRefKey(ref)
        constStringMapCache[key]?.let { return it }
        if (!constStringMapInProgress.add(key)) return emptyList()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptyList<Pair<String, String>>().also { constStringMapCache[key] = it }
            val impl = method.implementation ?: return emptyList<Pair<String, String>>().also { constStringMapCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptyList<Pair<String, String>>().also { constStringMapCache[key] = it }

            val hasMapPut = instrs.any { ins ->
                val r = (ins as? ReferenceInstruction)?.reference as? MethodReference
                r != null && (r.definingClass in MAP_PUT_CLASSES) && r.name == "put" && r.parameterTypes.size == 2
            }
            if (!hasMapPut) {
                if (depth < MAX_CALL_DEPTH) {
                    val cfg = getMethodContext(method)!!.cfg
                    for ((i, ins) in instrs.withIndex()) {
                        val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                        if (!DexUtils.isFrameworkClass(r.definingClass) && r.returnType.contains("Map;")) {
                            val sub = summarizeConstantStringMap(r, depth + 1)
                            if (sub.isNotEmpty()) {
                                val res = getMoveResultRegister(instrs, i) ?: continue
                                var returnsIt = false
                                propagateTaint(
                                    instrs, cfg, listOf((i + 2) to res),
                                    TaintConfig(
                                        propagateStringsAndBuilders = false,
                                        onInstruction = { _, i2, pre, _, _ ->
                                            if (i2.opcode == Opcode.RETURN_OBJECT && i2 is OneRegisterInstruction && i2.registerA in pre) {
                                                returnsIt = true; true
                                            } else false
                                        }
                                    ),
                                    depth = depth
                                )
                                if (returnsIt) return sub.also { constStringMapCache[key] = it }
                            }
                        }
                    }
                }
                return emptyList<Pair<String, String>>().also { constStringMapCache[key] = it }
            }

            val mCtx = getMethodContext(method)!!
            val cfg = mCtx.cfg
            val cfgStrings = mCtx.cfgStrings
            val regObjs = cfg.computeObjectIds(allocateUnknownCallResults = true)
            val pairsByObj = mutableMapOf<Int, MutableList<Pair<String, String>>>()

            for ((i, ins) in instrs.withIndex()) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (mRef.definingClass in MAP_PUT_CLASSES && mRef.name == "put" && mRef.parameterTypes.size == 2) {
                    val mapReg = DexUtils.getArgReg(ins, 0) ?: continue
                    val kReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val vReg = DexUtils.getArgReg(ins, 2) ?: continue
                    val k = DexUtils.resolveStringOrStaticField(instrs, cfg, cfgStrings, i, kReg, ::resolveStaticStringField) ?: continue
                    val v = DexUtils.resolveStringOrStaticField(instrs, cfg, cfgStrings, i, vReg, ::resolveStaticStringField) ?: continue
                    if (k.isEmpty() || v.isEmpty()) continue
                    val ids = regObjs[i]?.get(mapReg) ?: continue
                    for (id in ids) pairsByObj.getOrPut(id) { mutableListOf() }.add(k to v)
                }
            }
            if (pairsByObj.isEmpty()) return emptyList<Pair<String, String>>().also { constStringMapCache[key] = it }

            val returnedPairs = mutableListOf<Pair<String, String>>()
            for ((i, ins) in instrs.withIndex()) {
                if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction) {
                    val ids = regObjs[i]?.get(ins.registerA) ?: continue
                    for (id in ids) pairsByObj[id]?.let { returnedPairs.addAll(it) }
                }
            }
            return returnedPairs.also { constStringMapCache[key] = it }
        } finally {
            constStringMapInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary identifying which parameter words of [ref] flow into a real Android
     * package signature verification API (`PackageManager.checkSignatures`, `hasSigningCertificate`,
     * `getPackageInfo(pkg, GET_SIGNATURES|GET_SIGNING_CERTIFICATES) -> signingInfo/signatures`,
     * `SigningInfo`, `Signature`, or `GoogleSignatureVerifier`).
     */
    fun summarizeSignatureVerificationParams(ref: MethodReference, depth: Int = 0): Set<Int> {
        if (depth > MAX_CALL_DEPTH) return emptySet()
        val key = methodRefKey(ref)
        sigCheckParamCache[key]?.let { return it }
        if (!sigCheckParamInProgress.add(key)) return emptySet()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptySet<Int>().also { sigCheckParamCache[key] = it }
            val impl = method.implementation ?: return emptySet<Int>().also { sigCheckParamCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptySet<Int>().also { sigCheckParamCache[key] = it }

            val wordToReg = parameterWordToReg(method, impl)
            val cfg = getMethodContext(method)!!.cfg
            val verifiedWords = linkedSetOf<Int>()

            for ((word, pReg) in wordToReg) {
                var verified = false
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateStringsAndBuilders = false,
                        propagateNumericToString = false,
                        propagateArraysAndCollections = true,
                        onInstruction = { _, ins, pre, post, taintMoveResult ->
                            if (ins !is ReferenceInstruction) return@TaintConfig false
                            when (val r = ins.reference) {
                                is MethodReference -> {
                                    val dc = r.definingClass
                                    val mn = r.name
                                    if (dc == "Landroid/content/pm/PackageManager;" &&
                                        (mn == "getPackageInfo" || mn == "getApplicationInfo") &&
                                        DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                                    ) {
                                        taintMoveResult()
                                        return@TaintConfig false
                                    }
                                    if (isSignatureVerificationCall(dc, mn) && hasAnyRegIn(ins, pre, 0)) {
                                        verified = true
                                        return@TaintConfig true
                                    }
                                    if (!DexUtils.isFrameworkClass(dc) && depth < MAX_CALL_DEPTH) {
                                        val sub = summarizeSignatureVerificationParams(r, depth + 1)
                                        if (sub.any { w -> DexUtils.getArgReg(ins, w)?.let { it in pre } == true }) {
                                            verified = true
                                            return@TaintConfig true
                                        }
                                    }
                                }
                                is FieldReference -> {
                                    if (r.definingClass == "Landroid/content/pm/PackageInfo;" &&
                                        (r.name == "signingInfo" || r.name == "signatures") &&
                                        ins is TwoRegisterInstruction && ins.registerB in pre
                                    ) {
                                        verified = true
                                        return@TaintConfig true
                                    }
                                    if (r.definingClass == "Landroid/content/pm/PackageInfo;" &&
                                        r.name == "applicationInfo" &&
                                        ins is TwoRegisterInstruction && ins.registerB in pre
                                    ) {
                                        post.add(ins.registerA)
                                    }
                                    if (r.definingClass == "Landroid/content/pm/ApplicationInfo;" &&
                                        r.name == "uid" &&
                                        ins is TwoRegisterInstruction && ins.registerB in pre
                                    ) {
                                        post.add(ins.registerA)
                                    }
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
                if (verified) verifiedWords.add(word)
            }
            return verifiedWords.also { sigCheckParamCache[key] = it }
        } finally {
            sigCheckParamInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary mapping `paramWord -> Log.x()` for methods that log a parameter via
     * `Log.(d|v|i|w|e)` on a normal execution path (excluding implicit `catch`-only error handlers
     * such as `CrashReportData.put`'s `catch (JSONException) { Log.w(...) }`).
     */
    fun summarizeLogSinkParams(
        ref: MethodReference,
        depth: Int = 0,
        concreteReceiverClass: String? = null
    ): Map<Int, String> {
        if (depth > MAX_CALL_DEPTH) return emptyMap()
        val targetClass = concreteReceiverClass ?: ref.definingClass
        val key = "$targetClass->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
        logSinkParamCache[key]?.let { return it }
        if (!logSinkParamInProgress.add(key)) return emptyMap()

        try {
            val method = resolveMethod(targetClass, ref.name, ref.parameterTypes)
                ?: return emptyMap<Int, String>().also { logSinkParamCache[key] = it }
            val impl = method.implementation ?: return emptyMap<Int, String>().also { logSinkParamCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptyMap<Int, String>().also { logSinkParamCache[key] = it }

            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val cfg = getMethodContext(method)!!.cfg
            val result = mutableMapOf<Int, String>()

            for ((word, pReg) in wordToReg) {
                if (!mStatic && word == 0) continue
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateConstructorsToInstance = true,
                        propagateFieldReadsFromTaintedReceiver = true,
                        propagateViewGetText = true,
                        excludeImplicitExceptionEdges = true,
                        onInstruction = { _, ins, pre, _, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            if (mRef.definingClass == "Landroid/util/Log;" && mRef.name in LOG_METHODS &&
                                mRef.parameterTypes.size >= 2 &&
                                DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                            ) {
                                result[word] = "Log.${mRef.name}()"
                                return@TaintConfig true
                            }
                            if (!DexUtils.isFrameworkClass(mRef.definingClass) && depth < MAX_CALL_DEPTH) {
                                val sub = summarizeLogSinkParams(mRef, depth + 1)
                                for ((sw, desc) in sub) {
                                    if (DexUtils.getArgReg(ins, sw)?.let { it in pre } == true) {
                                        result[word] = desc
                                        return@TaintConfig true
                                    }
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
            }
            return result.also { logSinkParamCache[key] = it }
        } finally {
            logSinkParamInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary mapping `paramWord -> SmsManager.send*()` for methods sending a parameter via SMS.
     */
    fun summarizeSmsSinkParams(
        ref: MethodReference,
        depth: Int = 0,
        concreteReceiverClass: String? = null
    ): Map<Int, String> {
        if (depth > MAX_CALL_DEPTH) return emptyMap()
        val targetClass = concreteReceiverClass ?: ref.definingClass
        val key = "$targetClass->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
        smsSinkParamCache[key]?.let { return it }
        if (!smsSinkParamInProgress.add(key)) return emptyMap()

        try {
            val method = resolveMethod(targetClass, ref.name, ref.parameterTypes)
                ?: return emptyMap<Int, String>().also { smsSinkParamCache[key] = it }
            val impl = method.implementation ?: return emptyMap<Int, String>().also { smsSinkParamCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptyMap<Int, String>().also { smsSinkParamCache[key] = it }

            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val cfg = getMethodContext(method)!!.cfg
            val result = mutableMapOf<Int, String>()

            for ((word, pReg) in wordToReg) {
                if (!mStatic && word == 0) continue
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateConstructorsToInstance = true,
                        propagateFieldReadsFromTaintedReceiver = true,
                        propagateViewGetText = true,
                        onInstruction = { _, ins, pre, _, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            if (isSmsSendCall(mRef.definingClass, mRef.name) && hasAnyRegIn(ins, pre, 1)) {
                                result[word] = "${shortClassName(mRef.definingClass)}.${mRef.name}()"
                                return@TaintConfig true
                            }
                            if (!DexUtils.isFrameworkClass(mRef.definingClass) && depth < MAX_CALL_DEPTH) {
                                val sub = summarizeSmsSinkParams(mRef, depth + 1)
                                for ((sw, desc) in sub) {
                                    if (DexUtils.getArgReg(ins, sw)?.let { it in pre } == true) {
                                        result[word] = desc
                                        return@TaintConfig true
                                    }
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
            }
            return result.also { smsSinkParamCache[key] = it }
        } finally {
            smsSinkParamInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary mapping `paramWord -> sinkDesc` for methods writing a parameter into
     * an external-storage `Writer`/`OutputStream`.
     */
    fun summarizeExternalStorageWriteParams(
        ref: MethodReference,
        depth: Int = 0,
        concreteReceiverClass: String? = null
    ): Map<Int, String> {
        if (depth > MAX_CALL_DEPTH) return emptyMap()
        val targetClass = concreteReceiverClass ?: ref.definingClass
        val key = "$targetClass->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
        extWriteSinkParamCache[key]?.let { return it }
        if (!extWriteSinkParamInProgress.add(key)) return emptyMap()

        try {
            val method = resolveMethod(targetClass, ref.name, ref.parameterTypes)
                ?: return emptyMap<Int, String>().also { extWriteSinkParamCache[key] = it }
            val impl = method.implementation ?: return emptyMap<Int, String>().also { extWriteSinkParamCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptyMap<Int, String>().also { extWriteSinkParamCache[key] = it }

            val cfg = getMethodContext(method)!!.cfg
            val extStreams = computeExternalStorageStreams(instrs, cfg)
            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val result = mutableMapOf<Int, String>()

            for ((word, pReg) in wordToReg) {
                if (!mStatic && word == 0) continue
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateConstructorsToInstance = true,
                        propagateFieldReadsFromTaintedReceiver = true,
                        propagateViewGetText = true,
                        onInstruction = { idx, ins, pre, _, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            if (isStreamWriteCall(mRef.definingClass, mRef.name) &&
                                DexUtils.getArgReg(ins, 0)?.let { extStreams[idx]?.contains(it) } == true &&
                                hasAnyRegIn(ins, pre, 1)
                            ) {
                                result[word] = "${shortClassName(mRef.definingClass)}.${mRef.name}() to external storage"
                                return@TaintConfig true
                            }
                            if (!DexUtils.isFrameworkClass(mRef.definingClass) && depth < MAX_CALL_DEPTH) {
                                val sub = summarizeExternalStorageWriteParams(mRef, depth + 1)
                                for ((sw, desc) in sub) {
                                    if (DexUtils.getArgReg(ins, sw)?.let { it in pre } == true) {
                                        result[word] = desc
                                        return@TaintConfig true
                                    }
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
            }
            return result.also { extWriteSinkParamCache[key] = it }
        } finally {
            extWriteSinkParamInProgress.remove(key)
        }
    }

    /**
     * Multi-hop CFG summary mapping `paramWord -> description` for methods that compare a `String`
     * parameter against a hardcoded non-empty constant string literal (or against a constant-populated `Map` value).
     */
    fun summarizeHardcodedStringCompareParams(ref: MethodReference, depth: Int = 0): Map<Int, String> {
        if (depth > MAX_CALL_DEPTH) return emptyMap()
        val key = methodRefKey(ref)
        hardcodedConstCompareCache[key]?.let { return it }
        if (!hardcodedConstCompareInProgress.add(key)) return emptyMap()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptyMap<Int, String>().also { hardcodedConstCompareCache[key] = it }
            val impl = method.implementation ?: return emptyMap<Int, String>().also { hardcodedConstCompareCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptyMap<Int, String>().also { hardcodedConstCompareCache[key] = it }

            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val mCtx = getMethodContext(method)!!
            val cfg = mCtx.cfg
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { mCtx.cfgStrings }
            val result = mutableMapOf<Int, String>()

            val constMapValSeeds = mutableListOf<Pair<Int, Int>>()
            val constMapRegs = mutableListOf<Pair<Int, Int>>()
            for ((i, ins) in instrs.withIndex()) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.returnType.contains("Map;") && depth < MAX_CALL_DEPTH) {
                    val pairs = summarizeConstantStringMap(mRef, depth + 1)
                    if (pairs.isNotEmpty()) {
                        val res = getMoveResultRegister(instrs, i) ?: continue
                        if (i + 2 < instrs.size) constMapRegs.add((i + 2) to res)
                    }
                }
            }
            if (constMapRegs.isNotEmpty()) {
                val mapAt = computeSimpleMoveTaint(instrs, cfg, emptySet(), constMapRegs)
                for ((i, ins) in instrs.withIndex()) {
                    val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (mRef.definingClass in MAP_PUT_CLASSES && mRef.name == "get" &&
                        DexUtils.getArgReg(ins, 0)?.let { mapAt[i]?.contains(it) } == true
                    ) {
                        val res = getMoveResultRegister(instrs, i) ?: continue
                        if (i + 2 < instrs.size) constMapValSeeds.add((i + 2) to res)
                    }
                }
            }
            val constMapValAt = if (constMapValSeeds.isNotEmpty()) {
                computeSimpleMoveTaint(instrs, cfg, emptySet(), constMapValSeeds)
            } else null

            for ((word, pReg) in wordToReg) {
                if (!mStatic && word == 0) continue
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateStringsAndBuilders = true,
                        propagateConstructorsToInstance = true,
                        propagateFieldReadsFromTaintedReceiver = true,
                        propagateViewGetText = true,
                        onInstruction = { idx, ins, pre, _, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            if (isStringEqualsCall(mRef.definingClass, mRef.name)) {
                                val a0 = DexUtils.getArgReg(ins, 0)
                                val a1 = DexUtils.getArgReg(ins, 1)
                                if (a0 != null && a1 != null) {
                                    val otherReg = when {
                                        a0 in pre -> a1
                                        a1 in pre -> a0
                                        else -> null
                                    }
                                    if (otherReg != null) {
                                        if (constMapValAt?.get(idx)?.contains(otherReg) == true) {
                                            result[word] = "${shortClassName(ref.definingClass)}.${ref.name}() compares input against a hardcoded credential map"
                                            return@TaintConfig true
                                        }
                                        val lit = DexUtils.resolveStringOrStaticField(
                                            instrs, cfg, cfgStrings, idx, otherReg, ::resolveStaticStringField
                                        )
                                        if (isPlausibleHardcodedSecretLiteral(lit)) {
                                            result[word] = "${shortClassName(ref.definingClass)}.${ref.name}() compares input directly against hardcoded constant"
                                            return@TaintConfig true
                                        }
                                    }
                                }
                            } else if (!DexUtils.isFrameworkClass(mRef.definingClass) && depth < MAX_CALL_DEPTH) {
                                val sub = summarizeHardcodedStringCompareParams(mRef, depth + 1)
                                for ((sw, desc) in sub) {
                                    if (DexUtils.getArgReg(ins, sw)?.let { it in pre } == true) {
                                        result[word] = desc
                                        return@TaintConfig true
                                    }
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
            }
            return result.also { hardcodedConstCompareCache[key] = it }
        } finally {
            hardcodedConstCompareInProgress.remove(key)
        }
    }

    // ==================== Weak Hash, Raw SQL, & Insecure PRNG Summaries ====================

    /**
     * Tracks locally instantiated weak `MessageDigest` objects (`MD5`, `SHA-1`, `MD4`, `MD2`)
     * across [ctx]'s CFG, returning `algo -> taintedRegsAt`. Returns empty map fast when no weak
     * `MessageDigest.getInstance(...)` appears in the method.
     */
    fun resolveWeakDigestRegsByAlgo(ctx: MethodContext): Map<String, Array<Set<Int>?>> {
        val instrs = ctx.instructions
        val seedsByAlgo = linkedMapOf<String, MutableList<Pair<Int, Int>>>()
        for ((i, ins) in instrs.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != "Ljava/security/MessageDigest;" || ref.name != "getInstance") continue
            val algReg = DexUtils.getArgReg(ins, 0) ?: continue
            val rawAlg = DexUtils.resolveStringOrStaticField(
                instrs, ctx.cfg, ctx.resolvedStrings, i, algReg, ::resolveStaticStringField
            )
            val weakAlgo = normalizeWeakDigestAlgo(rawAlg) ?: continue
            val resReg = getMoveResultRegister(instrs, i) ?: continue
            if (i + 2 < instrs.size) {
                seedsByAlgo.getOrPut(weakAlgo) { mutableListOf() }.add((i + 2) to resReg)
            }
        }
        if (seedsByAlgo.isEmpty()) return emptyMap()
        return seedsByAlgo.mapValues { (_, seeds) ->
            computeSimpleMoveTaint(instrs, ctx.cfg, emptySet(), seeds)
        }
    }

    /**
     * Returns the weak hash algorithm name (e.g. `"MD5"`, `"SHA-1"`) if [ins] feeds a tainted register
     * in [pre] into a weak `MessageDigest.update`/`digest` object or Apache `DigestUtils.md5*`/`sha1*`.
     */
    fun checkWeakDigestSinkCall(
        ins: Instruction,
        ref: MethodReference,
        idx: Int,
        pre: Set<Int>,
        weakDigestRegsByAlgo: Map<String, Array<Set<Int>?>>
    ): String? {
        val dc = ref.definingClass
        val mn = ref.name
        if (dc == "Ljava/security/MessageDigest;" &&
            (mn == "update" || mn == "digest") &&
            ref.parameterTypes.isNotEmpty() &&
            weakDigestRegsByAlgo.isNotEmpty()
        ) {
            val recv = DexUtils.getArgReg(ins, 0) ?: return null
            if (!hasAnyRegIn(ins, pre, 1)) return null
            for ((algo, regsAt) in weakDigestRegsByAlgo) {
                if (regsAt[idx]?.contains(recv) == true) return algo
            }
        } else if (dc == "Lorg/apache/commons/codec/digest/DigestUtils;" &&
            mn in WEAK_DIGEST_UTILS_METHODS &&
            DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
        ) {
            return if (mn.startsWith("md5")) "MD5" else "SHA-1"
        }
        return null
    }

    /**
     * Multi-hop CFG summary mapping `paramWord -> weakAlgo` for methods that feed a parameter
     * (String, byte[], or EditText View) into a weak digest (`MessageDigest.getInstance("MD5"|"SHA-1")`
     * or `DigestUtils.md5*`/`sha1*`), directly or through app callees.
     */
    fun summarizeWeakHashSinkParams(ref: MethodReference, depth: Int = 0): Map<Int, String> {
        if (depth > MAX_CALL_DEPTH) return emptyMap()
        val key = methodRefKey(ref)
        weakHashSinkCache[key]?.let { return it }
        if (!weakHashSinkInProgress.add(key)) return emptyMap()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptyMap<Int, String>().also { weakHashSinkCache[key] = it }
            val impl = method.implementation ?: return emptyMap<Int, String>().also { weakHashSinkCache[key] = it }
            val mCtx = getMethodContext(method)
                ?: return emptyMap<Int, String>().also { weakHashSinkCache[key] = it }
            val instrs = mCtx.instructions
            if (instrs.isEmpty()) return emptyMap<Int, String>().also { weakHashSinkCache[key] = it }

            var hasDigestOrAppCall = false
            for (ins in instrs) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if ((mRef.definingClass == "Ljava/security/MessageDigest;" && mRef.name == "getInstance") ||
                    (mRef.definingClass == "Lorg/apache/commons/codec/digest/DigestUtils;" && mRef.name in WEAK_DIGEST_UTILS_METHODS) ||
                    (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.name != "<init>")
                ) {
                    hasDigestOrAppCall = true
                    break
                }
            }
            if (!hasDigestOrAppCall) return emptyMap<Int, String>().also { weakHashSinkCache[key] = it }

            val weakDigestRegsByAlgo = resolveWeakDigestRegsByAlgo(mCtx)
            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val cfg = mCtx.cfg
            val result = mutableMapOf<Int, String>()

            for ((word, pReg) in wordToReg) {
                if (!mStatic && word == 0) continue
                propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateStringsAndBuilders = true,
                        propagateNumericToString = false,
                        propagateArraysAndCollections = true,
                        propagateConstructorsToInstance = true,
                        propagateFieldReadsFromTaintedReceiver = true,
                        propagateViewGetText = true,
                        onInstruction = { idx, ins, pre, _, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            val directAlgo = checkWeakDigestSinkCall(ins, mRef, idx, pre, weakDigestRegsByAlgo)
                            if (directAlgo != null) {
                                result[word] = directAlgo
                                return@TaintConfig true
                            }
                            if (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.name != "<init>" && depth < MAX_CALL_DEPTH) {
                                val sub = summarizeWeakHashSinkParams(mRef, depth + 1)
                                for ((sw, algo) in sub) {
                                    if (DexUtils.getArgReg(ins, sw)?.let { it in pre } == true) {
                                        result[word] = algo
                                        return@TaintConfig true
                                    }
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
            }
            return result.also { weakHashSinkCache[key] = it }
        } finally {
            weakHashSinkInProgress.remove(key)
        }
    }

    /**
     * Checks whether [ins] passes a tainted SQL string (never `selectionArgs` / `bindArgs`) into
     * a raw SQL execution sink (`SQLiteDatabase.rawQuery`/`rawQueryWithFactory`/`execSQL`/`compileStatement`
     * or `SupportSQLiteDatabase.query(String, ...)`/`execSQL`/`compileStatement`).
     */
    fun checkRawSqlSink(ins: Instruction, ref: MethodReference, pre: Set<Int>): String? {
        val dc = ref.definingClass
        val mn = ref.name
        val sqlArgWord: Int? = when {
            dc == "Landroid/database/sqlite/SQLiteDatabase;" ||
                dc == "Lnet/sqlcipher/database/SQLiteDatabase;" -> when (mn) {
                "rawQuery", "execSQL", "compileStatement" -> 1
                "rawQueryWithFactory" -> 2
                else -> null
            }
            dc == "Landroidx/sqlite/db/SupportSQLiteDatabase;" -> when (mn) {
                "query", "execSQL", "compileStatement" ->
                    if (ref.parameterTypes.firstOrNull()?.toString() == "Ljava/lang/String;") 1 else null
                else -> null
            }
            else -> null
        }
        return if (sqlArgWord != null && DexUtils.getArgReg(ins, sqlArgWord)?.let { it in pre } == true) {
            "${shortClassName(dc)}.$mn()"
        } else null
    }

    /**
     * Multi-hop CFG summary mapping `paramWord -> sinkDesc` for methods that concatenate a `String`
     * parameter directly into a raw SQL query (`rawQuery`, `rawQueryWithFactory`, `execSQL`, `compileStatement`)
     * without numeric parsing or `DatabaseUtils.sqlEscapeString`, excluding parameterized `selectionArgs`.
     */
    fun summarizeRawSqlSinkParams(ref: MethodReference, depth: Int = 0): Map<Int, String> {
        if (depth > MAX_CALL_DEPTH) return emptyMap()
        val key = methodRefKey(ref)
        rawSqlSinkCache[key]?.let { return it }
        if (!rawSqlSinkInProgress.add(key)) return emptyMap()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptyMap<Int, String>().also { rawSqlSinkCache[key] = it }
            val impl = method.implementation ?: return emptyMap<Int, String>().also { rawSqlSinkCache[key] = it }
            val mCtx = getMethodContext(method)
                ?: return emptyMap<Int, String>().also { rawSqlSinkCache[key] = it }
            val instrs = mCtx.instructions
            if (instrs.isEmpty()) return emptyMap<Int, String>().also { rawSqlSinkCache[key] = it }

            var hasSqlOrAppCall = false
            for (ins in instrs) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val mdc = mRef.definingClass
                val mmn = mRef.name
                if (((mdc == "Landroid/database/sqlite/SQLiteDatabase;" || mdc == "Lnet/sqlcipher/database/SQLiteDatabase;") &&
                        (mmn == "rawQuery" || mmn == "rawQueryWithFactory" || mmn == "execSQL" || mmn == "compileStatement")) ||
                    (mdc == "Landroidx/sqlite/db/SupportSQLiteDatabase;" &&
                        (mmn == "query" || mmn == "execSQL" || mmn == "compileStatement")) ||
                    (!DexUtils.isFrameworkClass(mdc) && mmn != "<init>")
                ) {
                    hasSqlOrAppCall = true
                    break
                }
            }
            if (!hasSqlOrAppCall) return emptyMap<Int, String>().also { rawSqlSinkCache[key] = it }

            val wordToReg = parameterWordToReg(method, impl)
            val mStatic = (method.accessFlags and 0x0008) != 0
            val result = mutableMapOf<Int, String>()

            for ((word, pReg) in wordToReg) {
                if (!mStatic && word == 0) continue
                heapEngine.propagate(
                    method = method,
                    impl = impl,
                    instructions = instrs,
                    cfg = mCtx.cfg,
                    cfgStrings = mCtx.resolvedStrings,
                    feasibleFlow = mCtx.feasibleFlow,
                    initialSeeds = listOf(0 to pReg),
                    config = TaintConfig(
                        propagateStringsAndBuilders = true,
                        propagateNumericToString = false,
                        propagateArraysAndCollections = false,
                        propagateJsonSerialization = false,
                        propagateViewGetText = true,
                        onInstruction = { _, ins, pre, _, _ ->
                            val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                ?: return@TaintConfig false
                            val directSink = checkRawSqlSink(ins, mRef, pre)
                            if (directSink != null) {
                                result[word] = directSink
                                return@TaintConfig true
                            }
                            if (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.name != "<init>" && depth < MAX_CALL_DEPTH) {
                                val sub = summarizeRawSqlSinkParams(mRef, depth + 1)
                                for ((sw, desc) in sub) {
                                    if (DexUtils.getArgReg(ins, sw)?.let { it in pre } == true) {
                                        result[word] = desc
                                        return@TaintConfig true
                                    }
                                }
                            }
                            false
                        }
                    ),
                    depth = depth
                )
            }
            return result.also { rawSqlSinkCache[key] = it }
        } finally {
            rawSqlSinkInProgress.remove(key)
        }
    }

    /**
     * Proves via CFG reaching definitions whether [reg] at [idx] is backed exclusively by a
     * cryptographic `java.security.SecureRandom` instance (or Kotlin `asKotlinRandom(SecureRandom)`).
     */
    fun isLikelySecureRandomReg(ctx: MethodContext, idx: Int, reg: Int, depth: Int = 0): Boolean {
        if (depth > 4) return false
        val instrs = ctx.instructions
        val defs = ctx.cfg.findReachingDefs(idx, reg)
        if (defs.isEmpty()) {
            val word = findReachingParamWord(instrs, ctx.cfg, ctx.method, ctx.implementation, idx, reg) ?: return false
            val isSt = (ctx.method.accessFlags and 0x0008) != 0
            var cur = if (isSt) 0 else 1
            for (pt in ctx.method.parameterTypes) {
                val pts = pt.toString()
                if (cur == word) {
                    return pts == "Ljava/security/SecureRandom;" || isSubclassOf(pts, "Ljava/security/SecureRandom;")
                }
                cur += if (pts == "J" || pts == "D") 2 else 1
            }
            return false
        }
        return defs.all { defIdx ->
            val defIns = instrs[defIdx]
            when (defIns.opcode) {
                Opcode.MOVE_OBJECT, Opcode.MOVE_OBJECT_FROM16, Opcode.MOVE_OBJECT_16 -> {
                    val src = (defIns as? TwoRegisterInstruction)?.registerB ?: return@all false
                    isLikelySecureRandomReg(ctx, defIdx, src, depth + 1)
                }
                Opcode.CHECK_CAST -> {
                    val t = ((defIns as? ReferenceInstruction)?.reference as? TypeReference)?.type
                    if (t != null && (t == "Ljava/security/SecureRandom;" || isSubclassOf(t, "Ljava/security/SecureRandom;"))) {
                        true
                    } else {
                        val src = (defIns as? OneRegisterInstruction)?.registerA ?: return@all false
                        isLikelySecureRandomReg(ctx, defIdx, src, depth + 1)
                    }
                }
                Opcode.NEW_INSTANCE -> {
                    val t = ((defIns as? ReferenceInstruction)?.reference as? TypeReference)?.type ?: return@all false
                    t == "Ljava/security/SecureRandom;" || isSubclassOf(t, "Ljava/security/SecureRandom;")
                }
                Opcode.IGET_OBJECT, Opcode.SGET_OBJECT -> {
                    val ft = ((defIns as? ReferenceInstruction)?.reference as? FieldReference)?.type ?: return@all false
                    ft == "Ljava/security/SecureRandom;" || isSubclassOf(ft, "Ljava/security/SecureRandom;")
                }
                Opcode.MOVE_RESULT_OBJECT -> {
                    val callIdx = defIdx - 1
                    val callIns = instrs.getOrNull(callIdx) ?: return@all false
                    val mRef = (callIns as? ReferenceInstruction)?.reference as? MethodReference ?: return@all false
                    val rt = mRef.returnType
                    when {
                        rt == "Ljava/security/SecureRandom;" || isSubclassOf(rt, "Ljava/security/SecureRandom;") -> true
                        mRef.definingClass == "Lkotlin/random/PlatformRandomKt;" && mRef.name == "asKotlinRandom" -> {
                            val arg0 = DexUtils.getArgReg(callIns, 0) ?: return@all false
                            isLikelySecureRandomReg(ctx, callIdx, arg0, depth + 1)
                        }
                        else -> false
                    }
                }
                else -> false
            }
        }
    }

    /**
     * Collects CFG taint seeds produced by non-cryptographic PRNG APIs (`java.util.Random` excluding
     * `SecureRandom`, `ThreadLocalRandom`, `Math.random()`, `kotlin.random.Random`, and
     * `BigInteger(int, Random)`).
     */
    fun collectInsecureRandomSeeds(ctx: MethodContext): List<Pair<Int, Int>> {
        val instrs = ctx.instructions
        val cfg = ctx.cfg
        val reachable = ctx.feasibleFlow.reachable
        val seeds = mutableListOf<Pair<Int, Int>>()

        for ((i, ins) in instrs.withIndex()) {
            if (!reachable[i]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            when {
                dc == "Ljava/util/Random;" || dc == "Ljava/util/concurrent/ThreadLocalRandom;" -> {
                    if (dc == "Ljava/util/Random;") {
                        val recv = DexUtils.getArgReg(ins, 0)
                        if (recv != null && isLikelySecureRandomReg(ctx, i, recv)) continue
                    }
                    if (mn == "nextBytes" && ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "[B") {
                        val bufReg = DexUtils.getArgReg(ins, 1) ?: continue
                        for (s in cfg.successors[i]) seeds.add(s to bufReg)
                    } else if (mn in INSECURE_RANDOM_NEXT_METHODS) {
                        val res = getMoveResultRegister(instrs, i) ?: continue
                        if (i + 2 < instrs.size) seeds.add((i + 2) to res)
                    }
                }
                dc == "Ljava/lang/Math;" && mn == "random" && ref.parameterTypes.isEmpty() -> {
                    val res = getMoveResultRegister(instrs, i) ?: continue
                    if (i + 2 < instrs.size) seeds.add((i + 2) to res)
                }
                dc == "Lkotlin/random/Random;" || dc == "Lkotlin/random/Random\$Default;" -> {
                    val recv = DexUtils.getArgReg(ins, 0)
                    if (recv != null && isLikelySecureRandomReg(ctx, i, recv)) continue
                    if (mn == "nextBytes") {
                        if (ref.parameterTypes.firstOrNull()?.toString() == "[B") {
                            DexUtils.getArgReg(ins, 1)?.let { bufReg ->
                                for (s in cfg.successors[i]) seeds.add(s to bufReg)
                            }
                        }
                        getMoveResultRegister(instrs, i)?.let { res ->
                            if (i + 2 < instrs.size) seeds.add((i + 2) to res)
                        }
                    } else if (mn in KOTLIN_RANDOM_NEXT_METHODS) {
                        val res = getMoveResultRegister(instrs, i) ?: continue
                        if (i + 2 < instrs.size) seeds.add((i + 2) to res)
                    }
                }
                dc == "Ljava/math/BigInteger;" && mn == "<init>" &&
                    ref.parameterTypes.lastOrNull()?.toString() == "Ljava/util/Random;" -> {
                    val rndWord = DexUtils.paramIndexToWordPos(
                        ref.parameterTypes, isStatic = false, paramIndex = ref.parameterTypes.lastIndex
                    )
                    val rndReg = DexUtils.getArgReg(ins, rndWord)
                    if (rndReg == null || !isLikelySecureRandomReg(ctx, i, rndReg)) {
                        DexUtils.getArgReg(ins, 0)?.let { recv ->
                            for (s in cfg.successors[i]) seeds.add(s to recv)
                        }
                    }
                }
            }
        }
        return seeds
    }

    /**
     * Multi-hop CFG summary returning `true` when [ref] returns a value derived from a
     * non-cryptographic PRNG (e.g., `Login.generateSessionToken()` using `java.util.Random`).
     */
    fun summarizeInsecureRandomReturn(ref: MethodReference, depth: Int = 0): Boolean {
        if (depth > MAX_CALL_DEPTH || ref.returnType !in INSECURE_RANDOM_RETURN_TYPES) return false
        val key = methodRefKey(ref)
        insecureRandomReturnCache[key]?.let { return it }
        if (!insecureRandomReturnInProgress.add(key)) return false

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return false.also { insecureRandomReturnCache[key] = it }
            val impl = method.implementation ?: return false.also { insecureRandomReturnCache[key] = it }
            val mCtx = getMethodContext(method)
                ?: return false.also { insecureRandomReturnCache[key] = it }
            val instrs = mCtx.instructions
            if (instrs.isEmpty()) return false.also { insecureRandomReturnCache[key] = it }

            var hasRandomOrHelper = false
            for (ins in instrs) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val mdc = mRef.definingClass
                if (mdc == "Ljava/util/Random;" ||
                    mdc == "Ljava/util/concurrent/ThreadLocalRandom;" ||
                    (mdc == "Ljava/lang/Math;" && mRef.name == "random") ||
                    mdc == "Lkotlin/random/Random;" ||
                    mdc == "Lkotlin/random/Random\$Default;" ||
                    (!DexUtils.isFrameworkClass(mdc) && mRef.name != "<init>" && mRef.returnType in INSECURE_RANDOM_RETURN_TYPES)
                ) {
                    hasRandomOrHelper = true
                    break
                }
            }
            if (!hasRandomOrHelper) return false.also { insecureRandomReturnCache[key] = it }

            val seeds = collectInsecureRandomSeeds(mCtx).toMutableList()
            if (depth < MAX_CALL_DEPTH) {
                val reachable = mCtx.feasibleFlow.reachable
                for ((i, ins) in instrs.withIndex()) {
                    if (!reachable[i]) continue
                    val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.name != "<init>" &&
                        mRef.returnType in INSECURE_RANDOM_RETURN_TYPES &&
                        summarizeInsecureRandomReturn(mRef, depth + 1)
                    ) {
                        val res = getMoveResultRegister(instrs, i) ?: continue
                        if (i + 2 < instrs.size) seeds.add((i + 2) to res)
                    }
                }
            }
            if (seeds.isEmpty()) return false.also { insecureRandomReturnCache[key] = it }

            var returnsTainted = false
            heapEngine.propagate(
                method = method,
                impl = impl,
                instructions = instrs,
                cfg = mCtx.cfg,
                cfgStrings = mCtx.resolvedStrings,
                feasibleFlow = mCtx.feasibleFlow,
                initialSeeds = seeds,
                config = TaintConfig(
                    propagateStringsAndBuilders = true,
                    propagateNumericToString = true,
                    propagateArraysAndCollections = true,
                    propagateJsonSerialization = false,
                    onInstruction = { _, ins, pre, _, _ ->
                        val op = ins.opcode
                        if ((op == Opcode.RETURN_OBJECT || op == Opcode.RETURN || op == Opcode.RETURN_WIDE) &&
                            ins is OneRegisterInstruction && ins.registerA in pre
                        ) {
                            returnsTainted = true
                            return@TaintConfig true
                        }
                        false
                    }
                ),
                depth = depth
            )
            return returnsTainted.also { insecureRandomReturnCache[key] = it }
        } finally {
            insecureRandomReturnInProgress.remove(key)
        }
    }

    // ==================== Constant Byte-Array & Stream Helpers ====================

    /**
     * Proves via CFG reaching definitions whether [reg] at [useIdx] holds a hardcoded constant `byte[]`:
     * - `"literal".getBytes(...)` (including `Resources.getString(R.string.*)`, static/instance `String` fields, or 1-hop caller constant `String` arg)
     * - `Base64.decode("literal" / constBytes, ...)`
     * - `Arrays.copyOf(constBytes, ...)` / `MessageDigest.digest(constBytes)`
     * - `NEW_ARRAY [B` populated via `FILL_ARRAY_DATA` (`ArrayPayload`) or constant `APUT_BYTE` writes
     * - `SGET_OBJECT` / `IGET_OBJECT` reading a constant-initialized static or instance `byte[]` field
     * - Multi-hop app getter method returning a constant `byte[]`
     * - 1-hop caller passing a constant `byte[]` (or constant `String`) into [method]'s parameter
     */
    fun isConstantByteArray(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        useIdx: Int,
        reg: Int,
        depth: Int = 0,
        method: DexBackedMethod? = null,
        impl: MethodImplementation? = null
    ): Boolean {
        val defs = cfg.findReachingDefs(useIdx, reg)
        if (defs.isEmpty()) {
            if (method != null && impl != null && depth == 0) {
                val pWord = findReachingParamWord(instructions, cfg, method, impl, useIdx, reg)
                if (pWord != null && hasConstantCallerArg(method, pWord, expectString = false)) {
                    return true
                }
            }
            return false
        }
        for (defIdx in defs) {
            val def = instructions[defIdx]
            when {
                def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0 -> {
                    val prev = instructions[defIdx - 1]
                    val ref = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (ref.definingClass == "Ljava/lang/String;" && ref.name == "getBytes") {
                        val strReg = DexUtils.getArgReg(prev, 0) ?: continue
                        if (isConstantStringAt(instructions, cfg, cfgStrings, defIdx - 1, strReg, depth, method, impl)) {
                            return true
                        }
                    } else if ((ref.definingClass == "Landroid/util/Base64;" ||
                            ref.definingClass == "Ljava/util/Base64\$Decoder;") &&
                        ref.name == "decode"
                    ) {
                        val isSt = prev.opcode == Opcode.INVOKE_STATIC || prev.opcode == Opcode.INVOKE_STATIC_RANGE
                        val argReg = DexUtils.getArgReg(prev, if (isSt) 0 else 1) ?: continue
                        val firstParamType = ref.parameterTypes.firstOrNull()?.toString()
                        if (firstParamType == "[B") {
                            if (depth < MAX_CALL_DEPTH &&
                                isConstantByteArray(instructions, cfg, cfgStrings, cfgInts, defIdx - 1, argReg, depth + 1, method, impl)
                            ) {
                                return true
                            }
                        } else if (isConstantStringAt(instructions, cfg, cfgStrings, defIdx - 1, argReg, depth, method, impl)) {
                            return true
                        }
                    } else if (ref.definingClass == "Ljava/util/Arrays;" &&
                        (ref.name == "copyOf" || ref.name == "copyOfRange") &&
                        ref.returnType == "[B" && depth < MAX_CALL_DEPTH
                    ) {
                        val srcReg = DexUtils.getArgReg(prev, 0) ?: continue
                        if (isConstantByteArray(instructions, cfg, cfgStrings, cfgInts, defIdx - 1, srcReg, depth + 1, method, impl)) {
                            return true
                        }
                    } else if (ref.definingClass == "Ljava/security/MessageDigest;" &&
                        ref.name == "digest" && ref.parameterTypes.size == 1 &&
                        ref.parameterTypes[0].toString() == "[B" && depth < MAX_CALL_DEPTH
                    ) {
                        val srcReg = DexUtils.getArgReg(prev, 1) ?: continue
                        if (isConstantByteArray(instructions, cfg, cfgStrings, cfgInts, defIdx - 1, srcReg, depth + 1, method, impl)) {
                            return true
                        }
                    } else if (!DexUtils.isFrameworkClass(ref.definingClass) &&
                        ref.returnType == "[B" && depth < MAX_CALL_DEPTH
                    ) {
                        if (summarizeConstantByteArrayGetter(ref, depth + 1)) return true
                    }
                }
                def.opcode == Opcode.NEW_ARRAY && def is ReferenceInstruction &&
                    (def.reference as? TypeReference)?.type == "[B" -> {
                    if (isConstantInitializedByteArrayAlloc(instructions, cfg, cfgInts, defIdx)) return true
                }
                def.opcode == Opcode.SGET_OBJECT && def is ReferenceInstruction -> {
                    val fRef = def.reference as? FieldReference ?: continue
                    if (fRef.type == "[B" && isStaticFieldConstantByteArray(fRef, depth)) return true
                }
                def.opcode == Opcode.IGET_OBJECT && def is ReferenceInstruction -> {
                    val fRef = def.reference as? FieldReference ?: continue
                    if (fRef.type == "[B" && !DexUtils.isFrameworkClass(fRef.definingClass) &&
                        isInstanceFieldConstantByteArray(fRef, depth)
                    ) {
                        return true
                    }
                }
            }
        }
        return false
    }

    private fun isConstantStringAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        useIdx: Int,
        strReg: Int,
        depth: Int,
        method: DexBackedMethod?,
        impl: MethodImplementation?
    ): Boolean {
        val resolved = DexUtils.resolveStringOrStaticField(
            instructions, cfg, cfgStrings, useIdx, strReg, ::resolveStaticStringField
        )
        if (!resolved.isNullOrEmpty()) return true

        val defs = cfg.findReachingDefs(useIdx, strReg)
        if (defs.isEmpty()) {
            if (method != null && impl != null && depth == 0) {
                val pWord = findReachingParamWord(instructions, cfg, method, impl, useIdx, strReg)
                if (pWord != null && hasConstantCallerArg(method, pWord, expectString = true)) {
                    return true
                }
            }
            return false
        }
        for (dIdx in defs) {
            val d = instructions[dIdx]
            if (d.opcode == Opcode.IGET_OBJECT && d is ReferenceInstruction) {
                val fRef = d.reference as? FieldReference ?: continue
                if (fRef.type == "Ljava/lang/String;" && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                    if (!resolveInstanceStringField(fRef).isNullOrEmpty()) return true
                }
            }
        }
        return false
    }

    /**
     * Trace [reg] at [useIdx] backward through `MOVE_OBJECT` aliases to method entry (instruction 0)
     * and return its 0-based parameter word index if [reg] holds an unmodified method parameter.
     */
    private fun findReachingParamWord(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        method: DexBackedMethod,
        impl: MethodImplementation,
        useIdx: Int,
        reg: Int
    ): Int? {
        val regToWord = parameterWordToReg(method, impl).entries.associate { (w, r) -> r to w }
        if (regToWord.isEmpty()) return null
        if (useIdx == 0) return regToWord[reg]

        val visited = HashSet<Long>()
        val queue = ArrayDeque<Long>()
        fun pack(idx: Int, r: Int): Long = (idx.toLong() shl 32) or (r.toLong() and 0xFFFFFFFFL)

        for (p in cfg.predecessors[useIdx]) {
            val st = pack(p, reg)
            if (visited.add(st)) queue.add(st)
        }
        var visits = 0
        while (queue.isNotEmpty() && visits < 256) {
            val st = queue.removeFirst()
            visits++
            val idx = (st ushr 32).toInt()
            val curReg = st.toInt()
            val ins = instructions[idx]
            if (DexUtils.isMoveObject(ins.opcode) && ins is TwoRegisterInstruction && ins.registerA == curReg) {
                val src = ins.registerB
                if (idx == 0) return regToWord[src]
                for (p in cfg.predecessors[idx]) {
                    val nxt = pack(p, src)
                    if (visited.add(nxt)) queue.add(nxt)
                }
                continue
            }
            if (DexUtils.overwritesRegister(ins, curReg)) continue
            if (idx == 0) return regToWord[curReg]
            for (p in cfg.predecessors[idx]) {
                val nxt = pack(p, curReg)
                if (visited.add(nxt)) queue.add(nxt)
            }
        }
        return null
    }

    /**
     * Checks 1-hop reachable app call sites of [targetMethod] to prove whether any caller passes a
     * hardcoded constant `byte[]` or `String` (including `R.string.*` resources and constant fields)
     * into parameter word [paramWord].
     */
    private fun hasConstantCallerArg(
        targetMethod: DexBackedMethod,
        paramWord: Int,
        expectString: Boolean
    ): Boolean {
        val mKey = methodRefKey(targetMethod)
        val cacheKey = "$mKey#$paramWord#$expectString"
        callerConstArgCache[cacheKey]?.let { return it }
        if (!callerConstArgInProgress.add(cacheKey)) return false

        try {
            val callers = byteOrStringMethodCallers[mKey].orEmpty()
            if (callers.isEmpty()) return false.also { callerConstArgCache[cacheKey] = false }

            for (caller in callers) {
                val callerCtx = getMethodContext(caller) ?: continue
                val cInstrs = callerCtx.instructions
                if (cInstrs.isEmpty()) continue
                val cReachable = callerCtx.feasibleFlow.reachable
                val cStrings = callerCtx.resolvedStrings
                val cInts = callerCtx.cfgInts

                for ((i, ins) in cInstrs.withIndex()) {
                    if (!cReachable[i]) continue
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (methodRefKey(ref) != mKey) continue
                    val argReg = DexUtils.getArgReg(ins, paramWord) ?: continue
                    val isConst = if (expectString) {
                        isConstantStringAt(cInstrs, callerCtx.cfg, cStrings, i, argReg, depth = 1, method = null, impl = null)
                    } else {
                        isConstantByteArray(cInstrs, callerCtx.cfg, cStrings, cInts, i, argReg, depth = 1, method = null, impl = null)
                    }
                    if (isConst) {
                        return true.also { callerConstArgCache[cacheKey] = true }
                    }
                }
            }
            return false.also { callerConstArgCache[cacheKey] = false }
        } finally {
            callerConstArgInProgress.remove(cacheKey)
        }
    }

    /**
     * Resolves a non-framework instance `String` field initialized exclusively to a constant string in `<init>`
     * (never assigned a non-constant value anywhere in the declaring class).
     */
    private fun resolveInstanceStringField(fRef: FieldReference): String? {
        val key = "${fRef.definingClass}->${fRef.name}"
        if (key in instanceConstStringFieldCache) return instanceConstStringFieldCache[key]
        val cls = classIndex[fRef.definingClass] ?: return null.also { instanceConstStringFieldCache[key] = null }

        var resolved: String? = null
        var sawNonConstWrite = false
        for (m in cls.methods) {
            if (m.implementation == null) continue
            val mCtx = getMethodContext(m) ?: continue
            val instrs = mCtx.instructions
            val strings = mCtx.resolvedStrings
            for ((i, ins) in instrs.withIndex()) {
                if (ins.opcode == Opcode.IPUT_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                    val r = ins.reference as? FieldReference ?: continue
                    if (r.definingClass != fRef.definingClass || r.name != fRef.name) continue
                    val v = DexUtils.resolveStringOrStaticField(
                        instrs, mCtx.cfg, strings, i, ins.registerA, ::resolveStaticStringField
                    )
                    if (v.isNullOrEmpty() || (resolved != null && resolved != v)) {
                        sawNonConstWrite = true
                        break
                    }
                    resolved = v
                }
            }
            if (sawNonConstWrite) break
        }
        val out = if (sawNonConstWrite) null else resolved
        instanceConstStringFieldCache[key] = out
        return out
    }

    /**
     * Proves whether a non-framework instance `byte[]` field is initialized to a constant `byte[]`
     * in `<init>` and never written with a non-constant value elsewhere in its declaring class.
     */
    private fun isInstanceFieldConstantByteArray(fRef: FieldReference, depth: Int): Boolean {
        val key = "${fRef.definingClass}->${fRef.name}"
        instanceConstByteArrayFieldCache[key]?.let { return it }
        if (depth >= MAX_CALL_DEPTH) return false
        val cls = classIndex[fRef.definingClass] ?: return false.also { instanceConstByteArrayFieldCache[key] = false }

        var sawConstWrite = false
        var sawNonConstWrite = false
        for (m in cls.methods) {
            if (m.implementation == null) continue
            val mCtx = getMethodContext(m) ?: continue
            val instrs = mCtx.instructions
            val strings = mCtx.resolvedStrings
            val ints = mCtx.cfgInts
            for ((i, ins) in instrs.withIndex()) {
                if (ins.opcode == Opcode.IPUT_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                    val r = ins.reference as? FieldReference ?: continue
                    if (r.definingClass != fRef.definingClass || r.name != fRef.name) continue
                    if (isConstantByteArray(instrs, mCtx.cfg, strings, ints, i, ins.registerA, depth + 1)) {
                        sawConstWrite = true
                    } else {
                        sawNonConstWrite = true
                        break
                    }
                }
            }
            if (sawNonConstWrite) break
        }
        val out = sawConstWrite && !sawNonConstWrite
        instanceConstByteArrayFieldCache[key] = out
        return out
    }

    private fun isConstantInitializedByteArrayAlloc(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgInts: Array<Map<Int, Int>?>,
        allocIdx: Int
    ): Boolean {
        val allocIns = instructions[allocIdx] as? TwoRegisterInstruction ?: return false
        val allocSize = resolveIntAt(instructions, cfg, cfgInts, allocIdx, allocIns.registerB)
        val aliasAt = computeSimpleMoveTaint(
            instructions, cfg, emptySet(),
            cfg.successors[allocIdx].map { it to allocIns.registerA }
        )
        var sawFillArrayData = false
        val writtenConstIndices = mutableSetOf<Int>()
        for ((i, ins) in instructions.withIndex()) {
            val pre = aliasAt[i] ?: continue
            when {
                ins.opcode == Opcode.FILL_ARRAY_DATA && ins is OneRegisterInstruction && ins is OffsetInstruction -> {
                    if (ins.registerA in pre) {
                        val payloadIdx = cfg.instructionIndex(cfg.instructionAddress(i) + ins.codeOffset)
                        if (payloadIdx in instructions.indices && instructions[payloadIdx] is ArrayPayload) {
                            sawFillArrayData = true
                        }
                    }
                }
                ins.opcode == Opcode.APUT_BYTE && ins is ThreeRegisterInstruction -> {
                    if (ins.registerB in pre) {
                        if (cfgInts[i]?.get(ins.registerA) != null) {
                            val idxVal = cfgInts[i]?.get(ins.registerC)
                            if (idxVal != null) writtenConstIndices.add(idxVal)
                        } else {
                            return false
                        }
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val mRef = ins.reference as MethodReference
                    val dc = mRef.definingClass
                    val mn = mRef.name
                    // If the byte[] is passed into a dynamic mutator (SecureRandom.nextBytes, arraycopy dest,
                    // InputStream.read, ByteBuffer.get, digest/doFinal, etc.), it is NOT a hardcoded constant key.
                    val mutatesArray = when {
                        mn == "nextBytes" && hasAnyRegIn(ins, pre, 1) -> true
                        dc == "Ljava/lang/System;" && mn == "arraycopy" &&
                            DexUtils.getArgReg(ins, 2)?.let { it in pre } == true -> true
                        (mn == "read" || mn == "readFully") && hasAnyRegIn(ins, pre, 1) -> true
                        dc == "Ljava/nio/ByteBuffer;" && mn == "get" && hasAnyRegIn(ins, pre, 1) -> true
                        (dc == "Ljava/security/MessageDigest;" || dc == "Ljavax/crypto/Mac;" || dc == "Ljavax/crypto/Cipher;") &&
                            (mn == "digest" || mn == "doFinal") && hasAnyRegIn(ins, pre, 1) -> true
                        else -> false
                    }
                    if (mutatesArray) return false
                }
            }
        }
        if (sawFillArrayData) return true
        return allocSize != null && allocSize > 0 && writtenConstIndices.size >= allocSize
    }

    private fun isStaticFieldConstantByteArray(fRef: FieldReference, depth: Int): Boolean {
        val key = "${fRef.definingClass}->${fRef.name}"
        staticConstByteArrayFieldCache[key]?.let { return it }
        if (depth >= MAX_CALL_DEPTH) return false
        val cls = classIndex[fRef.definingClass] ?: return false.also { staticConstByteArrayFieldCache[key] = false }
        val clinit = cls.methods.firstOrNull { it.name == "<clinit>" }
        val impl = clinit?.implementation ?: return false.also { staticConstByteArrayFieldCache[key] = false }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty()) return false.also { staticConstByteArrayFieldCache[key] = false }
        val cCtx = getMethodContext(clinit) ?: return false.also { staticConstByteArrayFieldCache[key] = false }
        val cfg = cCtx.cfg
        val cfgStrings = cCtx.resolvedStrings
        val cfgInts = cCtx.cfgInts
        for ((i, ins) in instrs.withIndex()) {
            if (ins.opcode == Opcode.SPUT_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                val r = ins.reference as? FieldReference ?: continue
                if (r.definingClass == fRef.definingClass && r.name == fRef.name) {
                    val isConst = isConstantByteArray(instrs, cfg, cfgStrings, cfgInts, i, ins.registerA, depth + 1)
                    if (isConst) return true.also { staticConstByteArrayFieldCache[key] = true }
                }
            }
        }
        return false.also { staticConstByteArrayFieldCache[key] = false }
    }

    private fun summarizeConstantByteArrayGetter(ref: MethodReference, depth: Int): Boolean {
        if (depth > MAX_CALL_DEPTH) return false
        val key = methodRefKey(ref)
        constByteArrayGetterCache[key]?.let { return it }
        if (!constByteArrayGetterInProgress.add(key)) return false

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return false.also { constByteArrayGetterCache[key] = false }
            val impl = method.implementation ?: return false.also { constByteArrayGetterCache[key] = false }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return false.also { constByteArrayGetterCache[key] = false }
            val mCtx = getMethodContext(method) ?: return false.also { constByteArrayGetterCache[key] = false }
            val cfg = mCtx.cfg
            val cfgStrings = mCtx.resolvedStrings
            val cfgInts = mCtx.cfgInts
            for ((i, ins) in instrs.withIndex()) {
                if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction) {
                    if (isConstantByteArray(instrs, cfg, cfgStrings, cfgInts, i, ins.registerA, depth)) {
                        return true.also { constByteArrayGetterCache[key] = true }
                    }
                }
            }
            return false.also { constByteArrayGetterCache[key] = false }
        } finally {
            constByteArrayGetterInProgress.remove(key)
        }
    }

    /**
     * Multi-hop summary: returns the parameter word indices of [ref] whose value flows through
     * `File`/`InputStream` wrappers into `ObjectInputStream.readObject()` / `readUnshared()`.
     */
    fun summarizeObjectInputReadParams(ref: MethodReference, depth: Int = 0): Set<Int> {
        if (depth > MAX_CALL_DEPTH) return emptySet()
        val key = methodRefKey(ref)
        objectInputReadParamCache[key]?.let { return it }
        if (!objectInputReadParamInProgress.add(key)) return emptySet()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return emptySet<Int>().also { objectInputReadParamCache[key] = it }
            val impl = method.implementation
                ?: return emptySet<Int>().also { objectInputReadParamCache[key] = it }
            val mCtx = getMethodContext(method)
                ?: return emptySet<Int>().also { objectInputReadParamCache[key] = it }
            val instrs = mCtx.instructions
            if (instrs.isEmpty()) return emptySet<Int>().also { objectInputReadParamCache[key] = it }

            val hasCandidateCall = instrs.any { ins ->
                val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: return@any false
                (r.definingClass == "Ljava/io/ObjectInputStream;" &&
                    (r.name == "readObject" || r.name == "readUnshared")) ||
                    (!DexUtils.isFrameworkClass(r.definingClass) && r.name != "<init>")
            }
            if (!hasCandidateCall) return emptySet<Int>().also { objectInputReadParamCache[key] = it }

            val isStatic = (method.accessFlags and 0x0008) != 0
            val wordToReg = parameterWordToReg(method, impl)
            val feasibleFlow = if (depth == 0) mCtx.feasibleFlow else computeFeasibleFlow(instrs, mCtx.cfg, depth)
            val hitWords = linkedSetOf<Int>()

            var w = if (isStatic) 0 else 1
            for (pt in method.parameterTypes) {
                val pts = pt.toString()
                val reg = wordToReg[w]
                if (reg != null && pts in OBJECT_INPUT_PARAM_TYPES) {
                    var reached = false
                    heapEngine.propagate(
                        method = method,
                        impl = impl,
                        instructions = instrs,
                        cfg = mCtx.cfg,
                        cfgStrings = mCtx.resolvedStrings,
                        feasibleFlow = feasibleFlow,
                        initialSeeds = listOf(0 to reg),
                        config = TaintConfig(
                            propagateFilesAndUris = true,
                            propagateJsonSerialization = false,
                            propagateNumericToString = false,
                            onInstruction = { _, ins, pre, post, taintMoveResult ->
                                val r = (ins as? ReferenceInstruction)?.reference as? MethodReference
                                    ?: return@TaintConfig false
                                val dc = r.definingClass
                                val mn = r.name
                                if (dc == "Ljava/io/ObjectInputStream;" &&
                                    (mn == "readObject" || mn == "readUnshared") &&
                                    DexUtils.getArgReg(ins, 0)?.let { it in pre } == true
                                ) {
                                    reached = true
                                    return@TaintConfig true
                                }
                                if (dc in INPUT_STREAM_WRAPPER_CLASSES && mn == "<init>" && hasAnyRegIn(ins, pre, 1)) {
                                    DexUtils.getArgReg(ins, 0)?.let { post.add(it) }
                                } else if (dc == "Landroid/content/ContentResolver;" && mn == "openInputStream" &&
                                    DexUtils.getArgReg(ins, 1)?.let { it in pre } == true
                                ) {
                                    taintMoveResult()
                                } else if (!DexUtils.isFrameworkClass(dc) && mn != "<init>" && depth < MAX_CALL_DEPTH) {
                                    val sub = summarizeObjectInputReadParams(r, depth + 1)
                                    if (sub.any { sw -> DexUtils.getArgReg(ins, sw)?.let { it in pre } == true }) {
                                        reached = true
                                        return@TaintConfig true
                                    }
                                }
                                false
                            }
                        ),
                        depth = depth
                    )
                    if (reached) hitWords.add(w)
                }
                w += if (pts == "J" || pts == "D") 2 else 1
            }
            return hitWords.also { objectInputReadParamCache[key] = it }
        } finally {
            objectInputReadParamInProgress.remove(key)
        }
    }

    /**
     * Compute which registers hold a `Writer`/`OutputStream` opened on an external storage `File`.
     */
    fun computeExternalStorageStreams(
        instructions: List<Instruction>,
        cfg: MethodCFG
    ): Array<Set<Int>?> {
        val extSeeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            when {
                (ins.opcode == Opcode.CONST_STRING || ins.opcode == Opcode.CONST_STRING_JUMBO) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val s = (ins.reference as? com.android.tools.smali.dexlib2.iface.reference.StringReference)?.string ?: continue
                    if (isExternalStoragePathLiteral(s)) {
                        for (succ in cfg.successors[i]) extSeeds.add(succ to ins.registerA)
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    if (isExternalStorageApi(ref.definingClass, ref.name)) {
                        val res = getMoveResultRegister(instructions, i) ?: continue
                        if (i + 2 < instructions.size) extSeeds.add((i + 2) to res)
                    }
                }
            }
        }
        if (extSeeds.isEmpty()) return arrayOfNulls(instructions.size)

        return propagateTaint(
            instructions = instructions,
            cfg = cfg,
            initialSeeds = extSeeds,
            config = TaintConfig(
                propagateFilesAndUris = true,
                onInstruction = { _, ins, pre, post, taintMoveResult ->
                    val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference
                        ?: return@TaintConfig false
                    val dc = mRef.definingClass
                    val mn = mRef.name
                    if (dc == "Ljava/io/File;" && mn == "createTempFile" && hasAnyRegIn(ins, pre, 0)) {
                        taintMoveResult()
                    } else if (dc in STREAM_WRAPPER_CLASSES && mn == "<init>" && hasAnyRegIn(ins, pre, 1)) {
                        DexUtils.getArgReg(ins, 0)?.let { post.add(it) }
                    }
                    false
                }
            )
        )
    }

    // ==================== Shared Resolution & Utility Helpers ====================

    fun checkDirectFileWriteSink(
        instr: Instruction,
        ref: MethodReference,
        isStatic: Boolean,
        tainted: Set<Int>,
        intsAtInstr: Map<Int, Int>? = null
    ): String? {
        val dc = ref.definingClass
        val mn = ref.name
        val isSink = when {
            dc == "Ljava/io/FileWriter;" && mn == "<init>" -> true
            dc == "Ljava/io/FileOutputStream;" && mn == "<init>" -> true
            dc == "Ljava/io/RandomAccessFile;" && mn == "<init>" -> true
            dc == "Landroid/os/ParcelFileDescriptor;" && mn == "open" -> {
                val modeReg = DexUtils.getArgReg(instr, 1)
                val mode = modeReg?.let { intsAtInstr?.get(it) }
                mode == null || (mode and 0x28000000) != 0
            }
            dc == "Landroid/content/ContentResolver;" && mn == "openOutputStream" -> true
            dc == "Ljava/io/File;" && (mn == "createNewFile" || mn == "delete" || mn == "renameTo") -> {
                val recv = DexUtils.getArgReg(instr, 0)
                return if (recv != null && recv in tainted) "File.$mn" else null
            }
            else -> false
        }
        if (!isSink) return null
        val start = if (isStatic) 0 else 1
        return if (hasAnyRegIn(instr, tainted, startPos = start)) "${shortClassName(dc)}.$mn" else null
    }

    fun findRetrofitUrlParamWords(ref: MethodReference): Set<Int> {
        val key = methodRefKey(ref)
        retrofitUrlParamsCache[key]?.let { return it }

        val cls = classIndex[ref.definingClass] ?: return emptySet<Int>().also { retrofitUrlParamsCache[key] = it }
        val method = cls.methods.firstOrNull { m ->
            m.name == ref.name && m.parameterTypes.size == ref.parameterTypes.size &&
                m.parameterTypes.zip(ref.parameterTypes).all { (a, b) -> a.toString() == b.toString() }
        } ?: return emptySet<Int>().also { retrofitUrlParamsCache[key] = it }

        val words = linkedSetOf<Int>()
        var word = 1
        for (p in method.parameters) {
            if (p.annotations.any { it.type == "Lretrofit2/http/Url;" }) words.add(word)
            val s = p.type.toString()
            word += if (s == "J" || s == "D") 2 else 1
        }
        return words.also { retrofitUrlParamsCache[key] = it }
    }

    fun resolveStaticStringField(fRef: FieldReference): String? {
        val key = "${fRef.definingClass}->${fRef.name}"
        if (key in staticStringFieldCache) return staticStringFieldCache[key]
        if (!staticStringFieldInProgress.add(key)) return null
        try {
            val cls = classIndex[fRef.definingClass] ?: return null.also { staticStringFieldCache[key] = null }
            for (field in cls.staticFields) {
                if (field.name == fRef.name) {
                    val init = (field.initialValue as? StringEncodedValue)?.value
                    if (init != null) return init.also { staticStringFieldCache[key] = it }
                }
            }
            val clinit = cls.methods.firstOrNull { it.name == "<clinit>" }
            val ctx = clinit?.let { getMethodContext(it) }
            if (ctx != null && ctx.instructions.isNotEmpty()) {
                val instrs = ctx.instructions
                val resolvedStrings = ctx.resolvedStrings
                for ((i, ins) in instrs.withIndex()) {
                    if (ins.opcode == Opcode.SPUT_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                        val ref = ins.reference as? FieldReference ?: continue
                        if (ref.definingClass == fRef.definingClass && ref.name == fRef.name) {
                            val v = resolvedStrings[i]?.get(ins.registerA)
                            if (v != null) return v.also { staticStringFieldCache[key] = it }
                        }
                    }
                }
            }
            return null.also { staticStringFieldCache[key] = null }
        } finally {
            staticStringFieldInProgress.remove(key)
        }
    }

    fun resolveStaticIntField(fRef: FieldReference): Int? {
        val key = "${fRef.definingClass}->${fRef.name}"
        if (key in staticIntFieldCache) return staticIntFieldCache[key]

        val cls = classIndex[fRef.definingClass] ?: return null.also { staticIntFieldCache[key] = null }
        for (field in cls.staticFields) {
            if (field.name == fRef.name) {
                val init = (field.initialValue as? IntEncodedValue)?.value
                if (init != null) return init.also { staticIntFieldCache[key] = it }
            }
        }
        val clinit = cls.methods.firstOrNull { it.name == "<clinit>" }
        val ctx = clinit?.let { getMethodContext(it) }
        if (ctx != null && ctx.instructions.isNotEmpty()) {
            val instrs = ctx.instructions
            val cfgInts = ctx.cfgInts
            for ((i, ins) in instrs.withIndex()) {
                if (ins.opcode == Opcode.SPUT && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                    val ref = ins.reference as? FieldReference ?: continue
                    if (ref.definingClass == fRef.definingClass && ref.name == fRef.name) {
                        val v = cfgInts[i]?.get(ins.registerA)
                        if (v != null) return v.also { staticIntFieldCache[key] = it }
                    }
                }
            }
        }
        return null.also { staticIntFieldCache[key] = null }
    }

    fun resolveIntAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgInts: Array<Map<Int, Int>?>,
        useIdx: Int,
        reg: Int
    ): Int? {
        cfgInts[useIdx]?.get(reg)?.let { return it }
        for (defIdx in cfg.findReachingDefs(useIdx, reg)) {
            val def = instructions[defIdx]
            if (def.opcode == Opcode.SGET && def is ReferenceInstruction) {
                val fRef = def.reference as? FieldReference ?: continue
                resolveStaticIntField(fRef)?.let { return it }
            }
        }
        return null
    }

    fun resolveContentUriAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        useIdx: Int,
        reg: Int
    ): String? = DexUtils.resolveUriString(
        instructions = instructions,
        cfg = cfg,
        cfgStrings = cfgStrings,
        fromIdx = useIdx,
        reg = reg,
        staticUriFields = staticUriFields,
        staticStringResolver = ::resolveStaticStringField
    )

    /**
     * Detect if [classType] is a leaf class with an immutable constructor-initialized primitive
     * discriminant tag field (`B`/`S`/`I`) used for dispatch (`PACKED_SWITCH`/`SPARSE_SWITCH`, or
     * 2-way `IF_EQZ`/`IF_NEZ` on a class with `Object`-typed capture fields or `BroadcastReceiver`
     * subclasses — e.g. R8 horizontal class merging).
     *
     * Soundness guarantee: only returns a field written exclusively inside `<init>` of a leaf
     * class (no app subclasses), so an instance's tag value is immutable for its entire lifetime.
     */
    fun getDiscriminantField(classType: String, allowAnyTwoWay: Boolean = false): DiscriminantFieldInfo? {
        val cacheKey = if (allowAnyTwoWay) "$classType|2" else classType
        if (cacheKey in discriminantFieldCache) return discriminantFieldCache[cacheKey]
        if (DexUtils.isFrameworkClass(classType) || classType in typesWithAppSubclasses) {
            return null.also { discriminantFieldCache[cacheKey] = null }
        }
        val cls = classIndex[classType] ?: return null.also { discriminantFieldCache[cacheKey] = null }

        val candidateIntFields = linkedSetOf<String>()
        var hasObjectField = false
        for (f in cls.fields) {
            if ((f.accessFlags and 0x0008) != 0) continue // skip static
            when (f.type) {
                "B", "S", "I" -> candidateIntFields.add(f.name)
                "Ljava/lang/Object;" -> hasObjectField = true
            }
        }
        if (candidateIntFields.isEmpty()) {
            return null.also { discriminantFieldCache[cacheKey] = null }
        }
        val allowZeroBranchDispatch = allowAnyTwoWay || hasObjectField ||
            DexUtils.isSubclassOfAny(classType, DexUtils.RECEIVER_BASE_CLASSES, classHierarchy)

        val writtenInInit = hashSetOf<String>()
        val readInSwitchDispatch = hashSetOf<String>()
        val readInZeroBranchDispatch = hashSetOf<String>()
        val dispatchMethods = mutableListOf<DexBackedMethod>()
        val initMethods = mutableListOf<DexBackedMethod>()

        for (m in cls.methods) {
            val impl = m.implementation ?: continue
            val isInit = m.name == "<init>"
            var hasSwitch = false
            var hasZeroBranch = false
            var touchesCandidateRead = false
            var touchesCandidateInitWrite = false
            val readHere = hashSetOf<String>()

            for (ins in impl.instructions) {
                val op = ins.opcode
                when {
                    op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH -> hasSwitch = true
                    op == Opcode.IF_EQZ || op == Opcode.IF_NEZ || op == Opcode.IF_EQ || op == Opcode.IF_NE -> hasZeroBranch = true
                    (op == Opcode.IPUT || op == Opcode.IPUT_BYTE || op == Opcode.IPUT_SHORT) &&
                        ins is ReferenceInstruction -> {
                        val fRef = ins.reference as? FieldReference ?: continue
                        if (fRef.definingClass == classType && fRef.name in candidateIntFields) {
                            if (isInit) {
                                writtenInInit.add(fRef.name)
                                touchesCandidateInitWrite = true
                            } else {
                                // Mutated outside <init> -> not an immutable discriminant field
                                candidateIntFields.remove(fRef.name)
                            }
                        }
                    }
                    (op == Opcode.IGET || op == Opcode.IGET_BYTE || op == Opcode.IGET_SHORT) &&
                        ins is ReferenceInstruction -> {
                        val fRef = ins.reference as? FieldReference ?: continue
                        if (!isInit && fRef.definingClass == classType && fRef.name in candidateIntFields) {
                            readHere.add(fRef.name)
                            touchesCandidateRead = true
                        }
                    }
                }
            }
            if (isInit && touchesCandidateInitWrite) initMethods.add(m)
            if (!isInit && touchesCandidateRead && (hasSwitch || (hasZeroBranch && allowZeroBranchDispatch))) {
                dispatchMethods.add(m)
                if (hasSwitch) readInSwitchDispatch.addAll(readHere)
                if (hasZeroBranch && allowZeroBranchDispatch) readInZeroBranchDispatch.addAll(readHere)
            }
        }

        val survivingSwitch = candidateIntFields.filter { it in writtenInInit && it in readInSwitchDispatch }
        val survivingZero = if (survivingSwitch.isEmpty()) {
            candidateIntFields.filter { it in writtenInInit && it in readInZeroBranchDispatch }
        } else emptyList()
        val chosenCandidates = if (survivingSwitch.isNotEmpty()) survivingSwitch else survivingZero
        if (chosenCandidates.isEmpty()) {
            return null.also { discriminantFieldCache[cacheKey] = null }
        }

        var fallbackSingleTag: DiscriminantFieldInfo? = null
        for (fName in chosenCandidates) {
            val isSwitchBased = fName in readInSwitchDispatch
            val knownTags = linkedSetOf<Int>()
            for (initM in initMethods) {
                val initCtx = getMethodContext(initM) ?: continue
                val instrs = initCtx.instructions
                val cfgInts = initCtx.cfgInts
                for ((idx, ins) in instrs.withIndex()) {
                    val op = ins.opcode
                    if ((op == Opcode.IPUT || op == Opcode.IPUT_BYTE || op == Opcode.IPUT_SHORT) &&
                        ins is TwoRegisterInstruction && ins is ReferenceInstruction
                    ) {
                        val fRef = ins.reference as? FieldReference ?: continue
                        if (fRef.definingClass == classType && fRef.name == fName) {
                            cfgInts[idx]?.get(ins.registerA)?.let { knownTags.add(it) }
                        }
                    }
                }
            }
            // For 2-way IF_EQZ/IF_NEZ-only dispatch, partition into {0, 1 (non-zero)}
            val effectiveKnownTags = if (!isSwitchBased && knownTags.size < 2) setOf(0, 1) else knownTags

            var verifiedTwoOrMore = false
            var verifiedSingleTag = false
            for (dm in dispatchMethods) {
                val dmCtx = getMethodContext(dm) ?: continue
                if ((dm.accessFlags and 0x0008) != 0) continue
                val thisReg = parameterWordToReg(dm, dmCtx.implementation)[0] ?: continue
                val tags = dmCtx.cfg.computeThisTagAtInstructions(
                    thisReg, classType, fName, dmCtx.cfgInts, effectiveKnownTags
                )
                val distinctTags = tags.filterNotNull().toSet()
                if (distinctTags.size >= 2) {
                    verifiedTwoOrMore = true
                    break
                }
                if (allowAnyTwoWay && distinctTags.isNotEmpty()) {
                    verifiedSingleTag = true
                }
            }
            if (verifiedTwoOrMore) {
                val info = DiscriminantFieldInfo(
                    definingClass = classType,
                    fieldName = fName,
                    fieldKey = canonicalFieldKey(classType, fName),
                    knownTags = if (isSwitchBased) knownTags else setOf(0, 1)
                )
                return info.also { discriminantFieldCache[cacheKey] = it }
            }
            if (verifiedSingleTag && fallbackSingleTag == null) {
                fallbackSingleTag = DiscriminantFieldInfo(
                    definingClass = classType,
                    fieldName = fName,
                    fieldKey = canonicalFieldKey(classType, fName),
                    knownTags = knownTags
                )
            }
        }

        if (fallbackSingleTag != null) {
            return fallbackSingleTag.also { discriminantFieldCache[cacheKey] = it }
        }
        return null.also { discriminantFieldCache[cacheKey] = null }
    }

    /**
     * Normalize a raw discriminant tag constant for [info]:
     * - For switch-based discriminants, keeps the exact integer tag.
     * - For 2-way zero/non-zero (`{0, 1}`) discriminants, maps `0 -> 0` and any non-zero `t -> 1`.
     */
    fun normalizeDiscriminantTag(info: DiscriminantFieldInfo, rawTag: Int): Int =
        if (info.knownTags == setOf(0, 1)) {
            if (rawTag == 0) 0 else 1
        } else {
            rawTag
        }

    /**
     * Summarize how constructor [ref] initializes its class's immutable discriminant tag field
     * (either via a compile-time constant inside `<init>` or via a constructor parameter word).
     */
    fun summarizeDiscriminantInit(ref: MethodReference, allowAnyTwoWay: Boolean = false): DiscriminantInitInfo? {
        if (ref.name != "<init>") return null
        val baseKey = methodRefKey(ref)
        val key = if (allowAnyTwoWay) "$baseKey|2" else baseKey
        if (key in discriminantInitCache) return discriminantInitCache[key]

        val fieldInfo = getDiscriminantField(ref.definingClass, allowAnyTwoWay)
            ?: return null.also { discriminantInitCache[key] = null }
        val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
            ?: return null.also { discriminantInitCache[key] = null }
        val ctx = getMethodContext(method)
            ?: return null.also { discriminantInitCache[key] = null }
        val instrs = ctx.instructions
        if (instrs.isEmpty()) return null.also { discriminantInitCache[key] = null }

        val cfg = ctx.cfg
        val cfgInts = ctx.cfgInts
        val wordToReg = parameterWordToReg(method, ctx.implementation)
        val regToWord = HashMap<Int, Int>()
        for ((w, r) in wordToReg) if (w > 0) regToWord[r] = w
        val cfgParams by lazy(LazyThreadSafetyMode.NONE) {
            if (regToWord.isEmpty()) null else cfg.computeParamRegisters(regToWord)
        }

        for ((idx, ins) in instrs.withIndex()) {
            val op = ins.opcode
            if ((op == Opcode.IPUT || op == Opcode.IPUT_BYTE || op == Opcode.IPUT_SHORT) &&
                ins is TwoRegisterInstruction && ins is ReferenceInstruction
            ) {
                val fRef = ins.reference as? FieldReference ?: continue
                if (fRef.definingClass == fieldInfo.definingClass && fRef.name == fieldInfo.fieldName) {
                    val constVal = cfgInts[idx]?.get(ins.registerA)
                    if (constVal != null) {
                        return DiscriminantInitInfo(fieldInfo, constTag = constVal, paramWord = null)
                            .also { discriminantInitCache[key] = it }
                    }
                    val paramW = cfgParams?.get(idx)?.get(ins.registerA)
                    if (paramW != null) {
                        return DiscriminantInitInfo(fieldInfo, constTag = null, paramWord = paramW)
                            .also { discriminantInitCache[key] = it }
                    }
                }
            }
        }
        return null.also { discriminantInitCache[key] = null }
    }

    fun resolveFieldReadsAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        useIdx: Int,
        reg: Int,
        thisAliases: Array<Set<Int>?>? = null,
        thisTagAtInstr: Array<Int?>? = null
    ): Set<String> {
        val result = linkedSetOf<String>()
        val visited = HashSet<Long>()
        val queue = ArrayDeque<Pair<Int, Int>>()
        var sbObjIds: Array<Map<Int, Set<Int>>?>? = null
        val visitedSbObjects = HashSet<Pair<Int, Int>>() // (callIdx, objId)

        fun enqueue(idx: Int, r: Int) {
            if (idx !in instructions.indices || r < 0) return
            val key = (idx.toLong() shl 32) or (r.toLong() and 0xFFFFFFFFL)
            if (visited.add(key)) queue.add(idx to r)
        }

        fun getSbObjIds(): Array<Map<Int, Set<Int>>?> {
            sbObjIds?.let { return it }
            val computed = cfg.computeObjectIds(allocateUnknownCallResults = true) { _, prev, prevRef, pre ->
                if ((prevRef.definingClass == "Ljava/lang/StringBuilder;" ||
                        prevRef.definingClass == "Ljava/lang/StringBuffer;") &&
                    prevRef.returnType == prevRef.definingClass
                ) {
                    DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                } else null
            }
            sbObjIds = computed
            return computed
        }

        fun collectSbMutationsBefore(callIdx: Int, targetIds: Set<Int>) {
            val newIds = targetIds.filter { visitedSbObjects.add(callIdx to it) }
            if (newIds.isEmpty()) return
            val newIdSet = newIds.toSet()
            val idsAt = getSbObjIds()
            // Exact backward reachability over CFG predecessors from callIdx so post-toString appends never leak backward
            val canReachCall = BooleanArray(instructions.size)
            val bq = ArrayDeque<Int>()
            canReachCall[callIdx] = true
            bq.add(callIdx)
            while (bq.isNotEmpty()) {
                val u = bq.removeFirst()
                for (p in cfg.predecessors[u]) {
                    if (p in canReachCall.indices && !canReachCall[p]) {
                        canReachCall[p] = true
                        bq.add(p)
                    }
                }
            }
            for (j in instructions.indices) {
                if (j == callIdx || !canReachCall[j]) continue
                val ins = instructions[j]
                if (ins !is ReferenceInstruction) continue
                val mRef = ins.reference as? MethodReference ?: continue
                if (mRef.definingClass != "Ljava/lang/StringBuilder;" &&
                    mRef.definingClass != "Ljava/lang/StringBuffer;"
                ) continue
                val mn = mRef.name
                if (mn != "<init>" && mn != "append" && mn != "insert") continue
                val recvReg = DexUtils.getArgReg(ins, 0) ?: continue
                val recvIds = idsAt[j]?.get(recvReg) ?: continue
                if (recvIds.none { it in newIdSet }) continue
                val argCount = DexUtils.getArgCount(ins)
                for (pos in 1 until argCount) {
                    DexUtils.getArgReg(ins, pos)?.let { enqueue(j, it) }
                }
            }
        }

        enqueue(useIdx, reg)
        while (queue.isNotEmpty()) {
            val (curIdx, curReg) = queue.removeFirst()
            for (defIdx in cfg.findReachingDefs(curIdx, curReg)) {
                val def = instructions[defIdx]
                when {
                    (isIgetOpcode(def.opcode) || isSgetOpcode(def.opcode)) && def is ReferenceInstruction -> {
                        val fRef = def.reference as? FieldReference ?: continue
                        if (!DexUtils.isFrameworkClass(fRef.definingClass)) {
                            var fKey = canonicalFieldKey(fRef.definingClass, fRef.name)
                            if (isIgetOpcode(def.opcode) && def is TwoRegisterInstruction &&
                                thisTagAtInstr != null && thisAliases?.get(defIdx)?.contains(def.registerB) == true
                            ) {
                                val tag = thisTagAtInstr[defIdx]
                                if (tag != null && getDiscriminantField(fRef.definingClass) != null) {
                                    fKey = "$fKey#$tag"
                                }
                            }
                            result.add(fKey)
                        }
                    }
                    (DexUtils.isMoveObject(def.opcode) || DexUtils.isMoveInt(def.opcode) || isMoveWide(def.opcode)) &&
                        def is TwoRegisterInstruction -> {
                        enqueue(defIdx, def.registerB)
                    }
                    (def.opcode == Opcode.MOVE_RESULT_OBJECT || def.opcode == Opcode.MOVE_RESULT || def.opcode == Opcode.MOVE_RESULT_WIDE) &&
                        defIdx > 0 -> {
                        val callIdx = defIdx - 1
                        val prev = instructions[callIdx]
                        val mRef = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                        val dc = mRef.definingClass
                        val mn = mRef.name
                        when {
                            !DexUtils.isFrameworkClass(dc) && mRef.returnType != "V" -> {
                                result.addAll(summarizeFieldGetter(mRef))
                                for (pw in summarizeParamToReturn(mRef)) {
                                    DexUtils.getArgReg(prev, pw)?.let { enqueue(callIdx, it) }
                                }
                            }
                            (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") &&
                                (mn == "toString" || mn == "append" || mn == "insert" ||
                                    mn == "substring" || mn == "subSequence" || mn == "reverse") -> {
                                val sbReg = DexUtils.getArgReg(prev, 0)
                                if (sbReg != null) {
                                    val ids = getSbObjIds()[callIdx]?.get(sbReg)
                                    if (!ids.isNullOrEmpty()) {
                                        collectSbMutationsBefore(callIdx, ids)
                                    }
                                    if (mn == "append" || mn == "insert") {
                                        val argCount = DexUtils.getArgCount(prev)
                                        for (pos in 1 until argCount) {
                                            DexUtils.getArgReg(prev, pos)?.let { enqueue(callIdx, it) }
                                        }
                                    }
                                }
                            }
                            (dc == "Ljava/lang/String;" && mn in STRING_PROPAGATING_METHODS) ||
                                (dc in BOXED_NUMBER_CLASSES &&
                                    (mn == "toString" || mn == "valueOf" || mn.endsWith("Value"))) ||
                                ((dc == "Ljava/lang/CharSequence;" || dc == "Landroid/text/Editable;" ||
                                    dc == "Landroid/text/SpannableStringBuilder;" || dc == "Ljava/lang/Object;") &&
                                    (mn == "toString" || mn == "subSequence")) -> {
                                val argCount = DexUtils.getArgCount(prev)
                                for (pos in 0 until argCount) {
                                    DexUtils.getArgReg(prev, pos)?.let { enqueue(callIdx, it) }
                                }
                            }
                        }
                    }
                }
            }
        }
        return result
    }

    /**
     * Compute feasible CFG with interval abstract interpretation, constant-branch/switch pruning,
     * proven-in-bounds array checks, and interprocedural exception-type filtering.
     */
    fun computeFeasibleFlow(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        depth: Int = 0,
        thisReg: Int = -1,
        thisTagFieldOverride: Pair<String, Int>? = null
    ): MethodCFG.FeasibleFlowResult {
        return cfg.computeFeasibleFlow(
            resolveStaticInt = ::resolveStaticIntField,
            resolveIntCall = { _, _, ref, _ ->
                if (!DexUtils.isFrameworkClass(ref.definingClass) && ref.returnType == "I" && depth < MAX_CALL_DEPTH) {
                    summarizeConstantIntReturn(ref, depth + 1)
                } else null
            },
            resolveAppCalleeThrows = { ref ->
                if (!DexUtils.isFrameworkClass(ref.definingClass) && depth < MAX_CALL_DEPTH) {
                    summarizeThrownExceptionTypes(ref, depth + 1)
                } else null
            },
            resolveThrownType = { throwIdx, reg ->
                resolveLocalNewInstanceTypeAt(instructions, cfg, throwIdx, reg)
            },
            isSubtype = ::isSubclassOf,
            thisReg = thisReg,
            resolveThisFieldInt = thisTagFieldOverride?.let { (tagFieldKey, tagVal) ->
                { fRef ->
                    if (!DexUtils.isFrameworkClass(fRef.definingClass) &&
                        canonicalFieldKey(fRef.definingClass, fRef.name) == tagFieldKey
                    ) tagVal else null
                }
            }
        )
    }

    private fun resolveLocalNewInstanceTypeAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        useIdx: Int,
        reg: Int
    ): String? {
        val defs = cfg.findReachingDefs(useIdx, reg)
        if (defs.isEmpty()) return null
        var singleType: String? = null
        for (defIdx in defs) {
            val def = instructions[defIdx]
            if (def.opcode == Opcode.NEW_INSTANCE && def is ReferenceInstruction) {
                val t = (def.reference as? TypeReference)?.type ?: return null
                if (singleType == null) singleType = t else if (singleType != t) return null
            } else {
                return null
            }
        }
        return singleType
    }

    /**
     * Interprocedural interval summary for an `int`-returning app helper (e.g. `foo() -> [42, 42]`,
     * `calculateIndex() -> [4, 4]`), returning the join across all reachable `RETURN` sites or null
     * if any reachable return is unbounded.
     */
    fun summarizeConstantIntReturn(ref: MethodReference, depth: Int = 0): IntInterval? {
        if (depth > MAX_CALL_DEPTH || ref.returnType != "I") return null
        val key = methodRefKey(ref)
        if (key in constIntReturnCache) return constIntReturnCache[key]
        if (!constIntReturnInProgress.add(key)) return null

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return null.also { constIntReturnCache[key] = null }
            val impl = method.implementation ?: return null.also { constIntReturnCache[key] = null }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return null.also { constIntReturnCache[key] = null }

            val mCtx = getMethodContext(method) ?: return null.also { constIntReturnCache[key] = null }
            val cfg = mCtx.cfg
            val flow = if (depth == 0) mCtx.feasibleFlow else computeFeasibleFlow(instrs, cfg, depth)
            var acc: IntInterval? = null
            for ((i, ins) in instrs.withIndex()) {
                if (!flow.reachable[i]) continue
                if (ins.opcode == Opcode.RETURN && ins is OneRegisterInstruction) {
                    val v = flow.intervals[i]?.get(ins.registerA) ?: return null.also { constIntReturnCache[key] = null }
                    acc = if (acc == null) v else acc.join(v)
                }
            }
            return acc.also { constIntReturnCache[key] = it }
        } finally {
            constIntReturnInProgress.remove(key)
        }
    }

    /**
     * Interprocedural summary of exception types that app method [ref] can throw uncaught to its caller.
     * Distinguishes concrete JVM traps (`ArrayIndexOutOfBoundsException`, `ArithmeticException`,
     * `NegativeArraySizeException`, `NullPointerException`, `ClassCastException`, explicit `THROW` types)
     * from generic framework calls (`"<FRAMEWORK_CALL>"`).
     */
    fun summarizeThrownExceptionTypes(ref: MethodReference, depth: Int = 0): Set<String> {
        if (depth > MAX_CALL_DEPTH) return setOf("*")
        val key = methodRefKey(ref)
        thrownExceptionsCache[key]?.let { return it }
        if (!thrownExceptionsInProgress.add(key)) return emptySet()

        try {
            val method = resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                ?: return setOf("<FRAMEWORK_CALL>").also { thrownExceptionsCache[key] = it }
            val impl = method.implementation
                ?: return setOf("<FRAMEWORK_CALL>").also { thrownExceptionsCache[key] = it }
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) return emptySet<String>().also { thrownExceptionsCache[key] = it }

            val cfg = getMethodContext(method)!!.cfg
            // Compute local intervals without recursive throws to avoid mutual recursion cycles
            val flow = cfg.computeFeasibleFlow(
                resolveStaticInt = ::resolveStaticIntField,
                resolveIntCall = { _, _, r, _ ->
                    if (!DexUtils.isFrameworkClass(r.definingClass) && r.returnType == "I" && depth < MAX_CALL_DEPTH) {
                        summarizeConstantIntReturn(r, depth + 1)
                    } else null
                },
                resolveThrownType = { tIdx, reg -> resolveLocalNewInstanceTypeAt(instrs, cfg, tIdx, reg) },
                isSubtype = ::isSubclassOf
            )

            // Collect array lengths for bounds checks inside this callee
            val arrLenByReg = HashMap<Int, IntInterval>()
            val thrown = LinkedHashSet<String>()
            for ((i, ins) in instrs.withIndex()) {
                if (!flow.reachable[i]) continue
                val op = ins.opcode
                if (op == Opcode.NEW_ARRAY && ins is TwoRegisterInstruction) {
                    val len = flow.intervals[i]?.get(ins.registerB)
                    if (len != null && len.min >= 0) arrLenByReg[ins.registerA] = len
                } else if (DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                    arrLenByReg.remove(ins.registerA)
                }

                val candidates = mutableListOf<String>()
                when {
                    op == Opcode.THROW && ins is OneRegisterInstruction -> {
                        candidates.add(resolveLocalNewInstanceTypeAt(instrs, cfg, i, ins.registerA) ?: "Ljava/lang/Throwable;")
                    }
                    isAgetOpcode(op) || isAputOpcode(op) -> {
                        if (ins is ThreeRegisterInstruction) {
                            val idxInt = flow.intervals[i]?.get(ins.registerC)
                            val arrLen = arrLenByReg[ins.registerB]
                            val provenInBounds = arrLen != null && idxInt != null &&
                                idxInt.min >= 0 && idxInt.max < arrLen.min
                            if (!provenInBounds) {
                                candidates.add("Ljava/lang/ArrayIndexOutOfBoundsException;")
                                if (arrLen == null) candidates.add("Ljava/lang/NullPointerException;")
                            }
                            if (op == Opcode.APUT_OBJECT) candidates.add("Ljava/lang/ArrayStoreException;")
                        } else {
                            candidates.add("Ljava/lang/ArrayIndexOutOfBoundsException;")
                        }
                    }
                    op == Opcode.NEW_ARRAY && ins is TwoRegisterInstruction -> {
                        val sz = flow.intervals[i]?.get(ins.registerB)
                        if (sz == null || sz.min < 0) candidates.add("Ljava/lang/NegativeArraySizeException;")
                    }
                    op == Opcode.DIV_INT || op == Opcode.REM_INT || op == Opcode.DIV_INT_2ADDR || op == Opcode.REM_INT_2ADDR ||
                        op == Opcode.DIV_INT_LIT16 || op == Opcode.REM_INT_LIT16 || op == Opcode.DIV_INT_LIT8 || op == Opcode.REM_INT_LIT8 ||
                        op == Opcode.DIV_LONG || op == Opcode.REM_LONG || op == Opcode.DIV_LONG_2ADDR || op == Opcode.REM_LONG_2ADDR -> {
                        candidates.add("Ljava/lang/ArithmeticException;")
                    }
                    op == Opcode.CHECK_CAST -> candidates.add("Ljava/lang/ClassCastException;")
                    isIgetOpcode(op) || isIputOpcode(op) || op == Opcode.ARRAY_LENGTH -> {
                        candidates.add("Ljava/lang/NullPointerException;")
                    }
                    ins is ReferenceInstruction && ins.reference is MethodReference -> {
                        val mRef = ins.reference as MethodReference
                        if (!DexUtils.isFrameworkClass(mRef.definingClass)) {
                            if (depth < MAX_CALL_DEPTH) candidates.addAll(summarizeThrownExceptionTypes(mRef, depth + 1))
                            else candidates.add("*")
                        } else {
                            if ((mRef.definingClass == "Ljava/lang/System;" && mRef.name == "arraycopy") ||
                                mRef.definingClass == "Ljava/lang/reflect/Array;" ||
                                mRef.definingClass == "Ljava/util/Arrays;"
                            ) {
                                candidates.add("Ljava/lang/ArrayIndexOutOfBoundsException;")
                            }
                            candidates.add("<FRAMEWORK_CALL>")
                        }
                    }
                }

                // Filter out any candidate exception caught by an enclosing handler in this method
                val handlers = cfg.handlersAtInstruction[i]
                for (c in candidates) {
                    val caughtLocally = handlers.any { h ->
                        h.exceptionType == null ||
                            (c != "*" && MethodCFG.exceptionMatchesHandler(c, h.exceptionType, ::isSubclassOf))
                    }
                    if (!caughtLocally) thrown.add(c)
                }
            }
            return thrown.also { thrownExceptionsCache[key] = it }
        } finally {
            thrownExceptionsInProgress.remove(key)
        }
    }

    // ==================== Whole-APK Reachability & Dead-Code Analysis ====================

    private data class WholeApkReachability(
        val deadPrivateMethods: Set<String>,
        val deadListenerClasses: Set<String>,
        val singleShotInstanceMethods: Set<String>
    )

    private val wholeApkReachability: WholeApkReachability by lazy(LazyThreadSafetyMode.NONE) {
        computeWholeApkReachability()
    }

    /** True when a non-synthetic, non-annotated `private` method has zero callers and no reflective references. */
    fun isDeadPrivateMethod(classType: String, method: DexBackedMethod): Boolean =
        "$classType->${MethodContext.keyFor(method)}" in wholeApkReachability.deadPrivateMethods

    /**
     * True when a UI listener class is only allocated once, never escapes, and its listener registration
     * on that View is unconditionally overwritten (e.g. `setOnClickListener(null)`) before the method returns.
     */
    fun isDeadListenerClass(classType: String): Boolean =
        classType in wholeApkReachability.deadListenerClasses

    /**
     * True when [method] executes at most once per instance (either `Activity.onCreate` or a `private`
     * helper whose sole call site across the entire APK is a non-loop instruction inside `Activity.onCreate`).
     */
    fun isSingleShotInstanceMethod(classType: String, method: DexBackedMethod): Boolean =
        "$classType->${MethodContext.keyFor(method)}" in wholeApkReachability.singleShotInstanceMethods

    private fun computeWholeApkReachability(): WholeApkReachability {
        val calledMethodKeys = HashSet<String>()
        val callSitesByPrivateTarget = HashMap<String, MutableList<Triple<String, DexBackedMethod, Int>>>()
        val allStringLiterals = HashSet<String>()
        var hasDeclaredMethodReflection = false

        // Track NEW_INSTANCE sites per class for dead-listener verification
        val allocSitesByClass = HashMap<String, MutableList<Triple<String, DexBackedMethod, Int>>>()

        for ((clsType, clsDef) in classIndex) {
            if (DexUtils.isFrameworkClass(clsType)) continue
            for (m in clsDef.methods) {
                val impl = m.implementation ?: continue
                var idx = 0
                for (ins in impl.instructions) {
                    val op = ins.opcode
                    if ((op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) && ins is ReferenceInstruction) {
                        (ins.reference as? com.android.tools.smali.dexlib2.iface.reference.StringReference)
                            ?.string?.let { allStringLiterals.add(it) }
                    } else if (op == Opcode.NEW_INSTANCE && ins is ReferenceInstruction) {
                        val t = (ins.reference as? TypeReference)?.type
                        if (t != null && !DexUtils.isFrameworkClass(t)) {
                            allocSitesByClass.getOrPut(t) { mutableListOf() }.add(Triple(clsType, m, idx))
                        }
                    } else if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                        val ref = ins.reference as MethodReference
                        val mKey = methodRefKey(ref)
                        calledMethodKeys.add(mKey)
                        if (ref.definingClass == "Ljava/lang/Class;" &&
                            (ref.name == "getDeclaredMethod" || ref.name == "getDeclaredMethods")
                        ) {
                            hasDeclaredMethodReflection = true
                        }
                        if (!DexUtils.isFrameworkClass(ref.definingClass)) {
                            callSitesByPrivateTarget.getOrPut(mKey) { mutableListOf() }
                                .add(Triple(clsType, m, idx))
                        }
                    }
                    idx++
                }
            }
        }

        // 1. Dead private methods & single-shot instance methods (Activity.onCreate + sole non-loop private helpers)
        val deadPrivates = HashSet<String>()
        val singleShots = HashSet<String>()
        for ((clsType, clsDef) in classIndex) {
            if (DexUtils.isFrameworkClass(clsType)) continue
            val isActivity = isSubclassOf(clsType, "Landroid/app/Activity;")
            for (m in clsDef.methods) {
                if (m.implementation == null) continue
                val fullKey = "$clsType->${MethodContext.keyFor(m)}"
                if (isActivity && m.name == "onCreate" &&
                    m.parameterTypes.map { it.toString() } == listOf("Landroid/os/Bundle;")
                ) {
                    singleShots.add(fullKey)
                }

                val flags = m.accessFlags
                val isPrivate = (flags and 0x0002) != 0
                val isStatic = (flags and 0x0008) != 0
                val isSyntheticOrBridge = (flags and 0x1040) != 0
                if (!isPrivate || isSyntheticOrBridge || m.name == "<init>" || m.name == "<clinit>") continue
                if (m.name in SERIALIZATION_PRIVATE_CALLBACKS) continue
                if (m.annotations.isNotEmpty()) continue

                if (!hasDeclaredMethodReflection && fullKey !in calledMethodKeys && m.name !in allStringLiterals) {
                    deadPrivates.add(fullKey)
                    continue
                }

                // Single-shot private instance helper called exactly once from Activity.onCreate (not in a loop)
                if (!isStatic && isActivity) {
                    val sites = callSitesByPrivateTarget[fullKey]
                    if (sites != null && sites.size == 1) {
                        val (callerCls, callerMethod, callIdx) = sites[0]
                        if (callerCls == clsType && callerMethod.name == "onCreate" &&
                            !isInstructionInLoop(callerMethod, callIdx)
                        ) {
                            singleShots.add(fullKey)
                        }
                    }
                }
            }
        }

        // 2. Unconditionally overwritten UI listener classes (e.g. setOnClickListener(new ...); setOnClickListener(null);)
        val deadListeners = HashSet<String>()
        for ((clsType, clsDef) in classIndex) {
            if (DexUtils.isFrameworkClass(clsType)) continue
            val isUiListener = clsDef.interfaces.any { it in UI_LISTENER_INTERFACES }
            if (!isUiListener) continue
            val sites = allocSitesByClass[clsType] ?: continue
            if (sites.size != 1) continue
            val (_, ownerMethod, allocIdx) = sites[0]
            if (isListenerUnconditionallyOverwritten(ownerMethod, allocIdx, clsType)) {
                deadListeners.add(clsType)
            }
        }

        return WholeApkReachability(deadPrivates, deadListeners, singleShots)
    }

    /** Returns true if instruction [fromIdx] can reach [toIdx] along CFG successors in [methodKey] of [classType]. */
    fun canInstrReach(classType: String, methodKey: String, fromIdx: Int, toIdx: Int): Boolean {
        if (fromIdx == toIdx) return true
        val cls = classIndex[classType] ?: return true
        val method = cls.methods.firstOrNull { MethodContext.keyFor(it) == methodKey } ?: return true
        val impl = method.implementation ?: return true
        val instrs = impl.instructions.toList()
        if (fromIdx !in instrs.indices || toIdx !in instrs.indices) return true
        val cfg = getMethodContext(method)?.cfg ?: return true
        val visited = BooleanArray(instrs.size)
        val q = ArrayDeque<Int>()
        visited[fromIdx] = true
        q.add(fromIdx)
        while (q.isNotEmpty()) {
            val cur = q.removeFirst()
            for (s in cfg.successors[cur]) {
                if (s == toIdx) return true
                if (s in instrs.indices && !visited[s]) {
                    visited[s] = true
                    q.add(s)
                }
            }
        }
        return false
    }

    private fun isInstructionInLoop(method: DexBackedMethod, targetIdx: Int): Boolean {
        val impl = method.implementation ?: return true
        val instrs = impl.instructions.toList()
        if (targetIdx !in instrs.indices) return true
        val cfg = getMethodContext(method)?.cfg ?: return true
        val visited = BooleanArray(instrs.size)
        val q = ArrayDeque<Int>()
        for (s in cfg.normalSuccessors[targetIdx]) {
            if (s == targetIdx) return true
            if (s in instrs.indices && !visited[s]) {
                visited[s] = true
                q.add(s)
            }
        }
        while (q.isNotEmpty()) {
            val cur = q.removeFirst()
            for (s in cfg.normalSuccessors[cur]) {
                if (s == targetIdx) return true
                if (s in instrs.indices && !visited[s]) {
                    visited[s] = true
                    q.add(s)
                }
            }
        }
        return false
    }

    private fun isListenerUnconditionallyOverwritten(
        ownerMethod: DexBackedMethod,
        allocIdx: Int,
        listenerClass: String
    ): Boolean {
        val impl = ownerMethod.implementation ?: return false
        val instrs = impl.instructions.toList()
        if (allocIdx !in instrs.indices) return false
        val oCtx = getMethodContext(ownerMethod) ?: return false
        val cfg = oCtx.cfg
        val flow = oCtx.feasibleFlow
        if (!flow.reachable[allocIdx]) return true
        val regObjs = cfg.computeObjectIds(allocateUnknownCallResults = true)

        var regSiteIdx = -1
        var regSetterName: String? = null
        var regViewObjId: Int? = null

        for ((i, ins) in instrs.withIndex()) {
            if (!flow.reachable[i]) continue
            val pre = regObjs[i] ?: continue
            val op = ins.opcode
            when {
                (isIputOpcode(op) || isSputOpcode(op)) && ins is OneRegisterInstruction -> {
                    if (pre[ins.registerA]?.contains(allocIdx) == true) return false // Escapes to field
                }
                isAputOpcode(op) && ins is ThreeRegisterInstruction -> {
                    if (pre[ins.registerA]?.contains(allocIdx) == true) return false // Escapes to array
                }
                op == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction -> {
                    if (pre[ins.registerA]?.contains(allocIdx) == true) return false // Escapes via return
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val argCount = DexUtils.getArgCount(ins)
                    var passedAtPos = -1
                    for (pos in 0 until argCount) {
                        if (DexUtils.getArgReg(ins, pos)?.let { pre[it]?.contains(allocIdx) } == true) {
                            passedAtPos = pos
                            break
                        }
                    }
                    if (passedAtPos < 0) continue
                    // Allow only the listener's own <init> and a single View.setOn*Listener(listener) call
                    if (ref.name == "<init>" && ref.definingClass == listenerClass && passedAtPos == 0) continue
                    if (ref.name in UI_LISTENER_SETTER_METHODS && passedAtPos == 1 && regSiteIdx == -1) {
                        val viewIds = DexUtils.getArgReg(ins, 0)?.let { pre[it] } ?: return false
                        if (viewIds.size != 1) return false
                        regSiteIdx = i
                        regSetterName = ref.name
                        regViewObjId = viewIds.first()
                    } else {
                        return false // Escapes to another call or registered multiple times
                    }
                }
            }
        }
        if (regSiteIdx < 0 || regSetterName == null || regViewObjId == null) return false

        // Forward reachability from regSiteIdx along feasible normal edges, stopping at any call
        // that overwrites the SAME listener slot on the SAME view object with a non-matching value.
        val visited = BooleanArray(instrs.size)
        val q = ArrayDeque<Int>()
        for (s in flow.feasibleNormalSuccessors[regSiteIdx]) {
            if (s in instrs.indices && !visited[s]) {
                visited[s] = true
                q.add(s)
            }
        }
        while (q.isNotEmpty()) {
            val cur = q.removeFirst()
            val ins = instrs[cur]
            val op = ins.opcode
            if (op == Opcode.RETURN_VOID || isReturnValueOpcode(op)) {
                return false // Reached method exit with listener still registered!
            }
            if (ins is ReferenceInstruction && ins.reference is MethodReference) {
                val ref = ins.reference as MethodReference
                if (ref.name == regSetterName) {
                    val viewIds = DexUtils.getArgReg(ins, 0)?.let { regObjs[cur]?.get(it) }
                    val argIds = DexUtils.getArgReg(ins, 1)?.let { regObjs[cur]?.get(it) }
                    if (viewIds != null && viewIds.size == 1 && viewIds.first() == regViewObjId &&
                        (argIds == null || allocIdx !in argIds)
                    ) {
                        // Unconditionally overwritten on this path! Do not continue past this kill.
                        continue
                    }
                }
            }
            for (s in flow.feasibleNormalSuccessors[cur]) {
                if (s in instrs.indices && !visited[s]) {
                    visited[s] = true
                    q.add(s)
                }
            }
        }
        return true
    }

    fun resolveMethod(
        definingClass: String,
        name: String,
        paramTypes: List<CharSequence>
    ): DexBackedMethod? {
        var cur: String? = definingClass
        val visited = mutableSetOf<String>()
        var abstractCandidate: DexBackedMethod? = null
        while (cur != null && visited.add(cur)) {
            val cls = classIndex[cur]
            if (cls != null) {
                val match = cls.methods.firstOrNull { m ->
                    m.name == name &&
                        m.parameterTypes.size == paramTypes.size &&
                        m.parameterTypes.zip(paramTypes).all { (a, b) -> a.toString() == b.toString() }
                }
                if (match != null) {
                    if (match.implementation != null) return match
                    if (abstractCandidate == null) abstractCandidate = match
                }
            }
            cur = classHierarchy[cur]
        }
        // If interface / abstract method has a unique concrete implementor in the APK (walking
        // subtypes transitively and skipping generated AIDL Stub$Proxy Binder.transact wrappers),
        // devirtualize cleanly (e.g. IRemoteService -> Stub -> RemoteService$1, or abstract ParentClass -> ChildClass).
        if (abstractCandidate != null || !DexUtils.isFrameworkClass(definingClass)) {
            val queue = ArrayDeque<String>()
            val seenSub = mutableSetOf<String>(definingClass)
            directSubtypes[definingClass]?.forEach { if (seenSub.add(it)) queue.add(it) }
            val concreteMatches = mutableListOf<DexBackedMethod>()
            while (queue.isNotEmpty() && concreteMatches.size <= 2) {
                val subType = queue.removeFirst()
                val subCls = classIndex[subType]
                val implMatch = subCls?.methods?.firstOrNull { m ->
                    m.implementation != null && m.name == name &&
                        m.parameterTypes.size == paramTypes.size &&
                        m.parameterTypes.zip(paramTypes).all { (a, b) -> a.toString() == b.toString() }
                }
                if (implMatch != null && !isBinderTransactProxy(implMatch)) {
                    concreteMatches.add(implMatch)
                }
                directSubtypes[subType]?.forEach { if (seenSub.add(it)) queue.add(it) }
            }
            if (concreteMatches.size == 1) return concreteMatches[0]
        }
        return abstractCandidate
    }

    private fun isBinderTransactProxy(method: DexBackedMethod): Boolean {
        val impl = method.implementation ?: return false
        return impl.instructions.any { ins ->
            val r = (ins as? ReferenceInstruction)?.reference as? MethodReference
            r != null && r.definingClass == "Landroid/os/IBinder;" && r.name == "transact"
        }
    }

    /**
     * Concrete runtime type tracking for registers at each instruction index:
     * - `instanceTypes[i][reg]`: known concrete smali class descriptor held by `reg`
     *   (from `NEW_INSTANCE`, `Class.forName(str).newInstance()`, `ClassLoader.loadClass(str).newInstance()`,
     *   and `Constructor.newInstance()` — preserved across superclass `CHECK_CAST`!).
     * - `classObjTypes[i][reg]`: known smali class descriptor represented by a `java.lang.Class` register
     *   (from `CONST_CLASS`, `Class.forName(str)`, `ClassLoader.loadClass(str)`, and `obj.getClass()`!).
     */
    data class ConcreteTypeInfo(
        val instanceTypes: Array<Map<Int, String>?>,
        val classObjTypes: Array<Map<Int, String>?>
    )

    /**
     * Resolve the set of concrete runtime smali types stored into app field [fRef] by methods of
     * its defining class (e.g., `LooperThread.<clinit>` storing `new LooperThread$1()` into static
     * field `LooperThread.handler: Handler`).
     *
     * Fast-exits unless the field's declared type actually has at least one app subclass/implementor
     * in [typesWithAppSubclasses], and caches results per canonical field key.
     */
    fun resolveFieldConcreteTypes(fRef: FieldReference): Set<String> {
        if (DexUtils.isFrameworkClass(fRef.definingClass)) return emptySet()
        val declaredType = fRef.type
        if (!declaredType.startsWith("L") || declaredType !in typesWithAppSubclasses) return emptySet()
        val fKey = canonicalFieldKey(fRef.definingClass, fRef.name)
        fieldConcreteTypesCache[fKey]?.let { return it }
        if (!fieldConcreteTypesInProgress.add(fKey)) return emptySet()

        try {
            val definingCls = classIndex[fRef.definingClass]
                ?: return emptySet<String>().also { fieldConcreteTypesCache[fKey] = it }
            val result = linkedSetOf<String>()
            for (m in definingCls.methods) {
                val mImpl = m.implementation ?: continue
                val mInstrs = mImpl.instructions.toList()
                if (mInstrs.isEmpty()) continue
                var writesField = false
                for (ins in mInstrs) {
                    val op = ins.opcode
                    if ((op == Opcode.SPUT_OBJECT || op == Opcode.IPUT_OBJECT) && ins is ReferenceInstruction) {
                        val wf = ins.reference as? FieldReference ?: continue
                        if (canonicalFieldKey(wf.definingClass, wf.name) == fKey) {
                            writesField = true
                            break
                        }
                    }
                }
                if (!writesField) continue

                val mCtx = getMethodContext(m) ?: continue
                val mCfg = mCtx.cfg
                val mCfgStrings = mCtx.cfgStrings
                val initInst = if ((m.accessFlags and 0x0008) == 0) {
                    parameterWordToReg(m, mImpl)[0]?.let { mapOf(it to definingCls.type) } ?: emptyMap()
                } else emptyMap()
                val cTypes = computeConcreteReceiverTypes(mInstrs, mCfg, mCfgStrings, initialInstanceTypes = initInst)
                for ((i, ins) in mInstrs.withIndex()) {
                    val op = ins.opcode
                    if ((op == Opcode.SPUT_OBJECT || op == Opcode.IPUT_OBJECT) &&
                        ins is OneRegisterInstruction && ins is ReferenceInstruction
                    ) {
                        val wf = ins.reference as? FieldReference ?: continue
                        if (canonicalFieldKey(wf.definingClass, wf.name) == fKey) {
                            cTypes.instanceTypes[i]?.get(ins.registerA)?.let { result.add(it) }
                        }
                    }
                }
            }
            return result.also { fieldConcreteTypesCache[fKey] = it }
        } finally {
            fieldConcreteTypesInProgress.remove(fKey)
        }
    }

    fun computeConcreteReceiverTypes(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult? = null,
        initialInstanceTypes: Map<Int, String> = emptyMap()
    ): ConcreteTypeInfo {
        val n = instructions.size
        if (n == 0) return ConcreteTypeInfo(emptyArray(), emptyArray())
        val succs = feasibleFlow?.feasibleSuccessors ?: cfg.successors

        val instAt = arrayOfNulls<MutableMap<Int, String>>(n)
        val clsAt = arrayOfNulls<MutableMap<Int, String>>(n)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(n)
        instAt[0] = initialInstanceTypes.toMutableMap()
        clsAt[0] = mutableMapOf()
        wl.add(0)
        inWl[0] = true

        fun mergeMaps(target: Int, newInst: Map<Int, String>, newCls: Map<Int, String>) {
            if (target !in 0 until n) return
            var changed = false
            val oldInst = instAt[target]
            if (oldInst == null) {
                instAt[target] = newInst.toMutableMap()
                changed = true
            } else {
                val it = oldInst.entries.iterator()
                while (it.hasNext()) {
                    val (r, v) = it.next()
                    if (newInst[r] != v) {
                        it.remove()
                        changed = true
                    }
                }
            }
            val oldCls = clsAt[target]
            if (oldCls == null) {
                clsAt[target] = newCls.toMutableMap()
                changed = true
            } else {
                val it = oldCls.entries.iterator()
                while (it.hasNext()) {
                    val (r, v) = it.next()
                    if (newCls[r] != v) {
                        it.remove()
                        changed = true
                    }
                }
            }
            if (changed && !inWl[target]) {
                wl.add(target)
                inWl[target] = true
            }
        }

        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            val preInst = instAt[idx] ?: continue
            val preCls = clsAt[idx] ?: continue
            val postInst = preInst.toMutableMap()
            val postCls = preCls.toMutableMap()
            val ins = instructions[idx]
            val op = ins.opcode

            when {
                op == Opcode.NEW_INSTANCE && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val type = (ins.reference as? TypeReference)?.type
                    if (type != null) {
                        postInst[ins.registerA] = type
                        postCls.remove(ins.registerA)
                    }
                }
                op == Opcode.CONST_CLASS && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val type = (ins.reference as? TypeReference)?.type
                    if (type != null) {
                        postCls[ins.registerA] = type
                        postInst.remove(ins.registerA)
                    }
                }
                DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction -> {
                    val iv = preInst[ins.registerB]
                    if (iv != null) postInst[ins.registerA] = iv else postInst.remove(ins.registerA)
                    val cv = preCls[ins.registerB]
                    if (cv != null) postCls[ins.registerA] = cv else postCls.remove(ins.registerA)
                }
                op == Opcode.CHECK_CAST -> {
                    // Preserve known concrete runtime type across upcasts (e.g. ChildClass -> ParentClass)
                }
                (op == Opcode.SGET_OBJECT || op == Opcode.IGET_OBJECT) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    val fRef = ins.reference as? FieldReference
                    val resolved = if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                        resolveFieldConcreteTypes(fRef).singleOrNull()
                    } else null
                    if (resolved != null && resolved != fRef?.type && resolved in classIndex) {
                        postInst[ins.registerA] = resolved
                        postCls.remove(ins.registerA)
                    } else {
                        postInst.remove(ins.registerA)
                        postCls.remove(ins.registerA)
                    }
                }
                op == Opcode.MOVE_RESULT_OBJECT && ins is OneRegisterInstruction && idx > 0 -> {
                    val prev = instructions[idx - 1]
                    val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                    var producedCls: String? = null
                    var producedInst: String? = null
                    if (prevRef != null) {
                        val dc = prevRef.definingClass
                        val mn = prevRef.name
                        val isSt = prev.opcode == Opcode.INVOKE_STATIC || prev.opcode == Opcode.INVOKE_STATIC_RANGE
                        val prevPreInst = instAt[idx - 1] ?: preInst
                        val prevPreCls = clsAt[idx - 1] ?: preCls
                        when {
                            (dc == "Ljava/lang/Class;" && mn == "forName") ||
                                ((dc == "Ljava/lang/ClassLoader;" || dc == "Ldalvik/system/DexClassLoader;" ||
                                    dc == "Ldalvik/system/PathClassLoader;" || dc == "Ldalvik/system/BaseDexClassLoader;" ||
                                    dc == "Ldalvik/system/DelegateLastClassLoader;") && mn == "loadClass") -> {
                                val nameReg = DexUtils.getArgReg(prev, if (isSt) 0 else 1)
                                val nameStr = nameReg?.let {
                                    DexUtils.resolveStringOrStaticField(instructions, cfg, cfgStrings, idx - 1, it, ::resolveStaticStringField)
                                }
                                if (!nameStr.isNullOrEmpty()) {
                                    producedCls = if (nameStr.startsWith("L") && nameStr.endsWith(";")) {
                                        nameStr
                                    } else {
                                        "L${nameStr.replace('.', '/')};"
                                    }
                                }
                            }
                            mn == "getClass" && prevRef.parameterTypes.isEmpty() && !isSt -> {
                                producedCls = DexUtils.getArgReg(prev, 0)?.let { prevPreInst[it] }
                            }
                            dc == "Ljava/lang/Class;" && mn == "newInstance" && !isSt -> {
                                producedInst = DexUtils.getArgReg(prev, 0)?.let { prevPreCls[it] }
                            }
                            dc == "Ljava/lang/Class;" &&
                                (mn == "getConstructor" || mn == "getDeclaredConstructor") && !isSt -> {
                                producedCls = DexUtils.getArgReg(prev, 0)?.let { prevPreCls[it] }
                            }
                            dc == "Ljava/lang/reflect/Constructor;" && mn == "newInstance" && !isSt -> {
                                producedInst = DexUtils.getArgReg(prev, 0)?.let { prevPreCls[it] }
                            }
                        }
                    }
                    if (producedInst != null) {
                        postInst[ins.registerA] = producedInst
                        postCls.remove(ins.registerA)
                    } else if (producedCls != null) {
                        postCls[ins.registerA] = producedCls
                        postInst.remove(ins.registerA)
                    } else {
                        postInst.remove(ins.registerA)
                        postCls.remove(ins.registerA)
                    }
                }
                DexUtils.writesNewValue(op) && ins is OneRegisterInstruction -> {
                    postInst.remove(ins.registerA)
                    postCls.remove(ins.registerA)
                    if (op.setsWideRegister()) {
                        postInst.remove(ins.registerA + 1)
                        postCls.remove(ins.registerA + 1)
                    }
                }
            }

            for (s in succs[idx]) {
                mergeMaps(s, postInst, postCls)
            }
        }

        return ConcreteTypeInfo(
            instanceTypes = Array(n) { instAt[it]?.toMap() },
            classObjTypes = Array(n) { clsAt[it]?.toMap() }
        )
    }

    fun parameterWordToReg(method: DexBackedMethod, impl: MethodImplementation): Map<Int, Int> =
        DexUtils.parameterWordToReg(method, impl)

    fun computeCallResultTaint(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        isSourceCall: (MethodReference) -> Boolean
    ): Array<Set<Int>?> {
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (isSourceCall(ref)) {
                val res = getMoveResultRegister(instructions, i) ?: continue
                if (i + 2 < instructions.size) seeds.add((i + 2) to res)
            }
        }
        return computeSimpleMoveTaint(instructions, cfg, emptySet(), seeds)
    }

    fun computeSimpleMoveTaint(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        entryRegs: Set<Int>,
        extraSeeds: List<Pair<Int, Int>> = emptyList()
    ): Array<Set<Int>?> {
        val taintedAt = arrayOfNulls<MutableSet<Int>>(instructions.size)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(instructions.size)
        if (instructions.isNotEmpty() && entryRegs.isNotEmpty()) {
            mergeIntSet(taintedAt, wl, inWl, 0, entryRegs)
        }
        for ((idx, reg) in extraSeeds) {
            if (idx in instructions.indices) mergeIntSet(taintedAt, wl, inWl, idx, setOf(reg))
        }
        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            val pre = taintedAt[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val post = pre.toMutableSet()
            if ((DexUtils.isMoveObject(op) || DexUtils.isMoveInt(op) || isMoveWide(op)) && ins is TwoRegisterInstruction) {
                if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
                if (isMoveWide(op)) post.remove(ins.registerA + 1)
            } else if (DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                post.remove(ins.registerA)
                if (op.setsWideRegister()) post.remove(ins.registerA + 1)
            }
            if (post.isEmpty()) continue
            for (s in cfg.successors[idx]) mergeIntSet(taintedAt, wl, inWl, s, post)
        }
        return Array(instructions.size) { taintedAt[it] }
    }

    fun isSubclassOf(className: String, ancestor: String): Boolean =
        DexUtils.isSubclassOf(className, ancestor, classHierarchy)

    fun isThrowableClass(type: String): Boolean {
        var cur: String? = type
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            if (cur == "Ljava/lang/Throwable;" || cur == "Ljava/lang/Exception;" ||
                cur == "Ljava/lang/RuntimeException;" || cur == "Ljava/lang/Error;"
            ) return true
            if (DexUtils.isFrameworkClass(cur)) {
                return cur.endsWith("Exception;") || cur.endsWith("Error;") || cur.endsWith("Throwable;")
            }
            cur = classHierarchy[cur]
        }
        return false
    }

    fun implementsSerializable(classDef: DexBackedClassDef): Boolean {
        if ("Ljava/io/Serializable;" in classDef.interfaces) return true
        var cur: String? = classDef.superclass
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            val sup = classIndex[cur]
            if (sup != null && "Ljava/io/Serializable;" in sup.interfaces) return true
            cur = classHierarchy[cur]
        }
        return false
    }

    companion object {
        const val MAX_CALL_DEPTH = 8
        private const val METHOD_CONTEXT_CACHE_LIMIT = 512

        fun isExternalStoragePathLiteral(s: String): Boolean =
            s.startsWith("/sdcard/") || s == "/sdcard" ||
                s.startsWith("/storage/emulated/") ||
                s.startsWith("/mnt/sdcard/")

        fun isExternalStorageApi(definingClass: String, methodName: String): Boolean =
            (definingClass == "Landroid/os/Environment;" &&
                (methodName == "getExternalStorageDirectory" || methodName == "getExternalStoragePublicDirectory")) ||
                methodName == "getExternalCacheDir" ||
                methodName == "getExternalFilesDir" ||
                methodName == "getExternalMediaDirs"

        fun isFrameworkSensitiveSourceCall(definingClass: String, methodName: String): Boolean =
            (definingClass == "Landroid/telephony/TelephonyManager;" && methodName in TELEPHONY_SENSITIVE_METHODS) ||
                (definingClass == "Landroid/location/LocationManager;" && methodName == "getLastKnownLocation") ||
                (definingClass == "Landroid/location/Location;" && (methodName == "getLatitude" || methodName == "getLongitude")) ||
                (definingClass == "Landroid/accounts/AccountManager;" && methodName == "getPassword") ||
                (definingClass == "Ljava/net/PasswordAuthentication;" && methodName == "getPassword")

        fun isStrictlySensitiveDirectLeakSource(definingClass: String, methodName: String): Boolean =
            (definingClass == "Landroid/telephony/TelephonyManager;" && methodName in TELEPHONY_SENSITIVE_METHODS) ||
                (definingClass == "Landroid/accounts/AccountManager;" && methodName == "getPassword") ||
                (definingClass == "Ljava/net/PasswordAuthentication;" && methodName == "getPassword")

        fun isSignatureVerificationCall(definingClass: String, methodName: String): Boolean =
            (definingClass == "Landroid/content/pm/PackageManager;" &&
                (methodName == "checkSignatures" || methodName == "hasSigningCertificate")) ||
                definingClass == "Landroid/content/pm/SigningInfo;" ||
                definingClass == "Landroid/content/pm/Signature;" ||
                (definingClass == "Lcom/google/android/gms/common/GoogleSignatureVerifier;" &&
                    methodName.contains("GoogleSigned"))

        fun isSmsSendCall(definingClass: String, methodName: String): Boolean =
            (definingClass == "Landroid/telephony/SmsManager;" || definingClass == "Landroid/telephony/gsm/SmsManager;") &&
                (methodName == "sendTextMessage" || methodName == "sendMultipartTextMessage" ||
                    methodName == "sendDataMessage")

        fun isStreamWriteCall(definingClass: String, methodName: String): Boolean =
            (definingClass in STREAM_WRITE_CLASSES) &&
                (methodName == "write" || methodName == "append" || methodName == "print" || methodName == "println")

        fun isStringEqualsCall(definingClass: String, methodName: String): Boolean =
            (definingClass == "Ljava/lang/String;" && (methodName == "equals" || methodName == "equalsIgnoreCase")) ||
                (definingClass == "Lkotlin/jvm/internal/Intrinsics;" && methodName == "areEqual") ||
                ((definingClass == "Lkotlin/text/StringsKt;" || definingClass == "Lkotlin/text/StringsKt__StringsJVMKt;") &&
                    (methodName == "equals" || methodName == "equals\$default")) ||
                (definingClass == "Landroid/text/TextUtils;" && methodName == "equals") ||
                (definingClass == "Ljava/util/Objects;" && methodName == "equals")

        fun isPlausibleHardcodedSecretLiteral(lit: String?): Boolean {
            if (lit.isNullOrEmpty() || lit.length < 4) return false
            val low = lit.lowercase()
            if (low == "true" || low == "false" || low == "null") return false
            if (lit.all { it == '•' || it == '*' || it == 'x' || it == 'X' || it == ' ' }) return false
            return true
        }

        val TELEPHONY_SENSITIVE_METHODS = setOf(
            "getDeviceId", "getImei", "getMeid", "getSubscriberId",
            "getSimSerialNumber", "getLine1Number"
        )

        val LOG_METHODS = setOf("d", "v", "i", "w", "e")

        val INTENT_DATA_SOURCES = setOf(
            "getData", "getDataString", "getStringExtra", "getCharSequenceExtra"
        )

        val URI_INCOMING_SOURCES = setOf(
            "getQueryParameter", "getQueryParameters", "getPath",
            "getLastPathSegment", "getEncodedPath", "getFragment"
        )

        internal val STRING_PROPAGATING_METHODS = setOf(
            "concat", "trim", "replace", "replaceAll", "replaceFirst",
            "substring", "subSequence", "toLowerCase", "toUpperCase",
            "format", "valueOf", "toCharArray", "getBytes", "split", "toString"
        )

        internal val BOXED_NUMBER_CLASSES = setOf(
            "Ljava/lang/Double;", "Ljava/lang/Float;", "Ljava/lang/Long;",
            "Ljava/lang/Integer;", "Ljava/lang/Short;", "Ljava/lang/Byte;",
            "Ljava/lang/Character;", "Ljava/lang/Boolean;"
        )

        internal val COLLECTION_CONTAINER_CLASSES = setOf(
            "Ljava/lang/Iterable;",
            "Ljava/util/List;", "Ljava/util/ArrayList;", "Ljava/util/LinkedList;",
            "Ljava/util/Collection;", "Ljava/util/Set;", "Ljava/util/HashSet;",
            "Ljava/util/LinkedHashSet;", "Ljava/util/Queue;", "Ljava/util/Deque;",
            "Ljava/util/ArrayDeque;", "Ljava/util/Vector;", "Ljava/util/Stack;"
        )

        internal val COLLECTION_MUTATE_METHODS = setOf(
            "add", "addFirst", "addLast", "addAll", "set", "push", "offer", "offerFirst", "offerLast"
        )

        internal val COLLECTION_READ_METHODS = setOf(
            "get", "getFirst", "getLast", "remove", "removeFirst", "removeLast",
            "pop", "poll", "pollFirst", "pollLast", "peek", "peekFirst", "peekLast",
            "iterator", "listIterator", "toArray", "toString"
        )

        private val MAP_PUT_CLASSES = setOf(
            "Ljava/util/Map;", "Ljava/util/HashMap;", "Ljava/util/LinkedHashMap;",
            "Ljava/util/TreeMap;", "Ljava/util/Hashtable;", "Ljava/util/concurrent/ConcurrentHashMap;"
        )

        internal val MAP_BUNDLE_CONTAINER_CLASSES = MAP_PUT_CLASSES + setOf(
            "Landroid/os/Bundle;", "Landroid/os/BaseBundle;", "Landroid/content/ContentValues;"
        )

        internal val MAP_MUTATE_METHODS = setOf(
            "put", "putAll", "putString", "putCharSequence", "putSerializable", "putParcelable"
        )

        internal val MAP_READ_METHODS = setOf(
            "get", "getOrDefault", "remove", "getString", "getCharSequence",
            "getAsString", "getSerializable", "getParcelable", "values", "toString"
        )

        private val SERIALIZATION_PRIVATE_CALLBACKS = setOf(
            "readObject", "writeObject", "readResolve", "writeReplace", "readObjectNoData"
        )

        private val UI_LISTENER_INTERFACES = setOf(
            "Landroid/view/View\$OnClickListener;",
            "Landroid/view/View\$OnLongClickListener;",
            "Landroid/view/View\$OnTouchListener;",
            "Landroid/view/View\$OnFocusChangeListener;",
            "Landroid/view/View\$OnKeyListener;",
            "Landroid/widget/CompoundButton\$OnCheckedChangeListener;"
        )

        private val UI_LISTENER_SETTER_METHODS = setOf(
            "setOnClickListener",
            "setOnLongClickListener",
            "setOnTouchListener",
            "setOnFocusChangeListener",
            "setOnKeyListener",
            "setOnCheckedChangeListener"
        )

        private val STREAM_WRAPPER_CLASSES = setOf(
            "Ljava/io/FileWriter;", "Ljava/io/FileOutputStream;", "Ljava/io/BufferedWriter;",
            "Ljava/io/OutputStreamWriter;", "Ljava/io/PrintWriter;", "Ljava/io/PrintStream;",
            "Ljava/io/BufferedOutputStream;", "Ljava/io/DataOutputStream;"
        )

        private val STREAM_WRITE_CLASSES = STREAM_WRAPPER_CLASSES + setOf(
            "Ljava/io/Writer;", "Ljava/io/OutputStream;"
        )

        internal val INPUT_STREAM_WRAPPER_CLASSES = setOf(
            "Ljava/io/FileInputStream;", "Ljava/io/BufferedInputStream;", "Ljava/io/DataInputStream;",
            "Ljava/io/ObjectInputStream;", "Ljava/util/zip/GZIPInputStream;",
            "Ljava/util/zip/InflaterInputStream;", "Ljavax/crypto/CipherInputStream;",
            "Ljava/io/FilterInputStream;", "Ljava/io/PushbackInputStream;", "Ljava/io/SequenceInputStream;"
        )

        private val OBJECT_INPUT_PARAM_TYPES = setOf(
            "Ljava/lang/String;", "Ljava/io/File;", "Ljava/io/InputStream;",
            "Ljava/io/FileInputStream;", "Ljava/io/ObjectInputStream;",
            "Landroid/net/Uri;", "Ljava/lang/Object;"
        )

        private val INTENT_LAUNCH_METHODS = setOf(
            "startActivity", "startActivityForResult", "startActivities",
            "startService", "startForegroundService", "bindService",
            "sendBroadcast", "sendOrderedBroadcast", "sendStickyBroadcast"
        )

        internal val WEAK_DIGEST_UTILS_METHODS = setOf(
            "md5", "md5Hex", "sha1", "sha1Hex", "sha", "shaHex"
        )

        private val INSECURE_RANDOM_NEXT_METHODS = setOf(
            "nextInt", "nextLong", "nextDouble", "nextFloat", "nextGaussian", "next"
        )

        private val KOTLIN_RANDOM_NEXT_METHODS = setOf(
            "nextInt", "nextLong", "nextDouble", "nextFloat", "nextBits"
        )

        internal val INSECURE_RANDOM_RETURN_TYPES = setOf(
            "Ljava/lang/String;", "[B", "I", "J", "D", "F", "Ljava/math/BigInteger;"
        )

        fun normalizeWeakDigestAlgo(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            return when (raw.trim().uppercase().replace("-", "")) {
                "MD5" -> "MD5"
                "SHA1", "SHA" -> "SHA-1"
                "MD4" -> "MD4"
                "MD2" -> "MD2"
                else -> null
            }
        }
    }
}
