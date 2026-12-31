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
    val staticUriFields: Map<String, String> = emptyMap(),
    val passwordViewIds: Set<Int> = emptySet()
) {
    /** Fields proven to hold a password-input View (from layout XML, DataBinding, ViewBinding, `findViewById`, or `setInputType`). */
    val passwordViewFields: MutableSet<String> = mutableSetOf()

    /** Map of supertype/interface -> direct concrete app subclasses for unique-implementor devirtualization. */
    private val directSubtypes: Map<String, List<String>> = run {
        val map = mutableMapOf<String, MutableList<String>>()
        for ((type, cls) in classIndex) {
            if (DexUtils.isFrameworkClass(type)) continue
            cls.superclass?.let { sup ->
                if (!DexUtils.isFrameworkClass(sup)) {
                    map.getOrPut(sup) { mutableListOf() }.add(type)
                }
            }
            for (iface in cls.interfaces) {
                if (!DexUtils.isFrameworkClass(iface)) {
                    map.getOrPut(iface) { mutableListOf() }.add(type)
                }
            }
        }
        map
    }

    // Memoized resolution & summary caches (all cycle-safe via per-summary inProgress sets)
    private val staticStringFieldCache = mutableMapOf<String, String?>()
    private val staticIntFieldCache = mutableMapOf<String, Int?>()
    private val staticConstByteArrayFieldCache = mutableMapOf<String, Boolean>()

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

    private val sensitiveGetterCache = mutableMapOf<String, String?>()
    private val sensitiveGetterInProgress = mutableSetOf<String>()

    private val constByteArrayGetterCache = mutableMapOf<String, Boolean>()
    private val constByteArrayGetterInProgress = mutableSetOf<String>()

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

    private val retrofitUrlParamsCache = mutableMapOf<String, Set<Int>>()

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

            val cfg = MethodCFG(instructions, impl.tryBlocks)
            val cfgInts = cfg.computeIntRegisters()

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
                        val res = getMoveResultAnyRegister(instructions, i) ?: continue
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
                                    passwordViewFields.add("${fRef.definingClass}->${fRef.name}")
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
                            passwordViewFields.add("${fRef.definingClass}->${fRef.name}")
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
                                val res = getMoveResultAnyRegister(instructions, idx)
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

        val cfg = MethodCFG(instructions, impl.tryBlocks)
        val cfgInts = cfg.computeIntRegisters()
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
                    if ("${fRef.definingClass}->${fRef.name}" in passwordViewFields) {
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
                                val res = getMoveResultAnyRegister(instructions, i) ?: continue
                                if (i + 2 < instructions.size) viewSeeds.add((i + 2) to res)
                            }
                        }
                        passwordViewIds.isNotEmpty() && mn == "findChildViewById" &&
                            ref.parameterTypes.size == 2 && ref.parameterTypes[1].toString() == "I" -> {
                            val idReg = DexUtils.getArgReg(ins, 1) ?: continue
                            val idVal = resolveIntAt(instructions, cfg, cfgInts, i, idReg) ?: continue
                            if (idVal in passwordViewIds) {
                                val res = getMoveResultAnyRegister(instructions, i) ?: continue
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
                            val res = getMoveResultAnyRegister(instructions, i) ?: continue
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
        depth: Int = 0
    ): Array<Set<Int>?> {
        if (instructions.isEmpty() || initialSeeds.isEmpty()) return arrayOfNulls(instructions.size)

        val succEdges = if (config.excludeImplicitExceptionEdges) cfg.normalSuccessors else cfg.successors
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
            if (idx in instructions.indices) mergeIntSet(taintedAt, wl, inWl, idx, setOf(reg))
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

                // Array store: APUT* vVal, vArr, vIdx -> taint array container register
                config.propagateArraysAndCollections && isAputOpcode(op) && ins is ThreeRegisterInstruction -> {
                    if (ins.registerA in pre) post.add(ins.registerB)
                }

                // Array load: AGET* vDst, vArr, vIdx -> propagate array taint to loaded element
                config.propagateArraysAndCollections && isAgetOpcode(op) && ins is ThreeRegisterInstruction -> {
                    if (ins.registerB in pre) post.add(ins.registerA) else post.remove(ins.registerA)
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
                            dc == "Ljava/lang/String;" && mn in STRING_PROPAGATING_METHODS -> {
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
                                    dc == "Landroidx/appcompat/widget/AppCompatEditText;") -> {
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
                                (mn == "toString" || mn == "valueOf" || mn.endsWith("Value") || mn.startsWith("parse"))) ||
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
                        val res = getMoveResultAnyRegister(instructions, idx)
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
            val cfg = MethodCFG(instrs, impl.tryBlocks)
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
            val cfg = MethodCFG(instrs, impl.tryBlocks)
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

            val cfg = MethodCFG(instrs, impl.tryBlocks)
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

            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val seedsByField = mutableMapOf<String, MutableList<Pair<Int, Int>>>()

            for ((i, ins) in instrs.withIndex()) {
                when {
                    (isIgetOpcode(ins.opcode) || isSgetOpcode(ins.opcode)) &&
                        ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                        val fRef = ins.reference as? FieldReference ?: continue
                        if (!DexUtils.isFrameworkClass(fRef.definingClass)) {
                            val fKey = "${fRef.definingClass}->${fRef.name}"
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
                                val res = getMoveResultAnyRegister(instrs, i) ?: continue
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
            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val result = mutableMapOf<Int, MutableSet<String>>()

            for ((word, reg) in wordToReg) {
                if (!isStatic && word == 0) continue // skip `this`
                val tainted = propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = listOf(0 to reg),
                    config = TaintConfig(
                        propagateStringsAndBuilders = true,
                        propagateNumericToString = true,
                        propagateArraysAndCollections = true,
                        propagateConstructorsToInstance = true,
                        propagateFieldReadsFromTaintedReceiver = true
                    ),
                    depth = depth
                )
                for ((i, ins) in instrs.withIndex()) {
                    val pre = tainted[i] ?: continue
                    when {
                        (isIputOpcode(ins.opcode) || isSputOpcode(ins.opcode)) &&
                            ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                            val fRef = ins.reference as? FieldReference ?: continue
                            if (ins.registerA in pre && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                                result.getOrPut(word) { linkedSetOf() }.add("${fRef.definingClass}->${fRef.name}")
                            }
                        }
                        ins is ReferenceInstruction && ins.reference is MethodReference -> {
                            val mRef = ins.reference as MethodReference
                            if (!DexUtils.isFrameworkClass(mRef.definingClass) && hasAnyRegIn(ins, pre, 0)) {
                                val sub = summarizeFieldWrites(mRef, depth + 1)
                                for ((subWord, fields) in sub) {
                                    val argReg = DexUtils.getArgReg(ins, subWord)
                                    if (argReg != null && argReg in pre) {
                                        result.getOrPut(word) { linkedSetOf() }.addAll(fields)
                                    }
                                }
                            }
                        }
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

            val cfg = MethodCFG(instrs, impl.tryBlocks)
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
                        val res = getMoveResultAnyRegister(instrs, i) ?: continue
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

            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val helperCfgInts by lazy(LazyThreadSafetyMode.NONE) { cfg.computeIntRegisters() }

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

            val cfg = MethodCFG(instrs, impl.tryBlocks)

            // Check whether external storage dir actually flows via CFG into FileOutputStream / openOutputStream
            val extDirSeeds = mutableListOf<Pair<Int, Int>>()
            for ((i, ins) in instrs.withIndex()) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (isExternalStorageApi(mRef.definingClass, mRef.name)) {
                    val res = getMoveResultAnyRegister(instrs, i) ?: continue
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
            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { cfg.computeStringRegisters() }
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

            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { cfg.computeStringRegisters() }
            val seedsByKey = mutableMapOf<String, MutableList<Pair<Int, Int>>>()

            for ((i, ins) in instrs.withIndex()) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (mRef.definingClass == "Landroid/content/SharedPreferences;" && mRef.name == "getString") {
                    val keyReg = DexUtils.getArgReg(ins, 1) ?: continue
                    val prefKey = DexUtils.resolveStringOrStaticField(
                        instrs, cfg, cfgStrings, i, keyReg, ::resolveStaticStringField
                    ) ?: continue
                    val res = getMoveResultAnyRegister(instrs, i) ?: continue
                    if (i + 2 < instrs.size) seedsByKey.getOrPut(prefKey) { mutableListOf() }.add((i + 2) to res)
                } else if (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.returnType != "V" && depth < MAX_CALL_DEPTH) {
                    val subKeys = summarizePrefGetter(mRef, depth + 1)
                    if (subKeys.isNotEmpty()) {
                        val res = getMoveResultAnyRegister(instrs, i) ?: continue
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
        concreteReceiverClass: String? = null
    ): String? {
        if (depth > MAX_CALL_DEPTH) return null
        val targetClass = concreteReceiverClass ?: ref.definingClass
        val key = "$targetClass->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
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

            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { cfg.computeStringRegisters() }
            val cfgInts by lazy(LazyThreadSafetyMode.NONE) { cfg.computeIntRegisters() }

            val seeds = mutableListOf<Pair<Int, Int>>()
            var sourceLabel: String? = null

            for ((i, ins) in instrs.withIndex()) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = mRef.definingClass
                val mn = mRef.name
                val hit: String? = when {
                    dc == "Landroid/provider/Settings\$Secure;" && mn == "getString" -> {
                        val keyReg = DexUtils.getArgReg(ins, 1)
                        val keyStr = keyReg?.let {
                            DexUtils.resolveStringOrStaticField(instrs, cfg, cfgStrings, i, it, ::resolveStaticStringField)
                        }
                        if (keyStr == "android_id") "Settings.Secure.ANDROID_ID" else null
                    }
                    isFrameworkSensitiveSourceCall(dc, mn) -> "${shortClass(dc)}.$mn()"
                    !DexUtils.isFrameworkClass(dc) && mRef.returnType != "V" && depth < MAX_CALL_DEPTH ->
                        summarizeSensitiveGetter(mRef, depth + 1)
                    else -> null
                }
                if (hit != null) {
                    val res = getMoveResultAnyRegister(instrs, i) ?: continue
                    if (sourceLabel == null) sourceLabel = hit
                    if (i + 2 < instrs.size) seeds.add((i + 2) to res)
                }
            }

            // Also seed proven password views if present in this helper
            val (pwViewSeeds, pwTextSeeds) = collectPasswordViewSeeds(instrs, cfg, cfgInts)
            if (pwTextSeeds.isNotEmpty()) {
                if (sourceLabel == null) sourceLabel = "password credential"
                seeds.addAll(pwTextSeeds)
            }
            if (pwViewSeeds.isNotEmpty()) {
                val viewTaint = propagateTaint(
                    instructions = instrs,
                    cfg = cfg,
                    initialSeeds = pwViewSeeds,
                    config = TaintConfig(propagateStringsAndBuilders = false, propagateArraysAndCollections = false),
                    depth = depth
                )
                for ((i, ins) in instrs.withIndex()) {
                    val vPre = viewTaint[i] ?: continue
                    val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (mRef.name == "getText" && DexUtils.getArgReg(ins, 0)?.let { it in vPre } == true) {
                        val res = getMoveResultAnyRegister(instrs, i) ?: continue
                        if (sourceLabel == null) sourceLabel = "password input"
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
                depth = depth
            )
            val result = if (reachesReturn) sourceLabel else null
            return result.also { sensitiveGetterCache[key] = it }
        } finally {
            sensitiveGetterInProgress.remove(key)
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
                    val cfg = MethodCFG(instrs, impl.tryBlocks)
                    for ((i, ins) in instrs.withIndex()) {
                        val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                        if (!DexUtils.isFrameworkClass(r.definingClass) && r.returnType.contains("Map;")) {
                            val sub = summarizeConstantStringMap(r, depth + 1)
                            if (sub.isNotEmpty()) {
                                val res = getMoveResultAnyRegister(instrs, i) ?: continue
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

            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val cfgStrings = cfg.computeStringRegisters()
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
            val cfg = MethodCFG(instrs, impl.tryBlocks)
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
            val cfg = MethodCFG(instrs, impl.tryBlocks)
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
            val cfg = MethodCFG(instrs, impl.tryBlocks)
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
                                result[word] = "${shortClass(mRef.definingClass)}.${mRef.name}()"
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

            val cfg = MethodCFG(instrs, impl.tryBlocks)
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
                                result[word] = "${shortClass(mRef.definingClass)}.${mRef.name}() to external storage"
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
            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val cfgStrings by lazy(LazyThreadSafetyMode.NONE) { cfg.computeStringRegisters() }
            val result = mutableMapOf<Int, String>()

            val constMapValSeeds = mutableListOf<Pair<Int, Int>>()
            val constMapRegs = mutableListOf<Pair<Int, Int>>()
            for ((i, ins) in instrs.withIndex()) {
                val mRef = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.returnType.contains("Map;") && depth < MAX_CALL_DEPTH) {
                    val pairs = summarizeConstantStringMap(mRef, depth + 1)
                    if (pairs.isNotEmpty()) {
                        val res = getMoveResultAnyRegister(instrs, i) ?: continue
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
                        val res = getMoveResultAnyRegister(instrs, i) ?: continue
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
                                            result[word] = "${shortClass(ref.definingClass)}.${ref.name}() compares input against a hardcoded credential map"
                                            return@TaintConfig true
                                        }
                                        val lit = DexUtils.resolveStringOrStaticField(
                                            instrs, cfg, cfgStrings, idx, otherReg, ::resolveStaticStringField
                                        )
                                        if (isPlausibleHardcodedSecretLiteral(lit)) {
                                            result[word] = "${shortClass(ref.definingClass)}.${ref.name}() compares input directly against hardcoded constant"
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

    // ==================== Constant Byte-Array & Stream Helpers ====================

    /**
     * Proves via CFG reaching definitions whether [reg] at [useIdx] holds a hardcoded constant `byte[]`:
     * - `"literal".getBytes(...)` (or static string field)
     * - `Base64.decode("literal", ...)` (or static string field)
     * - `NEW_ARRAY [B` populated via `FILL_ARRAY_DATA` (`ArrayPayload`)
     * - `NEW_ARRAY [B` populated via constant `APUT_BYTE` writes (`cfgInts`)
     * - `SGET_OBJECT` reading a static `byte[]` field initialized from a constant `byte[]` in `<clinit>`
     * - Multi-hop app getter method returning a constant `byte[]`
     */
    fun isConstantByteArray(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        useIdx: Int,
        reg: Int,
        depth: Int = 0
    ): Boolean {
        val defs = cfg.findReachingDefs(useIdx, reg)
        if (defs.isEmpty()) return false
        for (defIdx in defs) {
            val def = instructions[defIdx]
            when {
                def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0 -> {
                    val prev = instructions[defIdx - 1]
                    val ref = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (ref.definingClass == "Ljava/lang/String;" && ref.name == "getBytes") {
                        val strReg = DexUtils.getArgReg(prev, 0) ?: continue
                        val strVal = DexUtils.resolveStringOrStaticField(
                            instructions, cfg, cfgStrings, defIdx - 1, strReg, ::resolveStaticStringField
                        )
                        if (!strVal.isNullOrEmpty()) return true
                    } else if ((ref.definingClass == "Landroid/util/Base64;" ||
                            ref.definingClass == "Ljava/util/Base64\$Decoder;") &&
                        ref.name == "decode"
                    ) {
                        val isSt = prev.opcode == Opcode.INVOKE_STATIC || prev.opcode == Opcode.INVOKE_STATIC_RANGE
                        val argReg = DexUtils.getArgReg(prev, if (isSt) 0 else 1) ?: continue
                        val strVal = DexUtils.resolveStringOrStaticField(
                            instructions, cfg, cfgStrings, defIdx - 1, argReg, ::resolveStaticStringField
                        )
                        if (!strVal.isNullOrEmpty()) return true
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
            }
        }
        return false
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
        val cls = classIndex[fRef.definingClass] ?: return false.also { staticConstByteArrayFieldCache[key] = false }
        val clinit = cls.methods.firstOrNull { it.name == "<clinit>" }
        val impl = clinit?.implementation ?: return false.also { staticConstByteArrayFieldCache[key] = false }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty()) return false.also { staticConstByteArrayFieldCache[key] = false }
        val cfg = MethodCFG(instrs, impl.tryBlocks)
        val cfgStrings = cfg.computeStringRegisters()
        val cfgInts = cfg.computeIntRegisters()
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
            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val cfgStrings = cfg.computeStringRegisters()
            val cfgInts = cfg.computeIntRegisters()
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
                        val res = getMoveResultAnyRegister(instructions, i) ?: continue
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
        return if (hasAnyRegIn(instr, tainted, startPos = start)) "${shortClass(dc)}.$mn" else null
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

        val cls = classIndex[fRef.definingClass] ?: return null.also { staticStringFieldCache[key] = null }
        for (field in cls.staticFields) {
            if (field.name == fRef.name) {
                val init = (field.initialValue as? StringEncodedValue)?.value
                if (init != null) return init.also { staticStringFieldCache[key] = it }
            }
        }
        val clinit = cls.methods.firstOrNull { it.name == "<clinit>" }
        val impl = clinit?.implementation
        if (impl != null) {
            val instrs = impl.instructions.toList()
            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val cfgStrings = cfg.computeStringRegisters()
            for ((i, ins) in instrs.withIndex()) {
                if (ins.opcode == Opcode.SPUT_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction) {
                    val ref = ins.reference as? FieldReference ?: continue
                    if (ref.definingClass == fRef.definingClass && ref.name == fRef.name) {
                        val v = cfgStrings[i]?.get(ins.registerA)
                        if (v != null) return v.also { staticStringFieldCache[key] = it }
                    }
                }
            }
        }
        return null.also { staticStringFieldCache[key] = null }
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
        val impl = clinit?.implementation
        if (impl != null) {
            val instrs = impl.instructions.toList()
            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val cfgInts = cfg.computeIntRegisters()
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
    ): String? {
        for (defIdx in cfg.findReachingDefs(useIdx, reg)) {
            val def = instructions[defIdx]
            if (def.opcode == Opcode.SGET_OBJECT && def is ReferenceInstruction) {
                val fRef = def.reference as? FieldReference ?: continue
                staticUriFields["${fRef.definingClass}->${fRef.name}"]?.let { return it }
            } else if (def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0) {
                val prev = instructions[defIdx - 1]
                val ref = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.definingClass == "Landroid/net/Uri;" && ref.name == "parse") {
                    val strReg = DexUtils.getArgReg(prev, 0) ?: continue
                    DexUtils.resolveStringOrStaticField(
                        instructions, cfg, cfgStrings, defIdx - 1, strReg, ::resolveStaticStringField
                    )?.let { return it }
                }
            }
        }
        return null
    }

    fun resolveFieldReadsAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        useIdx: Int,
        reg: Int
    ): Set<String> {
        val result = linkedSetOf<String>()
        for (defIdx in cfg.findReachingDefs(useIdx, reg)) {
            val def = instructions[defIdx]
            when {
                (isIgetOpcode(def.opcode) || isSgetOpcode(def.opcode)) && def is ReferenceInstruction -> {
                    val fRef = def.reference as? FieldReference ?: continue
                    if (!DexUtils.isFrameworkClass(fRef.definingClass)) {
                        result.add("${fRef.definingClass}->${fRef.name}")
                    }
                }
                (def.opcode == Opcode.MOVE_RESULT_OBJECT || def.opcode == Opcode.MOVE_RESULT || def.opcode == Opcode.MOVE_RESULT_WIDE) &&
                    defIdx > 0 -> {
                    val prev = instructions[defIdx - 1]
                    val mRef = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (!DexUtils.isFrameworkClass(mRef.definingClass) && mRef.returnType != "V") {
                        result.addAll(summarizeFieldGetter(mRef))
                    }
                }
            }
        }
        return result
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

    fun computeConcreteReceiverTypes(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ): ConcreteTypeInfo {
        val n = instructions.size
        if (n == 0) return ConcreteTypeInfo(emptyArray(), emptyArray())

        val instAt = arrayOfNulls<MutableMap<Int, String>>(n)
        val clsAt = arrayOfNulls<MutableMap<Int, String>>(n)
        val wl = ArrayDeque<Int>()
        val inWl = BooleanArray(n)
        instAt[0] = mutableMapOf()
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

            for (s in cfg.successors[idx]) {
                mergeMaps(s, postInst, postCls)
            }
        }

        return ConcreteTypeInfo(
            instanceTypes = Array(n) { instAt[it]?.toMap() },
            classObjTypes = Array(n) { clsAt[it]?.toMap() }
        )
    }

    fun parameterWordToReg(method: DexBackedMethod, impl: MethodImplementation): Map<Int, Int> {
        val isStatic = (method.accessFlags and 0x0008) != 0
        var totalWords = if (isStatic) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            totalWords += if (s == "J" || s == "D") 2 else 1
        }
        val firstParamReg = impl.registerCount - totalWords
        if (firstParamReg < 0) return emptyMap()
        val map = linkedMapOf<Int, Int>()
        if (!isStatic) map[0] = firstParamReg
        var word = if (isStatic) 0 else 1
        for (pt in method.parameterTypes) {
            map[word] = firstParamReg + word
            val s = pt.toString()
            word += if (s == "J" || s == "D") 2 else 1
        }
        return map
    }

    fun computeCallResultTaint(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        isSourceCall: (MethodReference) -> Boolean
    ): Array<Set<Int>?> {
        val seeds = mutableListOf<Pair<Int, Int>>()
        for ((i, ins) in instructions.withIndex()) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (isSourceCall(ref)) {
                val res = getMoveResultAnyRegister(instructions, i) ?: continue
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

    fun isSubclassOf(className: String, ancestor: String): Boolean {
        var cur: String? = className
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            if (cur == ancestor) return true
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

        fun methodRefKey(ref: MethodReference): String =
            "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"

        fun shortClass(smali: String): String =
            smali.removePrefix("L").removeSuffix(";").substringAfterLast('/')

        fun isMoveWide(op: Opcode): Boolean =
            op == Opcode.MOVE_WIDE || op == Opcode.MOVE_WIDE_FROM16 || op == Opcode.MOVE_WIDE_16

        fun isReturnValueOpcode(op: Opcode): Boolean =
            op == Opcode.RETURN_OBJECT || op == Opcode.RETURN || op == Opcode.RETURN_WIDE

        fun isIgetOpcode(op: Opcode): Boolean =
            op == Opcode.IGET_OBJECT || op == Opcode.IGET || op == Opcode.IGET_WIDE ||
                op == Opcode.IGET_BOOLEAN || op == Opcode.IGET_BYTE ||
                op == Opcode.IGET_CHAR || op == Opcode.IGET_SHORT

        fun isSgetOpcode(op: Opcode): Boolean =
            op == Opcode.SGET_OBJECT || op == Opcode.SGET || op == Opcode.SGET_WIDE ||
                op == Opcode.SGET_BOOLEAN || op == Opcode.SGET_BYTE ||
                op == Opcode.SGET_CHAR || op == Opcode.SGET_SHORT

        fun isIputOpcode(op: Opcode): Boolean =
            op == Opcode.IPUT_OBJECT || op == Opcode.IPUT || op == Opcode.IPUT_WIDE ||
                op == Opcode.IPUT_BOOLEAN || op == Opcode.IPUT_BYTE ||
                op == Opcode.IPUT_CHAR || op == Opcode.IPUT_SHORT

        fun isSputOpcode(op: Opcode): Boolean =
            op == Opcode.SPUT_OBJECT || op == Opcode.SPUT || op == Opcode.SPUT_WIDE ||
                op == Opcode.SPUT_BOOLEAN || op == Opcode.SPUT_BYTE ||
                op == Opcode.SPUT_CHAR || op == Opcode.SPUT_SHORT

        fun isNumericCastOpcode(op: Opcode): Boolean =
            op == Opcode.INT_TO_LONG || op == Opcode.INT_TO_FLOAT || op == Opcode.INT_TO_DOUBLE ||
                op == Opcode.LONG_TO_INT || op == Opcode.LONG_TO_FLOAT || op == Opcode.LONG_TO_DOUBLE ||
                op == Opcode.FLOAT_TO_INT || op == Opcode.FLOAT_TO_LONG || op == Opcode.FLOAT_TO_DOUBLE ||
                op == Opcode.DOUBLE_TO_INT || op == Opcode.DOUBLE_TO_LONG || op == Opcode.DOUBLE_TO_FLOAT ||
                op == Opcode.INT_TO_BYTE || op == Opcode.INT_TO_CHAR || op == Opcode.INT_TO_SHORT

        fun isAputOpcode(op: Opcode): Boolean =
            op == Opcode.APUT_OBJECT || op == Opcode.APUT || op == Opcode.APUT_WIDE ||
                op == Opcode.APUT_BOOLEAN || op == Opcode.APUT_BYTE ||
                op == Opcode.APUT_CHAR || op == Opcode.APUT_SHORT

        fun isAgetOpcode(op: Opcode): Boolean =
            op == Opcode.AGET_OBJECT || op == Opcode.AGET || op == Opcode.AGET_WIDE ||
                op == Opcode.AGET_BOOLEAN || op == Opcode.AGET_BYTE ||
                op == Opcode.AGET_CHAR || op == Opcode.AGET_SHORT

        fun getMoveResultAnyRegister(instructions: List<Instruction>, invokeIdx: Int): Int? {
            if (invokeIdx + 1 >= instructions.size) return null
            val next = instructions[invokeIdx + 1]
            val op = next.opcode
            return if ((op == Opcode.MOVE_RESULT_OBJECT || op == Opcode.MOVE_RESULT || op == Opcode.MOVE_RESULT_WIDE) &&
                next is OneRegisterInstruction
            ) next.registerA else null
        }

        fun hasAnyRegIn(instr: Instruction, set: Set<Int>, startPos: Int): Boolean {
            val count = DexUtils.getArgCount(instr)
            for (pos in startPos until count) {
                val r = DexUtils.getArgReg(instr, pos) ?: break
                if (r in set) return true
            }
            return false
        }

        fun mergeIntSet(
            arr: Array<MutableSet<Int>?>,
            wl: ArrayDeque<Int>,
            inWl: BooleanArray,
            target: Int,
            incoming: Set<Int>
        ) {
            if (target !in arr.indices) return
            val existing = arr[target]
            if (existing == null) {
                arr[target] = incoming.toMutableSet()
                if (!inWl[target]) {
                    wl.add(target)
                    inWl[target] = true
                }
            } else if (existing.addAll(incoming) && !inWl[target]) {
                wl.add(target)
                inWl[target] = true
            }
        }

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
            definingClass == "Landroid/telephony/SmsManager;" &&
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

        private val STRING_PROPAGATING_METHODS = setOf(
            "concat", "trim", "replace", "replaceAll", "replaceFirst",
            "substring", "subSequence", "toLowerCase", "toUpperCase",
            "format", "valueOf", "toCharArray", "getBytes", "split", "toString"
        )

        private val BOXED_NUMBER_CLASSES = setOf(
            "Ljava/lang/Double;", "Ljava/lang/Float;", "Ljava/lang/Long;",
            "Ljava/lang/Integer;", "Ljava/lang/Short;", "Ljava/lang/Byte;",
            "Ljava/lang/Character;", "Ljava/lang/Boolean;"
        )

        private val COLLECTION_CONTAINER_CLASSES = setOf(
            "Ljava/util/List;", "Ljava/util/ArrayList;", "Ljava/util/LinkedList;",
            "Ljava/util/Collection;", "Ljava/util/Set;", "Ljava/util/HashSet;",
            "Ljava/util/LinkedHashSet;", "Ljava/util/Queue;", "Ljava/util/Deque;",
            "Ljava/util/ArrayDeque;", "Ljava/util/Vector;", "Ljava/util/Stack;"
        )

        private val COLLECTION_MUTATE_METHODS = setOf(
            "add", "addFirst", "addLast", "addAll", "set", "push", "offer", "offerFirst", "offerLast"
        )

        private val COLLECTION_READ_METHODS = setOf(
            "get", "getFirst", "getLast", "remove", "removeFirst", "removeLast",
            "pop", "poll", "pollFirst", "pollLast", "peek", "peekFirst", "peekLast",
            "iterator", "listIterator", "toArray", "toString"
        )

        private val MAP_PUT_CLASSES = setOf(
            "Ljava/util/Map;", "Ljava/util/HashMap;", "Ljava/util/LinkedHashMap;",
            "Ljava/util/TreeMap;", "Ljava/util/Hashtable;", "Ljava/util/concurrent/ConcurrentHashMap;"
        )

        private val MAP_BUNDLE_CONTAINER_CLASSES = MAP_PUT_CLASSES + setOf(
            "Landroid/os/Bundle;", "Landroid/os/BaseBundle;", "Landroid/content/ContentValues;"
        )

        private val MAP_MUTATE_METHODS = setOf(
            "put", "putAll", "putString", "putCharSequence", "putSerializable", "putParcelable"
        )

        private val MAP_READ_METHODS = setOf(
            "get", "getOrDefault", "remove", "getString", "getCharSequence",
            "getAsString", "getSerializable", "getParcelable", "values", "toString"
        )

        private val STREAM_WRAPPER_CLASSES = setOf(
            "Ljava/io/FileWriter;", "Ljava/io/FileOutputStream;", "Ljava/io/BufferedWriter;",
            "Ljava/io/OutputStreamWriter;", "Ljava/io/PrintWriter;", "Ljava/io/PrintStream;",
            "Ljava/io/BufferedOutputStream;", "Ljava/io/DataOutputStream;"
        )

        private val STREAM_WRITE_CLASSES = STREAM_WRAPPER_CLASSES + setOf(
            "Ljava/io/Writer;", "Ljava/io/OutputStream;"
        )
    }
}
