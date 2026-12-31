package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.droidprobe.app.data.model.DynamicReceiverInfo

/**
 * Extracts dynamically registered `BroadcastReceiver`s from DEX bytecode via CFG dataflow:
 * - Pass 1.5 summarizes `registerReceiver` wrapper methods (including `ContextCompat.registerReceiver`,
 *   R8-relocated compat helpers, D8 API-desugaring outlines, and app utility wrappers) across 2 hops.
 * - Pass 2 tracks `IntentFilter` object identities (`<init>(String)`, `addAction(String)`,
 *   `IntentFilter.create(...)`, plus 1-hop helper/field `IntentFilter` resolution), concrete
 *   `BroadcastReceiver` subclass types, permission guards, and `RECEIVER_EXPORTED` (`0x2`) /
 *   `RECEIVER_NOT_EXPORTED` (`0x4`) flags.
 * - Merges `SDK_INT >= 33` compat branches (explicit flag + legacy 2-arg fallback for the same
 *   receiver/actions in the same method) so explicit exported/not-exported semantics win.
 */
class DynamicReceiverExtractor(
    private val classHierarchy: Map<String, String>,
    private val classIndex: Map<String, DexBackedClassDef>
) {
    private data class RegisterWrapperSummary(
        val receiverWordOffset: Int,
        val filterWordOffset: Int,
        val permissionWordOffset: Int? = null,
        val flagsWordOffset: Int? = null,
        val fixedFlags: Int? = null
    )

    // Method signature -> wrapper summary
    private val wrappers = mutableMapOf<String, RegisterWrapperSummary>()
    private val wrapperMethodKeys = mutableSetOf<String>()

    private data class ResolvedReceiver(
        val receiverClass: String,
        val classId: Int? = null
    )

    // Caches for 1-hop IntentFilter helper methods, field initializers, and BroadcastReceiver field instances
    private val filterMethodActionsCache = mutableMapOf<String, List<String>>()
    private val filterFieldActionsCache = mutableMapOf<String, List<String>>()
    private val receiverFieldInstanceCache = mutableMapOf<String, ResolvedReceiver?>()
    private val discriminatorParamCache = mutableMapOf<String, Int?>()

    // Collected registrations keyed by dedup identity so SDK_INT branches merge cleanly
    private val registrations = linkedMapOf<String, DynamicReceiverInfo>()

    init {
        // Seed standard AndroidX ContextCompat.registerReceiver overloads
        val compat4 = "Landroidx/core/content/ContextCompat;->registerReceiver(Landroid/content/Context;Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;I)"
        val compat6 = "Landroidx/core/content/ContextCompat;->registerReceiver(Landroid/content/Context;Landroid/content/BroadcastReceiver;Landroid/content/IntentFilter;Ljava/lang/String;Landroid/os/Handler;I)"
        wrappers[compat4] = RegisterWrapperSummary(receiverWordOffset = 1, filterWordOffset = 2, flagsWordOffset = 3)
        wrappers[compat6] = RegisterWrapperSummary(receiverWordOffset = 1, filterWordOffset = 2, permissionWordOffset = 3, flagsWordOffset = 5)
        wrapperMethodKeys.add(compat4)
        wrapperMethodKeys.add(compat6)
    }

    /**
     * Pass 1.5: Summarize wrapper methods across all DEX classes (including `androidx/` compat
     * helpers and D8 `$$ExternalSyntheticApiModelOutline*` classes) that forward `BroadcastReceiver`
     * and `IntentFilter` parameters into `Context.registerReceiver` via monotone fixed-point
     * iteration (up to 4 hops).
     */
    fun preScanWrappers() {
        val candidates = mutableListOf<Pair<DexBackedClassDef, DexBackedMethod>>()
        for (classDef in classIndex.values) {
            for (method in classDef.methods) {
                if (method.implementation == null) continue
                val params = method.parameterTypes
                var hasReceiver = false
                var hasFilter = false
                for (pt in params) {
                    when (pt.toString()) {
                        "Landroid/content/BroadcastReceiver;" -> hasReceiver = true
                        "Landroid/content/IntentFilter;" -> hasFilter = true
                    }
                }
                if (!hasReceiver || !hasFilter) continue
                candidates.add(classDef to method)
            }
        }
        if (candidates.isEmpty()) return

        // Monotone fixed-point iteration so multi-hop compat chains (e.g. AppUtil -> ContextCompat
        // -> Api33Impl -> Context.registerReceiver) converge even when an outer wrapper also has
        // a legacy pre-API-33 fallback without flags.
        repeat(4) {
            var changed = false
            for ((classDef, method) in candidates) {
                val sig = methodSignatureKey(classDef.type, method.name, method.parameterTypes)
                val existing = wrappers[sig]
                if (existing != null &&
                    existing.flagsWordOffset != null &&
                    existing.permissionWordOffset != null
                ) {
                    continue
                }
                val impl = method.implementation ?: continue
                val instructions = impl.instructions.toList()
                if (instructions.isEmpty()) continue

                val hasDelegate = instructions.any { ins ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: return@any false
                    resolveCallSummary(ins, ref) != null
                }
                if (!hasDelegate) continue

                val isStatic = (method.accessFlags and 0x0008) != 0
                var totalWords = if (isStatic) 0 else 1
                for (pt in method.parameterTypes) {
                    val s = pt.toString()
                    totalWords += if (s == "J" || s == "D") 2 else 1
                }
                val firstParamReg = impl.registerCount - totalWords
                if (firstParamReg < 0) continue

                val initialParams = mutableMapOf<Int, Int>() // reg -> caller wordOff
                var wordOff = if (isStatic) 0 else 1
                for (pt in method.parameterTypes) {
                    val s = pt.toString()
                    if (s == "Landroid/content/BroadcastReceiver;" ||
                        s == "Landroid/content/IntentFilter;" ||
                        s == "Ljava/lang/String;" ||
                        s == "I"
                    ) {
                        initialParams[firstParamReg + wordOff] = wordOff
                    }
                    wordOff += if (s == "J" || s == "D") 2 else 1
                }

                val cfg = MethodCFG(instructions, impl.tryBlocks)
                val cfgParams = cfg.computeParamRegisters(initialParams)
                val cfgInts by lazy(LazyThreadSafetyMode.NONE) { cfg.computeIntRegisters() }

                var bestSummary: RegisterWrapperSummary? = null
                for ((i, instr) in instructions.withIndex()) {
                    if (instr !is ReferenceInstruction) continue
                    val ref = instr.reference as? MethodReference ?: continue
                    val inner = resolveCallSummary(instr, ref) ?: continue

                    val rReg = DexUtils.getArgReg(instr, inner.receiverWordOffset) ?: continue
                    val fReg = DexUtils.getArgReg(instr, inner.filterWordOffset) ?: continue
                    val rOff = cfgParams[i]?.get(rReg) ?: continue
                    val fOff = cfgParams[i]?.get(fReg) ?: continue

                    val pOff = inner.permissionWordOffset?.let { off ->
                        DexUtils.getArgReg(instr, off)?.let { cfgParams[i]?.get(it) }
                    }
                    val flOff = inner.flagsWordOffset?.let { off ->
                        DexUtils.getArgReg(instr, off)?.let { cfgParams[i]?.get(it) }
                    }
                    val fixedFl = if (flOff == null) {
                        inner.flagsWordOffset?.let { off ->
                            DexUtils.getArgReg(instr, off)?.let { cfgInts[i]?.get(it) }
                        } ?: inner.fixedFlags
                    } else null

                    val cand = RegisterWrapperSummary(
                        receiverWordOffset = rOff,
                        filterWordOffset = fOff,
                        permissionWordOffset = pOff,
                        flagsWordOffset = flOff,
                        fixedFlags = fixedFl
                    )
                    // Prefer the overload exposing flags/permission (e.g. SDK_INT >= 33 branch)
                    if (isBetterWrapperSummary(cand, bestSummary)) {
                        bestSummary = cand
                    }
                }

                if (bestSummary != null && isBetterWrapperSummary(bestSummary, existing)) {
                    wrappers[sig] = bestSummary
                    wrapperMethodKeys.add(sig)
                    changed = true
                }
            }
            if (!changed) return
        }
    }

    private fun wrapperSummaryScore(s: RegisterWrapperSummary): Int {
        var score = 0
        if (s.flagsWordOffset != null) score += 4
        else if (s.fixedFlags != null) score += 2
        if (s.permissionWordOffset != null) score += 1
        return score
    }

    private fun isBetterWrapperSummary(
        candidate: RegisterWrapperSummary,
        existing: RegisterWrapperSummary?
    ): Boolean {
        if (existing == null) return true
        return wrapperSummaryScore(candidate) > wrapperSummaryScore(existing)
    }

    /**
     * Pass 2: Extract dynamic BroadcastReceiver registrations from [classDef].
     */
    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val sig = methodSignatureKey(classDef.type, method.name, method.parameterTypes)
            // Skip wrapper definitions themselves — their callers carry the concrete receiver/filter/flags
            if (sig in wrapperMethodKeys) continue

            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue

            var hasRegisterCall = false
            for (instr in instructions) {
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (resolveCallSummary(instr, ref) != null) {
                    hasRegisterCall = true
                    break
                }
            }
            if (!hasRegisterCall) continue

            val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
            val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()
            val cfgInts = ctx?.cfgInts ?: cfg.computeIntRegisters()

            // Track IntentFilter object identities & actions within this method via CFG
            val filterBindings = traceIntentFilterActions(instructions, cfg, cfgStrings)

            for ((i, instr) in instructions.withIndex()) {
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue
                val summary = resolveCallSummary(instr, ref) ?: continue

                val recvReg = DexUtils.getArgReg(instr, summary.receiverWordOffset) ?: continue
                val filterReg = DexUtils.getArgReg(instr, summary.filterWordOffset) ?: continue

                // Skip sticky broadcast queries passing null BroadcastReceiver (const/4 v, 0)
                if (cfgInts[i]?.get(recvReg) == 0) continue

                // Resolve IntentFilter actions (local CFG object IDs -> 1-hop helper/field fallback)
                val actions = linkedSetOf<String>()
                filterBindings.regObjectsAt[i]?.get(filterReg)?.forEach { objId ->
                    filterBindings.actionsByObject[objId]?.let { actions.addAll(it) }
                }
                if (actions.isEmpty()) {
                    actions.addAll(resolveExternalFilterActions(instructions, cfg, i, filterReg))
                }

                // Resolve concrete BroadcastReceiver subclass and R8 horizontal-merge discriminator ID
                val resolvedReceiver = resolveReceiverInstance(
                    instructions = instructions,
                    cfg = cfg,
                    cfgInts = cfgInts,
                    useIdx = i,
                    recvReg = recvReg,
                    definingClass = classDef.type,
                    method = method,
                    impl = impl
                )
                val receiverClass = resolvedReceiver?.receiverClass
                val receiverClassId = resolvedReceiver?.classId

                if (actions.isEmpty() && receiverClass == null) continue

                val permission = summary.permissionWordOffset?.let { off ->
                    DexUtils.getArgReg(instr, off)?.let { cfgStrings[i]?.get(it) }
                }?.takeIf { it.isNotEmpty() }

                val flags = summary.flagsWordOffset?.let { off ->
                    DexUtils.getArgReg(instr, off)?.let { cfgInts[i]?.get(it) }
                } ?: summary.fixedFlags

                val isExported: Boolean? = if (flags != null) {
                    when {
                        (flags and RECEIVER_EXPORTED) != 0 -> true
                        (flags and RECEIVER_NOT_EXPORTED) != 0 -> false
                        else -> null
                    }
                } else null

                val sortedActions = actions.sorted()
                val dedupKey = "${classDef.type}|${method.name}|${receiverClass.orEmpty()}|${receiverClassId?.toString().orEmpty()}|${sortedActions.joinToString(",")}|${permission.orEmpty()}"
                val existing = registrations[dedupKey]
                if (existing == null) {
                    registrations[dedupKey] = DynamicReceiverInfo(
                        receiverClass = receiverClass,
                        actions = sortedActions,
                        permission = permission,
                        isExported = isExported,
                        registeringClass = classDef.type,
                        registeringMethod = method.name,
                        receiverClassId = receiverClassId
                    )
                } else if (existing.isExported == null && isExported != null) {
                    // Explicit SDK_INT >= 33 RECEIVER_EXPORTED / RECEIVER_NOT_EXPORTED supersedes legacy branch
                    registrations[dedupKey] = existing.copy(isExported = isExported)
                }
            }
        }
    }

    fun getResults(): List<DynamicReceiverInfo> = registrations.values.toList()

    private data class IntentFilterBindings(
        val regObjectsAt: Array<Map<Int, Set<Int>>?>,
        val actionsByObject: Map<Int, Set<String>>
    )

    private fun traceIntentFilterActions(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ): IntentFilterBindings {
        val seedRegs = mutableSetOf<Int>()
        for (instr in instructions) {
            when {
                DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction -> {
                    seedRegs.add(instr.registerB)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    if (ref.definingClass == INTENT_FILTER_TYPE) {
                        DexUtils.getArgReg(instr, 0)?.let { seedRegs.add(it) }
                    }
                }
            }
        }

        val regObjectsAt = cfg.computeObjectIds(
            initialSeedRegs = seedRegs,
            allocateUnknownCallResults = true
        ) { invokeIdx, _, prevRef, _ ->
            if (prevRef.definingClass == INTENT_FILTER_TYPE && prevRef.name == "create") {
                setOf(invokeIdx)
            } else null
        }

        val actionsByObject = mutableMapOf<Int, MutableSet<String>>()
        for ((i, instr) in instructions.withIndex()) {
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != INTENT_FILTER_TYPE) continue

            when (ref.name) {
                "<init>" -> {
                    if (ref.parameterTypes.isNotEmpty() && ref.parameterTypes[0].toString() == "Ljava/lang/String;") {
                        val filterIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                        val actReg = DexUtils.getArgReg(instr, 1) ?: continue
                        val actions = resolveStringsAt(instructions, cfg, cfgStrings, i, actReg)
                        for (id in filterIds) actionsByObject.getOrPut(id) { linkedSetOf() }.addAll(actions)
                    }
                }
                "addAction" -> {
                    if (ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "Ljava/lang/String;") {
                        val filterIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                        val actReg = DexUtils.getArgReg(instr, 1) ?: continue
                        val actions = resolveStringsAt(instructions, cfg, cfgStrings, i, actReg)
                        for (id in filterIds) actionsByObject.getOrPut(id) { linkedSetOf() }.addAll(actions)
                    }
                }
                "create" -> {
                    if (ref.parameterTypes.isNotEmpty() && ref.parameterTypes[0].toString() == "Ljava/lang/String;") {
                        val actReg = DexUtils.getArgReg(instr, 0) ?: continue
                        val actions = resolveStringsAt(instructions, cfg, cfgStrings, i, actReg)
                        if (actions.isNotEmpty()) {
                            actionsByObject.getOrPut(i) { linkedSetOf() }.addAll(actions)
                        }
                    }
                }
            }
        }

        return IntentFilterBindings(regObjectsAt, actionsByObject)
    }

    /**
     * Resolve `IntentFilter` actions 1 hop into a helper method returning `IntentFilter` or
     * a field initialized in `<init>` / `<clinit>`.
     */
    private fun resolveExternalFilterActions(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        useIdx: Int,
        filterReg: Int
    ): List<String> {
        val collected = linkedSetOf<String>()
        for (defIdx in cfg.findReachingDefs(useIdx, filterReg)) {
            val def = instructions[defIdx]
            when {
                def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0 -> {
                    val prev = instructions[defIdx - 1]
                    val ref = (prev as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (ref.returnType != INTENT_FILTER_TYPE || DexUtils.isFrameworkClass(ref.definingClass)) continue
                    collected.addAll(resolveFilterHelperMethodActions(ref))
                }
                (def.opcode == Opcode.IGET_OBJECT || def.opcode == Opcode.SGET_OBJECT) &&
                    def is ReferenceInstruction -> {
                    val fRef = def.reference as? FieldReference ?: continue
                    if (fRef.type != INTENT_FILTER_TYPE || DexUtils.isFrameworkClass(fRef.definingClass)) continue
                    collected.addAll(resolveFilterFieldActions(fRef))
                }
            }
        }
        return collected.toList()
    }

    private fun resolveFilterHelperMethodActions(ref: MethodReference): List<String> {
        val key = methodSignatureKey(ref.definingClass, ref.name, ref.parameterTypes)
        filterMethodActionsCache[key]?.let { return it }

        val cls = classIndex[ref.definingClass] ?: return emptyList<String>().also { filterMethodActionsCache[key] = it }
        val method = cls.methods.firstOrNull { m ->
            m.name == ref.name && m.returnType == ref.returnType &&
                m.parameterTypes.size == ref.parameterTypes.size &&
                m.parameterTypes.zip(ref.parameterTypes).all { (a, b) -> a.toString() == b.toString() }
        } ?: return emptyList<String>().also { filterMethodActionsCache[key] = it }

        val impl = method.implementation ?: return emptyList<String>().also { filterMethodActionsCache[key] = it }
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty()) return emptyList<String>().also { filterMethodActionsCache[key] = it }

        val cfg = MethodCFG(instrs, impl.tryBlocks)
        val cfgStrings = cfg.computeStringRegisters()
        val bindings = traceIntentFilterActions(instrs, cfg, cfgStrings)
        val actions = linkedSetOf<String>()
        for ((i, ins) in instrs.withIndex()) {
            if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction) {
                bindings.regObjectsAt[i]?.get(ins.registerA)?.forEach { id ->
                    bindings.actionsByObject[id]?.let { actions.addAll(it) }
                }
            }
        }
        return actions.toList().also { filterMethodActionsCache[key] = it }
    }

    private fun resolveFilterFieldActions(fRef: FieldReference): List<String> {
        val key = "${fRef.definingClass}->${fRef.name}"
        filterFieldActionsCache[key]?.let { return it }

        val cls = classIndex[fRef.definingClass] ?: return emptyList<String>().also { filterFieldActionsCache[key] = it }
        val actions = linkedSetOf<String>()
        for (method in cls.methods) {
            if (method.name != "<init>" && method.name != "<clinit>") continue
            val impl = method.implementation ?: continue
            val instrs = impl.instructions.toList()
            val writesField = instrs.any { ins ->
                (ins.opcode == Opcode.IPUT_OBJECT || ins.opcode == Opcode.SPUT_OBJECT) &&
                    ins is ReferenceInstruction &&
                    (ins.reference as? FieldReference)?.let { "${it.definingClass}->${it.name}" == key } == true
            }
            if (!writesField) continue

            val cfg = MethodCFG(instrs, impl.tryBlocks)
            val cfgStrings = cfg.computeStringRegisters()
            val bindings = traceIntentFilterActions(instrs, cfg, cfgStrings)
            for ((i, ins) in instrs.withIndex()) {
                if ((ins.opcode == Opcode.IPUT_OBJECT || ins.opcode == Opcode.SPUT_OBJECT) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction
                ) {
                    val ref = ins.reference as? FieldReference ?: continue
                    if ("${ref.definingClass}->${ref.name}" != key) continue
                    bindings.regObjectsAt[i]?.get(ins.registerA)?.forEach { id ->
                        bindings.actionsByObject[id]?.let { actions.addAll(it) }
                    }
                }
            }
        }
        return actions.toList().also { filterFieldActionsCache[key] = it }
    }

    /**
     * Resolve both the concrete `BroadcastReceiver` subclass and (for R8 horizontally merged
     * receiver classes such as `Lg0/h;` or `MainActivity$3;`) the constructor discriminator ID
     * passed into its `I`/`B`/`S` class-ID field.
     */
    private fun resolveReceiverInstance(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgInts: Array<Map<Int, Int>?>,
        useIdx: Int,
        recvReg: Int,
        definingClass: String,
        method: DexBackedMethod,
        impl: com.android.tools.smali.dexlib2.iface.MethodImplementation
    ): ResolvedReceiver? {
        var fieldFallbackType: String? = null
        for (defIdx in cfg.findReachingDefs(useIdx, recvReg)) {
            val def = instructions[defIdx]
            when {
                def.opcode == Opcode.NEW_INSTANCE &&
                    def is OneRegisterInstruction && def is ReferenceInstruction -> {
                    val type = (def.reference as? TypeReference)?.type
                    if (type != null && type !in RECEIVER_BASE_TYPES) {
                        val classId = resolveClassIdForNewInstance(instructions, cfg, cfgInts, defIdx, def.registerA, type)
                        return ResolvedReceiver(type, classId)
                    }
                }
                (def.opcode == Opcode.IGET_OBJECT || def.opcode == Opcode.SGET_OBJECT) &&
                    def is ReferenceInstruction -> {
                    val fRef = def.reference as? FieldReference ?: continue
                    resolveReceiverFieldInstance(fRef)?.let { return it }
                    if (fieldFallbackType == null && fRef.type.startsWith("L") && fRef.type !in RECEIVER_BASE_TYPES) {
                        fieldFallbackType = fRef.type
                    }
                }
            }
        }
        if (fieldFallbackType != null) {
            return ResolvedReceiver(fieldFallbackType, null)
        }
        val concrete = DexUtils.resolveConcreteType(
            instructions = instructions,
            cfg = cfg,
            useIdx = useIdx,
            reg = recvReg,
            definingClass = definingClass,
            method = method,
            impl = impl,
            excludedBaseTypes = RECEIVER_BASE_TYPES
        )
        return concrete?.let { ResolvedReceiver(it, null) }
    }

    /**
     * Resolve the concrete `BroadcastReceiver` subclass (and R8 discriminator ID if applicable)
     * written to a field via `iput-object` / `sput-object` in its declaring class.
     */
    private fun resolveReceiverFieldInstance(fRef: FieldReference): ResolvedReceiver? {
        val key = "${fRef.definingClass}->${fRef.name}"
        if (key in receiverFieldInstanceCache) return receiverFieldInstanceCache[key]

        val owner = classIndex[fRef.definingClass]
        if (owner == null) {
            receiverFieldInstanceCache[key] = null
            return null
        }

        var found: ResolvedReceiver? = null
        for (m in owner.methods) {
            val mImpl = m.implementation ?: continue
            val mInstrs = mImpl.instructions.toList()
            val writesField = mInstrs.any { ins ->
                (ins.opcode == Opcode.IPUT_OBJECT || ins.opcode == Opcode.SPUT_OBJECT) &&
                    ins is ReferenceInstruction &&
                    (ins.reference as? FieldReference)?.let { "${it.definingClass}->${it.name}" == key } == true
            }
            if (!writesField) continue

            val mCfg = MethodCFG(mInstrs, mImpl.tryBlocks)
            val mCfgInts by lazy(LazyThreadSafetyMode.NONE) { mCfg.computeIntRegisters() }
            for ((idx, ins) in mInstrs.withIndex()) {
                if ((ins.opcode == Opcode.IPUT_OBJECT || ins.opcode == Opcode.SPUT_OBJECT) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction
                ) {
                    val ref = ins.reference as? FieldReference ?: continue
                    if ("${ref.definingClass}->${ref.name}" != key) continue
                    for (wDef in mCfg.findReachingDefs(idx, ins.registerA)) {
                        val wd = mInstrs[wDef]
                        if (wd.opcode == Opcode.NEW_INSTANCE &&
                            wd is OneRegisterInstruction && wd is ReferenceInstruction
                        ) {
                            val type = (wd.reference as? TypeReference)?.type
                            if (type != null && type !in RECEIVER_BASE_TYPES) {
                                val classId = resolveClassIdForNewInstance(mInstrs, mCfg, mCfgInts, wDef, wd.registerA, type)
                                found = ResolvedReceiver(type, classId)
                                break
                            }
                        }
                    }
                    if (found != null) break
                }
            }
            if (found != null) break
        }
        receiverFieldInstanceCache[key] = found
        return found
    }

    /**
     * Trace from a `new-instance` instruction to its matching `invoke-direct <init>` call on
     * [receiverType] and extract the constant R8 discriminator argument if `<init>` stores an
     * `I`/`B`/`S` parameter into a field read by `onReceive`.
     */
    private fun resolveClassIdForNewInstance(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgInts: Array<Map<Int, Int>?>,
        newIdx: Int,
        newReg: Int,
        receiverType: String
    ): Int? {
        val visited = HashSet<Long>()
        val queue = ArrayDeque<Long>()
        fun pack(idx: Int, r: Int): Long = (idx.toLong() shl 32) or (r.toLong() and 0xFFFFFFFFL)
        for (s in cfg.successors[newIdx]) {
            val st = pack(s, newReg)
            if (visited.add(st)) queue.add(st)
        }

        var steps = 0
        while (queue.isNotEmpty() && steps < 64) {
            steps++
            val st = queue.removeFirst()
            val idx = (st ushr 32).toInt()
            val reg = st.toInt()
            val ins = instructions[idx]

            if ((ins.opcode == Opcode.INVOKE_DIRECT || ins.opcode == Opcode.INVOKE_DIRECT_RANGE) &&
                ins is ReferenceInstruction
            ) {
                val ref = ins.reference as? MethodReference
                if (ref != null && ref.definingClass == receiverType && ref.name == "<init>" &&
                    DexUtils.getArgReg(ins, 0) == reg
                ) {
                    val paramIdx = findDiscriminatorParamIndex(receiverType, ref) ?: return null
                    val word = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic = false, paramIndex = paramIdx)
                    val argReg = DexUtils.getArgReg(ins, word) ?: return null
                    return cfgInts[idx]?.get(argReg)
                }
            }

            if (DexUtils.isMoveObject(ins.opcode) && ins is TwoRegisterInstruction) {
                when {
                    ins.registerB == reg -> {
                        for (s in cfg.successors[idx]) {
                            val a = pack(s, ins.registerA)
                            if (visited.add(a)) queue.add(a)
                            if (ins.registerA != reg) {
                                val b = pack(s, reg)
                                if (visited.add(b)) queue.add(b)
                            }
                        }
                        continue
                    }
                    ins.registerA == reg -> continue
                }
            } else if (DexUtils.overwritesRegister(ins, reg)) {
                continue
            }

            for (s in cfg.successors[idx]) {
                val next = pack(s, reg)
                if (visited.add(next)) queue.add(next)
            }
        }
        return null
    }

    /**
     * Find the explicit constructor parameter index (`I`/`B`/`S`) that `<init>` stores into an
     * instance field of [receiverType] which `onReceive` reads to dispatch merged receiver cases.
     */
    private fun findDiscriminatorParamIndex(receiverType: String, initRef: MethodReference): Int? {
        val sig = methodSignatureKey(receiverType, "<init>", initRef.parameterTypes)
        if (sig in discriminatorParamCache) return discriminatorParamCache[sig]

        if (initRef.parameterTypes.none { it.toString() in DISCRIMINATOR_TYPES }) {
            discriminatorParamCache[sig] = null
            return null
        }

        val cls = classIndex[receiverType]
        if (cls == null) {
            discriminatorParamCache[sig] = null
            return null
        }
        val onReceive = cls.methods.firstOrNull { it.name == "onReceive" && it.implementation != null }
        val initMethod = cls.methods.firstOrNull { m ->
            m.name == "<init>" && m.implementation != null &&
                m.parameterTypes.size == initRef.parameterTypes.size &&
                m.parameterTypes.zip(initRef.parameterTypes).all { (a, b) -> a.toString() == b.toString() }
        }
        if (onReceive == null || initMethod == null) {
            discriminatorParamCache[sig] = null
            return null
        }

        // Collect I/B/S fields of receiverType read in onReceive
        val readDiscFields = mutableSetOf<String>()
        for (ins in onReceive.implementation!!.instructions) {
            if ((ins.opcode == Opcode.IGET || ins.opcode == Opcode.IGET_BYTE || ins.opcode == Opcode.IGET_SHORT) &&
                ins is ReferenceInstruction
            ) {
                val fRef = ins.reference as? FieldReference ?: continue
                if (fRef.definingClass == receiverType && fRef.type in DISCRIMINATOR_TYPES) {
                    readDiscFields.add(fRef.name)
                }
            }
        }
        if (readDiscFields.isEmpty()) {
            discriminatorParamCache[sig] = null
            return null
        }

        // Map explicit I/B/S parameter registers in <init> and locate IPUT into a readDiscField
        val impl = initMethod.implementation!!
        val instrs = impl.instructions.toList()
        var totalWords = 1 // `this`
        for (pt in initMethod.parameterTypes) {
            val s = pt.toString()
            totalWords += if (s == "J" || s == "D") 2 else 1
        }
        val firstParamReg = impl.registerCount - totalWords
        if (firstParamReg < 0) {
            discriminatorParamCache[sig] = null
            return null
        }
        val initialParams = mutableMapOf<Int, Int>() // reg -> explicit param index
        var wordOff = 1
        for ((pIdx, pt) in initMethod.parameterTypes.withIndex()) {
            val s = pt.toString()
            if (s in DISCRIMINATOR_TYPES) {
                initialParams[firstParamReg + wordOff] = pIdx
            }
            wordOff += if (s == "J" || s == "D") 2 else 1
        }
        if (initialParams.isEmpty()) {
            discriminatorParamCache[sig] = null
            return null
        }

        val cfg = MethodCFG(instrs, impl.tryBlocks)
        val cfgParams = cfg.computeParamRegisters(initialParams)
        var result: Int? = null
        for ((i, ins) in instrs.withIndex()) {
            if ((ins.opcode == Opcode.IPUT || ins.opcode == Opcode.IPUT_BYTE || ins.opcode == Opcode.IPUT_SHORT) &&
                ins is OneRegisterInstruction && ins is ReferenceInstruction
            ) {
                val fRef = ins.reference as? FieldReference ?: continue
                if (fRef.definingClass == receiverType && fRef.name in readDiscFields) {
                    val pIdx = cfgParams[i]?.get(ins.registerA)
                    if (pIdx != null) {
                        result = pIdx
                        break
                    }
                }
            }
        }
        discriminatorParamCache[sig] = result
        return result
    }

    private fun resolveStringsAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        idx: Int,
        reg: Int
    ): Set<String> {
        cfgStrings[idx]?.get(reg)?.takeIf { it.isNotEmpty() }?.let { return setOf(it) }
        val out = linkedSetOf<String>()
        for (defIdx in cfg.findReachingDefs(idx, reg)) {
            val d = instructions[defIdx]
            if ((d.opcode == Opcode.CONST_STRING || d.opcode == Opcode.CONST_STRING_JUMBO) &&
                d is ReferenceInstruction
            ) {
                val s = (d.reference as? StringReference)?.string
                if (!s.isNullOrEmpty()) out.add(s)
            }
        }
        return out
    }

    private fun resolveCallSummary(instr: Instruction, ref: MethodReference): RegisterWrapperSummary? {
        val sig = methodSignatureKey(ref.definingClass, ref.name, ref.parameterTypes)
        wrappers[sig]?.let { return it }

        if (ref.name != "registerReceiver") return null
        if (!isContextClass(ref.definingClass)) return null

        val params = ref.parameterTypes.map { it.toString() }
        val isStatic = instr.opcode == Opcode.INVOKE_STATIC || instr.opcode == Opcode.INVOKE_STATIC_RANGE
        if (isStatic) return null

        return when (params) {
            listOf("Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;") ->
                RegisterWrapperSummary(receiverWordOffset = 1, filterWordOffset = 2)
            listOf("Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;", "I") ->
                RegisterWrapperSummary(receiverWordOffset = 1, filterWordOffset = 2, flagsWordOffset = 3)
            listOf("Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;", "Ljava/lang/String;", "Landroid/os/Handler;") ->
                RegisterWrapperSummary(receiverWordOffset = 1, filterWordOffset = 2, permissionWordOffset = 3)
            listOf("Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;", "Ljava/lang/String;", "Landroid/os/Handler;", "I") ->
                RegisterWrapperSummary(receiverWordOffset = 1, filterWordOffset = 2, permissionWordOffset = 3, flagsWordOffset = 5)
            else -> null
        }
    }

    private fun isContextClass(type: String): Boolean {
        if (type in CONTEXT_CLASSES) return true
        var cur: String? = type
        val seen = mutableSetOf<String>()
        while (cur != null && seen.add(cur)) {
            if (cur in CONTEXT_CLASSES) return true
            cur = classHierarchy[cur]
        }
        return false
    }

    private fun methodSignatureKey(cls: String, name: String, paramTypes: List<CharSequence>): String =
        "$cls->$name(${paramTypes.joinToString("")})"

    companion object {
        private const val INTENT_FILTER_TYPE = "Landroid/content/IntentFilter;"
        private const val RECEIVER_EXPORTED = 0x2
        private const val RECEIVER_NOT_EXPORTED = 0x4

        private val DISCRIMINATOR_TYPES = setOf("I", "B", "S")

        private val RECEIVER_BASE_TYPES = setOf(
            "Landroid/content/BroadcastReceiver;",
            "Ljava/lang/Object;"
        )

        private val CONTEXT_CLASSES = setOf(
            "Landroid/content/Context;",
            "Landroid/content/ContextWrapper;",
            "Landroid/view/ContextThemeWrapper;",
            "Landroid/app/Activity;",
            "Landroid/app/Service;",
            "Landroid/app/Application;",
            "Landroid/app/IntentService;",
            "Landroidx/appcompat/app/AppCompatActivity;",
            "Landroidx/fragment/app/FragmentActivity;",
            "Landroidx/activity/ComponentActivity;"
        )
    }
}
