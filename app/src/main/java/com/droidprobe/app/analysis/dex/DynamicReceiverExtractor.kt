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
 *   R8-relocated compat helpers, D8 API-desugaring outlines, and app utility wrappers) across 4 hops.
 * - Pass 2 tracks `IntentFilter` object identities (`<init>(String)`, `addAction(String)`,
 *   `IntentFilter.create(...)`, plus 1-hop helper/field `IntentFilter` resolution), concrete
 *   `BroadcastReceiver` subclass types, R8 horizontal-merge discriminant tags via
 *   [InterproceduralTaintEngine.summarizeDiscriminantInit], permission guards, and
 *   `RECEIVER_EXPORTED` (`0x2`) / `RECEIVER_NOT_EXPORTED` (`0x4`) flags.
 */
class DynamicReceiverExtractor(
    private val taintEngine: InterproceduralTaintEngine
) {
    private val classHierarchy: Map<String, String> get() = taintEngine.classHierarchy
    private val classIndex: Map<String, DexBackedClassDef> get() = taintEngine.classIndex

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

    // Collected registrations keyed by dedup identity so SDK_INT branches merge cleanly
    private val registrations = linkedMapOf<String, DynamicReceiverInfo>()

    init {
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

        repeat(4) {
            var changed = false
            for ((classDef, method) in candidates) {
                val sig = DexUtils.methodSignatureKey(classDef.type, method.name, method.parameterTypes)
                val existing = wrappers[sig]
                if (existing != null &&
                    existing.flagsWordOffset != null &&
                    existing.permissionWordOffset != null
                ) {
                    continue
                }
                val ctx = taintEngine.getMethodContext(method) ?: continue
                val instructions = ctx.instructions
                if (instructions.isEmpty()) continue

                val hasDelegate = instructions.any { ins ->
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: return@any false
                    resolveCallSummary(ins, ref) != null
                }
                if (!hasDelegate) continue

                val isStatic = (method.accessFlags and 0x0008) != 0
                val firstParamReg = DexUtils.firstParamReg(
                    method.parameterTypes, isStatic, ctx.implementation.registerCount
                )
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

                val feasibleFlow = ctx.feasibleFlow
                val cfgParams = ctx.cfg.computeParamRegisters(initialParams)

                var bestSummary: RegisterWrapperSummary? = null
                for ((i, instr) in instructions.withIndex()) {
                    if (!feasibleFlow.reachable[i]) continue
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
                            DexUtils.getArgReg(instr, off)?.let { ctx.resolveIntAt(i, it) }
                        } ?: inner.fixedFlags
                    } else null

                    val cand = RegisterWrapperSummary(
                        receiverWordOffset = rOff,
                        filterWordOffset = fOff,
                        permissionWordOffset = pOff,
                        flagsWordOffset = flOff,
                        fixedFlags = fixedFl
                    )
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
            if (method.implementation == null) continue
            val sig = DexUtils.methodSignatureKey(classDef.type, method.name, method.parameterTypes)
            if (sig in wrapperMethodKeys) continue

            val ctx = methodContexts[MethodContext.keyFor(method)]
                ?: taintEngine.getMethodContext(method)
                ?: continue
            val instructions = ctx.instructions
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

            val cfg = ctx.cfg
            val feasibleFlow = ctx.feasibleFlow
            val resolvedStrings = ctx.resolvedStrings

            val filterBindings = traceIntentFilterActions(instructions, cfg, resolvedStrings, feasibleFlow)

            for ((i, instr) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue
                val summary = resolveCallSummary(instr, ref) ?: continue

                val recvReg = DexUtils.getArgReg(instr, summary.receiverWordOffset) ?: continue
                val filterReg = DexUtils.getArgReg(instr, summary.filterWordOffset) ?: continue

                // Skip sticky broadcast queries passing null BroadcastReceiver (const/4 v, 0)
                if (ctx.resolveIntAt(i, recvReg) == 0) continue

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
                    ctx = ctx,
                    useIdx = i,
                    recvReg = recvReg,
                    definingClass = classDef.type
                )
                val receiverClass = resolvedReceiver?.receiverClass
                val receiverClassId = resolvedReceiver?.classId

                if (actions.isEmpty() && receiverClass == null) continue

                val permission = summary.permissionWordOffset?.let { off ->
                    DexUtils.getArgReg(instr, off)?.let { reg ->
                        resolvedStrings[i]?.get(reg) ?: DexUtils.resolveStringOrStaticField(
                            instructions, cfg, resolvedStrings, i, reg, taintEngine::resolveStaticStringField
                        )
                    }
                }?.takeIf { it.isNotEmpty() }

                val flags = summary.flagsWordOffset?.let { off ->
                    DexUtils.getArgReg(instr, off)?.let { ctx.resolveIntAt(i, it) }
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
        resolvedStrings: Array<Map<Int, String>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult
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
            allocateUnknownCallResults = true,
            feasibleFlow = feasibleFlow
        ) { invokeIdx, _, prevRef, _ ->
            if (prevRef.definingClass == INTENT_FILTER_TYPE && prevRef.name == "create") {
                setOf(invokeIdx)
            } else null
        }

        val actionsByObject = mutableMapOf<Int, MutableSet<String>>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass != INTENT_FILTER_TYPE) continue

            when (ref.name) {
                "<init>" -> {
                    if (ref.parameterTypes.isNotEmpty() && ref.parameterTypes[0].toString() == "Ljava/lang/String;") {
                        val filterIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                        val actReg = DexUtils.getArgReg(instr, 1) ?: continue
                        val actions = resolveStringsAt(instructions, cfg, resolvedStrings, i, actReg)
                        for (id in filterIds) actionsByObject.getOrPut(id) { linkedSetOf() }.addAll(actions)
                    }
                }
                "addAction" -> {
                    if (ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "Ljava/lang/String;") {
                        val filterIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                        val actReg = DexUtils.getArgReg(instr, 1) ?: continue
                        val actions = resolveStringsAt(instructions, cfg, resolvedStrings, i, actReg)
                        for (id in filterIds) actionsByObject.getOrPut(id) { linkedSetOf() }.addAll(actions)
                    }
                }
                "create" -> {
                    if (ref.parameterTypes.isNotEmpty() && ref.parameterTypes[0].toString() == "Ljava/lang/String;") {
                        val actReg = DexUtils.getArgReg(instr, 0) ?: continue
                        val actions = resolveStringsAt(instructions, cfg, resolvedStrings, i, actReg)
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
        val key = DexUtils.methodSignatureKey(ref)
        filterMethodActionsCache[key]?.let { return it }

        val method = taintEngine.resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
            ?: return emptyList<String>().also { filterMethodActionsCache[key] = it }
        val ctx = taintEngine.getMethodContext(method)
            ?: return emptyList<String>().also { filterMethodActionsCache[key] = it }
        val instrs = ctx.instructions
        if (instrs.isEmpty()) return emptyList<String>().also { filterMethodActionsCache[key] = it }

        val feasibleFlow = ctx.feasibleFlow
        val bindings = traceIntentFilterActions(instrs, ctx.cfg, ctx.resolvedStrings, feasibleFlow)
        val actions = linkedSetOf<String>()
        for ((i, ins) in instrs.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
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
            val ctx = taintEngine.getMethodContext(method) ?: continue
            val instrs = ctx.instructions
            val writesField = instrs.any { ins ->
                (ins.opcode == Opcode.IPUT_OBJECT || ins.opcode == Opcode.SPUT_OBJECT) &&
                    ins is ReferenceInstruction &&
                    (ins.reference as? FieldReference)?.let { "${it.definingClass}->${it.name}" == key } == true
            }
            if (!writesField) continue

            val feasibleFlow = ctx.feasibleFlow
            val bindings = traceIntentFilterActions(instrs, ctx.cfg, ctx.resolvedStrings, feasibleFlow)
            for ((i, ins) in instrs.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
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
        ctx: MethodContext,
        useIdx: Int,
        recvReg: Int,
        definingClass: String
    ): ResolvedReceiver? {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        var fieldFallbackType: String? = null
        for (defIdx in cfg.findReachingDefs(useIdx, recvReg)) {
            val def = instructions[defIdx]
            when {
                def.opcode == Opcode.NEW_INSTANCE &&
                    def is OneRegisterInstruction && def is ReferenceInstruction -> {
                    val type = (def.reference as? TypeReference)?.type
                    if (type != null && type !in RECEIVER_BASE_TYPES) {
                        val classId = resolveClassIdForNewInstance(ctx, defIdx, def.registerA, type)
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
            method = ctx.method,
            impl = ctx.implementation,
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
            val mCtx = taintEngine.getMethodContext(m) ?: continue
            val mInstrs = mCtx.instructions
            val writesField = mInstrs.any { ins ->
                (ins.opcode == Opcode.IPUT_OBJECT || ins.opcode == Opcode.SPUT_OBJECT) &&
                    ins is ReferenceInstruction &&
                    (ins.reference as? FieldReference)?.let { "${it.definingClass}->${it.name}" == key } == true
            }
            if (!writesField) continue

            val mCfg = mCtx.cfg
            val feasibleFlow = mCtx.feasibleFlow
            for ((idx, ins) in mInstrs.withIndex()) {
                if (!feasibleFlow.reachable[idx]) continue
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
                                val classId = resolveClassIdForNewInstance(mCtx, wDef, wd.registerA, type)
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
     * [receiverType] and resolve the R8 discriminant tag via
     * [InterproceduralTaintEngine.summarizeDiscriminantInit].
     */
    private fun resolveClassIdForNewInstance(
        ctx: MethodContext,
        newIdx: Int,
        newReg: Int,
        receiverType: String
    ): Int? {
        val instructions = ctx.instructions
        val successors = ctx.feasibleSuccessors
        val visited = HashSet<Long>()
        val queue = ArrayDeque<Long>()
        fun pack(idx: Int, r: Int): Long = (idx.toLong() shl 32) or (r.toLong() and 0xFFFFFFFFL)
        for (s in successors[newIdx]) {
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
                    val discInit = taintEngine.summarizeDiscriminantInit(ref, allowAnyTwoWay = true) ?: return null
                    return discInit.constTag ?: discInit.paramWord?.let { word ->
                        DexUtils.getArgReg(ins, word)?.let { ctx.resolveIntAt(idx, it) }
                    }
                }
            }

            if (DexUtils.isMoveObject(ins.opcode) && ins is TwoRegisterInstruction) {
                when {
                    ins.registerB == reg -> {
                        for (s in successors[idx]) {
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

            for (s in successors[idx]) {
                val next = pack(s, reg)
                if (visited.add(next)) queue.add(next)
            }
        }
        return null
    }

    private fun resolveStringsAt(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        resolvedStrings: Array<Map<Int, String>?>,
        idx: Int,
        reg: Int
    ): Set<String> {
        resolvedStrings[idx]?.get(reg)?.takeIf { it.isNotEmpty() }?.let { return setOf(it) }
        val out = linkedSetOf<String>()
        for (defIdx in cfg.findReachingDefs(idx, reg)) {
            val d = instructions[defIdx]
            when {
                (d.opcode == Opcode.CONST_STRING || d.opcode == Opcode.CONST_STRING_JUMBO) &&
                    d is ReferenceInstruction -> {
                    val s = (d.reference as? StringReference)?.string
                    if (!s.isNullOrEmpty()) out.add(s)
                }
                d.opcode == Opcode.SGET_OBJECT && d is ReferenceInstruction -> {
                    val fRef = d.reference as? FieldReference ?: continue
                    val s = taintEngine.resolveStaticStringField(fRef)
                    if (!s.isNullOrEmpty()) out.add(s)
                }
            }
        }
        return out
    }

    private fun resolveCallSummary(instr: Instruction, ref: MethodReference): RegisterWrapperSummary? {
        val sig = DexUtils.methodSignatureKey(ref)
        wrappers[sig]?.let { return it }

        if (ref.name != "registerReceiver") return null
        if (!DexUtils.isSubclassOfAny(ref.definingClass, DexUtils.CONTEXT_CLASSES, classHierarchy)) return null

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

    companion object {
        private const val INTENT_FILTER_TYPE = "Landroid/content/IntentFilter;"
        private const val RECEIVER_EXPORTED = 0x2
        private const val RECEIVER_NOT_EXPORTED = 0x4

        private val RECEIVER_BASE_TYPES = setOf(
            "Landroid/content/BroadcastReceiver;",
            "Ljava/lang/Object;"
        )
    }
}
