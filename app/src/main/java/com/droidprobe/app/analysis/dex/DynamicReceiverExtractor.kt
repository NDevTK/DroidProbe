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

    // Caches for 1-hop IntentFilter helper methods and field initializers
    private val filterMethodActionsCache = mutableMapOf<String, List<String>>()
    private val filterFieldActionsCache = mutableMapOf<String, List<String>>()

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

                // Resolve concrete BroadcastReceiver subclass type
                val receiverClass = DexUtils.resolveConcreteType(
                    instructions = instructions,
                    cfg = cfg,
                    useIdx = i,
                    reg = recvReg,
                    definingClass = classDef.type,
                    method = method,
                    impl = impl,
                    excludedBaseTypes = RECEIVER_BASE_TYPES
                )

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
                val dedupKey = "${classDef.type}|${method.name}|${receiverClass.orEmpty()}|${sortedActions.joinToString(",")}|${permission.orEmpty()}"
                val existing = registrations[dedupKey]
                if (existing == null) {
                    registrations[dedupKey] = DynamicReceiverInfo(
                        receiverClass = receiverClass,
                        actions = sortedActions,
                        permission = permission,
                        isExported = isExported,
                        registeringClass = classDef.type,
                        registeringMethod = method.name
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
