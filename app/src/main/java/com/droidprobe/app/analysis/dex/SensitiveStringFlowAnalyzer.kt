package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.ExceptionHandler
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.droidprobe.app.analysis.dex.DexUtils.getMoveResultRegister
import com.droidprobe.app.analysis.dex.DexUtils.isIgetOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isIputOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isSgetOpcode
import com.droidprobe.app.analysis.dex.DexUtils.isSputOpcode
import com.droidprobe.app.analysis.dex.DexUtils.methodSignatureKey

/**
 * Heap-, field-, and inter-procedural dataflow analyzer for sensitive strings (such as public
 * APK-embedded API keys) flowing into HTTP endpoints.
 *
 * Built directly on [InterproceduralTaintEngine], [LocalHeapTaintEngine], and [MethodContext]:
 * 1. Resolves sensitive string sources across `const-string`, encoded static fields, `<clinit>`
 *    initializers, `Context.getString(R.string.*)` via `resources.arsc`, zero-arg string
 *    provider methods, and cross-method escaping fields (including R8 horizontal-merging
 *    discriminant-tag scoping).
 * 2. Propagates taint through [LocalHeapTaintEngine] (local object fields, arrays, `List`, `Map`,
 *    `Bundle`, `StringBuilder`, `Formatter`, multi-hop app helpers, reflection, and feasible-flow
 *    dead-branch pruning) into HTTP sinks (OkHttp `Request.Builder`, `HttpUrl.Builder`,
 *    `HttpURLConnection`, Retrofit interfaces, and reflective HTTP sink invocations).
 * 3. Tracks logical HTTP builder / connection object identities over feasible CFG edges via
 *    [MethodCFG.computeObjectIds] and [MethodContext.resolvedStrings] so each sensitive string
 *    is bound specifically to its sink receiver's URL(s).
 */
class SensitiveStringFlowAnalyzer(
    private val taintEngine: InterproceduralTaintEngine,
    private val okhttpHeaderMethods: Set<String> = DEFAULT_OKHTTP_HEADER_METHODS,
    private val okhttpUrlMethods: Set<String> = DEFAULT_OKHTTP_URL_METHODS,
    private val retrofitMethodUrls: Map<String, Set<String>> = emptyMap()
) {
    private sealed class SinkHit {
        data class ReceiverSink(val sinkIdx: Int, val receiverReg: Int) : SinkHit()
        data class DirectUrlSink(val urls: Set<String>) : SinkHit()
    }

    private data class MethodScanSummary(
        val method: DexBackedMethod,
        val hasDirectSource: Boolean,
        val hasBuilderHttpSink: Boolean,
        val hasRetrofitSink: Boolean,
        val hasReflectionInvoke: Boolean,
        val hasEscapingWriteOrCall: Boolean,
        val returnsStringLike: Boolean
    )

    private val sensitiveFields = mutableMapOf<String, String>()
    private val sensitiveResIds = mutableMapOf<Int, String>()

    fun analyze(sensitiveValues: Set<String>): Map<String, Set<String>> {
        if (sensitiveValues.isEmpty()) return emptyMap()

        sensitiveFields.clear()
        sensitiveResIds.clear()

        // Step 1: Identify resource string IDs and static fields holding sensitive values
        for ((resId, value) in taintEngine.resourceStringsById) {
            if (value in sensitiveValues) {
                sensitiveResIds[resId] = value
            }
        }

        for ((_, classDef) in taintEngine.classIndex) {
            if (DexUtils.isFrameworkClass(classDef.type)) continue

            for (field in classDef.staticFields) {
                val initValue = field.initialValue
                if (initValue is StringEncodedValue && initValue.value in sensitiveValues) {
                    sensitiveFields[taintEngine.canonicalFieldKey(classDef.type, field.name)] = initValue.value
                }
            }

            for (method in classDef.methods) {
                if (method.name != "<clinit>") continue
                val impl = method.implementation ?: continue

                var hasSput = false
                var hasTargetStrOrRes = false
                for (ins in impl.instructions) {
                    if (ins.opcode == Opcode.SPUT_OBJECT) hasSput = true
                    val strRef = (ins as? ReferenceInstruction)?.reference as? StringReference
                    if (strRef != null && strRef.string in sensitiveValues) hasTargetStrOrRes = true
                    if (sensitiveResIds.isNotEmpty()) {
                        val lit = literalIntOf(ins)
                        if (lit != null && lit in sensitiveResIds) hasTargetStrOrRes = true
                    }
                    if (hasSput && hasTargetStrOrRes) break
                }
                if (!hasSput || !hasTargetStrOrRes) continue

                val ctx = taintEngine.getMethodContext(method) ?: continue
                val instrs = ctx.instructions
                val feasible = ctx.feasibleFlow
                val resolvedStrings = ctx.resolvedStrings
                for ((i, instr) in instrs.withIndex()) {
                    if (!feasible.reachable[i]) continue
                    if (instr.opcode != Opcode.SPUT_OBJECT) continue
                    if (instr !is OneRegisterInstruction || instr !is ReferenceInstruction) continue
                    val fieldRef = instr.reference as? FieldReference ?: continue
                    val value = resolvedStrings[i]?.get(instr.registerA) ?: continue
                    if (value in sensitiveValues) {
                        sensitiveFields[taintEngine.canonicalFieldKey(fieldRef.definingClass, fieldRef.name)] = value
                    }
                }
            }
        }

        // Step 2: Single fast linear pass over non-framework methods (zero CFG allocations) to
        // index HTTP sink methods, fields/getters read by sink methods, and direct source methods.
        val sinkReadBaseFields = mutableSetOf<String>()
        val sinkMethodsByBaseField = mutableMapOf<String, MutableList<DexBackedMethod>>()
        val sinkCalledStringMethods = mutableSetOf<String>()
        val sinkMethodsByCalledStringMethod = mutableMapOf<String, MutableList<DexBackedMethod>>()
        val summaries = mutableListOf<MethodScanSummary>()

        for ((_, classDef) in taintEngine.classIndex) {
            val classType = classDef.type
            if (DexUtils.isFrameworkClass(classType)) continue
            if (taintEngine.isDeadListenerClass(classType)) continue

            for (method in classDef.methods) {
                val impl = method.implementation ?: continue
                if (taintEngine.isDeadPrivateMethod(classType, method)) continue

                var hasDirectSource = false
                var hasSensitiveResLit = false
                var hasGetStringCall = false
                var hasBuilderHttpSink = false
                var hasRetrofitSink = false
                var hasReflectionInvoke = false
                var hasEscapingWriteOrCall = false
                var hasReturnObj = false
                var rawStaticStringFields: MutableList<FieldReference>? = null
                var readBaseFieldsHere: MutableSet<String>? = null
                var calledZeroArgGettersHere: MutableList<MethodReference>? = null
                var calledStringMethodsHere: MutableSet<String>? = null

                for (instr in impl.instructions) {
                    val op = instr.opcode
                    if (op == Opcode.RETURN_OBJECT) hasReturnObj = true
                    if (sensitiveResIds.isNotEmpty()) {
                        val lit = literalIntOf(instr)
                        if (lit != null && lit in sensitiveResIds) hasSensitiveResLit = true
                    }
                    if (instr !is ReferenceInstruction) continue
                    val ref = instr.reference
                    when {
                        ref is StringReference && ref.string in sensitiveValues -> {
                            hasDirectSource = true
                        }
                        op == Opcode.SGET_OBJECT && ref is FieldReference -> {
                            val fk = taintEngine.canonicalFieldKey(ref.definingClass, ref.name)
                            if (fk in sensitiveFields) {
                                hasDirectSource = true
                            } else if (!DexUtils.isFrameworkClass(ref.definingClass)) {
                                if (ref.type == "Ljava/lang/String;") {
                                    (rawStaticStringFields ?: mutableListOf<FieldReference>().also {
                                        rawStaticStringFields = it
                                    }).add(ref)
                                }
                                (readBaseFieldsHere ?: mutableSetOf<String>().also {
                                    readBaseFieldsHere = it
                                }).add(fk)
                            }
                        }
                        isIgetOpcode(op) && ref is FieldReference -> {
                            if (!DexUtils.isFrameworkClass(ref.definingClass)) {
                                (readBaseFieldsHere ?: mutableSetOf<String>().also {
                                    readBaseFieldsHere = it
                                }).add(taintEngine.canonicalFieldKey(ref.definingClass, ref.name))
                            }
                        }
                        (isIputOpcode(op) || isSputOpcode(op)) && ref is FieldReference -> {
                            if (!DexUtils.isFrameworkClass(ref.definingClass)) {
                                hasEscapingWriteOrCall = true
                            }
                        }
                        ref is MethodReference -> {
                            if (isContextGetString(ref)) hasGetStringCall = true
                            if (isHttpSinkMethod(ref)) hasBuilderHttpSink = true
                            if (!hasRetrofitSink && retrofitMethodUrls.isNotEmpty() &&
                                methodSignatureKey(ref) in retrofitMethodUrls
                            ) {
                                hasRetrofitSink = true
                            }
                            if (ref.definingClass == "Ljava/lang/reflect/Method;" && ref.name == "invoke") {
                                hasReflectionInvoke = true
                            }
                            if (!DexUtils.isFrameworkClass(ref.definingClass)) {
                                hasEscapingWriteOrCall = true
                                if (ref.name != "<init>" && isStringLikeType(ref.returnType)) {
                                    (calledStringMethodsHere ?: mutableSetOf<String>().also {
                                        calledStringMethodsHere = it
                                    }).add(methodSignatureKey(ref))
                                    if (ref.parameterTypes.isEmpty()) {
                                        (calledZeroArgGettersHere ?: mutableListOf<MethodReference>().also {
                                            calledZeroArgGettersHere = it
                                        }).add(ref)
                                    }
                                }
                            }
                        }
                    }
                }

                if (hasSensitiveResLit && hasGetStringCall) {
                    hasDirectSource = true
                }

                val hasConcreteHttpSink = hasBuilderHttpSink || hasRetrofitSink

                // For HTTP sink methods, also lazily resolve any non-framework static String fields
                // (e.g., StringBuilder-initialized in <clinit>) using InterproceduralTaintEngine's cache.
                if (hasConcreteHttpSink && rawStaticStringFields != null) {
                    for (fRef in rawStaticStringFields!!) {
                        val fk = taintEngine.canonicalFieldKey(fRef.definingClass, fRef.name)
                        if (fk in sensitiveFields) {
                            hasDirectSource = true
                        } else {
                            val resolved = taintEngine.resolveStaticStringField(fRef)
                            if (resolved != null && resolved in sensitiveValues) {
                                sensitiveFields[fk] = resolved
                                hasDirectSource = true
                            }
                        }
                    }
                }

                if (hasConcreteHttpSink) {
                    readBaseFieldsHere?.forEach { fk ->
                        sinkReadBaseFields.add(fk)
                        sinkMethodsByBaseField.getOrPut(fk) { mutableListOf() }.add(method)
                    }
                    calledZeroArgGettersHere?.forEach { mRef ->
                        for (fk in taintEngine.summarizeFieldGetter(mRef)) {
                            val baseFk = fk.substringBefore('#')
                            sinkReadBaseFields.add(baseFk)
                            sinkMethodsByBaseField.getOrPut(baseFk) { mutableListOf() }.add(method)
                        }
                    }
                    calledStringMethodsHere?.forEach { sig ->
                        sinkCalledStringMethods.add(sig)
                        sinkMethodsByCalledStringMethod.getOrPut(sig) { mutableListOf() }.add(method)
                    }
                }

                val returnsStringLike = hasReturnObj && method.name != "<init>" &&
                    isStringLikeType(method.returnType)

                if (hasDirectSource) {
                    summaries.add(
                        MethodScanSummary(
                            method = method,
                            hasDirectSource = true,
                            hasBuilderHttpSink = hasBuilderHttpSink,
                            hasRetrofitSink = hasRetrofitSink,
                            hasReflectionInvoke = hasReflectionInvoke,
                            hasEscapingWriteOrCall = hasEscapingWriteOrCall,
                            returnsStringLike = returnsStringLike
                        )
                    )
                }
            }
        }

        val result = mutableMapOf<String, MutableSet<String>>()
        // Cross-method channels discovered during direct-source propagation:
        // fieldKey (possibly R8-qualified as "LCls;->f#tag") -> sensitive values written there
        val taintedFieldChannels = mutableMapOf<String, MutableSet<String>>()
        // methodSignatureKey -> sensitive values returned by that helper
        val taintedReturnMethods = mutableMapOf<String, MutableSet<String>>()

        // Step 3: Propagate direct sensitive sources via LocalHeapTaintEngine.
        // Only runs on methods that both load a sensitive string AND either contain an HTTP/reflected
        // sink, write a field that may reach a sink, or return a string called by a sink method.
        for (s in summaries) {
            val sigKey = methodSignatureKey(s.method)
            val isSinkMethod = s.hasBuilderHttpSink || s.hasRetrofitSink || s.hasReflectionInvoke
            val canFeedFieldChannel = sinkReadBaseFields.isNotEmpty() && s.hasEscapingWriteOrCall
            val canFeedReturnChannel = s.returnsStringLike && sigKey in sinkCalledStringMethods
            if (!isSinkMethod && !canFeedFieldChannel && !canFeedReturnChannel) continue

            val ctx = taintEngine.getMethodContext(s.method) ?: continue
            val directSeedsByValue = collectDirectSensitiveSeeds(
                instructions = ctx.instructions,
                feasibleFlow = ctx.feasibleFlow,
                resolvedStrings = ctx.resolvedStrings,
                sensitiveValues = sensitiveValues
            )
            if (directSeedsByValue.isEmpty()) continue

            val urlBindings = if (s.hasBuilderHttpSink || s.hasReflectionInvoke) {
                traceHttpReceiverUrls(ctx.instructions, ctx.cfg, ctx.feasibleFlow, ctx.resolvedStrings)
            } else null

            val discCtx = ctx.thisDiscriminant
            for ((sensitiveValue, seeds) in directSeedsByValue) {
                val heapRes = taintEngine.heapEngine.propagate(
                    method = s.method,
                    impl = ctx.implementation,
                    instructions = ctx.instructions,
                    cfg = ctx.cfg,
                    cfgStrings = ctx.resolvedStrings,
                    feasibleFlow = ctx.feasibleFlow,
                    initialSeeds = seeds,
                    config = SENSITIVE_FLOW_CONFIG,
                    reflectionInfo = ctx.reflectionInfo,
                    thisTagAtInstr = discCtx?.thisTagAtInstr
                )

                if (isSinkMethod) {
                    recordSinkMatches(
                        sensitiveValue = sensitiveValue,
                        instructions = ctx.instructions,
                        feasibleFlow = ctx.feasibleFlow,
                        heapRes = heapRes,
                        reflectionInfo = ctx.reflectionInfo,
                        urlBindings = urlBindings,
                        result = result
                    )
                }

                if (canFeedFieldChannel) {
                    for (fw in heapRes.fieldWrites) {
                        val baseFk = fw.fieldKey.substringBefore('#')
                        if (baseFk in sinkReadBaseFields) {
                            taintedFieldChannels.getOrPut(fw.fieldKey) { linkedSetOf() }.add(sensitiveValue)
                        }
                    }
                }

                if (canFeedReturnChannel && hasTaintedReturn(ctx.instructions, ctx.feasibleFlow, heapRes.taintedRegsAt)) {
                    taintedReturnMethods.getOrPut(sigKey) { linkedSetOf() }.add(sensitiveValue)
                }
            }
        }

        // Step 4: Cross-method field channel -> HTTP sink propagation (R8 discriminant-tag aware)
        for ((channelFieldKey, values) in taintedFieldChannels) {
            val hashIdx = channelFieldKey.indexOf('#')
            val baseFieldKey = if (hashIdx > 0) channelFieldKey.substring(0, hashIdx) else channelFieldKey
            val requiredTag = if (hashIdx > 0) channelFieldKey.substring(hashIdx + 1).toIntOrNull() else null
            val readers = sinkMethodsByBaseField[baseFieldKey] ?: continue

            for (reader in readers) {
                val ctx = taintEngine.getMethodContext(reader) ?: continue
                val instructions = ctx.instructions
                val classType = reader.definingClass
                val discInfo = if (requiredTag != null && baseFieldKey.startsWith("$classType->") &&
                    (reader.accessFlags and 0x0008) == 0 && reader.name != "<init>"
                ) {
                    taintEngine.getDiscriminantField(classType)
                } else null
                val feasibleFlow = if (discInfo != null && requiredTag != null) {
                    val thisReg = DexUtils.parameterWordToReg(reader, ctx.implementation)[0] ?: -1
                    taintEngine.computeFeasibleFlow(
                        instructions = instructions,
                        cfg = ctx.cfg,
                        thisReg = thisReg,
                        thisTagFieldOverride = discInfo.fieldKey to requiredTag
                    )
                } else {
                    ctx.feasibleFlow
                }

                val seeds = mutableListOf<Pair<Int, Int>>()
                for ((i, ins) in instructions.withIndex()) {
                    if (!feasibleFlow.reachable[i]) continue
                    val op = ins.opcode
                    when {
                        (isIgetOpcode(op) || isSgetOpcode(op)) &&
                            ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                            val fRef = ins.reference as? FieldReference ?: continue
                            if (!DexUtils.isFrameworkClass(fRef.definingClass) &&
                                taintEngine.canonicalFieldKey(fRef.definingClass, fRef.name) == baseFieldKey
                            ) {
                                addNormalSuccessorSeeds(seeds, feasibleFlow, i, ins.registerA)
                            }
                        }
                        ins is ReferenceInstruction && ins.reference is MethodReference -> {
                            val mRef = ins.reference as MethodReference
                            if (!DexUtils.isFrameworkClass(mRef.definingClass) &&
                                mRef.name != "<init>" && mRef.parameterTypes.isEmpty() &&
                                isStringLikeType(mRef.returnType)
                            ) {
                                val getterFields = taintEngine.summarizeFieldGetter(mRef)
                                val matches = getterFields.any { fk ->
                                    if (requiredTag != null && '#' in fk) fk == channelFieldKey
                                    else fk.substringBefore('#') == baseFieldKey
                                }
                                if (matches) {
                                    val resReg = getMoveResultRegister(instructions, i) ?: continue
                                    addNormalSuccessorSeeds(seeds, feasibleFlow, i + 1, resReg)
                                }
                            }
                        }
                    }
                }
                if (seeds.isEmpty()) continue

                val resolvedStrings = if (feasibleFlow === ctx.feasibleFlow) {
                    ctx.resolvedStrings
                } else if (taintEngine.reflectionResolver.containsDynamicStringOps(instructions)) {
                    taintEngine.reflectionResolver.evaluateStrings(instructions, ctx.cfg, feasibleFlow)
                } else {
                    ctx.cfg.computeStringRegisters(feasibleFlow)
                }
                val urlBindings = traceHttpReceiverUrls(instructions, ctx.cfg, feasibleFlow, resolvedStrings)
                val heapRes = taintEngine.heapEngine.propagate(
                    method = reader,
                    impl = ctx.implementation,
                    instructions = instructions,
                    cfg = ctx.cfg,
                    cfgStrings = resolvedStrings,
                    feasibleFlow = feasibleFlow,
                    initialSeeds = seeds,
                    config = SENSITIVE_FLOW_CONFIG,
                    reflectionInfo = ctx.reflectionInfo,
                    thisTagConst = requiredTag
                )

                for (sensitiveValue in values) {
                    recordSinkMatches(
                        sensitiveValue = sensitiveValue,
                        instructions = instructions,
                        feasibleFlow = feasibleFlow,
                        heapRes = heapRes,
                        reflectionInfo = ctx.reflectionInfo,
                        urlBindings = urlBindings,
                        result = result
                    )
                }
            }
        }

        // Step 5: Cross-method string-return provider -> HTTP sink propagation
        for ((calleeSig, values) in taintedReturnMethods) {
            val callers = sinkMethodsByCalledStringMethod[calleeSig] ?: continue
            for (caller in callers) {
                val ctx = taintEngine.getMethodContext(caller) ?: continue
                val instructions = ctx.instructions
                val feasibleFlow = ctx.feasibleFlow
                val seeds = mutableListOf<Pair<Int, Int>>()
                for ((i, ins) in instructions.withIndex()) {
                    if (!feasibleFlow.reachable[i]) continue
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (methodSignatureKey(ref) == calleeSig) {
                        val resReg = getMoveResultRegister(instructions, i) ?: continue
                        addNormalSuccessorSeeds(seeds, feasibleFlow, i + 1, resReg)
                    }
                }
                if (seeds.isEmpty()) continue

                val urlBindings = traceHttpReceiverUrls(instructions, ctx.cfg, feasibleFlow, ctx.resolvedStrings)
                val heapRes = taintEngine.heapEngine.propagate(
                    method = caller,
                    impl = ctx.implementation,
                    instructions = instructions,
                    cfg = ctx.cfg,
                    cfgStrings = ctx.resolvedStrings,
                    feasibleFlow = feasibleFlow,
                    initialSeeds = seeds,
                    config = SENSITIVE_FLOW_CONFIG,
                    reflectionInfo = ctx.reflectionInfo,
                    thisTagAtInstr = ctx.thisDiscriminant?.thisTagAtInstr
                )

                for (sensitiveValue in values) {
                    recordSinkMatches(
                        sensitiveValue = sensitiveValue,
                        instructions = instructions,
                        feasibleFlow = feasibleFlow,
                        heapRes = heapRes,
                        reflectionInfo = ctx.reflectionInfo,
                        urlBindings = urlBindings,
                        result = result
                    )
                }
            }
        }

        return result
    }

    /**
     * Direct intraprocedural analysis entry point (used for unit-testing synthetic instruction
     * lists without requiring a full DEX class index).
     */
    internal fun analyzeMethod(
        instructions: List<Instruction>,
        tryBlocks: Iterable<TryBlock<out ExceptionHandler>>?,
        sensitiveValues: Set<String>,
        result: MutableMap<String, MutableSet<String>>,
        method: DexBackedMethod? = null,
        impl: MethodImplementation? = null,
        ctx: MethodContext? = null
    ) {
        if (instructions.isEmpty() || sensitiveValues.isEmpty()) return

        if (sensitiveResIds.isEmpty() && taintEngine.resourceStringsById.isNotEmpty()) {
            for ((resId, value) in taintEngine.resourceStringsById) {
                if (value in sensitiveValues) sensitiveResIds[resId] = value
            }
        }

        var hasSensitive = false
        var hasResLit = false
        var hasGetString = false
        var hasBuilderHttpSink = false
        var hasRetrofitSink = false
        var hasReflection = false
        for (instr in instructions) {
            if (sensitiveResIds.isNotEmpty()) {
                val lit = literalIntOf(instr)
                if (lit != null && lit in sensitiveResIds) hasResLit = true
            }
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference
            when {
                ref is StringReference && ref.string in sensitiveValues -> hasSensitive = true
                instr.opcode == Opcode.SGET_OBJECT && ref is FieldReference -> {
                    val fk = taintEngine.canonicalFieldKey(ref.definingClass, ref.name)
                    if (fk in sensitiveFields) {
                        hasSensitive = true
                    } else if (!DexUtils.isFrameworkClass(ref.definingClass) && ref.type == "Ljava/lang/String;") {
                        val resolved = taintEngine.resolveStaticStringField(ref)
                        if (resolved != null && resolved in sensitiveValues) {
                            sensitiveFields[fk] = resolved
                            hasSensitive = true
                        }
                    }
                }
                ref is MethodReference -> {
                    if (isContextGetString(ref)) hasGetString = true
                    if (isHttpSinkMethod(ref)) hasBuilderHttpSink = true
                    if (!hasRetrofitSink && retrofitMethodUrls.isNotEmpty() &&
                        methodSignatureKey(ref) in retrofitMethodUrls
                    ) {
                        hasRetrofitSink = true
                    }
                    if (ref.definingClass == "Ljava/lang/reflect/Method;" && ref.name == "invoke") {
                        hasReflection = true
                    }
                }
            }
        }
        if (hasResLit && hasGetString) hasSensitive = true
        if (!hasSensitive || (!hasBuilderHttpSink && !hasRetrofitSink && !hasReflection)) return

        val cfg = ctx?.cfg ?: MethodCFG(instructions, tryBlocks)
        val feasibleFlow = ctx?.feasibleFlow ?: taintEngine.computeFeasibleFlow(instructions, cfg)
        val resolvedStrings = ctx?.resolvedStrings ?: when {
            taintEngine.reflectionResolver.containsDynamicStringOps(instructions) ->
                taintEngine.reflectionResolver.evaluateStrings(instructions, cfg, feasibleFlow)
            feasibleFlow.hasPrunedEdges -> cfg.computeStringRegisters(feasibleFlow)
            else -> cfg.computeStringRegisters()
        }
        val reflectionInfo = ctx?.reflectionInfo

        val seedsByValue = collectDirectSensitiveSeeds(
            instructions = instructions,
            feasibleFlow = feasibleFlow,
            resolvedStrings = resolvedStrings,
            sensitiveValues = sensitiveValues
        )
        if (seedsByValue.isEmpty()) return

        val urlBindings = if (hasBuilderHttpSink || hasReflection) {
            traceHttpReceiverUrls(instructions, cfg, feasibleFlow, resolvedStrings)
        } else null
        if ((urlBindings == null || urlBindings.allUrls.isEmpty()) && !hasRetrofitSink) return

        for ((sensitiveValue, seeds) in seedsByValue) {
            val heapRes = taintEngine.heapEngine.propagate(
                method = method,
                impl = impl,
                instructions = instructions,
                cfg = cfg,
                cfgStrings = resolvedStrings,
                feasibleFlow = feasibleFlow,
                initialSeeds = seeds,
                config = SENSITIVE_FLOW_CONFIG,
                reflectionInfo = reflectionInfo,
                thisTagAtInstr = ctx?.thisDiscriminant?.thisTagAtInstr
            )
            recordSinkMatches(
                sensitiveValue = sensitiveValue,
                instructions = instructions,
                feasibleFlow = feasibleFlow,
                heapRes = heapRes,
                reflectionInfo = reflectionInfo,
                urlBindings = urlBindings,
                result = result
            )
        }
    }

    private fun collectDirectSensitiveSeeds(
        instructions: List<Instruction>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        resolvedStrings: Array<Map<Int, String>?>,
        sensitiveValues: Set<String>
    ): Map<String, List<Pair<Int, Int>>> {
        val seedsByValue = linkedMapOf<String, LinkedHashSet<Pair<Int, Int>>>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference

            when {
                (instr.opcode == Opcode.CONST_STRING || instr.opcode == Opcode.CONST_STRING_JUMBO) &&
                    ref is StringReference && ref.string in sensitiveValues -> {
                    val reg = (instr as? OneRegisterInstruction)?.registerA ?: continue
                    addNormalSuccessorSeeds(
                        seedsByValue.getOrPut(ref.string) { linkedSetOf() },
                        feasibleFlow, i, reg
                    )
                }
                instr.opcode == Opcode.SGET_OBJECT && ref is FieldReference -> {
                    val fk = taintEngine.canonicalFieldKey(ref.definingClass, ref.name)
                    val value = sensitiveFields[fk] ?: continue
                    val reg = (instr as? OneRegisterInstruction)?.registerA ?: continue
                    addNormalSuccessorSeeds(
                        seedsByValue.getOrPut(value) { linkedSetOf() },
                        feasibleFlow, i, reg
                    )
                }
                ref is MethodReference && isContextGetString(ref) && sensitiveResIds.isNotEmpty() -> {
                    val idArgReg = DexUtils.getArgReg(instr, 1) ?: continue
                    val resId = feasibleFlow.intervals.getOrNull(i)?.get(idArgReg)?.constVal() ?: continue
                    val value = sensitiveResIds[resId] ?: continue
                    val resReg = getMoveResultRegister(instructions, i) ?: continue
                    addNormalSuccessorSeeds(
                        seedsByValue.getOrPut(value) { linkedSetOf() },
                        feasibleFlow, i + 1, resReg
                    )
                }
                instr.opcode == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                    // Catch dynamic/resource strings evaluated by ReflectionResolver that directly
                    // equal a sensitive value (e.g., StringBuilder constructing a key).
                    val nextStr = if (i + 1 < instructions.size) resolvedStrings[i + 1]?.get(instr.registerA) else null
                    if (nextStr != null && nextStr in sensitiveValues) {
                        addNormalSuccessorSeeds(
                            seedsByValue.getOrPut(nextStr) { linkedSetOf() },
                            feasibleFlow, i, instr.registerA
                        )
                    }
                }
            }
        }
        return seedsByValue.mapValues { it.value.toList() }
    }

    private fun addNormalSuccessorSeeds(
        out: MutableCollection<Pair<Int, Int>>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        defIdx: Int,
        reg: Int
    ) {
        val succs = feasibleFlow.feasibleNormalSuccessors.getOrNull(defIdx) ?: return
        for (s in succs) {
            out.add(s to reg)
        }
    }

    private fun hasTaintedReturn(
        instructions: List<Instruction>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        taintedRegsAt: Array<Set<Int>?>
    ): Boolean {
        for ((i, ins) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            if (ins.opcode == Opcode.RETURN_OBJECT && ins is OneRegisterInstruction) {
                if (taintedRegsAt[i]?.contains(ins.registerA) == true) return true
            }
        }
        return false
    }

    private fun recordSinkMatches(
        sensitiveValue: String,
        instructions: List<Instruction>,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        heapRes: LocalHeapTaintEngine.HeapTaintResult,
        reflectionInfo: ReflectionResolver.MethodReflectionInfo?,
        urlBindings: ReceiverUrlBindings?,
        result: MutableMap<String, MutableSet<String>>
    ) {
        val sinkHits = linkedSetOf<SinkHit>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val taintedRegs = heapRes.taintedRegsAt[i]
            if (!taintedRegs.isNullOrEmpty()) {
                getTaintedHttpSinkHit(i, instr, taintedRegs)?.let { sinkHits.add(it) }
            }
            val rSite = reflectionInfo?.invokeSites?.get(i)
            val rTaintedArgs = heapRes.taintedReflectedArgs[i]
            if (rSite != null && !rTaintedArgs.isNullOrEmpty()) {
                getReflectedHttpSinkHit(i, rSite, rTaintedArgs)?.let { sinkHits.add(it) }
            }
        }
        if (sinkHits.isEmpty()) return

        val matchedUrls = mutableSetOf<String>()
        var hasUnresolvedBuilderHit = false
        for (hit in sinkHits) {
            when (hit) {
                is SinkHit.DirectUrlSink -> matchedUrls.addAll(hit.urls)
                is SinkHit.ReceiverSink -> {
                    val objIds = urlBindings?.regObjectsAt?.get(hit.sinkIdx)?.get(hit.receiverReg)
                    var resolvedAny = false
                    if (!objIds.isNullOrEmpty()) {
                        for (objId in objIds) {
                            val u = urlBindings.urlsByObject[objId]
                            if (!u.isNullOrEmpty()) {
                                matchedUrls.addAll(u)
                                resolvedAny = true
                            }
                        }
                    }
                    if (!resolvedAny) hasUnresolvedBuilderHit = true
                }
            }
        }

        // If sink receiver came from outside the method (e.g., helper parameter) with no
        // directly bound URL, only fall back to unclaimed URLs not bound to another sink.
        if (matchedUrls.isEmpty() && hasUnresolvedBuilderHit &&
            urlBindings != null && urlBindings.unclaimedUrls.isNotEmpty()
        ) {
            matchedUrls.addAll(urlBindings.unclaimedUrls)
        }

        if (matchedUrls.isNotEmpty()) {
            result.getOrPut(sensitiveValue) { mutableSetOf() }.addAll(matchedUrls)
        }
    }

    private data class ReceiverUrlBindings(
        /** Instruction index -> (register -> set of logical HTTP object IDs). */
        val regObjectsAt: Array<Map<Int, Set<Int>>?>,
        /** Logical HTTP object ID -> URLs bound to that builder/connection/URL object. */
        val urlsByObject: Map<Int, Set<String>>,
        /** All valid HTTP(S) URLs constructed in this method. */
        val allUrls: Set<String>,
        /** URLs not bound to any specific tracked HTTP sink receiver. */
        val unclaimedUrls: Set<String>
    )

    /**
     * Forward CFG propagation of logical HTTP object identities (`Request.Builder`, `HttpUrl`,
     * `HttpUrl.Builder`, `URL`, `HttpURLConnection`) over [feasibleFlow] via [MethodCFG.computeObjectIds].
     *
     * Because `Request.Builder.url(...)` may occur either before or after `addHeader(...)` on the
     * same logical builder object, every URL call attaches to the object's shared ID.
     */
    private fun traceHttpReceiverUrls(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult,
        stringRegs: Array<Map<Int, String>?>
    ): ReceiverUrlBindings {
        val seedRegs = mutableSetOf<Int>()
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            when {
                DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction -> {
                    seedRegs.add(instr.registerB)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    val mKey = "${ref.definingClass}->${ref.name}"
                    if (mKey in okhttpUrlMethods || mKey in okhttpHeaderMethods || isHttpSinkMethod(ref) ||
                        ref.definingClass == "Lokhttp3/Request\$Builder;" ||
                        ref.definingClass == "Lokhttp3/HttpUrl;" ||
                        ref.definingClass == "Lokhttp3/HttpUrl\$Builder;" ||
                        ref.definingClass == "Ljava/net/URL;"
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
        ) { invokeIdx, prev, prevRef, pre ->
            val mKey = "${prevRef.definingClass}->${prevRef.name}"
            when {
                // HttpUrl.parse/get(String) / HttpUrl$Companion.parse/get(String) -> invokeIdx ID
                (prevRef.definingClass == "Lokhttp3/HttpUrl;" &&
                    (prevRef.name == "parse" || prevRef.name == "get")) ||
                    (prevRef.definingClass == "Lokhttp3/HttpUrl\$Companion;" &&
                        (prevRef.name == "parse" || prevRef.name == "get")) -> {
                    setOf(invokeIdx)
                }
                // URL.openConnection() / HttpUrl.newBuilder() / HttpUrl.Builder.build()
                (prevRef.definingClass == "Ljava/net/URL;" && prevRef.name == "openConnection") ||
                    (prevRef.definingClass == "Lokhttp3/HttpUrl;" && prevRef.name == "newBuilder") ||
                    (prevRef.definingClass == "Lokhttp3/HttpUrl\$Builder;" && prevRef.name == "build") -> {
                    DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                }
                // Fluent builder methods returning same builder class
                prevRef.returnType == prevRef.definingClass &&
                    (prevRef.definingClass == "Lokhttp3/Request\$Builder;" ||
                        prevRef.definingClass == "Lokhttp3/HttpUrl\$Builder;" ||
                        mKey in okhttpUrlMethods ||
                        mKey in okhttpHeaderMethods) -> {
                    DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                }
                else -> null
            }
        }

        val urlsByObject = mutableMapOf<Int, MutableSet<String>>()
        val allUrls = mutableSetOf<String>()
        val claimedUrls = mutableSetOf<String>()

        // Pass 1: Bind direct URL string sources (HttpUrl.parse/get, Request.Builder.url(String), URL.<init>)
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val mKey = "${ref.definingClass}->${ref.name}"
            when {
                (ref.definingClass == "Lokhttp3/HttpUrl;" && (ref.name == "parse" || ref.name == "get")) ||
                    (ref.definingClass == "Lokhttp3/HttpUrl\$Companion;" &&
                        (ref.name == "parse" || ref.name == "get")) -> {
                    val isStatic = instr.opcode == Opcode.INVOKE_STATIC ||
                        instr.opcode == Opcode.INVOKE_STATIC_RANGE
                    val argReg = DexUtils.getArgReg(instr, if (isStatic) 0 else 1)
                    val url = argReg?.let { stringRegs[i]?.get(it) }
                    if (isHttpUrl(url)) {
                        allUrls.add(url!!)
                        urlsByObject.getOrPut(i) { mutableSetOf() }.add(url)
                    }
                }
                mKey in okhttpUrlMethods &&
                    ref.parameterTypes.firstOrNull()?.toString() == "Ljava/lang/String;" -> {
                    val recvReg = DexUtils.getArgReg(instr, 0)
                    val argReg = DexUtils.getArgReg(instr, 1)
                    val url = argReg?.let { stringRegs[i]?.get(it) }
                    if (isHttpUrl(url)) {
                        allUrls.add(url!!)
                        val recvIds = recvReg?.let { pre[it] }
                        if (!recvIds.isNullOrEmpty()) {
                            for (id in recvIds) urlsByObject.getOrPut(id) { mutableSetOf() }.add(url)
                            claimedUrls.add(url)
                        }
                    }
                }
                ref.definingClass == "Ljava/net/URL;" && ref.name == "<init>" &&
                    ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "Ljava/lang/String;" -> {
                    val recvReg = DexUtils.getArgReg(instr, 0)
                    val argReg = DexUtils.getArgReg(instr, 1)
                    val url = argReg?.let { stringRegs[i]?.get(it) }
                    if (isHttpUrl(url)) {
                        allUrls.add(url!!)
                        val recvIds = recvReg?.let { pre[it] }
                        if (!recvIds.isNullOrEmpty()) {
                            for (id in recvIds) urlsByObject.getOrPut(id) { mutableSetOf() }.add(url)
                            claimedUrls.add(url)
                        }
                    }
                }
            }
        }

        // Pass 2: Link Request.Builder.url(HttpUrl|URL) from argument object IDs to builder IDs
        for ((i, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val mKey = "${ref.definingClass}->${ref.name}"
            if (mKey in okhttpUrlMethods &&
                ref.parameterTypes.size == 1 &&
                ref.parameterTypes[0].toString() != "Ljava/lang/String;"
            ) {
                val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                val argIds = DexUtils.getArgReg(instr, 1)?.let { pre[it] } ?: continue
                for (argId in argIds) {
                    val argUrls = urlsByObject[argId] ?: continue
                    for (rId in recvIds) {
                        urlsByObject.getOrPut(rId) { mutableSetOf() }.addAll(argUrls)
                    }
                    claimedUrls.addAll(argUrls)
                }
            }
        }

        claimedUrls.addAll(urlsByObject.values.flatten())

        return ReceiverUrlBindings(
            regObjectsAt = regObjectsAt,
            urlsByObject = urlsByObject,
            allUrls = allUrls,
            unclaimedUrls = allUrls - claimedUrls
        )
    }

    private fun isHttpUrl(url: String?): Boolean =
        url != null && (url.startsWith("http://") || url.startsWith("https://")) && url.length > 10

    /**
     * If [instr] is an HTTP sink receiving a tainted value register, returns a [SinkHit]
     * (either a builder/connection receiver or direct Retrofit endpoint URLs).
     */
    private fun getTaintedHttpSinkHit(
        instrIdx: Int,
        instr: Instruction,
        taintedRegs: Set<Int>
    ): SinkHit? {
        if (instr !is ReferenceInstruction) return null
        val ref = instr.reference as? MethodReference ?: return null
        val mKey = "${ref.definingClass}->${ref.name}"

        // OkHttp Request.Builder.addHeader/header (including R8-fingerprinted)
        if (mKey in okhttpHeaderMethods && ref.parameterTypes.size == 2) {
            val valueReg = DexUtils.getArgReg(instr, 2) ?: return null
            if (valueReg in taintedRegs) {
                val recv = DexUtils.getArgReg(instr, 0) ?: return null
                return SinkHit.ReceiverSink(instrIdx, recv)
            }
            return null
        }

        // HttpUrl.Builder.addQueryParameter(name, value)
        if (ref.definingClass == "Lokhttp3/HttpUrl\$Builder;" &&
            (ref.name == "addQueryParameter" || ref.name == "addEncodedQueryParameter") &&
            ref.parameterTypes.size == 2
        ) {
            val valueReg = DexUtils.getArgReg(instr, 2) ?: return null
            if (valueReg in taintedRegs) {
                val recv = DexUtils.getArgReg(instr, 0) ?: return null
                return SinkHit.ReceiverSink(instrIdx, recv)
            }
            return null
        }

        // URLConnection / HttpURLConnection.setRequestProperty / addRequestProperty
        if ((ref.definingClass == "Ljava/net/URLConnection;" ||
                ref.definingClass == "Ljava/net/HttpURLConnection;" ||
                ref.definingClass == "Ljavax/net/ssl/HttpsURLConnection;") &&
            (ref.name == "setRequestProperty" || ref.name == "addRequestProperty") &&
            ref.parameterTypes.size == 2
        ) {
            val valueReg = DexUtils.getArgReg(instr, 2) ?: return null
            if (valueReg in taintedRegs) {
                val recv = DexUtils.getArgReg(instr, 0) ?: return null
                return SinkHit.ReceiverSink(instrIdx, recv)
            }
            return null
        }

        // Retrofit interface method invocation: any tainted argument links directly to endpoint URLs
        if (retrofitMethodUrls.isNotEmpty()) {
            val urls = retrofitMethodUrls[methodSignatureKey(ref)]
            if (!urls.isNullOrEmpty()) {
                val argCount = DexUtils.getArgCount(instr)
                for (pos in 1 until argCount) {
                    val reg = DexUtils.getArgReg(instr, pos) ?: break
                    if (reg in taintedRegs) return SinkHit.DirectUrlSink(urls)
                }
            }
        }

        return null
    }

    private fun getReflectedHttpSinkHit(
        instrIdx: Int,
        rSite: ReflectionResolver.ResolvedInvokeSite,
        taintedArgs: Set<Int>
    ): SinkHit? {
        val ownerClass = rSite.ownerClass
        val methodName = rSite.methodName
        val mKey = "$ownerClass->$methodName"
        val isTwoArgValueSink = mKey in okhttpHeaderMethods ||
            (ownerClass == "Lokhttp3/HttpUrl\$Builder;" &&
                (methodName == "addQueryParameter" || methodName == "addEncodedQueryParameter")) ||
            ((ownerClass == "Ljava/net/URLConnection;" ||
                ownerClass == "Ljava/net/HttpURLConnection;" ||
                ownerClass == "Ljavax/net/ssl/HttpsURLConnection;") &&
                (methodName == "setRequestProperty" || methodName == "addRequestProperty"))
        if (isTwoArgValueSink && 1 in taintedArgs) {
            val recv = rSite.receiverReg ?: return null
            return SinkHit.ReceiverSink(instrIdx, recv)
        }
        return null
    }

    private fun isHttpSinkMethod(ref: MethodReference): Boolean {
        val mKey = "${ref.definingClass}->${ref.name}"
        if (mKey in okhttpHeaderMethods) return true
        if (ref.definingClass == "Lokhttp3/HttpUrl\$Builder;" &&
            (ref.name == "addQueryParameter" || ref.name == "addEncodedQueryParameter")
        ) return true
        if ((ref.definingClass == "Ljava/net/URLConnection;" ||
                ref.definingClass == "Ljava/net/HttpURLConnection;" ||
                ref.definingClass == "Ljavax/net/ssl/HttpsURLConnection;") &&
            (ref.name == "setRequestProperty" || ref.name == "addRequestProperty")
        ) return true
        return false
    }

    private fun isContextGetString(ref: MethodReference): Boolean =
        ref.name == "getString" &&
            ref.returnType == "Ljava/lang/String;" &&
            ref.parameterTypes.size == 1 &&
            ref.parameterTypes[0].toString() == "I"

    private fun isStringLikeType(desc: String): Boolean =
        desc == "Ljava/lang/String;" || desc == "Ljava/lang/CharSequence;" || desc == "Ljava/lang/Object;"

    private fun literalIntOf(instr: Instruction): Int? = when (instr) {
        is NarrowLiteralInstruction -> instr.narrowLiteral
        is WideLiteralInstruction -> instr.wideLiteral.toInt()
        else -> null
    }

    companion object {
        val DEFAULT_OKHTTP_HEADER_METHODS = setOf(
            "Lokhttp3/Request\$Builder;->addHeader",
            "Lokhttp3/Request\$Builder;->header"
        )
        val DEFAULT_OKHTTP_URL_METHODS = setOf(
            "Lokhttp3/Request\$Builder;->url"
        )

        private val SENSITIVE_FLOW_CONFIG = InterproceduralTaintEngine.TaintConfig(
            propagateStringsAndBuilders = true,
            propagateNumericToString = false,
            propagateArraysAndCollections = true,
            propagateFilesAndUris = true,
            propagateJsonSerialization = true,
            propagateConstructorsToInstance = false,
            propagateFieldReadsFromTaintedReceiver = false,
            propagateViewGetText = false,
            propagateMultiHopHelpers = true,
            excludeImplicitExceptionEdges = false
        )
    }
}
