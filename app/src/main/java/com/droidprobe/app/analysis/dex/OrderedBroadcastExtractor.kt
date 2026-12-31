package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.droidprobe.app.data.model.OrderedBroadcastInfo

/**
 * Detects ordered broadcast patterns in BroadcastReceiver subclasses:
 * - `setResultCode()` / `setResultData()` / `setResultExtras(Bundle)` / `setResult(...)`
 * - `abortBroadcast()`
 * - `Bundle`/`BaseBundle`/`PersistableBundle` `put*` keys scoped via feasible-flow CFG
 *   object-identity tracking specifically to `Bundle` instances returned by `getResultExtras()`
 *   or flowing into `setResultExtras()` / `setResult()`.
 */
class OrderedBroadcastExtractor(
    private val taintEngine: InterproceduralTaintEngine
) {
    private val classHierarchy: Map<String, String> get() = taintEngine.classHierarchy
    private val results = mutableListOf<OrderedBroadcastInfo>()

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        if (!isBroadcastReceiverClass(classDef.type)) return

        var setsResultCode = false
        var setsResultData = false
        var setsResultExtras = false
        var abortsBroadcast = false
        val resultExtrasKeys = mutableSetOf<String>()

        for (method in classDef.methods) {
            if (method.implementation == null) continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
                ?: taintEngine.getMethodContext(method)
                ?: continue
            val instructions = ctx.instructions
            if (instructions.isEmpty()) continue

            // Fast syntactic pre-check before touching feasibleFlow
            val hasOrderedSyntax = instructions.any { instr ->
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: return@any false
                ref.name in ORDERED_METHODS && isBroadcastReceiverClass(ref.definingClass)
            }
            if (!hasOrderedSyntax) continue

            val feasibleFlow = ctx.feasibleFlow
            var methodHasResultExtras = false
            var methodHasOrderedCall = false
            for ((idx, instr) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[idx]) continue
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (!isBroadcastReceiverClass(ref.definingClass)) continue
                when (ref.name) {
                    "setResultCode" -> { setsResultCode = true; methodHasOrderedCall = true }
                    "setResultData" -> { setsResultData = true; methodHasOrderedCall = true }
                    "setResultExtras" -> {
                        setsResultExtras = true
                        methodHasResultExtras = true
                        methodHasOrderedCall = true
                    }
                    "setResult" -> {
                        setsResultCode = true
                        setsResultData = true
                        setsResultExtras = true
                        methodHasResultExtras = true
                        methodHasOrderedCall = true
                    }
                    "getResultExtras" -> {
                        methodHasResultExtras = true
                        methodHasOrderedCall = true
                    }
                    "abortBroadcast" -> { abortsBroadcast = true; methodHasOrderedCall = true }
                }
            }

            if (!methodHasOrderedCall || !methodHasResultExtras) continue

            resultExtrasKeys.addAll(
                extractResultBundleKeys(instructions, ctx.cfg, ctx.resolvedStrings, feasibleFlow)
            )
        }

        val isOrdered = setsResultCode || setsResultData || setsResultExtras || abortsBroadcast
        if (!isOrdered) return

        results.add(
            OrderedBroadcastInfo(
                setsResultCode = setsResultCode,
                setsResultData = setsResultData,
                setsResultExtras = setsResultExtras,
                resultExtrasKeys = resultExtrasKeys.sorted(),
                abortsbroadcast = abortsBroadcast,
                sourceClass = classDef.type
            )
        )
    }

    internal fun extractResultBundleKeys(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        feasibleFlow: MethodCFG.FeasibleFlowResult? = null
    ): Set<String> {
        val seedRegs = mutableSetOf<Int>()
        for (instr in instructions) {
            when {
                DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction -> {
                    seedRegs.add(instr.registerB)
                }
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val ref = instr.reference as MethodReference
                    when {
                        ref.definingClass in DexUtils.BUNDLE_CLASSES -> {
                            DexUtils.getArgReg(instr, 0)?.let { seedRegs.add(it) }
                            DexUtils.getArgReg(instr, 1)?.let { seedRegs.add(it) }
                        }
                        isBroadcastReceiverClass(ref.definingClass) && ref.name == "setResultExtras" -> {
                            DexUtils.getArgReg(instr, 1)?.let { seedRegs.add(it) }
                        }
                        isBroadcastReceiverClass(ref.definingClass) && ref.name == "setResult" -> {
                            DexUtils.getArgReg(instr, 3)?.let { seedRegs.add(it) }
                        }
                    }
                }
            }
        }

        val regObjectsAt = cfg.computeObjectIds(
            initialSeedRegs = seedRegs,
            allocateUnknownCallResults = true,
            feasibleFlow = feasibleFlow
        ) { invokeIdx, prev, prevRef, pre ->
            when {
                isBroadcastReceiverClass(prevRef.definingClass) && prevRef.name == "getResultExtras" -> {
                    setOf(invokeIdx)
                }
                prevRef.definingClass in DexUtils.BUNDLE_CLASSES && prevRef.name == "deepCopy" -> {
                    DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                }
                else -> null
            }
        }

        val resultBundleIds = mutableSetOf<Int>()
        val copiedFromEdges = mutableMapOf<Int, MutableSet<Int>>() // dstBundleId -> srcBundleIds
        val keysByBundle = mutableMapOf<Int, MutableSet<String>>()

        for ((i, instr) in instructions.withIndex()) {
            if (feasibleFlow != null && !feasibleFlow.reachable[i]) continue
            val pre = regObjectsAt[i] ?: continue
            val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue

            when {
                isBroadcastReceiverClass(ref.definingClass) && ref.name == "getResultExtras" -> {
                    resultBundleIds.add(i)
                }
                isBroadcastReceiverClass(ref.definingClass) && ref.name == "setResultExtras" -> {
                    DexUtils.getArgReg(instr, 1)?.let { pre[it] }?.let { resultBundleIds.addAll(it) }
                }
                isBroadcastReceiverClass(ref.definingClass) && ref.name == "setResult" &&
                    ref.parameterTypes.size >= 3 -> {
                    DexUtils.getArgReg(instr, 3)?.let { pre[it] }?.let { resultBundleIds.addAll(it) }
                }
                ref.definingClass in DexUtils.BUNDLE_CLASSES &&
                    (ref.name == "putAll" || ref.name == "<init>") &&
                    ref.parameterTypes.size == 1 &&
                    ref.parameterTypes[0].toString() in DexUtils.BUNDLE_CLASSES -> {
                    val dstIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val srcIds = DexUtils.getArgReg(instr, 1)?.let { pre[it] } ?: continue
                    for (dstId in dstIds) {
                        copiedFromEdges.getOrPut(dstId) { mutableSetOf() }.addAll(srcIds)
                    }
                }
                ref.definingClass in DexUtils.BUNDLE_CLASSES &&
                    ref.name.startsWith("put") &&
                    ref.parameterTypes.isNotEmpty() &&
                    ref.parameterTypes[0].toString() == "Ljava/lang/String;" -> {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                    val key = cfgStrings[i]?.get(keyReg) ?: DexUtils.resolveStringOrStaticField(
                        instructions, cfg, cfgStrings, i, keyReg, taintEngine::resolveStaticStringField
                    ) ?: continue
                    for (id in recvIds) {
                        keysByBundle.getOrPut(id) { mutableSetOf() }.add(key)
                    }
                }
            }
        }

        val queue = ArrayDeque(resultBundleIds)
        while (queue.isNotEmpty()) {
            val dstId = queue.removeFirst()
            for (srcId in copiedFromEdges[dstId].orEmpty()) {
                if (resultBundleIds.add(srcId)) {
                    queue.add(srcId)
                }
            }
        }

        val keys = mutableSetOf<String>()
        for (id in resultBundleIds) {
            keysByBundle[id]?.let { keys.addAll(it) }
        }
        return keys
    }

    fun getResults(): List<OrderedBroadcastInfo> = results.toList()

    private fun isBroadcastReceiverClass(className: String): Boolean =
        DexUtils.isSubclassOfAny(className, DexUtils.RECEIVER_BASE_CLASSES, classHierarchy)

    companion object {
        private val ORDERED_METHODS = setOf(
            "setResultCode", "setResultData", "setResultExtras",
            "setResult", "getResultExtras", "abortBroadcast"
        )
    }
}
