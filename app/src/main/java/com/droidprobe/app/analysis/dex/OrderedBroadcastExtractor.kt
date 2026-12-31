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
 * - `Bundle`/`BaseBundle`/`PersistableBundle` `put*` keys scoped via CFG object-identity tracking
 *   specifically to `Bundle` instances returned by `getResultExtras()` or flowing into
 *   `setResultExtras()` / `setResult()` (including `Bundle(Bundle)` / `putAll` / `deepCopy`)
 */
class OrderedBroadcastExtractor(
    private val classHierarchy: Map<String, String>
) {
    private val results = mutableListOf<OrderedBroadcastInfo>()

    private val RECEIVER_BASE_CLASSES = setOf(
        "Landroid/content/BroadcastReceiver;",
        "Landroid/appwidget/AppWidgetProvider;",
        "Landroid/app/admin/DeviceAdminReceiver;",
        "Landroidx/legacy/content/WakefulBroadcastReceiver;"
    )

    private val BUNDLE_CLASSES = setOf(
        "Landroid/os/Bundle;",
        "Landroid/os/BaseBundle;",
        "Landroid/os/PersistableBundle;"
    )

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
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue

            // First pass: check ordered-broadcast methods in this method
            var methodHasResultExtras = false
            var methodHasOrderedCall = false
            for (instr in instructions) {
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

            val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
            val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()
            resultExtrasKeys.addAll(extractResultBundleKeys(instructions, cfg, cfgStrings))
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
        cfgStrings: Array<Map<Int, String>?>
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
                        ref.definingClass in BUNDLE_CLASSES -> {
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
            allocateUnknownCallResults = true
        ) { invokeIdx, prev, prevRef, pre ->
            when {
                isBroadcastReceiverClass(prevRef.definingClass) && prevRef.name == "getResultExtras" -> {
                    setOf(invokeIdx)
                }
                prevRef.definingClass in BUNDLE_CLASSES && prevRef.name == "deepCopy" -> {
                    DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                }
                else -> null
            }
        }

        val resultBundleIds = mutableSetOf<Int>()
        val copiedFromEdges = mutableMapOf<Int, MutableSet<Int>>() // dstBundleId -> srcBundleIds
        val keysByBundle = mutableMapOf<Int, MutableSet<String>>()

        for ((i, instr) in instructions.withIndex()) {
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
                ref.definingClass in BUNDLE_CLASSES &&
                    (ref.name == "putAll" || ref.name == "<init>") &&
                    ref.parameterTypes.size == 1 &&
                    ref.parameterTypes[0].toString() in BUNDLE_CLASSES -> {
                    val dstIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val srcIds = DexUtils.getArgReg(instr, 1)?.let { pre[it] } ?: continue
                    for (dstId in dstIds) {
                        copiedFromEdges.getOrPut(dstId) { mutableSetOf() }.addAll(srcIds)
                    }
                }
                ref.definingClass in BUNDLE_CLASSES &&
                    ref.name.startsWith("put") &&
                    ref.parameterTypes.isNotEmpty() &&
                    ref.parameterTypes[0].toString() == "Ljava/lang/String;" -> {
                    val recvIds = DexUtils.getArgReg(instr, 0)?.let { pre[it] } ?: continue
                    val keyReg = DexUtils.getArgReg(instr, 1) ?: continue
                    val key = cfgStrings[i]?.get(keyReg) ?: continue
                    for (id in recvIds) {
                        keysByBundle.getOrPut(id) { mutableSetOf() }.add(key)
                    }
                }
            }
        }

        // Propagate result-extras membership backward across Bundle(src) / dst.putAll(src)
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

    private fun isBroadcastReceiverClass(className: String): Boolean {
        var current: String? = className
        val visited = mutableSetOf<String>()
        while (current != null && visited.add(current)) {
            if (current in RECEIVER_BASE_CLASSES) return true
            current = classHierarchy[current]
        }
        return false
    }
}
