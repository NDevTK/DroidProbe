package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.droidprobe.app.data.model.WebViewBridgeInfo

/**
 * Extracts WebView JS-to-Native bridges (`@JavascriptInterface` methods + `WebView.addJavascriptInterface`
 * registrations) using [MethodContext] feasible-flow, dynamic string, and concrete-type resolution.
 */
class WebViewBridgeExtractor(
    private val taintEngine: InterproceduralTaintEngine
) {
    private val classHierarchy: Map<String, String> get() = taintEngine.classHierarchy

    // Smali class -> list of @JavascriptInterface method signatures
    private val jsInterfaceMethodsByClass = linkedMapOf<String, MutableList<String>>()
    private val matchedBridgeClasses = mutableSetOf<String>()
    private val bridges = linkedMapOf<String, WebViewBridgeInfo>()

    /**
     * Pass 1.5: Collect every `@JavascriptInterface`-annotated method per non-framework class.
     */
    fun preScanJavascriptInterfaces(classDef: DexBackedClassDef) {
        if (DexUtils.isFrameworkClass(classDef.type)) return
        for (method in classDef.methods) {
            val hasJsAnn = method.annotations.any { it.type == JS_INTERFACE_ANNOTATION }
            if (!hasJsAnn) continue
            val params = method.parameterTypes.joinToString(", ") { formatShortType(it.toString()) }
            val sig = "${method.name}($params)"
            jsInterfaceMethodsByClass.getOrPut(classDef.type) { mutableListOf() }.add(sig)
        }
    }

    /**
     * Pass 2: Find `WebView.addJavascriptInterface(Object, String)` calls and link them to
     * concrete bridge classes and their `@JavascriptInterface` methods.
     */
    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        for (method in classDef.methods) {
            if (method.implementation == null) continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
                ?: taintEngine.getMethodContext(method)
                ?: continue
            val instructions = ctx.instructions
            if (instructions.isEmpty()) continue

            val hasAddJs = instructions.any { ins ->
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: return@any false
                ref.name == "addJavascriptInterface" && ref.parameterTypes.size == 2 &&
                    DexUtils.isSubclassOf(ref.definingClass, DexUtils.WEBVIEW_CLASS, classHierarchy)
            }
            if (!hasAddJs) continue

            val cfg = ctx.cfg
            val feasibleFlow = ctx.feasibleFlow
            val resolvedStrings = ctx.resolvedStrings

            for ((i, instr) in instructions.withIndex()) {
                if (!feasibleFlow.reachable[i]) continue
                if (instr !is ReferenceInstruction) continue
                val ref = instr.reference as? MethodReference ?: continue
                if (ref.name != "addJavascriptInterface" || ref.parameterTypes.size != 2) continue
                if (!DexUtils.isSubclassOf(ref.definingClass, DexUtils.WEBVIEW_CLASS, classHierarchy)) continue

                val objReg = DexUtils.getArgReg(instr, 1)
                val nameReg = DexUtils.getArgReg(instr, 2)

                val jsName = nameReg?.let { reg ->
                    resolvedStrings[i]?.get(reg)
                        ?: DexUtils.resolveStringOrStaticField(
                            instructions, cfg, resolvedStrings, i, reg, taintEngine::resolveStaticStringField
                        )
                        ?: cfg.findReachingDefs(i, reg).firstNotNullOfOrNull { defIdx ->
                            val d = instructions[defIdx]
                            if ((d.opcode == Opcode.CONST_STRING || d.opcode == Opcode.CONST_STRING_JUMBO) &&
                                d is ReferenceInstruction
                            ) (d.reference as? StringReference)?.string else null
                        }
                }

                val bridgeClass = objReg?.let { reg ->
                    DexUtils.resolveConcreteType(
                        instructions = instructions,
                        cfg = cfg,
                        useIdx = i,
                        reg = reg,
                        definingClass = classDef.type,
                        method = method,
                        impl = ctx.implementation,
                        excludedBaseTypes = setOf("Ljava/lang/Object;")
                    )
                }

                val exposedMethods = bridgeClass?.let { collectInheritedJsMethods(it) }.orEmpty()
                if (bridgeClass != null && exposedMethods.isNotEmpty()) {
                    matchedBridgeClasses.add(bridgeClass)
                    markHierarchyMatched(bridgeClass)
                }

                if (jsName == null && exposedMethods.isEmpty()) continue

                val resolvedBridge = bridgeClass ?: "Ljava/lang/Object;"
                val dedupKey = "${classDef.type}|${jsName.orEmpty()}|$resolvedBridge"
                val existing = bridges[dedupKey]
                if (existing == null) {
                    bridges[dedupKey] = WebViewBridgeInfo(
                        jsObjectName = jsName,
                        bridgeClass = resolvedBridge,
                        exposedMethods = exposedMethods,
                        hostClass = classDef.type,
                        hostMethod = method.name
                    )
                } else if (existing.exposedMethods.size < exposedMethods.size) {
                    bridges[dedupKey] = existing.copy(exposedMethods = exposedMethods)
                }
            }
        }
    }

    /**
     * Return all discovered WebView JS bridges, including any `@JavascriptInterface` class
     * that was not matched to a concrete `addJavascriptInterface` call site (e.g. injected via DI).
     */
    fun getResults(): List<WebViewBridgeInfo> {
        val all = bridges.values.toMutableList()
        for ((cls, methods) in jsInterfaceMethodsByClass) {
            if (cls in matchedBridgeClasses) continue
            val fullMethods = collectInheritedJsMethods(cls)
            all.add(
                WebViewBridgeInfo(
                    jsObjectName = null,
                    bridgeClass = cls,
                    exposedMethods = fullMethods.ifEmpty { methods.distinct().sorted() },
                    hostClass = cls,
                    hostMethod = null
                )
            )
        }
        return all.sortedWith(compareBy({ it.jsObjectName ?: "\uFFFF" }, { it.bridgeClass }))
    }

    private fun collectInheritedJsMethods(smaliClass: String): List<String> {
        val collected = linkedSetOf<String>()
        var cur: String? = smaliClass
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            jsInterfaceMethodsByClass[cur]?.let { collected.addAll(it) }
            cur = classHierarchy[cur]
        }
        return collected.sorted()
    }

    private fun markHierarchyMatched(smaliClass: String) {
        var cur: String? = classHierarchy[smaliClass]
        val visited = mutableSetOf(smaliClass)
        while (cur != null && visited.add(cur)) {
            if (cur in jsInterfaceMethodsByClass) matchedBridgeClasses.add(cur)
            cur = classHierarchy[cur]
        }
    }

    private fun formatShortType(smaliType: String): String = when {
        smaliType.startsWith("[") -> "${formatShortType(smaliType.substring(1))}[]"
        smaliType.startsWith("L") && smaliType.endsWith(";") -> DexUtils.shortClassName(smaliType)
        smaliType == "Z" -> "boolean"
        smaliType == "B" -> "byte"
        smaliType == "S" -> "short"
        smaliType == "C" -> "char"
        smaliType == "I" -> "int"
        smaliType == "J" -> "long"
        smaliType == "F" -> "float"
        smaliType == "D" -> "double"
        else -> smaliType
    }

    companion object {
        private const val JS_INTERFACE_ANNOTATION = "Landroid/webkit/JavascriptInterface;"
    }
}
