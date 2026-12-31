package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.droidprobe.app.data.model.ContentProviderCallInfo
import com.droidprobe.app.data.model.ContentResolverQueryInfo

/**
 * Detects `ContentResolver.call()`, `ContentResolver.query()`, and URI stream/CRUD invocations
 * in DEX bytecode using [MethodContext] feasible-flow and resolved strings.
 */
class ContentProviderCallExtractor(
    private val taintEngine: InterproceduralTaintEngine
) {
    private val staticUriFields: Map<String, String> get() = taintEngine.staticUriFields
    private val staticStringArrays: Map<String, List<String>> get() = taintEngine.staticStringArrays

    private val results = mutableListOf<ContentProviderCallInfo>()
    private val queryResults = mutableListOf<ContentResolverQueryInfo>()
    private val seenCalls = mutableSetOf<String>()
    private val seenQueries = mutableSetOf<String>()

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

            var hasTarget = false
            for (instr in instructions) {
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (isContentResolverCall(ref) || isContentResolverQuery(ref) || isContentResolverUriOp(ref)) {
                    hasTarget = true
                    break
                }
            }
            if (!hasTarget) continue

            scanMethod(classDef, method, ctx)
        }
    }

    fun getResults(): List<ContentProviderCallInfo> = results.toList()
    fun getQueryResults(): List<ContentResolverQueryInfo> = queryResults.toList()

    private fun scanMethod(
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        ctx: MethodContext
    ) {
        val instructions = ctx.instructions
        val cfg = ctx.cfg
        val feasibleFlow = ctx.feasibleFlow
        val resolvedStrings = ctx.resolvedStrings
        val cfgInts = ctx.cfgInts

        for ((idx, instr) in instructions.withIndex()) {
            if (!feasibleFlow.reachable[idx]) continue
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue

            if (isContentResolverCall(ref)) {
                handleCall(ref, cfg, resolvedStrings, idx, instr, instructions, classDef, method)
            } else if (isContentResolverQuery(ref)) {
                handleQuery(ref, cfg, resolvedStrings, cfgInts, instr, instructions, idx, classDef, method)
            } else if (isContentResolverUriOp(ref)) {
                handleUriOp(ref, cfg, resolvedStrings, instr, instructions, idx, classDef, method)
            }
        }
    }

    private fun isContentResolverCall(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/ContentResolver;" && ref.name == "call"

    private fun isContentResolverQuery(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/ContentResolver;" &&
            ref.name == "query" &&
            ref.parameterTypes.size >= 4

    private fun isContentResolverUriOp(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/ContentResolver;" &&
            ref.name in URI_OPERATIONS &&
            ref.parameterTypes.isNotEmpty() &&
            ref.parameterTypes[0].toString() == "Landroid/net/Uri;"

    private fun resolveString(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        resolvedStrings: Array<Map<Int, String>?>,
        idx: Int,
        reg: Int
    ): String? = resolvedStrings[idx]?.get(reg) ?: DexUtils.resolveStringOrStaticField(
        instructions, cfg, resolvedStrings, idx, reg, taintEngine::resolveStaticStringField
    )

    private fun handleCall(
        ref: MethodReference,
        cfg: MethodCFG,
        resolvedStrings: Array<Map<Int, String>?>,
        instrIdx: Int,
        instr: Instruction,
        instructions: List<Instruction>,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ) {
        // Both overloads: this(0), uri/authority(1), method(2), arg(3), extras(4)
        val authOrUriReg = DexUtils.getArgReg(instr, 1) ?: return
        val methodReg = DexUtils.getArgReg(instr, 2) ?: return
        val argReg = DexUtils.getArgReg(instr, 3)

        val methodName = resolveString(instructions, cfg, resolvedStrings, instrIdx, methodReg) ?: return
        val arg = argReg?.let { resolveString(instructions, cfg, resolvedStrings, instrIdx, it) }

        val paramTypes = ref.parameterTypes
        val authorityOrUri = resolveString(instructions, cfg, resolvedStrings, instrIdx, authOrUriReg)
            ?: DexUtils.resolveUriString(
                instructions, cfg, resolvedStrings, instrIdx, authOrUriReg,
                staticUriFields, taintEngine::resolveStaticStringField
            )

        val authority = when {
            paramTypes.isNotEmpty() && paramTypes[0].toString() == "Ljava/lang/String;" -> authorityOrUri
            authorityOrUri != null && authorityOrUri.startsWith("content://") ->
                authorityOrUri.removePrefix("content://").substringBefore('/')
            else -> null
        }

        val dedupKey = "$authority:$methodName:${arg ?: ""}:${classDef.type}"
        if (!seenCalls.add(dedupKey)) return

        results.add(
            ContentProviderCallInfo(
                authority = authority,
                methodName = methodName,
                arg = arg,
                sourceClass = classDef.type,
                sourceMethod = method.name
            )
        )
    }

    private fun handleQuery(
        ref: MethodReference,
        cfg: MethodCFG,
        resolvedStrings: Array<Map<Int, String>?>,
        cfgInts: Array<Map<Int, Int>?>,
        instr: Instruction,
        instructions: List<Instruction>,
        instrIdx: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ) {
        val uriReg = DexUtils.getArgReg(instr, 1) ?: return
        val projReg = DexUtils.getArgReg(instr, 2) ?: return

        val hasSelectionString = ref.parameterTypes.size >= 5 &&
            ref.parameterTypes[2].toString() == "Ljava/lang/String;"

        val uri = resolveString(instructions, cfg, resolvedStrings, instrIdx, uriReg)
            ?: DexUtils.resolveUriString(
                instructions, cfg, resolvedStrings, instrIdx, uriReg,
                staticUriFields, taintEngine::resolveStaticStringField
            )
        val selection = if (hasSelectionString) {
            DexUtils.getArgReg(instr, 3)?.let { resolveString(instructions, cfg, resolvedStrings, instrIdx, it) }
        } else null
        val sortOrder = if (hasSelectionString) {
            DexUtils.getArgReg(instr, 5)?.let { resolveString(instructions, cfg, resolvedStrings, instrIdx, it) }
        } else null

        val projection = DexUtils.extractStringArray(
            instructions, cfg, resolvedStrings, instrIdx, projReg, staticStringArrays, cfgInts
        )

        if (uri == null && projection.isEmpty() && selection == null && sortOrder == null) return

        val dedupKey = "${classDef.type}:${method.name}:query:$uri:${projection.joinToString(",")}:$selection"
        if (!seenQueries.add(dedupKey)) return

        queryResults.add(
            ContentResolverQueryInfo(
                uri = uri,
                projection = projection,
                selection = selection,
                sortOrder = sortOrder,
                sourceClass = classDef.type,
                sourceMethod = method.name,
                operation = "query"
            )
        )
    }

    private fun handleUriOp(
        ref: MethodReference,
        cfg: MethodCFG,
        resolvedStrings: Array<Map<Int, String>?>,
        instr: Instruction,
        instructions: List<Instruction>,
        instrIdx: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ) {
        val uriReg = DexUtils.getArgReg(instr, 1) ?: return
        val uri = resolveString(instructions, cfg, resolvedStrings, instrIdx, uriReg)
            ?: DexUtils.resolveUriString(
                instructions, cfg, resolvedStrings, instrIdx, uriReg,
                staticUriFields, taintEngine::resolveStaticStringField
            )
            ?: return
        if (!uri.startsWith("content://")) return

        val dedupKey = "${classDef.type}:${method.name}:${ref.name}:$uri"
        if (!seenQueries.add(dedupKey)) return

        queryResults.add(
            ContentResolverQueryInfo(
                uri = uri,
                projection = emptyList(),
                selection = null,
                sortOrder = null,
                sourceClass = classDef.type,
                sourceMethod = method.name,
                operation = ref.name
            )
        )
    }

    companion object {
        private val URI_OPERATIONS = setOf(
            "openInputStream", "openOutputStream",
            "openFileDescriptor", "openAssetFileDescriptor", "openTypedAssetFileDescriptor",
            "insert", "bulkInsert", "update", "delete"
        )
    }
}
