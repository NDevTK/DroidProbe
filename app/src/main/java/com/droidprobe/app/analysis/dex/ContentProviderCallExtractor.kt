package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.droidprobe.app.data.model.ContentProviderCallInfo
import com.droidprobe.app.data.model.ContentResolverQueryInfo

/**
 * Detects `ContentResolver.call()` and `ContentResolver.query()` invocations in DEX bytecode.
 *
 * Supports:
 * - `call(Uri uri, String method, String arg, Bundle extras)`
 * - `call(String authority, String method, String arg, Bundle extras)` (API 29+)
 * - `query(Uri, String[], String, String[], String[, CancellationSignal])`
 * - `query(Uri, String[], Bundle, CancellationSignal)` (API 26+)
 */
class ContentProviderCallExtractor(
    private val staticUriFields: Map<String, String> = emptyMap(),
    private val staticStringArrays: Map<String, List<String>> = emptyMap()
) {

    private val results = mutableListOf<ContentProviderCallInfo>()
    private val queryResults = mutableListOf<ContentResolverQueryInfo>()
    private val seenCalls = mutableSetOf<String>()
    private val seenQueries = mutableSetOf<String>()

    fun process(
        classDef: DexBackedClassDef,
        methodContexts: Map<String, MethodContext>
    ) {
        for (method in classDef.methods) {
            val impl = method.implementation ?: continue
            val ctx = methodContexts[MethodContext.keyFor(method)]
            val instructions = ctx?.instructions ?: impl.instructions.toList()
            if (instructions.isEmpty()) continue

            // Fast pre-check: skip methods that don't invoke ContentResolver.call/query
            var hasTarget = false
            for (instr in instructions) {
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (isContentResolverCall(ref) || isContentResolverQuery(ref)) {
                    hasTarget = true
                    break
                }
            }
            if (!hasTarget) continue

            val cfg = ctx?.cfg ?: MethodCFG(instructions, impl.tryBlocks)
            val cfgStrings = ctx?.cfgStrings ?: cfg.computeStringRegisters()
            scanMethod(classDef, method, instructions, cfg, cfgStrings)
        }
    }

    fun getResults(): List<ContentProviderCallInfo> = results.toList()
    fun getQueryResults(): List<ContentResolverQueryInfo> = queryResults.toList()

    private fun scanMethod(
        classDef: DexBackedClassDef,
        method: DexBackedMethod,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>
    ) {
        for ((idx, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference as? MethodReference ?: continue

            if (isContentResolverCall(ref)) {
                handleCall(ref, cfg, cfgStrings, idx, instr, instructions, classDef, method)
            }
            if (isContentResolverQuery(ref)) {
                handleQuery(ref, cfg, cfgStrings, instr, instructions, idx, classDef, method)
            }
        }
    }

    private fun isContentResolverCall(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/ContentResolver;" && ref.name == "call"

    private fun isContentResolverQuery(ref: MethodReference): Boolean =
        ref.definingClass == "Landroid/content/ContentResolver;" &&
            ref.name == "query" &&
            ref.parameterTypes.size >= 4

    private fun handleCall(
        ref: MethodReference,
        cfg: MethodCFG,
        cfgStrings: Array<Map<Int, String>?>,
        instrIdx: Int,
        instr: Instruction,
        instructions: List<Instruction>,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ) {
        val state = cfgStrings[instrIdx] ?: return

        // Both overloads: this(0), uri/authority(1), method(2), arg(3), extras(4)
        val authOrUriReg = DexUtils.getArgReg(instr, 1) ?: return
        val methodReg = DexUtils.getArgReg(instr, 2) ?: return
        val argReg = DexUtils.getArgReg(instr, 3)

        val methodName = state[methodReg] ?: return
        val arg = argReg?.let { state[it] }

        val paramTypes = ref.parameterTypes
        val authorityOrUri = state[authOrUriReg]
            ?: DexUtils.resolveUriString(instructions, cfg, cfgStrings, instrIdx, authOrUriReg, staticUriFields)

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
        cfgStrings: Array<Map<Int, String>?>,
        instr: Instruction,
        instructions: List<Instruction>,
        instrIdx: Int,
        classDef: DexBackedClassDef,
        method: DexBackedMethod
    ) {
        val uriReg = DexUtils.getArgReg(instr, 1) ?: return
        val projReg = DexUtils.getArgReg(instr, 2) ?: return

        // Distinguish API 26+ 4-arg query(Uri, String[], Bundle, CancellationSignal)
        // from classic 5/6-arg query(Uri, String[], String, String[], String[, CancellationSignal])
        val hasSelectionString = ref.parameterTypes.size >= 5 &&
            ref.parameterTypes[2].toString() == "Ljava/lang/String;"

        val state = cfgStrings[instrIdx] ?: return
        val uri = state[uriReg]
            ?: DexUtils.resolveUriString(instructions, cfg, cfgStrings, instrIdx, uriReg, staticUriFields)
        val selection = if (hasSelectionString) DexUtils.getArgReg(instr, 3)?.let { state[it] } else null
        val sortOrder = if (hasSelectionString) DexUtils.getArgReg(instr, 5)?.let { state[it] } else null

        val projection = DexUtils.extractStringArray(instructions, cfg, cfgStrings, instrIdx, projReg, staticStringArrays)

        if (projection.isEmpty() && selection == null && sortOrder == null) return

        val dedupKey = "${classDef.type}:${method.name}:$uri:${projection.joinToString(",")}:$selection"
        if (!seenQueries.add(dedupKey)) return

        queryResults.add(
            ContentResolverQueryInfo(
                uri = uri,
                projection = projection,
                selection = selection,
                sortOrder = sortOrder,
                sourceClass = classDef.type,
                sourceMethod = method.name
            )
        )
    }
}
