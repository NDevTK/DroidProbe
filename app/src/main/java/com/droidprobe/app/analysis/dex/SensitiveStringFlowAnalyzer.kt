package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue

/**
 * CFG-based dataflow analyzer for sensitive strings.
 *
 * Tracks where each sensitive string value flows through bytecode:
 * 1. Finds static fields initialized to sensitive values (encoded initializers & `<clinit>`)
 * 2. Scans non-framework methods for loads of those values (`sget-object` or `const-string`)
 * 3. Runs forward CFG register taint (including `StringBuilder` / `String.concat` / `CHECK_CAST`)
 *    into HTTP sinks (OkHttp `Request.Builder`, `HttpUrl.Builder`, `HttpURLConnection`)
 * 4. Tracks logical HTTP builder / connection object identities across `move-object`,
 *    `check-cast`, fluent returns, `URL.openConnection()`, and `HttpUrl.newBuilder()` so each
 *    sensitive string is associated specifically with the sink receiver's URL(s) rather than
 *    unrelated requests in the same method.
 */
class SensitiveStringFlowAnalyzer(
    private val classIndex: Map<String, DexBackedClassDef>,
    private val okhttpHeaderMethods: Set<String> = DEFAULT_OKHTTP_HEADER_METHODS,
    private val okhttpUrlMethods: Set<String> = DEFAULT_OKHTTP_URL_METHODS,
    private val retrofitMethodUrls: Map<String, Set<String>> = emptyMap()
) {
    private sealed class SinkHit {
        data class ReceiverSink(val sinkIdx: Int, val receiverReg: Int) : SinkHit()
        data class DirectUrlSink(val urls: Set<String>) : SinkHit()
    }

    private val sensitiveFields = mutableMapOf<String, String>()

    fun analyze(sensitiveValues: Set<String>): Map<String, Set<String>> {
        if (sensitiveValues.isEmpty()) return emptyMap()

        // Step 1: Find static fields initialized to sensitive values
        for ((_, classDef) in classIndex) {
            if (DexUtils.isFrameworkClass(classDef.type)) continue

            for (field in classDef.staticFields) {
                val initValue = field.initialValue
                if (initValue is StringEncodedValue && initValue.value in sensitiveValues) {
                    sensitiveFields["${classDef.type}->${field.name}:${field.type}"] = initValue.value
                }
            }

            for (method in classDef.methods) {
                if (method.name != "<clinit>") continue
                val impl = method.implementation ?: continue
                val instrs = impl.instructions.toList()

                var hasSput = false
                var hasTargetStr = false
                for (ins in instrs) {
                    if (ins.opcode == Opcode.SPUT_OBJECT) hasSput = true
                    val strRef = (ins as? ReferenceInstruction)?.reference as? StringReference
                    if (strRef != null && strRef.string in sensitiveValues) hasTargetStr = true
                    if (hasSput && hasTargetStr) break
                }
                if (!hasSput || !hasTargetStr) continue

                val cfg = MethodCFG(instrs, impl.tryBlocks)
                val stringRegs = cfg.computeStringRegisters()
                for ((i, instr) in instrs.withIndex()) {
                    if (instr.opcode != Opcode.SPUT_OBJECT) continue
                    if (instr !is OneRegisterInstruction || instr !is ReferenceInstruction) continue
                    val fieldRef = instr.reference as? FieldReference ?: continue
                    val value = stringRegs[i]?.get(instr.registerA) ?: continue
                    if (value in sensitiveValues) {
                        sensitiveFields["${fieldRef.definingClass}->${fieldRef.name}:${fieldRef.type}"] = value
                    }
                }
            }
        }

        // Step 2: Scan all non-framework methods for sensitive string → HTTP sink dataflow
        val result = mutableMapOf<String, MutableSet<String>>()

        for ((_, classDef) in classIndex) {
            if (DexUtils.isFrameworkClass(classDef.type)) continue
            for (method in classDef.methods) {
                val impl = method.implementation ?: continue
                val instructions = impl.instructions.toList()
                if (instructions.isEmpty()) continue

                analyzeMethod(instructions, impl.tryBlocks, sensitiveValues, result)
            }
        }

        return result
    }

    internal fun analyzeMethod(
        instructions: List<Instruction>,
        tryBlocks: Iterable<com.android.tools.smali.dexlib2.iface.TryBlock<out com.android.tools.smali.dexlib2.iface.ExceptionHandler>>?,
        sensitiveValues: Set<String>,
        result: MutableMap<String, MutableSet<String>>
    ) {
        var hasSensitive = false
        var hasBuilderHttpSink = false
        var hasRetrofitSink = false
        for (instr in instructions) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference
            when {
                ref is StringReference && ref.string in sensitiveValues -> hasSensitive = true
                instr.opcode == Opcode.SGET_OBJECT && ref is FieldReference -> {
                    val key = "${ref.definingClass}->${ref.name}:${ref.type}"
                    if (key in sensitiveFields) hasSensitive = true
                }
                ref is MethodReference -> {
                    if (isHttpSinkMethod(ref)) hasBuilderHttpSink = true
                    if (!hasRetrofitSink && retrofitMethodUrls.isNotEmpty() &&
                        methodSignatureKey(ref) in retrofitMethodUrls
                    ) {
                        hasRetrofitSink = true
                    }
                }
            }
            if (hasSensitive && hasBuilderHttpSink && hasRetrofitSink) break
        }
        if (!hasSensitive || (!hasBuilderHttpSink && !hasRetrofitSink)) return

        val cfg = MethodCFG(instructions, tryBlocks)
        val stringRegs by lazy(LazyThreadSafetyMode.NONE) { cfg.computeStringRegisters() }

        val urlBindings = if (hasBuilderHttpSink) {
            traceHttpReceiverUrls(instructions, cfg, stringRegs)
        } else {
            null
        }
        if ((urlBindings == null || urlBindings.allUrls.isEmpty()) && !hasRetrofitSink) return

        for ((i, instr) in instructions.withIndex()) {
            if (instr !is ReferenceInstruction) continue
            val ref = instr.reference

            val sensitiveValue: String
            val targetReg: Int

            when {
                (instr.opcode == Opcode.CONST_STRING || instr.opcode == Opcode.CONST_STRING_JUMBO) &&
                    ref is StringReference && ref.string in sensitiveValues -> {
                    sensitiveValue = ref.string
                    targetReg = (instr as? OneRegisterInstruction)?.registerA ?: continue
                }
                instr.opcode == Opcode.SGET_OBJECT && ref is FieldReference -> {
                    val key = "${ref.definingClass}->${ref.name}:${ref.type}"
                    val value = sensitiveFields[key] ?: continue
                    sensitiveValue = value
                    targetReg = (instr as? OneRegisterInstruction)?.registerA ?: continue
                }
                else -> continue
            }

            val sinkHits = findTaintedHttpSinks(i, targetReg, instructions, cfg.successors)
            if (sinkHits.isEmpty()) continue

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
     * `HttpUrl.Builder`, `URL`, `HttpURLConnection`) via [MethodCFG.computeObjectIds].
     *
     * Because `Request.Builder.url(...)` may occur either before or after `addHeader(...)` on the
     * same logical builder object, every URL call attaches to the object's shared ID.
     */
    private fun traceHttpReceiverUrls(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        stringRegs: Array<Map<Int, String>?>
    ): ReceiverUrlBindings {
        val seedRegs = mutableSetOf<Int>()
        for (instr in instructions) {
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
            allocateUnknownCallResults = true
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
     * Forward CFG register taint from a sensitive string load to all reached HTTP sink calls.
     */
    private fun findTaintedHttpSinks(
        startIdx: Int,
        startReg: Int,
        instructions: List<Instruction>,
        successors: Array<IntArray>
    ): List<SinkHit> {
        val n = instructions.size
        val taintedRegs = arrayOfNulls<MutableSet<Int>>(n)
        taintedRegs[startIdx] = mutableSetOf(startReg)

        val worklist = ArrayDeque<Int>()
        for (s in successors[startIdx]) {
            taintedRegs[s] = mutableSetOf(startReg)
            worklist.add(s)
        }

        val sinkHits = linkedSetOf<SinkHit>()

        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            val regs = taintedRegs[idx] ?: continue
            if (regs.isEmpty()) continue

            val instr = instructions[idx]

            val hit = getTaintedHttpSinkHit(idx, instr, regs)
            if (hit != null) {
                sinkHits.add(hit)
            }

            val postRegs = regs.toMutableSet()

            when {
                DexUtils.isMoveObject(instr.opcode) && instr is TwoRegisterInstruction -> {
                    if (instr.registerB in postRegs) postRegs.add(instr.registerA)
                    else postRegs.remove(instr.registerA)
                }
                // Propagate taint through StringBuilder.<init>(tainted) / append(tainted)
                instr is ReferenceInstruction && instr.reference is MethodReference -> {
                    val mRef = instr.reference as MethodReference
                    if (mRef.definingClass == "Ljava/lang/StringBuilder;" &&
                        (mRef.name == "append" || mRef.name == "<init>")
                    ) {
                        val sbReg = DexUtils.getArgReg(instr, 0)
                        val argReg = DexUtils.getArgReg(instr, 1)
                        if (sbReg != null && argReg != null && argReg in postRegs) {
                            postRegs.add(sbReg)
                        }
                    }
                }
                // Propagate taint through StringBuilder.append()/toString() & String.concat()/trim() return value
                instr.opcode == Opcode.MOVE_RESULT_OBJECT && instr is OneRegisterInstruction -> {
                    var propagated = false
                    if (idx > 0) {
                        val prev = instructions[idx - 1]
                        val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                        if (prevRef != null) {
                            val arg0 = DexUtils.getArgReg(prev, 0)
                            val arg1 = DexUtils.getArgReg(prev, 1)
                            if ((prevRef.definingClass == "Ljava/lang/StringBuilder;" &&
                                    (prevRef.name == "append" || prevRef.name == "toString") &&
                                    ((arg0 != null && arg0 in postRegs) || (arg1 != null && arg1 in postRegs))) ||
                                (prevRef.definingClass == "Ljava/lang/String;" &&
                                    (prevRef.name == "concat" || prevRef.name == "trim") &&
                                    ((arg0 != null && arg0 in postRegs) || (arg1 != null && arg1 in postRegs)))
                            ) {
                                propagated = true
                            }
                        }
                    }
                    if (propagated) postRegs.add(instr.registerA)
                    else postRegs.remove(instr.registerA)
                }
                DexUtils.writesNewValue(instr.opcode) && instr is OneRegisterInstruction -> {
                    postRegs.remove(instr.registerA)
                    if (instr.opcode.setsWideRegister()) {
                        postRegs.remove(instr.registerA + 1)
                    }
                }
            }

            if (postRegs.isEmpty()) continue

            for (s in successors[idx]) {
                val existing = taintedRegs[s]
                if (existing == null) {
                    taintedRegs[s] = postRegs.toMutableSet()
                    worklist.add(s)
                } else {
                    val before = existing.size
                    existing.addAll(postRegs)
                    if (existing.size > before) {
                        worklist.add(s)
                    }
                }
            }
        }

        return sinkHits.toList()
    }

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

    private fun methodSignatureKey(ref: MethodReference): String =
        "${ref.definingClass}->${ref.name}(${ref.parameterTypes.joinToString("")})"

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

    companion object {
        val DEFAULT_OKHTTP_HEADER_METHODS = setOf(
            "Lokhttp3/Request\$Builder;->addHeader",
            "Lokhttp3/Request\$Builder;->header"
        )
        val DEFAULT_OKHTTP_URL_METHODS = setOf(
            "Lokhttp3/Request\$Builder;->url"
        )
    }
}
