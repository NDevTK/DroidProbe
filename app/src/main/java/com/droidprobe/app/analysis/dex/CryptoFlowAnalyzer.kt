package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.PackedSwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.formats.SparseSwitchPayload
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.iface.value.BooleanEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ByteEncodedValue
import com.android.tools.smali.dexlib2.iface.value.CharEncodedValue
import com.android.tools.smali.dexlib2.iface.value.IntEncodedValue
import com.android.tools.smali.dexlib2.iface.value.LongEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ShortEncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue

/**
 * Demand-driven, interprocedural, flow-, path-, context-, field-, and object-sensitive
 * abstract interpreter over DEX bytecode for cryptographic & PRNG API security analysis.
 *
 * Operates strictly on the reverse call-graph cone of methods containing cryptographic sinks,
 * keeping overhead negligible on large real-world APKs while resolving:
 * - **Flow sensitivity**: sequential overwrites, value swaps, and in-place `SecureRandom.nextBytes()`
 *   overwriting static/insecure byte buffers.
 * - **Path sensitivity**: constant/object/string branch pruning across nested conditions and switches,
 *   including interprocedural constant arguments passed from callers.
 * - **Context sensitivity**: call-site-sensitive evaluation of helper/identity/wrapper methods.
 * - **Field & object sensitivity**: per-allocation-site abstract heap objects with arbitrary nested
 *   instance fields, static fields (with lazy `<clinit>` execution), arrays, maps, lists, and concrete
 *   runtime types (`java.util.Random` vs `java.security.SecureRandom` behind `Random` references).
 */
class CryptoFlowAnalyzer(
    private val engine: InterproceduralTaintEngine,
    private val hasManifestComponents: Boolean = false
) {
    /** Bitmask of possible origins for a byte[] / char[] / ByteBuffer abstract object. */
    private object ByteOriginMask {
        const val UNKNOWN = 1 shl 0
        const val ZERO_INIT = 1 shl 1
        const val CONSTANT = 1 shl 2
        const val SECURE_RANDOM = 1 shl 3
        const val INSECURE_RANDOM = 1 shl 4
        const val PREDICTABLE_SEEDED = 1 shl 5
    }

    private enum class PrngKind {
        INSECURE,
        SECURE,
        PREDICTABLE_SEEDED
    }

    /** Compact abstract value lattice. */
    private sealed interface CVal {
        data object Unknown : CVal
        data object Null : CVal
        data class Str(val value: String) : CVal
        data class Num(val value: Long) : CVal
        data class PrngVal(val kind: PrngKind) : CVal
        data class Obj(val id: Int) : CVal
        data class Multi(val values: Set<CVal>) : CVal
    }

    /** Per-allocation-site abstract heap object. */
    private data class HeapObj(
        val concreteType: String,
        val fields: Map<String, CVal> = emptyMap(),
        val mapEntries: Map<String, CVal> = emptyMap(),
        val listEntries: List<CVal> = emptyList(),
        val byteOriginMask: Int = 0,
        val stringContent: String? = null, // exact content for StringBuilder/StringBuffer/char[]/byte[]
        val prngKind: PrngKind? = null,
        val cryptoAlgos: Set<String> = emptySet()
    )

    private data class AbsState(
        val regs: Map<Int, CVal>,
        val heap: Map<Int, HeapObj>,
        val staticFields: Map<String, CVal>,
        val initializedClasses: Set<String>
    )

    private data class CallResult(
        val returnVal: CVal,
        val heap: Map<Int, HeapObj>,
        val staticFields: Map<String, CVal>,
        val initializedClasses: Set<String>
    )

    private data class PendingCipherSite(
        val classType: String,
        val methodName: String,
        val algos: Set<String>,
        var used: Boolean = false,
        var escaped: Boolean = false
    )

    private data class PendingIvSite(
        val classType: String,
        val methodName: String,
        val apiName: String,
        val originMask: Int,
        var usedInEncryptOrOther: Boolean = false,
        var usedInDecryptOnly: Boolean = false
    )

    private data class PendingDigestSite(
        val classType: String,
        val methodName: String,
        val algos: Set<String>,
        var used: Boolean = false,
        var escaped: Boolean = false
    )

    private data class RunCollector(
        val patterns: MutableList<SecurityPatternDetector.DetectedPattern> = mutableListOf(),
        val patternKeys: MutableSet<String> = mutableSetOf(),
        val pendingCiphers: LinkedHashMap<Int, PendingCipherSite> = linkedMapOf(),
        val pendingIvs: LinkedHashMap<Int, PendingIvSite> = linkedMapOf(),
        val pendingDigests: LinkedHashMap<Int, PendingDigestSite> = linkedMapOf(),
        val cipherUsedMethods: MutableSet<String> = mutableSetOf(),
        val digestUsedMethods: MutableSet<String> = mutableSetOf(),
        var nextAllocId: Int = 1,
        var stepBudget: Int = MAX_STEPS_PER_ROOT
    ) {
        fun allocId(): Int = nextAllocId++

        fun emit(category: String, detail: String, sourceClass: String, sourceMethod: String) {
            val key = "$category|$sourceClass|$sourceMethod|$detail"
            if (patternKeys.add(key)) {
                patterns.add(
                    SecurityPatternDetector.DetectedPattern(
                        category = category,
                        detail = detail,
                        sourceClass = sourceClass,
                        sourceMethod = sourceMethod
                    )
                )
            }
        }
    }

    /** Resolved `MessageDigest.getInstance(algo)` call recorded for capability inspection. */
    data class ResolvedDigestCall(
        val sourceClass: String,
        val sourceMethod: String,
        val algorithm: String
    )

    private val cryptoSinkMethods = linkedMapOf<String, DexBackedMethod>()
    private val callersByCalleeSig = HashMap<String, MutableSet<DexBackedMethod>>()
    private val resolvedDigestCallsInternal = mutableListOf<ResolvedDigestCall>()
    private val resolvedDigestKeys = mutableSetOf<String>()

    /** Exposes resolved `MessageDigest.getInstance(...)` algorithms without emitting noisy MD5/SHA-1 warnings. */
    val resolvedDigestCalls: List<ResolvedDigestCall> get() = resolvedDigestCallsInternal

    /**
     * Indexes reverse call edges and crypto sink methods during DEX Pass 2 in a single linear pass.
     */
    fun observeMethod(
        method: DexBackedMethod,
        instructions: List<Instruction>
    ) {
        val callerClass = method.definingClass
        if (DexUtils.isFrameworkClass(callerClass)) return
        var isCryptoSink = false
        var hasHttpHeaderSetter = false
        var hasInsecureRandomHint = false

        for (ins in instructions) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name

            if (!DexUtils.isFrameworkClass(dc)) {
                val sigKey = methodKey(dc, mn, ref.parameterTypes)
                val set = callersByCalleeSig.getOrPut(sigKey) { linkedSetOf() }
                if (set.size < MAX_CALLERS_PER_CALLEE) {
                    set.add(method)
                }
            }

            if (isCryptoSinkCall(dc, mn, ref.parameterTypes)) {
                isCryptoSink = true
            }
            if (isHttpHeaderSetter(dc, mn, ref.parameterTypes)) {
                hasHttpHeaderSetter = true
            }
            if (isPotentialPrngCall(dc, mn)) {
                hasInsecureRandomHint = true
            }
        }

        if (isCryptoSink || (hasHttpHeaderSetter && hasInsecureRandomHint)) {
            cryptoSinkMethods.putIfAbsent(methodKey(method), method)
        }
    }

    /**
     * Executes demand-driven interprocedural abstract interpretation over all crypto sink cones
     * and returns high-signal cryptographic security patterns.
     */
    fun analyze(): List<SecurityPatternDetector.DetectedPattern> {
        if (cryptoSinkMethods.isEmpty()) return emptyList()

        // 1. Reverse BFS from all crypto sink methods to find entry roots (depth <= MAX_REVERSE_DEPTH)
        val coneMethods = linkedMapOf<String, DexBackedMethod>()
        val queue = ArrayDeque<Pair<DexBackedMethod, Int>>()
        for ((k, m) in cryptoSinkMethods) {
            coneMethods[k] = m
            queue.add(m to 0)
        }

        val callersInCone = HashMap<String, MutableSet<String>>()
        while (queue.isNotEmpty()) {
            val (callee, depth) = queue.removeFirst()
            val calleeKey = methodKey(callee)
            if (depth >= MAX_REVERSE_DEPTH) continue

            val callers = findDirectCallers(callee)
            for (caller in callers) {
                val callerKey = methodKey(caller)
                if (callerKey == calleeKey) continue
                callersInCone.getOrPut(calleeKey) { mutableSetOf() }.add(callerKey)
                if (coneMethods.size < MAX_CONE_METHODS && coneMethods.putIfAbsent(callerKey, caller) == null) {
                    queue.add(caller to (depth + 1))
                }
            }
        }

        // Roots = methods in the cone with no callers inside the cone.
        // In full Android APKs (with manifest components), skip provably unreachable 0-caller
        // utility methods (e.g., unused Guava/BouncyCastle static factories) that are not `main`,
        // not `<clinit>`, do not belong to any framework/Android component/callback hierarchy,
        // and have zero callers anywhere in the DEX.
        val roots = coneMethods.entries
            .filter { (k, m) ->
                callersInCone[k].isNullOrEmpty() && !isUnreachableUtilityRoot(m)
            }
            .map { it.value }
            .toMutableList()

        val allPatterns = mutableListOf<SecurityPatternDetector.DetectedPattern>()
        val globalKeys = mutableSetOf<String>()
        val visitedSinks = mutableSetOf<String>()

        fun mergeCollector(collector: RunCollector) {
            finalizePendingSites(collector)
            for (p in collector.patterns) {
                val key = "${p.category}|${p.sourceClass}|${p.sourceMethod}|${p.detail}"
                if (globalKeys.add(key)) allPatterns.add(p)
            }
        }

        // 2. Analyze top-down from each root
        for (root in roots) {
            val collector = RunCollector()
            runRootMethod(root, collector, visitedSinks)
            mergeCollector(collector)
        }

        // 3. Analyze any crypto sink method that was never reached from any root (e.g., cycles or
        //    callbacks whose caller wasn't reachable statically), excluding provably unreachable dead utilities
        for ((k, sinkMethod) in cryptoSinkMethods) {
            if (k in visitedSinks) continue
            if (isUnreachableUtilityRoot(sinkMethod) && callersInCone[k].isNullOrEmpty()) continue
            val collector = RunCollector()
            runRootMethod(sinkMethod, collector, visitedSinks)
            mergeCollector(collector)
        }

        return allPatterns
    }

    /**
     * Returns true iff we are analyzing a full Android APK (manifest declares components) and [method]
     * is a provably unreachable 0-caller utility method:
     * - Zero direct/virtual callers anywhere in the DEX,
     * - Not `main` and not `<clinit>`,
     * - Defining class does not extend any framework class (other than `java.lang.Object`) and does
     *   not implement any interface (so it cannot be an Android component, Fragment, View, Runnable,
     *   Callable, AsyncTask, Kotlin lambda/Function, or framework listener callback).
     */
    private fun isUnreachableUtilityRoot(method: DexBackedMethod): Boolean {
        if (!hasManifestComponents) return false
        if (method.name == "main" || method.name == "<clinit>") return false
        if (findDirectCallers(method).isNotEmpty()) return false
        if (hasFrameworkAncestorOrInterface(method.definingClass)) return false
        return true
    }

    private fun hasFrameworkAncestorOrInterface(classType: String): Boolean {
        val visited = mutableSetOf<String>()
        val queue = ArrayDeque<String>()
        queue.add(classType)
        while (queue.isNotEmpty()) {
            val cur = queue.removeFirst()
            if (!visited.add(cur)) continue
            val cls = engine.classIndex[cur] ?: continue
            val sup = cls.superclass
            if (sup != null && sup != "Ljava/lang/Object;") {
                if (DexUtils.isFrameworkClass(sup)) return true
                queue.add(sup)
            }
            for (iface in cls.interfaces) {
                if (DexUtils.isFrameworkClass(iface)) return true
                queue.add(iface)
            }
        }
        return false
    }

    private fun findDirectCallers(method: DexBackedMethod): Set<DexBackedMethod> {
        val out = linkedSetOf<DexBackedMethod>()
        val directKey = methodKey(method)
        callersByCalleeSig[directKey]?.let { out.addAll(it) }

        // Virtual / interface callers may reference a superclass or interface signature
        val isStatic = AccessFlags.STATIC.isSet(method.accessFlags)
        if (!isStatic && method.name != "<init>") {
            val visitedTypes = mutableSetOf(method.definingClass)
            val typeQueue = ArrayDeque<String>()
            engine.classIndex[method.definingClass]?.let { cls ->
                cls.superclass?.let { if (visitedTypes.add(it)) typeQueue.add(it) }
                for (iface in cls.interfaces) {
                    if (visitedTypes.add(iface)) typeQueue.add(iface)
                }
            }
            while (typeQueue.isNotEmpty()) {
                val t = typeQueue.removeFirst()
                val k = methodKey(t, method.name, method.parameterTypes)
                callersByCalleeSig[k]?.let { out.addAll(it) }
                engine.classIndex[t]?.let { cls ->
                    cls.superclass?.let { if (visitedTypes.add(it)) typeQueue.add(it) }
                    for (iface in cls.interfaces) {
                        if (visitedTypes.add(iface)) typeQueue.add(iface)
                    }
                }
            }
        }
        return out
    }

    private fun runRootMethod(
        root: DexBackedMethod,
        collector: RunCollector,
        visitedSinks: MutableSet<String>
    ) {
        val isStatic = AccessFlags.STATIC.isSet(root.accessFlags)
        var heap = emptyMap<Int, HeapObj>()
        var staticFields = emptyMap<String, CVal>()
        var initializedClasses = emptySet<String>()
        val argVals = mutableListOf<CVal>()

        if (!isStatic) {
            val thisId = collector.allocId()
            heap = heap + (thisId to HeapObj(concreteType = root.definingClass))
            argVals.add(CVal.Obj(thisId))

            // If this root is an instance method (not <init>) and its class has a no-arg <init>,
            // pre-initialize instance fields without emitting sinks from <init>.
            if (root.name != "<init>") {
                val noArgInit = engine.classIndex[root.definingClass]?.methods?.firstOrNull {
                    it.name == "<init>" && it.parameterTypes.isEmpty() && it.implementation != null
                }
                if (noArgInit != null) {
                    val initRes = interpretMethod(
                        method = noArgInit,
                        argVals = listOf(CVal.Obj(thisId)),
                        initialHeap = heap,
                        initialStatic = staticFields,
                        initialInitClasses = initializedClasses,
                        callStack = setOf(methodKey(root)),
                        depth = 1,
                        collector = collector,
                        visitedSinks = visitedSinks,
                        emitSinks = false
                    )
                    heap = initRes.heap
                    staticFields = initRes.staticFields
                    initializedClasses = initRes.initializedClasses
                }
            }
        }
        for (p in root.parameterTypes) {
            argVals.add(CVal.Unknown)
        }

        interpretMethod(
            method = root,
            argVals = argVals,
            initialHeap = heap,
            initialStatic = staticFields,
            initialInitClasses = initializedClasses,
            callStack = emptySet(),
            depth = 0,
            collector = collector,
            visitedSinks = visitedSinks,
            emitSinks = true
        )
    }

    private fun interpretMethod(
        method: DexBackedMethod,
        argVals: List<CVal>,
        initialHeap: Map<Int, HeapObj>,
        initialStatic: Map<String, CVal>,
        initialInitClasses: Set<String>,
        callStack: Set<String>,
        depth: Int,
        collector: RunCollector,
        visitedSinks: MutableSet<String>,
        emitSinks: Boolean
    ): CallResult {
        val mKey = methodKey(method)
        if (mKey in callStack || depth > MAX_CALL_DEPTH || collector.stepBudget <= 0) {
            return CallResult(CVal.Unknown, initialHeap, initialStatic, initialInitClasses)
        }
        val impl = method.implementation
            ?: return CallResult(CVal.Unknown, initialHeap, initialStatic, initialInitClasses)
        val ctx = engine.getMethodContext(method)
            ?: return CallResult(CVal.Unknown, initialHeap, initialStatic, initialInitClasses)
        val instructions = ctx.instructions
        if (instructions.isEmpty()) {
            return CallResult(CVal.Unknown, initialHeap, initialStatic, initialInitClasses)
        }

        if (emitSinks && mKey in cryptoSinkMethods) {
            visitedSinks.add(mKey)
        }

        val cfg = ctx.cfg
        val isStatic = AccessFlags.STATIC.isSet(method.accessFlags)
        val nextCallStack = callStack + mKey

        // Bind incoming argument registers (handling 64-bit J/D wide parameters)
        val entryRegs = HashMap<Int, CVal>()
        var paramReg = DexUtils.firstParamReg(method.parameterTypes, isStatic, impl.registerCount)
        var argIdx = 0
        if (!isStatic) {
            entryRegs[paramReg] = argVals.getOrElse(argIdx++) { CVal.Unknown }
            paramReg++
        }
        for (pt in method.parameterTypes) {
            val v = argVals.getOrElse(argIdx++) { CVal.Unknown }
            entryRegs[paramReg] = v
            val ch = pt.firstOrNull()
            paramReg += if (ch == 'J' || ch == 'D') 2 else 1
        }

        val n = instructions.size
        val inStates = arrayOfNulls<AbsState>(n)
        val visits = IntArray(n)
        inStates[0] = AbsState(entryRegs, initialHeap, initialStatic, initialInitClasses)

        val worklist = ArrayDeque<Int>()
        val inWorklist = BooleanArray(n)
        worklist.add(0)
        inWorklist[0] = true

        var mergedReturn: CVal? = null
        var mergedExitHeap: Map<Int, HeapObj>? = null
        var mergedExitStatic: Map<String, CVal>? = null
        var mergedExitInit: Set<String>? = null

        fun mergeInto(targetIdx: Int, state: AbsState) {
            if (targetIdx !in 0 until n) return
            if (visits[targetIdx] >= MAX_VISITS_PER_INS) return
            val existing = inStates[targetIdx]
            val joined = if (existing == null) state else joinAbsState(existing, state)
            if (existing == null || joined != existing) {
                inStates[targetIdx] = joined
                if (!inWorklist[targetIdx]) {
                    worklist.add(targetIdx)
                    inWorklist[targetIdx] = true
                }
            }
        }

        while (worklist.isNotEmpty() && collector.stepBudget > 0) {
            val idx = worklist.removeFirst()
            inWorklist[idx] = false
            val st = inStates[idx] ?: continue
            if (visits[idx] >= MAX_VISITS_PER_INS) continue
            visits[idx]++
            collector.stepBudget--

            val ins = instructions[idx]
            val op = ins.opcode

            // Mutable working copies for this instruction step
            var regs = st.regs
            var heap = st.heap
            var statics = st.staticFields
            var initClasses = st.initializedClasses

            fun setReg(r: Int, v: CVal) {
                regs = regs + (r to v)
            }

            fun getReg(r: Int): CVal = regs[r] ?: CVal.Unknown

            fun ensureClinit(clsType: String) {
                if (clsType in initClasses || DexUtils.isFrameworkClass(clsType)) return
                initClasses = initClasses + clsType
                val clsDef = engine.classIndex[clsType] ?: return
                // Seed encoded static field initializers first
                for (sf in clsDef.staticFields) {
                    val ev = sf.initialValue ?: continue
                    val v = encodedValueToCVal(ev)
                    if (v != CVal.Unknown) {
                        statics = statics + ("$clsType->${sf.name}" to v)
                    }
                }
                val clinit = clsDef.methods.firstOrNull { it.name == "<clinit>" && it.implementation != null }
                if (clinit != null && methodKey(clinit) !in nextCallStack) {
                    val res = interpretMethod(
                        method = clinit,
                        argVals = emptyList(),
                        initialHeap = heap,
                        initialStatic = statics,
                        initialInitClasses = initClasses,
                        callStack = nextCallStack,
                        depth = depth + 1,
                        collector = collector,
                        visitedSinks = visitedSinks,
                        emitSinks = false
                    )
                    heap = res.heap
                    statics = res.staticFields
                    initClasses = res.initializedClasses
                }
            }

            // Handle instruction semantics
            when {
                // Constants
                op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST ||
                    op == Opcode.CONST_HIGH16 -> {
                    val dest = (ins as OneRegisterInstruction).registerA
                    val lit = (ins as NarrowLiteralInstruction).narrowLiteral.toLong()
                    // In Dalvik, `const/4 v0, 0` represents both int 0 and null reference;
                    // Num(0) is treated as compatible with Null in IF_EQZ / null checks.
                    setReg(dest, CVal.Num(lit))
                }
                op == Opcode.CONST_WIDE_16 || op == Opcode.CONST_WIDE_32 ||
                    op == Opcode.CONST_WIDE || op == Opcode.CONST_WIDE_HIGH16 -> {
                    val dest = (ins as OneRegisterInstruction).registerA
                    val lit = (ins as WideLiteralInstruction).wideLiteral
                    setReg(dest, CVal.Num(lit))
                }
                op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO -> {
                    val dest = (ins as OneRegisterInstruction).registerA
                    val str = ((ins as ReferenceInstruction).reference as? StringReference)?.string
                    setReg(dest, if (str != null) CVal.Str(str) else CVal.Unknown)
                }
                op == Opcode.CONST_CLASS -> {
                    val dest = (ins as OneRegisterInstruction).registerA
                    val t = ((ins as ReferenceInstruction).reference as? TypeReference)?.type
                    setReg(dest, if (t != null) CVal.Str(t) else CVal.Unknown)
                }

                // Moves & casts
                DexUtils.isMoveObject(op) || DexUtils.isMoveInt(op) || DexUtils.isMoveWide(op) -> {
                    val two = ins as TwoRegisterInstruction
                    setReg(two.registerA, getReg(two.registerB))
                }
                op == Opcode.CHECK_CAST -> {
                    // Preserves underlying value / concrete runtime object identity
                }
                op == Opcode.INSTANCE_OF -> {
                    val two = ins as TwoRegisterInstruction
                    val targetType = ((ins as ReferenceInstruction).reference as? TypeReference)?.type
                    val v = getReg(two.registerB)
                    val res = evalInstanceOf(v, targetType, heap)
                    setReg(two.registerA, res)
                }

                // Unary numeric ops / casts
                op == Opcode.NEG_INT || op == Opcode.NEG_LONG || op == Opcode.NOT_INT ||
                    op == Opcode.NOT_LONG || DexUtils.isNumericCastOpcode(op) -> {
                    val two = ins as TwoRegisterInstruction
                    setReg(two.registerA, evalUnaryNumeric(op, getReg(two.registerB)))
                }

                // Binary 3-register numeric arithmetic
                op == Opcode.ADD_INT || op == Opcode.SUB_INT || op == Opcode.MUL_INT ||
                    op == Opcode.DIV_INT || op == Opcode.REM_INT || op == Opcode.AND_INT ||
                    op == Opcode.OR_INT || op == Opcode.XOR_INT || op == Opcode.SHL_INT ||
                    op == Opcode.SHR_INT || op == Opcode.USHR_INT ||
                    op == Opcode.ADD_LONG || op == Opcode.SUB_LONG || op == Opcode.MUL_LONG ||
                    op == Opcode.DIV_LONG || op == Opcode.REM_LONG || op == Opcode.AND_LONG ||
                    op == Opcode.OR_LONG || op == Opcode.XOR_LONG || op == Opcode.SHL_LONG ||
                    op == Opcode.SHR_LONG || op == Opcode.USHR_LONG -> {
                    val three = ins as ThreeRegisterInstruction
                    setReg(three.registerA, evalBinaryNumeric(op, getReg(three.registerB), getReg(three.registerC)))
                }

                // Binary 2addr numeric arithmetic
                DexUtils.isTwoAddrArithOpcode(op) -> {
                    val two = ins as TwoRegisterInstruction
                    setReg(two.registerA, evalBinaryNumeric(op, getReg(two.registerA), getReg(two.registerB)))
                }

                // Binary literal arithmetic (add-int/lit8, etc.)
                op == Opcode.ADD_INT_LIT16 || op == Opcode.ADD_INT_LIT8 ||
                    op == Opcode.RSUB_INT || op == Opcode.RSUB_INT_LIT8 ||
                    op == Opcode.MUL_INT_LIT16 || op == Opcode.MUL_INT_LIT8 ||
                    op == Opcode.DIV_INT_LIT16 || op == Opcode.DIV_INT_LIT8 ||
                    op == Opcode.REM_INT_LIT16 || op == Opcode.REM_INT_LIT8 ||
                    op == Opcode.AND_INT_LIT16 || op == Opcode.AND_INT_LIT8 ||
                    op == Opcode.OR_INT_LIT16 || op == Opcode.OR_INT_LIT8 ||
                    op == Opcode.XOR_INT_LIT16 || op == Opcode.XOR_INT_LIT8 ||
                    op == Opcode.SHL_INT_LIT8 || op == Opcode.SHR_INT_LIT8 ||
                    op == Opcode.USHR_INT_LIT8 -> {
                    val two = ins as TwoRegisterInstruction
                    val lit = (ins as NarrowLiteralInstruction).narrowLiteral.toLong()
                    setReg(two.registerA, evalLiteralNumeric(op, getReg(two.registerB), lit))
                }

                op == Opcode.CMP_LONG -> {
                    val three = ins as ThreeRegisterInstruction
                    val a = getReg(three.registerB)
                    val b = getReg(three.registerC)
                    val res = if (a is CVal.Num && b is CVal.Num) {
                        CVal.Num(a.value.compareTo(b.value).toLong())
                    } else CVal.Unknown
                    setReg(three.registerA, res)
                }

                // Allocations
                op == Opcode.NEW_INSTANCE -> {
                    val dest = (ins as OneRegisterInstruction).registerA
                    val type = ((ins as ReferenceInstruction).reference as? TypeReference)?.type ?: "Ljava/lang/Object;"
                    val id = collector.allocId()
                    val prng = when (type) {
                        "Ljava/security/SecureRandom;" -> PrngKind.SECURE
                        "Ljava/util/Random;" -> PrngKind.INSECURE
                        else -> null
                    }
                    heap = heap + (id to HeapObj(concreteType = type, prngKind = prng))
                    setReg(dest, CVal.Obj(id))
                }
                op == Opcode.NEW_ARRAY -> {
                    val two = ins as TwoRegisterInstruction
                    val type = ((ins as ReferenceInstruction).reference as? TypeReference)?.type ?: "[Ljava/lang/Object;"
                    val id = collector.allocId()
                    val mask = if (type == "[B" || type == "[C") ByteOriginMask.ZERO_INIT else 0
                    heap = heap + (id to HeapObj(concreteType = type, byteOriginMask = mask))
                    setReg(two.registerA, CVal.Obj(id))
                }
                op == Opcode.FILLED_NEW_ARRAY || op == Opcode.FILLED_NEW_ARRAY_RANGE -> {
                    val type = ((ins as ReferenceInstruction).reference as? TypeReference)?.type ?: "[Ljava/lang/Object;"
                    val moveRes = DexUtils.getMoveResultRegister(instructions, idx)
                    if (moveRes != null) {
                        val id = collector.allocId()
                        val argCount = DexUtils.getArgCount(ins)
                        val elemFields = HashMap<String, CVal>()
                        var mask = 0
                        for (k in 0 until argCount) {
                            val r = DexUtils.getArgReg(ins, k) ?: continue
                            val v = getReg(r)
                            elemFields["[$k]"] = v
                            if (type == "[B" || type == "[C") {
                                mask = mask or byteOriginOfScalar(v)
                            }
                        }
                        if (mask == 0 && (type == "[B" || type == "[C")) mask = ByteOriginMask.CONSTANT
                        heap = heap + (id to HeapObj(concreteType = type, fields = elemFields, byteOriginMask = mask))
                        setReg(moveRes, CVal.Obj(id))
                    }
                }
                op == Opcode.FILL_ARRAY_DATA -> {
                    val arrReg = (ins as OneRegisterInstruction).registerA
                    val arrVal = getReg(arrReg)
                    val payloadIdx = cfg.instructionIndex(cfg.instructionAddress(idx) + (ins as OffsetInstruction).codeOffset)
                    val payload = instructions.getOrNull(payloadIdx) as? ArrayPayload
                    val elems = payload?.arrayElements.orEmpty()
                    for (id in objIdsOf(arrVal)) {
                        val existing = heap[id] ?: continue
                        val newFields = HashMap(existing.fields)
                        for ((k, num) in elems.withIndex()) {
                            newFields["[$k]"] = CVal.Num(num.toLong())
                        }
                        val strVal = if (existing.concreteType == "[C" && elems.isNotEmpty() && elems.size <= 256) {
                            String(CharArray(elems.size) { elems[it].toInt().toChar() })
                        } else if (existing.concreteType == "[B" && elems.isNotEmpty() && elems.size <= 256) {
                            String(ByteArray(elems.size) { elems[it].toByte() })
                        } else existing.stringContent
                        heap = heap + (id to existing.copy(
                            fields = newFields,
                            byteOriginMask = ByteOriginMask.CONSTANT,
                            stringContent = strVal
                        ))
                    }
                }

                // Array reads / writes
                DexUtils.isAputOpcode(op) -> {
                    val three = ins as ThreeRegisterInstruction
                    val valReg = getReg(three.registerA)
                    val arrVal = getReg(three.registerB)
                    val idxVal = getReg(three.registerC)
                    val idxKey = (idxVal as? CVal.Num)?.let { "[${it.value}]" }
                    val scalarMask = byteOriginOfScalar(valReg)
                    for (id in objIdsOf(arrVal)) {
                        val existing = heap[id] ?: continue
                        val newFields = if (idxKey != null) existing.fields + (idxKey to valReg) else existing.fields
                        val newMask = if (existing.concreteType == "[B" || existing.concreteType == "[C") {
                            // Writing a constant byte into a ZERO_INIT array upgrades it to CONSTANT,
                            // but writing a few constant header bytes (e.g. TLS version bytes) into a
                            // SECURE_RANDOM or UNKNOWN buffer must NOT downgrade it to CONSTANT.
                            val base = existing.byteOriginMask and ByteOriginMask.ZERO_INIT.inv()
                            when {
                                scalarMask == ByteOriginMask.INSECURE_RANDOM -> ByteOriginMask.INSECURE_RANDOM
                                scalarMask == ByteOriginMask.UNKNOWN -> ByteOriginMask.UNKNOWN
                                scalarMask == ByteOriginMask.CONSTANT -> {
                                    if (base == 0 || base == ByteOriginMask.CONSTANT) ByteOriginMask.CONSTANT
                                    else base
                                }
                                else -> base or scalarMask
                            }
                        } else existing.byteOriginMask
                        heap = heap + (id to existing.copy(fields = newFields, byteOriginMask = newMask))
                    }
                }
                DexUtils.isAgetOpcode(op) -> {
                    val three = ins as ThreeRegisterInstruction
                    val arrVal = getReg(three.registerB)
                    val idxVal = getReg(three.registerC)
                    val idxKey = (idxVal as? CVal.Num)?.let { "[${it.value}]" }
                    var out: CVal? = null
                    for (id in objIdsOf(arrVal)) {
                        val obj = heap[id] ?: continue
                        val elem = if (idxKey != null) obj.fields[idxKey] else null
                        val v = elem ?: when {
                            (obj.byteOriginMask and ByteOriginMask.INSECURE_RANDOM) != 0 -> CVal.PrngVal(PrngKind.INSECURE)
                            (obj.byteOriginMask and ByteOriginMask.PREDICTABLE_SEEDED) != 0 -> CVal.PrngVal(PrngKind.PREDICTABLE_SEEDED)
                            else -> CVal.Unknown
                        }
                        out = if (out == null) v else joinCVal(out, v)
                    }
                    setReg(three.registerA, out ?: CVal.Unknown)
                }
                op == Opcode.ARRAY_LENGTH -> {
                    val two = ins as TwoRegisterInstruction
                    setReg(two.registerA, CVal.Unknown)
                }

                // Instance field reads / writes
                DexUtils.isIputOpcode(op) -> {
                    val two = ins as TwoRegisterInstruction
                    val fRef = (ins as ReferenceInstruction).reference as? FieldReference
                    val valC = getReg(two.registerA)
                    val objC = getReg(two.registerB)
                    if (fRef != null) {
                        val fKey = fRef.name
                        for (id in objIdsOf(valC)) {
                            collector.pendingCiphers[id]?.escaped = true
                            collector.pendingDigests[id]?.escaped = true
                        }
                        for (id in objIdsOf(objC)) {
                            val existing = heap[id] ?: continue
                            heap = heap + (id to existing.copy(fields = existing.fields + (fKey to valC)))
                        }
                    }
                }
                DexUtils.isIgetOpcode(op) -> {
                    val two = ins as TwoRegisterInstruction
                    val fRef = (ins as ReferenceInstruction).reference as? FieldReference
                    val objC = getReg(two.registerB)
                    var out: CVal? = null
                    if (fRef != null) {
                        val fKey = fRef.name
                        for (id in objIdsOf(objC)) {
                            val obj = heap[id] ?: continue
                            val fv = obj.fields[fKey] ?: CVal.Unknown
                            out = if (out == null) fv else joinCVal(out, fv)
                        }
                    }
                    setReg(two.registerA, out ?: CVal.Unknown)
                }

                // Static field reads / writes
                DexUtils.isSputOpcode(op) -> {
                    val one = ins as OneRegisterInstruction
                    val fRef = (ins as ReferenceInstruction).reference as? FieldReference
                    if (fRef != null) {
                        val v = getReg(one.registerA)
                        for (id in objIdsOf(v)) {
                            collector.pendingCiphers[id]?.escaped = true
                            collector.pendingDigests[id]?.escaped = true
                        }
                        statics = statics + ("${fRef.definingClass}->${fRef.name}" to v)
                    }
                }
                DexUtils.isSgetOpcode(op) -> {
                    val one = ins as OneRegisterInstruction
                    val fRef = (ins as ReferenceInstruction).reference as? FieldReference
                    if (fRef != null) {
                        ensureClinit(fRef.definingClass)
                        val key = "${fRef.definingClass}->${fRef.name}"
                        val v = statics[key] ?: resolveExternalStaticField(fRef, collector)?.also { (cv, hObj) ->
                            if (hObj != null && cv is CVal.Obj) {
                                heap = heap + (cv.id to hObj)
                            }
                            statics = statics + (key to cv)
                        }?.first ?: CVal.Unknown
                        setReg(one.registerA, v)
                    }
                }

                // Invocations
                DexUtils.isInvokeOpcode(op) -> {
                    val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference
                    if (ref != null) {
                        val isStaticInvoke = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE
                        val invokeArgs = extractInvokeArgs(ins, ref, isStaticInvoke, regs)
                        val moveRes = DexUtils.getMoveResultRegister(instructions, idx)

                        // Mark any Cipher passed into an external/unknown method as escaped
                        val dc = ref.definingClass
                        val mn = ref.name

                        val handled = handleCryptoOrStdlibInvoke(
                            method = method,
                            dc = dc,
                            mn = mn,
                            ref = ref,
                            isStaticInvoke = isStaticInvoke,
                            invokeArgs = invokeArgs,
                            moveRes = moveRes,
                            heap = heap,
                            statics = statics,
                            collector = collector,
                            emitSinks = emitSinks,
                            onHeapUpdate = { heap = it },
                            onRegUpdate = { r, v -> setReg(r, v) }
                        )

                        if (!handled) {
                            if (!DexUtils.isFrameworkClass(dc)) {
                                // App callee: resolve via concrete receiver type when known (virtual dispatch)
                                val recvConcrete = if (!isStaticInvoke) {
                                    concreteTypeOfSingle(invokeArgs.firstOrNull(), heap)
                                } else null
                                val target = (if (recvConcrete != null && !DexUtils.isFrameworkClass(recvConcrete)) {
                                    engine.resolveMethod(recvConcrete, mn, ref.parameterTypes)
                                } else null) ?: engine.resolveMethod(dc, mn, ref.parameterTypes)

                                if (target?.implementation != null && methodKey(target) !in nextCallStack && depth < MAX_CALL_DEPTH) {
                                    val res = interpretMethod(
                                        method = target,
                                        argVals = invokeArgs,
                                        initialHeap = heap,
                                        initialStatic = statics,
                                        initialInitClasses = initClasses,
                                        callStack = nextCallStack,
                                        depth = depth + 1,
                                        collector = collector,
                                        visitedSinks = visitedSinks,
                                        emitSinks = emitSinks
                                    )
                                    heap = res.heap
                                    statics = res.staticFields
                                    initClasses = res.initializedClasses
                                    if (moveRes != null) {
                                        setReg(moveRes, res.returnVal)
                                    }
                                } else {
                                    // Unresolved / abstract / depth-capped app method: mark escaped ciphers & byte[] buffers
                                    for (a in invokeArgs) {
                                        for (id in objIdsOf(a)) {
                                            collector.pendingCiphers[id]?.escaped = true
                                            collector.pendingDigests[id]?.escaped = true
                                            val obj = heap[id]
                                            if (obj != null && (obj.concreteType == "[B" || obj.concreteType == "[C")) {
                                                heap = heap + (id to obj.copy(byteOriginMask = ByteOriginMask.UNKNOWN))
                                            }
                                        }
                                    }
                                    if (moveRes != null) setReg(moveRes, CVal.Unknown)
                                }
                            } else {
                                // Unmodeled framework call:
                                // 1. Mark any Cipher argument as escaped
                                // 2. Any byte[]/char[] passed to a non-read-only framework method (e.g., InputStream.read(buf),
                                //    ByteBuffer.get(buf), DataInput.readFully(buf)) may be mutated with runtime data -> UNKNOWN
                                val isPureByteReader = isPureFrameworkByteReader(dc, mn)
                                for (a in invokeArgs) {
                                    for (id in objIdsOf(a)) {
                                        collector.pendingCiphers[id]?.escaped = true
                                        collector.pendingDigests[id]?.escaped = true
                                        if (!isPureByteReader) {
                                            val obj = heap[id]
                                            if (obj != null && (obj.concreteType == "[B" || obj.concreteType == "[C")) {
                                                heap = heap + (id to obj.copy(byteOriginMask = ByteOriginMask.UNKNOWN))
                                            }
                                        }
                                    }
                                }
                                if (moveRes != null) setReg(moveRes, CVal.Unknown)
                            }
                        }
                    }
                }

                // Returns
                op == Opcode.RETURN_VOID -> {
                    mergedExitHeap = if (mergedExitHeap == null) heap else joinHeap(mergedExitHeap!!, heap)
                    mergedExitStatic = if (mergedExitStatic == null) statics else joinStringCValMap(mergedExitStatic!!, statics)
                    mergedExitInit = if (mergedExitInit == null) initClasses else (mergedExitInit!! intersect initClasses)
                }
                op == Opcode.RETURN || op == Opcode.RETURN_WIDE || op == Opcode.RETURN_OBJECT -> {
                    val retVal = getReg((ins as OneRegisterInstruction).registerA)
                    if (op == Opcode.RETURN_OBJECT) {
                        for (id in objIdsOf(retVal)) {
                            collector.pendingCiphers[id]?.escaped = true
                            collector.pendingDigests[id]?.escaped = true
                        }
                    }
                    mergedReturn = if (mergedReturn == null) retVal else joinCVal(mergedReturn!!, retVal)
                    mergedExitHeap = if (mergedExitHeap == null) heap else joinHeap(mergedExitHeap!!, heap)
                    mergedExitStatic = if (mergedExitStatic == null) statics else joinStringCValMap(mergedExitStatic!!, statics)
                    mergedExitInit = if (mergedExitInit == null) initClasses else (mergedExitInit!! intersect initClasses)
                }

                // Overwrite destination for any other unhandled instruction that writes registerA
                else -> {
                    if (DexUtils.writesNewValue(op) && ins is OneRegisterInstruction &&
                        op != Opcode.MOVE_RESULT && op != Opcode.MOVE_RESULT_WIDE && op != Opcode.MOVE_RESULT_OBJECT
                    ) {
                        setReg(ins.registerA, CVal.Unknown)
                    }
                }
            }

            // Compute path-sensitive successor edges
            val outState = AbsState(regs, heap, statics, initClasses)
            when {
                op == Opcode.RETURN_VOID || op == Opcode.RETURN ||
                    op == Opcode.RETURN_WIDE || op == Opcode.RETURN_OBJECT ||
                    op == Opcode.THROW -> {
                    // No normal fall-through; explicit THROW goes to matching catch handler if any
                    if (op == Opcode.THROW) {
                        for (succ in cfg.normalSuccessors[idx]) {
                            mergeInto(succ, outState)
                        }
                    }
                }

                op == Opcode.GOTO || op == Opcode.GOTO_16 || op == Opcode.GOTO_32 -> {
                    val target = cfg.instructionIndex(cfg.instructionAddress(idx) + (ins as OffsetInstruction).codeOffset)
                    mergeInto(target, outState)
                }

                op == Opcode.IF_EQ || op == Opcode.IF_NE || op == Opcode.IF_LT ||
                    op == Opcode.IF_GE || op == Opcode.IF_GT || op == Opcode.IF_LE -> {
                    val two = ins as TwoRegisterInstruction
                    val target = cfg.instructionIndex(cfg.instructionAddress(idx) + (ins as OffsetInstruction).codeOffset)
                    val fallthrough = idx + 1
                    val cond = evalTwoRegBranch(op, two.registerA, two.registerB, getReg(two.registerA), getReg(two.registerB))
                    if (cond != false) mergeInto(target, outState)
                    if (cond != true) mergeInto(fallthrough, outState)
                }

                op == Opcode.IF_EQZ || op == Opcode.IF_NEZ || op == Opcode.IF_LTZ ||
                    op == Opcode.IF_GEZ || op == Opcode.IF_GTZ || op == Opcode.IF_LEZ -> {
                    val one = ins as OneRegisterInstruction
                    val target = cfg.instructionIndex(cfg.instructionAddress(idx) + (ins as OffsetInstruction).codeOffset)
                    val fallthrough = idx + 1
                    val cond = evalZeroBranch(op, getReg(one.registerA))
                    if (cond != false) mergeInto(target, outState)
                    if (cond != true) mergeInto(fallthrough, outState)
                }

                op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH -> {
                    val one = ins as OneRegisterInstruction
                    val regVal = getReg(one.registerA)
                    val payloadIdx = cfg.instructionIndex(cfg.instructionAddress(idx) + (ins as OffsetInstruction).codeOffset)
                    val payload = instructions.getOrNull(payloadIdx)
                    val baseAddr = cfg.instructionAddress(idx)
                    if (regVal is CVal.Num && (payload is PackedSwitchPayload || payload is SparseSwitchPayload)) {
                        val key = regVal.value.toInt()
                        val elems = when (payload) {
                            is PackedSwitchPayload -> payload.switchElements
                            is SparseSwitchPayload -> payload.switchElements
                            else -> emptyList()
                        }
                        val match = elems.firstOrNull { it.key == key }
                        if (match != null) {
                            mergeInto(cfg.instructionIndex(baseAddr + match.offset), outState)
                        } else {
                            mergeInto(idx + 1, outState)
                        }
                    } else {
                        for (succ in cfg.normalSuccessors[idx]) {
                            mergeInto(succ, outState)
                        }
                    }
                }

                else -> {
                    for (succ in cfg.normalSuccessors[idx]) {
                        mergeInto(succ, outState)
                    }
                }
            }
        }

        return CallResult(
            returnVal = mergedReturn ?: CVal.Unknown,
            heap = mergedExitHeap ?: initialHeap,
            staticFields = mergedExitStatic ?: initialStatic,
            initializedClasses = mergedExitInit ?: initialInitClasses
        )
    }

    /**
     * Handles cryptographic APIs, PRNG operations, standard library strings/builders/collections/boxing,
     * and HTTP auth-header PRNG sinks. Returns true if the invocation was fully modeled.
     */
    private fun handleCryptoOrStdlibInvoke(
        method: DexBackedMethod,
        dc: String,
        mn: String,
        ref: MethodReference,
        isStaticInvoke: Boolean,
        invokeArgs: List<CVal>,
        moveRes: Int?,
        heap: Map<Int, HeapObj>,
        statics: Map<String, CVal>,
        collector: RunCollector,
        emitSinks: Boolean,
        onHeapUpdate: (Map<Int, HeapObj>) -> Unit,
        onRegUpdate: (Int, CVal) -> Unit
    ): Boolean {
        val srcCls = method.definingClass
        val srcMethod = method.name

        // -------------------- 1. Cipher --------------------
        if (dc == "Ljavax/crypto/Cipher;") {
            when (mn) {
                "getInstance" -> {
                    val algos = stringsOf(invokeArgs.getOrNull(0), heap)
                    val id = collector.allocId()
                    if (moveRes != null) {
                        onHeapUpdate(heap + (id to HeapObj(concreteType = dc, cryptoAlgos = algos)))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    if (emitSinks && algos.isNotEmpty()) {
                        collector.pendingCiphers[id] = PendingCipherSite(srcCls, srcMethod, algos)
                    }
                    return true
                }
                "init" -> {
                    val cipherVal = invokeArgs.getOrNull(0)
                    val modeVal = invokeArgs.getOrNull(1)
                    val modeNums = numsOf(modeVal)
                    val isStrictlyDecrypt = modeNums.isNotEmpty() && modeNums.all { it == 2L }
                    for (cid in objIdsOf(cipherVal)) {
                        collector.pendingCiphers[cid]?.let { site ->
                            site.used = true
                            collector.cipherUsedMethods.add("${site.classType}->${site.methodName}")
                        }
                    }
                    // Track mode on any IvParameterSpec / GCMParameterSpec argument
                    for (k in 2 until invokeArgs.size) {
                        for (pid in objIdsOf(invokeArgs[k])) {
                            collector.pendingIvs[pid]?.let { ivSite ->
                                if (isStrictlyDecrypt) {
                                    ivSite.usedInDecryptOnly = true
                                } else {
                                    ivSite.usedInEncryptOrOther = true
                                }
                            }
                        }
                    }
                    return true
                }
                "doFinal", "update", "wrap", "unwrap" -> {
                    for (cid in objIdsOf(invokeArgs.getOrNull(0))) {
                        collector.pendingCiphers[cid]?.let { site ->
                            site.used = true
                            collector.cipherUsedMethods.add("${site.classType}->${site.methodName}")
                        }
                    }
                    if (moveRes != null) onRegUpdate(moveRes, CVal.Unknown)
                    return true
                }
            }
        }

        // -------------------- 2. SecretKeySpec --------------------
        if (dc == "Ljavax/crypto/spec/SecretKeySpec;" && mn == "<init>") {
            val keyVal = invokeArgs.getOrNull(1)
            val algParamIdx = ref.parameterTypes.indexOfLast { it.toString() == "Ljava/lang/String;" }
            val algStr = if (algParamIdx >= 0) stringsOf(invokeArgs.getOrNull(1 + algParamIdx), heap).firstOrNull() else null
            val algNote = algStr?.let { " ($it)" } ?: ""
            if (emitSinks) {
                val origin = combinedByteOrigin(keyVal, heap)
                if ((origin and ByteOriginMask.CONSTANT) != 0) {
                    collector.emit(
                        category = "HARDCODED_CRYPTO_KEY",
                        detail = "SecretKeySpec initialized from hardcoded constant key material$algNote",
                        sourceClass = srcCls,
                        sourceMethod = srcMethod
                    )
                }
                if ((origin and ByteOriginMask.INSECURE_RANDOM) != 0) {
                    collector.emit(
                        category = "INSECURE_RANDOM",
                        detail = "Non-cryptographic PRNG output flows into SecretKeySpec()",
                        sourceClass = srcCls,
                        sourceMethod = srcMethod
                    )
                }
            }
            return true
        }

        // -------------------- 3. IvParameterSpec & GCMParameterSpec --------------------
        if (dc == "Ljavax/crypto/spec/IvParameterSpec;" && mn == "<init>") {
            val thisVal = invokeArgs.getOrNull(0)
            val ivVal = invokeArgs.getOrNull(1)
            val origin = combinedByteOrigin(ivVal, heap)
            if (emitSinks) {
                val ids = objIdsOf(thisVal)
                if (ids.isNotEmpty()) {
                    for (id in ids) {
                        collector.pendingIvs[id] = PendingIvSite(srcCls, srcMethod, "IvParameterSpec", origin)
                    }
                } else {
                    emitIvOriginFinding(collector, srcCls, srcMethod, "IvParameterSpec", origin)
                }
            }
            return true
        }
        if (dc == "Ljavax/crypto/spec/GCMParameterSpec;" && mn == "<init>" &&
            ref.parameterTypes.size >= 2 && ref.parameterTypes[1].toString() == "[B"
        ) {
            val thisVal = invokeArgs.getOrNull(0)
            val ivVal = invokeArgs.getOrNull(2)
            val origin = combinedByteOrigin(ivVal, heap)
            if (emitSinks) {
                val ids = objIdsOf(thisVal)
                if (ids.isNotEmpty()) {
                    for (id in ids) {
                        collector.pendingIvs[id] = PendingIvSite(srcCls, srcMethod, "GCMParameterSpec", origin)
                    }
                } else {
                    emitIvOriginFinding(collector, srcCls, srcMethod, "GCMParameterSpec", origin)
                }
            }
            return true
        }

        // -------------------- 4. PBEParameterSpec & PBEKeySpec --------------------
        if (dc == "Ljavax/crypto/spec/PBEParameterSpec;" && mn == "<init>" &&
            ref.parameterTypes.size >= 2 && ref.parameterTypes[0].toString() == "[B"
        ) {
            val saltVal = invokeArgs.getOrNull(1)
            val iterVal = invokeArgs.getOrNull(2)
            if (emitSinks) {
                checkPbeParams(collector, srcCls, srcMethod, "PBEParameterSpec", null, saltVal, iterVal, heap)
            }
            return true
        }
        if (dc == "Ljavax/crypto/spec/PBEKeySpec;" && mn == "<init>") {
            val passVal = invokeArgs.getOrNull(1)
            val saltVal = if (ref.parameterTypes.size >= 2 && ref.parameterTypes[1].toString() == "[B") invokeArgs.getOrNull(2) else null
            val iterVal = if (ref.parameterTypes.size >= 3 && ref.parameterTypes[2].toString() == "I") invokeArgs.getOrNull(3) else null
            if (emitSinks) {
                checkPbeParams(collector, srcCls, srcMethod, "PBEKeySpec", passVal, saltVal, iterVal, heap)
            }
            return true
        }

        // -------------------- 5. KeyPairGenerator & KeyGenerator --------------------
        if (dc == "Ljava/security/KeyPairGenerator;") {
            when (mn) {
                "getInstance" -> {
                    val algos = stringsOf(invokeArgs.getOrNull(0), heap)
                    if (moveRes != null) {
                        val id = collector.allocId()
                        onHeapUpdate(heap + (id to HeapObj(concreteType = dc, cryptoAlgos = algos)))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    return true
                }
                "initialize" -> {
                    if (ref.parameterTypes.firstOrNull()?.toString() == "I") {
                        val kpgAlgos = cryptoAlgosOf(invokeArgs.getOrNull(0), heap)
                        val sizes = numsOf(invokeArgs.getOrNull(1))
                        if (emitSinks && sizes.isNotEmpty()) {
                            checkKeyPairSize(collector, srcCls, srcMethod, kpgAlgos, sizes)
                        }
                    }
                    return true
                }
            }
        }
        if (dc == "Ljavax/crypto/KeyGenerator;") {
            when (mn) {
                "getInstance" -> {
                    val algos = stringsOf(invokeArgs.getOrNull(0), heap)
                    if (moveRes != null) {
                        val id = collector.allocId()
                        onHeapUpdate(heap + (id to HeapObj(concreteType = dc, cryptoAlgos = algos)))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    return true
                }
                "init" -> {
                    if (ref.parameterTypes.firstOrNull()?.toString() == "I") {
                        val kgAlgos = cryptoAlgosOf(invokeArgs.getOrNull(0), heap)
                        val sizes = numsOf(invokeArgs.getOrNull(1))
                        if (emitSinks && sizes.isNotEmpty()) {
                            checkSymmetricKeySize(collector, srcCls, srcMethod, kgAlgos, sizes)
                        }
                    }
                    return true
                }
            }
        }

        // -------------------- 6. SecureRandom & Random PRNGs --------------------
        if (dc == "Ljava/security/SecureRandom;") {
            when (mn) {
                "<init>" -> {
                    val thisIds = objIdsOf(invokeArgs.getOrNull(0))
                    val seedVal = invokeArgs.getOrNull(1)
                    val isConstSeed = seedVal != null && (combinedByteOrigin(seedVal, heap) and ByteOriginMask.CONSTANT) != 0
                    val kind = if (isConstSeed) PrngKind.PREDICTABLE_SEEDED else PrngKind.SECURE
                    var nextHeap = heap
                    for (id in thisIds) {
                        val cur = nextHeap[id] ?: HeapObj(concreteType = dc)
                        nextHeap = nextHeap + (id to cur.copy(concreteType = dc, prngKind = kind))
                    }
                    onHeapUpdate(nextHeap)
                    if (emitSinks && isConstSeed) {
                        collector.emit(
                            category = "PREDICTABLE_PRNG_SEED",
                            detail = "SecureRandom() initialized with hardcoded constant seed",
                            sourceClass = srcCls,
                            sourceMethod = srcMethod
                        )
                    }
                    return true
                }
                "getInstance", "getInstanceStrong" -> {
                    if (moveRes != null) {
                        val id = collector.allocId()
                        onHeapUpdate(heap + (id to HeapObj(concreteType = dc, prngKind = PrngKind.SECURE)))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    return true
                }
                "setSeed" -> {
                    val recvVal = invokeArgs.getOrNull(0)
                    val seedVal = invokeArgs.getOrNull(1)
                    val isConstSeed = isConstantSeedValue(seedVal, heap)
                    if (isConstSeed) {
                        var nextHeap = heap
                        for (id in objIdsOf(recvVal)) {
                            val cur = nextHeap[id] ?: continue
                            nextHeap = nextHeap + (id to cur.copy(prngKind = PrngKind.PREDICTABLE_SEEDED))
                        }
                        onHeapUpdate(nextHeap)
                        if (emitSinks) {
                            collector.emit(
                                category = "PREDICTABLE_PRNG_SEED",
                                detail = "SecureRandom.setSeed() called with hardcoded constant seed",
                                sourceClass = srcCls,
                                sourceMethod = srcMethod
                            )
                        }
                    }
                    return true
                }
            }
        }
        if (dc == "Ljava/util/Random;" && mn == "<init>") {
            var nextHeap = heap
            for (id in objIdsOf(invokeArgs.getOrNull(0))) {
                val cur = nextHeap[id] ?: HeapObj(concreteType = dc)
                // Preserve SecureRandom if called via super.<init>()
                val kind = if (cur.concreteType == "Ljava/security/SecureRandom;" ||
                    engine.isSubclassOf(cur.concreteType, "Ljava/security/SecureRandom;")
                ) PrngKind.SECURE else PrngKind.INSECURE
                nextHeap = nextHeap + (id to cur.copy(prngKind = kind))
            }
            onHeapUpdate(nextHeap)
            return true
        }
        if (dc == "Ljava/util/concurrent/ThreadLocalRandom;" && mn == "current") {
            if (moveRes != null) {
                val id = collector.allocId()
                onHeapUpdate(heap + (id to HeapObj(concreteType = dc, prngKind = PrngKind.INSECURE)))
                onRegUpdate(moveRes, CVal.Obj(id))
            }
            return true
        }
        if ((dc == "Ljava/util/Random;" || dc == "Ljava/security/SecureRandom;" ||
                dc == "Ljava/util/concurrent/ThreadLocalRandom;" || dc == "Lkotlin/random/Random;" ||
                dc == "Lkotlin/random/Random\$Default;")
        ) {
            if (mn == "nextBytes" && invokeArgs.size >= 2) {
                val recvKind = resolvePrngKind(dc, invokeArgs[0], heap)
                val newMask = when (recvKind) {
                    PrngKind.SECURE -> ByteOriginMask.SECURE_RANDOM
                    PrngKind.INSECURE -> ByteOriginMask.INSECURE_RANDOM
                    PrngKind.PREDICTABLE_SEEDED -> ByteOriginMask.PREDICTABLE_SEEDED
                    null -> ByteOriginMask.UNKNOWN
                }
                var nextHeap = heap
                for (bid in objIdsOf(invokeArgs[1])) {
                    val cur = nextHeap[bid] ?: HeapObj(concreteType = "[B")
                    nextHeap = nextHeap + (bid to cur.copy(byteOriginMask = newMask, stringContent = null))
                }
                onHeapUpdate(nextHeap)
                if (moveRes != null) onRegUpdate(moveRes, invokeArgs[1])
                return true
            }
            if (mn == "setSeed" && invokeArgs.size >= 2) {
                // Virtual dispatch of Random.setSeed(long) on a SecureRandom receiver!
                val recvKind = resolvePrngKind(dc, invokeArgs[0], heap)
                if ((recvKind == PrngKind.SECURE || recvKind == PrngKind.PREDICTABLE_SEEDED) &&
                    isConstantSeedValue(invokeArgs[1], heap)
                ) {
                    var nextHeap = heap
                    for (id in objIdsOf(invokeArgs[0])) {
                        val cur = nextHeap[id] ?: continue
                        nextHeap = nextHeap + (id to cur.copy(prngKind = PrngKind.PREDICTABLE_SEEDED))
                    }
                    onHeapUpdate(nextHeap)
                    if (emitSinks) {
                        collector.emit(
                            category = "PREDICTABLE_PRNG_SEED",
                            detail = "SecureRandom.setSeed() called with hardcoded constant seed",
                            sourceClass = srcCls,
                            sourceMethod = srcMethod
                        )
                    }
                }
                return true
            }
            if (mn in PRNG_NUMERIC_METHODS) {
                val recvKind = resolvePrngKind(dc, invokeArgs.getOrNull(0), heap)
                if (moveRes != null) {
                    onRegUpdate(moveRes, if (recvKind != null) CVal.PrngVal(recvKind) else CVal.Unknown)
                }
                return true
            }
        }
        if (dc == "Lkotlin/random/PlatformRandomKt;" && mn == "asKotlinRandom") {
            if (moveRes != null) {
                val arg = invokeArgs.getOrNull(0)
                val kind = resolvePrngKind("Ljava/util/Random;", arg, heap) ?: PrngKind.INSECURE
                val id = collector.allocId()
                onHeapUpdate(heap + (id to HeapObj(concreteType = "Lkotlin/random/Random;", prngKind = kind)))
                onRegUpdate(moveRes, CVal.Obj(id))
            }
            return true
        }
        if ((dc == "Ljava/lang/Math;" || dc == "Ljava/lang/StrictMath;") && mn == "random") {
            if (moveRes != null) onRegUpdate(moveRes, CVal.PrngVal(PrngKind.INSECURE))
            return true
        }
        if (dc == "Ljava/math/BigInteger;") {
            when (mn) {
                "<init>" -> {
                    val lastType = ref.parameterTypes.lastOrNull()?.toString()
                    if (lastType == "Ljava/util/Random;") {
                        val recvKind = resolvePrngKind("Ljava/util/Random;", invokeArgs.lastOrNull(), heap)
                        if (recvKind == PrngKind.INSECURE || recvKind == PrngKind.PREDICTABLE_SEEDED) {
                            val mask = if (recvKind == PrngKind.INSECURE) ByteOriginMask.INSECURE_RANDOM else ByteOriginMask.PREDICTABLE_SEEDED
                            var nextHeap = heap
                            for (id in objIdsOf(invokeArgs.getOrNull(0))) {
                                val cur = nextHeap[id] ?: HeapObj(concreteType = dc)
                                nextHeap = nextHeap + (id to cur.copy(byteOriginMask = mask))
                            }
                            onHeapUpdate(nextHeap)
                        }
                        return true
                    }
                }
                "toString" -> {
                    if (moveRes != null) {
                        val recv = invokeArgs.getOrNull(0)
                        onRegUpdate(
                            moveRes,
                            if (hasInsecurePrngInfluence(recv, heap)) CVal.PrngVal(PrngKind.INSECURE) else CVal.Unknown
                        )
                    }
                    return true
                }
                "toByteArray" -> {
                    if (moveRes != null) {
                        val origin = combinedByteOrigin(invokeArgs.getOrNull(0), heap)
                        val id = collector.allocId()
                        onHeapUpdate(heap + (id to HeapObj(concreteType = "[B", byteOriginMask = origin)))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    return true
                }
            }
        }

        // -------------------- 7. Mac & MessageDigest --------------------
        if (dc == "Ljavax/crypto/Mac;" && mn == "getInstance") {
            val algos = stringsOf(invokeArgs.getOrNull(0), heap)
            if (emitSinks) {
                for (alg in algos) {
                    val norm = alg.uppercase().replace("-", "").replace("_", "")
                    if (norm in WEAK_MAC_ALGORITHMS) {
                        collector.emit(
                            category = "WEAK_CRYPTO_MAC",
                            detail = "Mac.getInstance(\"$alg\") uses broken MAC algorithm",
                            sourceClass = srcCls,
                            sourceMethod = srcMethod
                        )
                    }
                }
            }
            if (moveRes != null) {
                val id = collector.allocId()
                onHeapUpdate(heap + (id to HeapObj(concreteType = dc, cryptoAlgos = algos)))
                onRegUpdate(moveRes, CVal.Obj(id))
            }
            return true
        }
        if (dc == "Ljava/security/MessageDigest;") {
            when (mn) {
                "getInstance" -> {
                    val algos = stringsOf(invokeArgs.getOrNull(0), heap)
                    val id = collector.allocId()
                    if (moveRes != null) {
                        onHeapUpdate(heap + (id to HeapObj(concreteType = dc, cryptoAlgos = algos)))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    if (emitSinks && algos.isNotEmpty()) {
                        collector.pendingDigests[id] = PendingDigestSite(srcCls, srcMethod, algos)
                    }
                    return true
                }
                "update", "digest", "reset" -> {
                    for (did in objIdsOf(invokeArgs.getOrNull(0))) {
                        collector.pendingDigests[did]?.let { site ->
                            site.used = true
                            collector.digestUsedMethods.add("${site.classType}->${site.methodName}")
                        }
                    }
                    if (moveRes != null) onRegUpdate(moveRes, CVal.Unknown)
                    return true
                }
            }
        }

        // -------------------- 8. KeyStore.load(stream, password) --------------------
        if (dc == "Ljava/security/KeyStore;" && mn == "load" && ref.parameterTypes.size == 2 &&
            ref.parameterTypes[0].toString() == "Ljava/io/InputStream;" &&
            ref.parameterTypes[1].toString() == "[C"
        ) {
            val streamVal = invokeArgs.getOrNull(1)
            val passVal = invokeArgs.getOrNull(2)
            // Exclude KeyStore.load(null, ...) (e.g. AndroidKeyStore) and KeyStore.load(stream, null)
            val streamIsDefinitelyNull = streamVal is CVal.Null || (streamVal is CVal.Num && streamVal.value == 0L)
            val passIsNull = passVal == null || passVal is CVal.Null || (passVal is CVal.Num && passVal.value == 0L)
            if (emitSinks && !streamIsDefinitelyNull && !passIsNull) {
                val origin = combinedByteOrigin(passVal, heap)
                if ((origin and ByteOriginMask.CONSTANT) != 0) {
                    collector.emit(
                        category = "HARDCODED_CRYPTO_KEY",
                        detail = "KeyStore.load() uses hardcoded constant password",
                        sourceClass = srcCls,
                        sourceMethod = srcMethod
                    )
                }
            }
            return true
        }

        // -------------------- 9. HTTP Auth/Session Header PRNG Sink --------------------
        if (isHttpHeaderSetter(dc, mn, ref.parameterTypes)) {
            val headerNames = stringsOf(invokeArgs.getOrNull(1), heap)
            val valArg = invokeArgs.getOrNull(2)
            if (emitSinks && headerNames.any { it.lowercase() in HTTP_AUTH_SESSION_HEADERS }) {
                val headerName = headerNames.first { it.lowercase() in HTTP_AUTH_SESSION_HEADERS }
                if (hasInsecurePrngInfluence(valArg, heap)) {
                    collector.emit(
                        category = "INSECURE_RANDOM",
                        detail = "Non-cryptographic PRNG output flows into HTTP \"$headerName\" header (${DexUtils.shortClassName(dc)}.$mn())",
                        sourceClass = srcCls,
                        sourceMethod = srcMethod
                    )
                }
            }
            return true
        }

        // -------------------- 10. Standard Library String / Char[] / Byte[] / Collections / Boxing --------------------
        return handleStdlibInvoke(
            dc = dc,
            mn = mn,
            ref = ref,
            invokeArgs = invokeArgs,
            moveRes = moveRes,
            heap = heap,
            collector = collector,
            onHeapUpdate = onHeapUpdate,
            onRegUpdate = onRegUpdate
        )
    }

    private fun handleStdlibInvoke(
        dc: String,
        mn: String,
        ref: MethodReference,
        invokeArgs: List<CVal>,
        moveRes: Int?,
        heap: Map<Int, HeapObj>,
        collector: RunCollector,
        onHeapUpdate: (Map<Int, HeapObj>) -> Unit,
        onRegUpdate: (Int, CVal) -> Unit
    ): Boolean {
        // String operations
        if (dc == "Ljava/lang/String;") {
            when (mn) {
                "<init>" -> {
                    val thisIds = objIdsOf(invokeArgs.getOrNull(0))
                    val arg = invokeArgs.getOrNull(1)
                    val strs = stringsOf(arg, heap)
                    val origin = combinedByteOrigin(arg, heap)
                    var nextHeap = heap
                    for (id in thisIds) {
                        val cur = nextHeap[id] ?: HeapObj(concreteType = dc)
                        nextHeap = nextHeap + (id to cur.copy(
                            stringContent = strs.singleOrNull(),
                            byteOriginMask = origin
                        ))
                    }
                    onHeapUpdate(nextHeap)
                    return true
                }
                "getBytes" -> {
                    if (moveRes != null) {
                        val recv = invokeArgs.getOrNull(0)
                        val strs = stringsOf(recv, heap)
                        val origin = when {
                            hasInsecurePrngInfluence(recv, heap) -> ByteOriginMask.INSECURE_RANDOM
                            strs.isNotEmpty() -> ByteOriginMask.CONSTANT
                            (combinedByteOrigin(recv, heap) and ByteOriginMask.CONSTANT) != 0 -> ByteOriginMask.CONSTANT
                            else -> ByteOriginMask.UNKNOWN
                        }
                        val id = collector.allocId()
                        onHeapUpdate(heap + (id to HeapObj(
                            concreteType = "[B",
                            byteOriginMask = origin,
                            stringContent = strs.singleOrNull()
                        )))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    return true
                }
                "toCharArray" -> {
                    if (moveRes != null) {
                        val recv = invokeArgs.getOrNull(0)
                        val strs = stringsOf(recv, heap)
                        val origin = when {
                            hasInsecurePrngInfluence(recv, heap) -> ByteOriginMask.INSECURE_RANDOM
                            strs.isNotEmpty() -> ByteOriginMask.CONSTANT
                            (combinedByteOrigin(recv, heap) and ByteOriginMask.CONSTANT) != 0 -> ByteOriginMask.CONSTANT
                            else -> ByteOriginMask.UNKNOWN
                        }
                        val id = collector.allocId()
                        onHeapUpdate(heap + (id to HeapObj(
                            concreteType = "[C",
                            byteOriginMask = origin,
                            stringContent = strs.singleOrNull()
                        )))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    return true
                }
                "valueOf" -> {
                    if (moveRes != null) {
                        val arg = invokeArgs.getOrNull(0)
                        val res = when {
                            arg == null -> CVal.Unknown
                            arg is CVal.Str -> arg
                            arg is CVal.Num -> CVal.Str(arg.value.toString())
                            arg is CVal.PrngVal -> arg
                            hasInsecurePrngInfluence(arg, heap) -> CVal.PrngVal(PrngKind.INSECURE)
                            else -> {
                                val strs = stringsOf(arg, heap)
                                when (strs.size) {
                                    0 -> CVal.Unknown
                                    1 -> CVal.Str(strs.first())
                                    else -> CVal.Multi(strs.map { CVal.Str(it) }.toSet())
                                }
                            }
                        }
                        onRegUpdate(moveRes, res)
                    }
                    return true
                }
                "equals", "equalsIgnoreCase" -> {
                    if (moveRes != null) {
                        val a = stringsOf(invokeArgs.getOrNull(0), heap)
                        val b = stringsOf(invokeArgs.getOrNull(1), heap)
                        val res = if (a.size == 1 && b.size == 1) {
                            val eq = if (mn == "equalsIgnoreCase") a.first().equals(b.first(), ignoreCase = true) else a.first() == b.first()
                            CVal.Num(if (eq) 1L else 0L)
                        } else CVal.Unknown
                        onRegUpdate(moveRes, res)
                    }
                    return true
                }
                "isEmpty" -> {
                    if (moveRes != null) {
                        val a = stringsOf(invokeArgs.getOrNull(0), heap)
                        val res = if (a.size == 1) CVal.Num(if (a.first().isEmpty()) 1L else 0L) else CVal.Unknown
                        onRegUpdate(moveRes, res)
                    }
                    return true
                }
                "length" -> {
                    if (moveRes != null) {
                        val a = stringsOf(invokeArgs.getOrNull(0), heap)
                        val res = if (a.size == 1) CVal.Num(a.first().length.toLong()) else CVal.Unknown
                        onRegUpdate(moveRes, res)
                    }
                    return true
                }
                "charAt" -> {
                    if (moveRes != null) {
                        val recv = invokeArgs.getOrNull(0)
                        val idxArg = invokeArgs.getOrNull(1)
                        val res = when {
                            hasInsecurePrngInfluence(recv, heap) || hasInsecurePrngInfluence(idxArg, heap) ->
                                CVal.PrngVal(PrngKind.INSECURE)
                            idxArg is CVal.Num -> {
                                val s = stringsOf(recv, heap).singleOrNull()
                                val i = idxArg.value.toInt()
                                if (s != null && i in s.indices) CVal.Num(s[i].code.toLong()) else CVal.Unknown
                            }
                            else -> CVal.Unknown
                        }
                        onRegUpdate(moveRes, res)
                    }
                    return true
                }
                "toUpperCase", "toLowerCase", "trim", "toString" -> {
                    if (moveRes != null) {
                        val recv = invokeArgs.getOrNull(0)
                        if (hasInsecurePrngInfluence(recv, heap)) {
                            onRegUpdate(moveRes, CVal.PrngVal(PrngKind.INSECURE))
                        } else {
                            val strs = stringsOf(recv, heap).map {
                                when (mn) {
                                    "toUpperCase" -> it.uppercase()
                                    "toLowerCase" -> it.lowercase()
                                    "trim" -> it.trim()
                                    else -> it
                                }
                            }.toSet()
                            onRegUpdate(moveRes, cValFromStrings(strs))
                        }
                    }
                    return true
                }
                "concat" -> {
                    if (moveRes != null) {
                        val a = invokeArgs.getOrNull(0)
                        val b = invokeArgs.getOrNull(1)
                        if (hasInsecurePrngInfluence(a, heap) || hasInsecurePrngInfluence(b, heap)) {
                            onRegUpdate(moveRes, CVal.PrngVal(PrngKind.INSECURE))
                        } else {
                            val sa = stringsOf(a, heap)
                            val sb = stringsOf(b, heap)
                            val out = if (sa.isNotEmpty() && sb.isNotEmpty() && sa.size * sb.size <= MAX_MULTI) {
                                sa.flatMap { x -> sb.map { y -> x + y } }.toSet()
                            } else emptySet()
                            onRegUpdate(moveRes, cValFromStrings(out))
                        }
                    }
                    return true
                }
                "substring" -> {
                    if (moveRes != null) {
                        val sa = stringsOf(invokeArgs.getOrNull(0), heap)
                        val start = (invokeArgs.getOrNull(1) as? CVal.Num)?.value?.toInt()
                        val end = (invokeArgs.getOrNull(2) as? CVal.Num)?.value?.toInt()
                        val out = if (sa.size == 1 && start != null) {
                            val s = sa.first()
                            val sub = runCatching {
                                if (end != null) s.substring(start, end) else s.substring(start)
                            }.getOrNull()
                            if (sub != null) setOf(sub) else emptySet()
                        } else emptySet()
                        onRegUpdate(moveRes, cValFromStrings(out))
                    }
                    return true
                }
                "replace" -> {
                    if (moveRes != null) {
                        val sa = stringsOf(invokeArgs.getOrNull(0), heap)
                        val s1 = stringsOf(invokeArgs.getOrNull(1), heap)
                        val s2 = stringsOf(invokeArgs.getOrNull(2), heap)
                        val out = if (sa.size == 1 && s1.size == 1 && s2.size == 1) {
                            setOf(sa.first().replace(s1.first(), s2.first()))
                        } else emptySet()
                        onRegUpdate(moveRes, cValFromStrings(out))
                    }
                    return true
                }
            }
        }

        // StringBuilder / StringBuffer
        if (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") {
            when (mn) {
                "<init>" -> {
                    val arg = invokeArgs.getOrNull(1)
                    val initStr = if (arg == null) "" else stringsOf(arg, heap).singleOrNull()
                    val prngMask = if (hasInsecurePrngInfluence(arg, heap)) ByteOriginMask.INSECURE_RANDOM else 0
                    var nextHeap = heap
                    for (id in objIdsOf(invokeArgs.getOrNull(0))) {
                        val cur = nextHeap[id] ?: HeapObj(concreteType = dc)
                        nextHeap = nextHeap + (id to cur.copy(stringContent = initStr, byteOriginMask = prngMask))
                    }
                    onHeapUpdate(nextHeap)
                    return true
                }
                "append" -> {
                    val recv = invokeArgs.getOrNull(0)
                    val arg = invokeArgs.getOrNull(1)
                    val argStr = when (arg) {
                        is CVal.Str -> arg.value
                        is CVal.Num -> arg.value.toString()
                        else -> stringsOf(arg, heap).singleOrNull()
                    }
                    val argPrng = hasInsecurePrngInfluence(arg, heap)
                    var nextHeap = heap
                    for (id in objIdsOf(recv)) {
                        val cur = nextHeap[id] ?: HeapObj(concreteType = dc)
                        val nextStr = if (cur.stringContent != null && argStr != null && !argPrng &&
                            cur.stringContent.length + argStr.length <= 256
                        ) cur.stringContent + argStr else null
                        val nextMask = if (argPrng) (cur.byteOriginMask or ByteOriginMask.INSECURE_RANDOM) else cur.byteOriginMask
                        nextHeap = nextHeap + (id to cur.copy(stringContent = nextStr, byteOriginMask = nextMask))
                    }
                    onHeapUpdate(nextHeap)
                    if (moveRes != null) onRegUpdate(moveRes, recv ?: CVal.Unknown)
                    return true
                }
                "toString" -> {
                    if (moveRes != null) {
                        val recv = invokeArgs.getOrNull(0)
                        if (hasInsecurePrngInfluence(recv, heap)) {
                            onRegUpdate(moveRes, CVal.PrngVal(PrngKind.INSECURE))
                        } else {
                            onRegUpdate(moveRes, cValFromStrings(stringsOf(recv, heap)))
                        }
                    }
                    return true
                }
            }
        }

        // Numeric wrapper formatting (Integer.toHexString / Long.toHexString / toString) & Boxing/Unboxing
        if (dc in BOXED_PRIMITIVE_CLASSES) {
            when (mn) {
                "<init>" -> {
                    val arg = invokeArgs.getOrNull(1) ?: CVal.Unknown
                    var nextHeap = heap
                    for (id in objIdsOf(invokeArgs.getOrNull(0))) {
                        val cur = nextHeap[id] ?: HeapObj(concreteType = dc)
                        nextHeap = nextHeap + (id to cur.copy(fields = cur.fields + ("value" to arg)))
                    }
                    onHeapUpdate(nextHeap)
                    return true
                }
                "valueOf" -> {
                    if (moveRes != null) {
                        val arg = invokeArgs.getOrNull(0) ?: CVal.Unknown
                        val id = collector.allocId()
                        onHeapUpdate(heap + (id to HeapObj(concreteType = dc, fields = mapOf("value" to arg))))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    return true
                }
                "byteValue", "shortValue", "intValue", "longValue", "charValue", "booleanValue" -> {
                    if (moveRes != null) {
                        var out: CVal? = null
                        for (id in objIdsOf(invokeArgs.getOrNull(0))) {
                            val v = heap[id]?.fields?.get("value") ?: CVal.Unknown
                            out = if (out == null) v else joinCVal(out, v)
                        }
                        onRegUpdate(moveRes, out ?: CVal.Unknown)
                    }
                    return true
                }
                "toString", "toHexString", "toUnsignedString" -> {
                    if (moveRes != null) {
                        val arg = if (invokeArgs.size == 1) invokeArgs[0] else invokeArgs.getOrNull(0)
                        val v = if (arg is CVal.Obj) heap[arg.id]?.fields?.get("value") ?: arg else arg
                        val res = when (v) {
                            is CVal.PrngVal -> v
                            is CVal.Num -> CVal.Str(
                                if (mn == "toHexString") java.lang.Long.toHexString(v.value) else v.value.toString()
                            )
                            else -> CVal.Unknown
                        }
                        onRegUpdate(moveRes, res)
                    }
                    return true
                }
                "parseByte", "parseShort", "parseInt", "parseLong" -> {
                    if (moveRes != null) {
                        val s = stringsOf(invokeArgs.getOrNull(0), heap).singleOrNull()
                        val parsed = s?.toLongOrNull()
                        onRegUpdate(moveRes, if (parsed != null) CVal.Num(parsed) else CVal.Unknown)
                    }
                    return true
                }
            }
        }

        // Android Context / Resources getString(resId) / getText(resId) lookup from resources.arsc
        if ((mn == "getString" || mn == "getText") &&
            ref.parameterTypes.size == 1 && ref.parameterTypes[0].toString() == "I" &&
            (dc == "Landroid/content/Context;" || dc == "Landroid/content/res/Resources;" ||
                engine.isSubclassOf(dc, "Landroid/content/Context;") ||
                engine.isSubclassOf(dc, "Landroid/content/res/Resources;"))
        ) {
            if (moveRes != null) {
                val resIds = numsOf(invokeArgs.getOrNull(1))
                val resolved = resIds.mapNotNullTo(linkedSetOf()) { engine.resourceStringsById[it.toInt()] }
                if (resolved.isNotEmpty()) {
                    onRegUpdate(moveRes, cValFromStrings(resolved))
                    return true
                }
            }
        }

        // Arrays.copyOf / Arrays.copyOfRange / array.clone / System.arraycopy
        if (dc == "Ljava/util/Arrays;" && (mn == "copyOf" || mn == "copyOfRange")) {
            if (moveRes != null) {
                val src = invokeArgs.getOrNull(0)
                val srcObjs = objIdsOf(src).mapNotNull { heap[it] }
                val origin = combinedByteOrigin(src, heap)
                val id = collector.allocId()
                onHeapUpdate(heap + (id to HeapObj(
                    concreteType = srcObjs.firstOrNull()?.concreteType ?: "[B",
                    byteOriginMask = origin,
                    stringContent = srcObjs.singleOrNull()?.stringContent
                )))
                onRegUpdate(moveRes, CVal.Obj(id))
            }
            return true
        }
        if (dc.startsWith("[") && mn == "clone") {
            if (moveRes != null) {
                val src = invokeArgs.getOrNull(0)
                val srcObj = objIdsOf(src).singleOrNull()?.let { heap[it] }
                val id = collector.allocId()
                onHeapUpdate(heap + (id to (srcObj ?: HeapObj(concreteType = dc, byteOriginMask = combinedByteOrigin(src, heap)))))
                onRegUpdate(moveRes, CVal.Obj(id))
            }
            return true
        }
        if (dc == "Ljava/lang/System;" && mn == "arraycopy" && invokeArgs.size >= 5) {
            val srcOrigin = combinedByteOrigin(invokeArgs[0], heap)
            var nextHeap = heap
            for (dstId in objIdsOf(invokeArgs[2])) {
                val cur = nextHeap[dstId] ?: continue
                nextHeap = nextHeap + (dstId to cur.copy(byteOriginMask = srcOrigin))
            }
            onHeapUpdate(nextHeap)
            return true
        }

        // Base64 decode / encode
        if ((dc == "Landroid/util/Base64;" || dc == "Ljava/util/Base64\$Decoder;") && mn == "decode") {
            if (moveRes != null) {
                val argIdx = if (dc == "Landroid/util/Base64;") 0 else 1
                val arg = invokeArgs.getOrNull(argIdx)
                val isConst = stringsOf(arg, heap).isNotEmpty() || (combinedByteOrigin(arg, heap) and ByteOriginMask.CONSTANT) != 0
                val id = collector.allocId()
                onHeapUpdate(heap + (id to HeapObj(
                    concreteType = "[B",
                    byteOriginMask = if (isConst) ByteOriginMask.CONSTANT else ByteOriginMask.UNKNOWN
                )))
                onRegUpdate(moveRes, CVal.Obj(id))
            }
            return true
        }
        if ((dc == "Landroid/util/Base64;" || dc == "Ljava/util/Base64\$Encoder;") &&
            (mn == "encodeToString" || mn == "encode")
        ) {
            if (moveRes != null) {
                val argIdx = if (dc == "Landroid/util/Base64;") 0 else 1
                val arg = invokeArgs.getOrNull(argIdx)
                if (hasInsecurePrngInfluence(arg, heap)) {
                    onRegUpdate(moveRes, CVal.PrngVal(PrngKind.INSECURE))
                } else {
                    onRegUpdate(moveRes, CVal.Unknown)
                }
            }
            return true
        }

        // ByteBuffer wrap / allocate / put* / array
        if (dc == "Ljava/nio/ByteBuffer;") {
            when (mn) {
                "allocate", "allocateDirect" -> {
                    if (moveRes != null) {
                        val id = collector.allocId()
                        onHeapUpdate(heap + (id to HeapObj(concreteType = dc, byteOriginMask = ByteOriginMask.ZERO_INIT)))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    return true
                }
                "wrap" -> {
                    if (moveRes != null) {
                        val origin = combinedByteOrigin(invokeArgs.getOrNull(0), heap)
                        val id = collector.allocId()
                        onHeapUpdate(heap + (id to HeapObj(concreteType = dc, byteOriginMask = origin)))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    return true
                }
                "put", "putInt", "putLong", "putShort", "putDouble", "putFloat" -> {
                    val recv = invokeArgs.getOrNull(0)
                    val arg = invokeArgs.lastOrNull()
                    val argOrigin = when {
                        hasInsecurePrngInfluence(arg, heap) -> ByteOriginMask.INSECURE_RANDOM
                        arg is CVal.Num -> ByteOriginMask.CONSTANT
                        else -> combinedByteOrigin(arg, heap)
                    }
                    var nextHeap = heap
                    for (id in objIdsOf(recv)) {
                        val cur = nextHeap[id] ?: continue
                        val base = cur.byteOriginMask and ByteOriginMask.ZERO_INIT.inv()
                        nextHeap = nextHeap + (id to cur.copy(byteOriginMask = base or argOrigin))
                    }
                    onHeapUpdate(nextHeap)
                    if (moveRes != null) onRegUpdate(moveRes, recv ?: CVal.Unknown)
                    return true
                }
                "array" -> {
                    if (moveRes != null) {
                        val origin = combinedByteOrigin(invokeArgs.getOrNull(0), heap)
                        val id = collector.allocId()
                        onHeapUpdate(heap + (id to HeapObj(concreteType = "[B", byteOriginMask = origin)))
                        onRegUpdate(moveRes, CVal.Obj(id))
                    }
                    return true
                }
            }
        }

        // Map (HashMap / LinkedHashMap / ConcurrentHashMap / TreeMap)
        if (dc in MAP_CLASSES) {
            when (mn) {
                "<init>" -> return true
                "put" -> {
                    val recv = invokeArgs.getOrNull(0)
                    val keys = stringsOf(invokeArgs.getOrNull(1), heap)
                    val value = invokeArgs.getOrNull(2) ?: CVal.Unknown
                    if (keys.size == 1) {
                        val k = keys.first()
                        var nextHeap = heap
                        for (id in objIdsOf(recv)) {
                            val cur = nextHeap[id] ?: continue
                            nextHeap = nextHeap + (id to cur.copy(mapEntries = cur.mapEntries + (k to value)))
                        }
                        onHeapUpdate(nextHeap)
                    }
                    if (moveRes != null) onRegUpdate(moveRes, CVal.Unknown)
                    return true
                }
                "get" -> {
                    if (moveRes != null) {
                        val recv = invokeArgs.getOrNull(0)
                        val keys = stringsOf(invokeArgs.getOrNull(1), heap)
                        var out: CVal? = null
                        if (keys.size == 1) {
                            val k = keys.first()
                            for (id in objIdsOf(recv)) {
                                val v = heap[id]?.mapEntries?.get(k) ?: CVal.Unknown
                                out = if (out == null) v else joinCVal(out, v)
                            }
                        }
                        onRegUpdate(moveRes, out ?: CVal.Unknown)
                    }
                    return true
                }
            }
        }

        // List (ArrayList / LinkedList / List)
        if (dc in LIST_CLASSES) {
            when (mn) {
                "<init>" -> return true
                "add" -> {
                    val recv = invokeArgs.getOrNull(0)
                    val value = invokeArgs.lastOrNull() ?: CVal.Unknown
                    var nextHeap = heap
                    for (id in objIdsOf(recv)) {
                        val cur = nextHeap[id] ?: continue
                        if (cur.listEntries.size < 32) {
                            nextHeap = nextHeap + (id to cur.copy(listEntries = cur.listEntries + value))
                        }
                    }
                    onHeapUpdate(nextHeap)
                    if (moveRes != null) onRegUpdate(moveRes, CVal.Num(1L))
                    return true
                }
                "set" -> {
                    val recv = invokeArgs.getOrNull(0)
                    val idxNum = (invokeArgs.getOrNull(1) as? CVal.Num)?.value?.toInt()
                    val value = invokeArgs.getOrNull(2) ?: CVal.Unknown
                    if (idxNum != null && idxNum >= 0) {
                        var nextHeap = heap
                        for (id in objIdsOf(recv)) {
                            val cur = nextHeap[id] ?: continue
                            if (idxNum < cur.listEntries.size) {
                                val updated = cur.listEntries.toMutableList()
                                updated[idxNum] = value
                                nextHeap = nextHeap + (id to cur.copy(listEntries = updated))
                            }
                        }
                        onHeapUpdate(nextHeap)
                    }
                    if (moveRes != null) onRegUpdate(moveRes, CVal.Unknown)
                    return true
                }
                "get" -> {
                    if (moveRes != null) {
                        val recv = invokeArgs.getOrNull(0)
                        val idxNum = (invokeArgs.getOrNull(1) as? CVal.Num)?.value?.toInt()
                        var out: CVal? = null
                        if (idxNum != null && idxNum >= 0) {
                            for (id in objIdsOf(recv)) {
                                val list = heap[id]?.listEntries ?: continue
                                val v = list.getOrElse(idxNum) { CVal.Unknown }
                                out = if (out == null) v else joinCVal(out, v)
                            }
                        }
                        onRegUpdate(moveRes, out ?: CVal.Unknown)
                    }
                    return true
                }
            }
        }

        // Object.<init>() is a no-op
        if (dc == "Ljava/lang/Object;" && mn == "<init>") return true

        return false
    }

    private fun finalizePendingSites(collector: RunCollector) {
        // 1. Emit findings for Cipher objects that were actually used, escaped, OR in methods where no
        //    other Cipher was initialized (suppresses dead overwritten Cipher.getInstance temporaries).
        for ((_, site) in collector.pendingCiphers) {
            val methodKey = "${site.classType}->${site.methodName}"
            if (site.used || site.escaped || methodKey !in collector.cipherUsedMethods) {
                emitCipherFindings(collector, site.classType, site.methodName, site.algos)
            }
        }

        // 2. Emit findings for IvParameterSpec / GCMParameterSpec objects, suppressing STATIC_CRYPTO_IV
        //    only when the IV was strictly used in Cipher.DECRYPT_MODE.
        for ((_, ivSite) in collector.pendingIvs) {
            val strictlyDecrypt = ivSite.usedInDecryptOnly && !ivSite.usedInEncryptOrOther
            val effectiveOrigin = if (strictlyDecrypt) {
                ivSite.originMask and ByteOriginMask.CONSTANT.inv() and ByteOriginMask.ZERO_INIT.inv()
            } else {
                ivSite.originMask
            }
            emitIvOriginFinding(collector, ivSite.classType, ivSite.methodName, ivSite.apiName, effectiveOrigin)
        }

        // 3. Emit findings / resolved algorithms for MessageDigest objects that were used, escaped,
        //    or in methods where no other MessageDigest was used (suppressing dead overwritten instances).
        for ((_, dSite) in collector.pendingDigests) {
            val methodKey = "${dSite.classType}->${dSite.methodName}"
            if (dSite.used || dSite.escaped || methodKey !in collector.digestUsedMethods) {
                emitDigestFindings(collector, dSite.classType, dSite.methodName, dSite.algos)
            }
        }
    }

    private fun emitDigestFindings(
        collector: RunCollector,
        srcCls: String,
        srcMethod: String,
        algos: Set<String>
    ) {
        for (alg in algos) {
            val key = "$srcCls|$srcMethod|$alg"
            if (resolvedDigestKeys.add(key)) {
                resolvedDigestCallsInternal.add(ResolvedDigestCall(srcCls, srcMethod, alg))
            }
            val norm = alg.uppercase().replace("-", "")
            if (norm == "MD2" || norm == "MD4") {
                collector.emit(
                    category = "BROKEN_CRYPTO_HASH",
                    detail = "MessageDigest.getInstance(\"$alg\") uses obsolete broken hash algorithm",
                    sourceClass = srcCls,
                    sourceMethod = srcMethod
                )
            }
        }
    }

    private fun emitCipherFindings(
        collector: RunCollector,
        srcCls: String,
        srcMethod: String,
        algos: Set<String>
    ) {
        for (mode in algos) {
            val upper = mode.uppercase()
            val algo = upper.substringBefore('/')
            when {
                algo in BROKEN_CIPHER_ALGORITHMS -> {
                    collector.emit(
                        category = "WEAK_CRYPTO_ALGORITHM",
                        detail = "Cipher.getInstance(\"$mode\") uses cryptographically broken cipher algorithm ($algo)",
                        sourceClass = srcCls,
                        sourceMethod = srcMethod
                    )
                }
                algo in SYMMETRIC_BLOCK_CIPHERS && (upper == algo || upper.contains("/ECB/")) -> {
                    collector.emit(
                        category = "WEAK_CRYPTO_ECB",
                        detail = "Cipher.getInstance(\"$mode\") uses insecure ECB block mode",
                        sourceClass = srcCls,
                        sourceMethod = srcMethod
                    )
                }
            }
        }
    }

    private fun emitIvOriginFinding(
        collector: RunCollector,
        srcCls: String,
        srcMethod: String,
        apiName: String,
        originMask: Int
    ) {
        if ((originMask and ByteOriginMask.CONSTANT) != 0) {
            collector.emit(
                category = "STATIC_CRYPTO_IV",
                detail = "$apiName initialized from static hardcoded IV bytes",
                sourceClass = srcCls,
                sourceMethod = srcMethod
            )
        }
        if ((originMask and ByteOriginMask.INSECURE_RANDOM) != 0) {
            collector.emit(
                category = "INSECURE_RANDOM",
                detail = "Non-cryptographic PRNG output flows into $apiName()",
                sourceClass = srcCls,
                sourceMethod = srcMethod
            )
        }
    }

    private fun checkPbeParams(
        collector: RunCollector,
        srcCls: String,
        srcMethod: String,
        apiName: String,
        passVal: CVal?,
        saltVal: CVal?,
        iterVal: CVal?,
        heap: Map<Int, HeapObj>
    ) {
        if (passVal != null) {
            val pOrigin = combinedByteOrigin(passVal, heap)
            if ((pOrigin and ByteOriginMask.CONSTANT) != 0) {
                collector.emit(
                    category = "HARDCODED_CRYPTO_KEY",
                    detail = "$apiName uses a hardcoded constant password",
                    sourceClass = srcCls,
                    sourceMethod = srcMethod
                )
            }
            if ((pOrigin and ByteOriginMask.INSECURE_RANDOM) != 0) {
                collector.emit(
                    category = "INSECURE_RANDOM",
                    detail = "Non-cryptographic PRNG output flows into $apiName()",
                    sourceClass = srcCls,
                    sourceMethod = srcMethod
                )
            }
        }
        if (saltVal != null) {
            val sOrigin = combinedByteOrigin(saltVal, heap)
            if ((sOrigin and ByteOriginMask.CONSTANT) != 0) {
                collector.emit(
                    category = "PBE_CONSTANT_SALT",
                    detail = "$apiName uses a hardcoded constant salt",
                    sourceClass = srcCls,
                    sourceMethod = srcMethod
                )
            }
            if ((sOrigin and ByteOriginMask.INSECURE_RANDOM) != 0) {
                collector.emit(
                    category = "INSECURE_RANDOM",
                    detail = "Non-cryptographic PRNG output flows into $apiName()",
                    sourceClass = srcCls,
                    sourceMethod = srcMethod
                )
            }
        }
        if (iterVal != null) {
            for (iters in numsOf(iterVal)) {
                if (iters in 1L until MIN_PBE_ITERATIONS) {
                    collector.emit(
                        category = "PBE_LOW_ITERATIONS",
                        detail = "$apiName uses insufficient iteration count ($iters < $MIN_PBE_ITERATIONS)",
                        sourceClass = srcCls,
                        sourceMethod = srcMethod
                    )
                }
            }
        }
    }

    private fun checkKeyPairSize(
        collector: RunCollector,
        srcCls: String,
        srcMethod: String,
        algos: Set<String>,
        sizes: Set<Long>
    ) {
        val normAlgos = if (algos.isEmpty()) setOf("RSA") else algos.map { it.uppercase() }.toSet()
        for (alg in normAlgos) {
            val minBits = when {
                alg == "EC" || alg == "ECDSA" || alg == "ECDH" -> 224L
                alg == "RSA" || alg == "DSA" || alg == "DH" || alg == "DIFFIEHELLMAN" -> 2048L
                else -> continue
            }
            for (bits in sizes) {
                if (bits in 1L until minBits) {
                    collector.emit(
                        category = "WEAK_KEY_SIZE",
                        detail = "KeyPairGenerator($alg).initialize($bits) uses weak key size (< $minBits bits)",
                        sourceClass = srcCls,
                        sourceMethod = srcMethod
                    )
                }
            }
        }
    }

    private fun checkSymmetricKeySize(
        collector: RunCollector,
        srcCls: String,
        srcMethod: String,
        algos: Set<String>,
        sizes: Set<Long>
    ) {
        for (alg in algos.map { it.uppercase() }) {
            val minBits = when (alg) {
                "AES" -> 128L
                "DES", "RC2", "RC4", "ARCFOUR", "RC5", "BLOWFISH" -> 128L
                else -> continue
            }
            for (bits in sizes) {
                if (bits in 1L until minBits) {
                    collector.emit(
                        category = "WEAK_KEY_SIZE",
                        detail = "KeyGenerator($alg).init($bits) uses weak symmetric key size (< $minBits bits)",
                        sourceClass = srcCls,
                        sourceMethod = srcMethod
                    )
                }
            }
        }
    }

    // ==================== Abstract Domain Helpers ====================

    private fun extractInvokeArgs(
        ins: Instruction,
        ref: MethodReference,
        isStatic: Boolean,
        regs: Map<Int, CVal>
    ): List<CVal> {
        val args = mutableListOf<CVal>()
        var word = 0
        if (!isStatic) {
            val r = DexUtils.getArgReg(ins, word++)
            args.add(if (r != null) (regs[r] ?: CVal.Unknown) else CVal.Unknown)
        }
        for (pt in ref.parameterTypes) {
            val r = DexUtils.getArgReg(ins, word)
            args.add(if (r != null) (regs[r] ?: CVal.Unknown) else CVal.Unknown)
            val ch = pt.firstOrNull()
            word += if (ch == 'J' || ch == 'D') 2 else 1
        }
        return args
    }

    private fun encodedValueToCVal(ev: Any): CVal = when (ev) {
        is StringEncodedValue -> CVal.Str(ev.value)
        is IntEncodedValue -> CVal.Num(ev.value.toLong())
        is LongEncodedValue -> CVal.Num(ev.value)
        is ByteEncodedValue -> CVal.Num(ev.value.toLong())
        is ShortEncodedValue -> CVal.Num(ev.value.toLong())
        is CharEncodedValue -> CVal.Num(ev.value.code.toLong())
        is BooleanEncodedValue -> CVal.Num(if (ev.value) 1L else 0L)
        else -> CVal.Unknown
    }

    private fun resolveExternalStaticField(
        fRef: FieldReference,
        collector: RunCollector
    ): Pair<CVal, HeapObj?>? {
        if (fRef.definingClass == "Lkotlin/random/Random;" && fRef.name == "Default") {
            val id = collector.allocId()
            return CVal.Obj(id) to HeapObj(concreteType = "Lkotlin/random/Random\$Default;", prngKind = PrngKind.INSECURE)
        }
        if (fRef.type == "Ljava/lang/String;") {
            engine.resolveStaticStringField(fRef)?.let { return CVal.Str(it) to null }
        }
        if (fRef.type == "I" || fRef.type == "S" || fRef.type == "B" || fRef.type == "C") {
            engine.resolveStaticIntField(fRef)?.let { return CVal.Num(it.toLong()) to null }
        }
        return null
    }

    private fun objIdsOf(v: CVal?): List<Int> = when (v) {
        is CVal.Obj -> listOf(v.id)
        is CVal.Multi -> v.values.mapNotNull { (it as? CVal.Obj)?.id }
        else -> emptyList()
    }

    private fun concreteTypeOfSingle(v: CVal?, heap: Map<Int, HeapObj>): String? {
        val id = (v as? CVal.Obj)?.id ?: return null
        return heap[id]?.concreteType
    }

    private fun stringsOf(v: CVal?, heap: Map<Int, HeapObj>): Set<String> = when (v) {
        is CVal.Str -> setOf(v.value)
        is CVal.Obj -> heap[v.id]?.stringContent?.let { setOf(it) } ?: emptySet()
        is CVal.Multi -> v.values.flatMapTo(linkedSetOf()) { stringsOf(it, heap) }
        else -> emptySet()
    }

    private fun numsOf(v: CVal?): Set<Long> = when (v) {
        is CVal.Num -> setOf(v.value)
        is CVal.Multi -> v.values.mapNotNullTo(linkedSetOf()) { (it as? CVal.Num)?.value }
        else -> emptySet()
    }

    private fun cryptoAlgosOf(v: CVal?, heap: Map<Int, HeapObj>): Set<String> =
        objIdsOf(v).flatMapTo(linkedSetOf()) { heap[it]?.cryptoAlgos.orEmpty() }

    private fun cValFromStrings(strs: Set<String>): CVal = when (strs.size) {
        0 -> CVal.Unknown
        1 -> CVal.Str(strs.first())
        else -> if (strs.size <= MAX_MULTI) CVal.Multi(strs.map { CVal.Str(it) }.toSet()) else CVal.Unknown
    }

    private fun byteOriginOfScalar(v: CVal): Int = when (v) {
        is CVal.Num -> ByteOriginMask.CONSTANT
        is CVal.PrngVal -> when (v.kind) {
            PrngKind.INSECURE -> ByteOriginMask.INSECURE_RANDOM
            PrngKind.SECURE -> ByteOriginMask.SECURE_RANDOM
            PrngKind.PREDICTABLE_SEEDED -> ByteOriginMask.PREDICTABLE_SEEDED
        }
        is CVal.Multi -> v.values.fold(0) { acc, item -> acc or byteOriginOfScalar(item) }
        else -> ByteOriginMask.UNKNOWN
    }

    private fun combinedByteOrigin(v: CVal?, heap: Map<Int, HeapObj>): Int = when (v) {
        null, CVal.Unknown, CVal.Null -> ByteOriginMask.UNKNOWN
        is CVal.Str -> ByteOriginMask.CONSTANT
        is CVal.Num -> ByteOriginMask.CONSTANT
        is CVal.PrngVal -> byteOriginOfScalar(v)
        is CVal.Obj -> {
            val obj = heap[v.id]
            when {
                obj == null -> ByteOriginMask.UNKNOWN
                obj.byteOriginMask != 0 -> obj.byteOriginMask
                obj.stringContent != null -> ByteOriginMask.CONSTANT
                else -> ByteOriginMask.UNKNOWN
            }
        }
        is CVal.Multi -> v.values.fold(0) { acc, item -> acc or combinedByteOrigin(item, heap) }
    }

    private fun isConstantSeedValue(v: CVal?, heap: Map<Int, HeapObj>): Boolean = when (v) {
        is CVal.Num -> true
        is CVal.Obj -> (combinedByteOrigin(v, heap) and ByteOriginMask.CONSTANT) != 0
        is CVal.Multi -> v.values.any { isConstantSeedValue(it, heap) }
        else -> false
    }

    private fun hasInsecurePrngInfluence(v: CVal?, heap: Map<Int, HeapObj>): Boolean = when (v) {
        is CVal.PrngVal -> v.kind == PrngKind.INSECURE
        is CVal.Obj -> ((heap[v.id]?.byteOriginMask ?: 0) and ByteOriginMask.INSECURE_RANDOM) != 0
        is CVal.Multi -> v.values.any { hasInsecurePrngInfluence(it, heap) }
        else -> false
    }

    private fun resolvePrngKind(declaredClass: String, recv: CVal?, heap: Map<Int, HeapObj>): PrngKind? {
        if (declaredClass == "Ljava/util/concurrent/ThreadLocalRandom;" ||
            declaredClass == "Lkotlin/random/Random;" ||
            declaredClass == "Lkotlin/random/Random\$Default;"
        ) {
            return PrngKind.INSECURE
        }
        val kinds = objIdsOf(recv).mapNotNullTo(linkedSetOf()) { id ->
            val obj = heap[id]
            obj?.prngKind ?: when {
                obj == null -> null
                obj.concreteType == "Ljava/security/SecureRandom;" ||
                    engine.isSubclassOf(obj.concreteType, "Ljava/security/SecureRandom;") -> PrngKind.SECURE
                obj.concreteType == "Ljava/util/Random;" ||
                    obj.concreteType == "Ljava/util/concurrent/ThreadLocalRandom;" -> PrngKind.INSECURE
                else -> null
            }
        }
        if (kinds.isNotEmpty()) {
            // If ANY feasible concrete receiver is INSECURE, report INSECURE; else PREDICTABLE_SEEDED; else SECURE
            return when {
                PrngKind.INSECURE in kinds -> PrngKind.INSECURE
                PrngKind.PREDICTABLE_SEEDED in kinds -> PrngKind.PREDICTABLE_SEEDED
                else -> PrngKind.SECURE
            }
        }
        return if (declaredClass == "Ljava/security/SecureRandom;") PrngKind.SECURE else null
    }

    private fun evalInstanceOf(v: CVal, targetType: String?, heap: Map<Int, HeapObj>): CVal {
        if (targetType == null) return CVal.Unknown
        if (v is CVal.Null || (v is CVal.Num && v.value == 0L)) return CVal.Num(0L)
        val concrete = concreteTypeOfSingle(v, heap) ?: return CVal.Unknown
        val isSub = concrete == targetType || engine.isSubclassOf(concrete, targetType)
        return CVal.Num(if (isSub) 1L else 0L)
    }

    private fun evalUnaryNumeric(op: Opcode, v: CVal): CVal {
        if (v is CVal.PrngVal) return v
        val n = (v as? CVal.Num)?.value ?: return CVal.Unknown
        val out = when (op) {
            Opcode.NEG_INT -> (-n.toInt()).toLong()
            Opcode.NEG_LONG -> -n
            Opcode.NOT_INT -> n.toInt().inv().toLong()
            Opcode.NOT_LONG -> n.inv()
            Opcode.INT_TO_BYTE -> n.toInt().toByte().toLong()
            Opcode.INT_TO_SHORT -> n.toInt().toShort().toLong()
            Opcode.INT_TO_CHAR -> n.toInt().toChar().code.toLong()
            Opcode.INT_TO_LONG -> n.toInt().toLong()
            Opcode.LONG_TO_INT -> n.toInt().toLong()
            else -> return CVal.Unknown
        }
        return CVal.Num(out)
    }

    private fun evalBinaryNumeric(op: Opcode, a: CVal, b: CVal): CVal {
        if (a is CVal.PrngVal && a.kind == PrngKind.INSECURE) return a
        if (b is CVal.PrngVal && b.kind == PrngKind.INSECURE) return b
        val x = (a as? CVal.Num)?.value ?: return CVal.Unknown
        val y = (b as? CVal.Num)?.value ?: return CVal.Unknown
        val out = when (op) {
            Opcode.ADD_INT, Opcode.ADD_INT_2ADDR -> (x.toInt() + y.toInt()).toLong()
            Opcode.SUB_INT, Opcode.SUB_INT_2ADDR -> (x.toInt() - y.toInt()).toLong()
            Opcode.MUL_INT, Opcode.MUL_INT_2ADDR -> (x.toInt() * y.toInt()).toLong()
            Opcode.DIV_INT, Opcode.DIV_INT_2ADDR -> if (y.toInt() != 0) (x.toInt() / y.toInt()).toLong() else return CVal.Unknown
            Opcode.REM_INT, Opcode.REM_INT_2ADDR -> if (y.toInt() != 0) (x.toInt() % y.toInt()).toLong() else return CVal.Unknown
            Opcode.AND_INT, Opcode.AND_INT_2ADDR -> (x.toInt() and y.toInt()).toLong()
            Opcode.OR_INT, Opcode.OR_INT_2ADDR -> (x.toInt() or y.toInt()).toLong()
            Opcode.XOR_INT, Opcode.XOR_INT_2ADDR -> (x.toInt() xor y.toInt()).toLong()
            Opcode.SHL_INT, Opcode.SHL_INT_2ADDR -> (x.toInt() shl y.toInt()).toLong()
            Opcode.SHR_INT, Opcode.SHR_INT_2ADDR -> (x.toInt() shr y.toInt()).toLong()
            Opcode.USHR_INT, Opcode.USHR_INT_2ADDR -> (x.toInt() ushr y.toInt()).toLong()
            Opcode.ADD_LONG, Opcode.ADD_LONG_2ADDR -> x + y
            Opcode.SUB_LONG, Opcode.SUB_LONG_2ADDR -> x - y
            Opcode.MUL_LONG, Opcode.MUL_LONG_2ADDR -> x * y
            Opcode.DIV_LONG, Opcode.DIV_LONG_2ADDR -> if (y != 0L) x / y else return CVal.Unknown
            Opcode.REM_LONG, Opcode.REM_LONG_2ADDR -> if (y != 0L) x % y else return CVal.Unknown
            Opcode.AND_LONG, Opcode.AND_LONG_2ADDR -> x and y
            Opcode.OR_LONG, Opcode.OR_LONG_2ADDR -> x or y
            Opcode.XOR_LONG, Opcode.XOR_LONG_2ADDR -> x xor y
            Opcode.SHL_LONG, Opcode.SHL_LONG_2ADDR -> x shl y.toInt()
            Opcode.SHR_LONG, Opcode.SHR_LONG_2ADDR -> x shr y.toInt()
            Opcode.USHR_LONG, Opcode.USHR_LONG_2ADDR -> x ushr y.toInt()
            else -> return CVal.Unknown
        }
        return CVal.Num(out)
    }

    private fun evalLiteralNumeric(op: Opcode, a: CVal, lit: Long): CVal {
        if (a is CVal.PrngVal && a.kind == PrngKind.INSECURE) return a
        val x = (a as? CVal.Num)?.value?.toInt() ?: return CVal.Unknown
        val l = lit.toInt()
        val out = when (op) {
            Opcode.ADD_INT_LIT16, Opcode.ADD_INT_LIT8 -> x + l
            Opcode.RSUB_INT, Opcode.RSUB_INT_LIT8 -> l - x
            Opcode.MUL_INT_LIT16, Opcode.MUL_INT_LIT8 -> x * l
            Opcode.DIV_INT_LIT16, Opcode.DIV_INT_LIT8 -> if (l != 0) x / l else return CVal.Unknown
            Opcode.REM_INT_LIT16, Opcode.REM_INT_LIT8 -> if (l != 0) x % l else return CVal.Unknown
            Opcode.AND_INT_LIT16, Opcode.AND_INT_LIT8 -> x and l
            Opcode.OR_INT_LIT16, Opcode.OR_INT_LIT8 -> x or l
            Opcode.XOR_INT_LIT16, Opcode.XOR_INT_LIT8 -> x xor l
            Opcode.SHL_INT_LIT8 -> x shl l
            Opcode.SHR_INT_LIT8 -> x shr l
            Opcode.USHR_INT_LIT8 -> x ushr l
            else -> return CVal.Unknown
        }
        return CVal.Num(out.toLong())
    }

    private fun evalTwoRegBranch(op: Opcode, regA: Int, regB: Int, a: CVal, b: CVal): Boolean? {
        if (regA == regB) {
            return when (op) {
                Opcode.IF_EQ, Opcode.IF_GE, Opcode.IF_LE -> true
                Opcode.IF_NE, Opcode.IF_LT, Opcode.IF_GT -> false
                else -> null
            }
        }
        if (a is CVal.Num && b is CVal.Num) {
            val x = a.value.toInt()
            val y = b.value.toInt()
            return when (op) {
                Opcode.IF_EQ -> x == y
                Opcode.IF_NE -> x != y
                Opcode.IF_LT -> x < y
                Opcode.IF_GE -> x >= y
                Opcode.IF_GT -> x > y
                Opcode.IF_LE -> x <= y
                else -> null
            }
        }
        if (op == Opcode.IF_EQ || op == Opcode.IF_NE) {
            val aNull = a is CVal.Null || (a is CVal.Num && a.value == 0L)
            val bNull = b is CVal.Null || (b is CVal.Num && b.value == 0L)
            if (aNull && bNull) return op == Opcode.IF_EQ
            if ((aNull && (b is CVal.Obj || b is CVal.Str)) || (bNull && (a is CVal.Obj || a is CVal.Str))) {
                return op == Opcode.IF_NE
            }
            if (a is CVal.Obj && b is CVal.Obj) {
                return if (op == Opcode.IF_EQ) a.id == b.id else a.id != b.id
            }
        }
        return null
    }

    private fun evalZeroBranch(op: Opcode, v: CVal): Boolean? {
        if (v is CVal.Num) {
            val x = v.value.toInt()
            return when (op) {
                Opcode.IF_EQZ -> x == 0
                Opcode.IF_NEZ -> x != 0
                Opcode.IF_LTZ -> x < 0
                Opcode.IF_GEZ -> x >= 0
                Opcode.IF_GTZ -> x > 0
                Opcode.IF_LEZ -> x <= 0
                else -> null
            }
        }
        if (v is CVal.Null) {
            return when (op) {
                Opcode.IF_EQZ -> true
                Opcode.IF_NEZ -> false
                else -> null
            }
        }
        if (v is CVal.Obj || v is CVal.Str) {
            return when (op) {
                Opcode.IF_EQZ -> false
                Opcode.IF_NEZ -> true
                else -> null
            }
        }
        return null
    }

    // ==================== Join Operators ====================

    private fun joinCVal(a: CVal, b: CVal): CVal {
        if (a == b) return a
        if (a === CVal.Unknown || b === CVal.Unknown) return CVal.Unknown
        val set = LinkedHashSet<CVal>(4)
        when (a) {
            is CVal.Multi -> set.addAll(a.values)
            else -> set.add(a)
        }
        when (b) {
            is CVal.Multi -> set.addAll(b.values)
            else -> set.add(b)
        }
        return when {
            set.size == 1 -> set.first()
            set.size <= MAX_MULTI -> CVal.Multi(set)
            else -> CVal.Unknown
        }
    }

    private fun joinHeapObj(a: HeapObj, b: HeapObj): HeapObj {
        if (a == b) return a
        val joinedFields = joinStringCValMap(a.fields, b.fields)
        val joinedMap = joinStringCValMap(a.mapEntries, b.mapEntries)
        val joinedList = if (a.listEntries == b.listEntries) a.listEntries else {
            val minSize = minOf(a.listEntries.size, b.listEntries.size)
            List(minSize) { i -> joinCVal(a.listEntries[i], b.listEntries[i]) }
        }
        val joinedPrng = when {
            a.prngKind == b.prngKind -> a.prngKind
            a.prngKind == PrngKind.INSECURE || b.prngKind == PrngKind.INSECURE -> PrngKind.INSECURE
            a.prngKind == PrngKind.PREDICTABLE_SEEDED || b.prngKind == PrngKind.PREDICTABLE_SEEDED -> PrngKind.PREDICTABLE_SEEDED
            else -> a.prngKind ?: b.prngKind
        }
        val joinedAlgos = if (a.cryptoAlgos == b.cryptoAlgos) a.cryptoAlgos else (a.cryptoAlgos + b.cryptoAlgos)
        val joinedStr = if (a.stringContent == b.stringContent) a.stringContent else null
        return HeapObj(
            concreteType = if (a.concreteType == b.concreteType) a.concreteType else "Ljava/lang/Object;",
            fields = joinedFields,
            mapEntries = joinedMap,
            listEntries = joinedList,
            byteOriginMask = a.byteOriginMask or b.byteOriginMask,
            stringContent = joinedStr,
            prngKind = joinedPrng,
            cryptoAlgos = joinedAlgos
        )
    }

    private fun joinStringCValMap(a: Map<String, CVal>, b: Map<String, CVal>): Map<String, CVal> {
        if (a === b || a == b) return a
        val keys = a.keys + b.keys
        val out = HashMap<String, CVal>(keys.size)
        for (k in keys) {
            val va = a[k]
            val vb = b[k]
            out[k] = when {
                va == null -> vb ?: CVal.Unknown
                vb == null -> va
                else -> joinCVal(va, vb)
            }
        }
        return out
    }

    private fun joinIntCValMap(a: Map<Int, CVal>, b: Map<Int, CVal>): Map<Int, CVal> {
        if (a === b || a == b) return a
        val out = HashMap<Int, CVal>(minOf(a.size, b.size))
        for ((k, va) in a) {
            val vb = b[k] ?: continue
            val j = joinCVal(va, vb)
            if (j !== CVal.Unknown) out[k] = j
        }
        return out
    }

    private fun joinHeap(a: Map<Int, HeapObj>, b: Map<Int, HeapObj>): Map<Int, HeapObj> {
        if (a === b || a == b) return a
        val keys = a.keys + b.keys
        val out = HashMap<Int, HeapObj>(keys.size)
        for (k in keys) {
            val va = a[k]
            val vb = b[k]
            out[k] = when {
                va == null -> vb!!
                vb == null -> va
                else -> joinHeapObj(va, vb)
            }
        }
        return out
    }

    private fun joinAbsState(a: AbsState, b: AbsState): AbsState {
        if (a == b) return a
        return AbsState(
            regs = joinIntCValMap(a.regs, b.regs),
            heap = joinHeap(a.heap, b.heap),
            staticFields = joinStringCValMap(a.staticFields, b.staticFields),
            initializedClasses = a.initializedClasses intersect b.initializedClasses
        )
    }

    // ==================== Classification Helpers ====================

    private fun methodKey(m: DexBackedMethod): String =
        methodKey(m.definingClass, m.name, m.parameterTypes)

    private fun methodKey(cls: String, name: String, params: List<CharSequence>): String =
        "$cls->$name(${params.joinToString("")})"

    private fun isCryptoSinkCall(dc: String, mn: String, params: List<CharSequence>): Boolean = when (dc) {
        "Ljavax/crypto/Cipher;" -> mn == "getInstance" || mn == "init"
        "Ljavax/crypto/spec/SecretKeySpec;" -> mn == "<init>"
        "Ljavax/crypto/spec/IvParameterSpec;" -> mn == "<init>"
        "Ljavax/crypto/spec/GCMParameterSpec;" -> mn == "<init>"
        "Ljavax/crypto/spec/PBEKeySpec;" -> mn == "<init>"
        "Ljavax/crypto/spec/PBEParameterSpec;" -> mn == "<init>"
        "Ljava/security/KeyPairGenerator;" -> mn == "initialize"
        "Ljavax/crypto/KeyGenerator;" -> mn == "init"
        "Ljava/security/SecureRandom;" -> mn == "setSeed" || (mn == "<init>" && params.isNotEmpty())
        "Ljava/util/Random;" -> mn == "setSeed"
        "Ljavax/crypto/Mac;" -> mn == "getInstance"
        "Ljava/security/MessageDigest;" -> mn == "getInstance"
        "Ljava/security/KeyStore;" -> mn == "load" && params.size == 2 && params[1].toString() == "[C"
        else -> false
    }

    private fun isHttpHeaderSetter(dc: String, mn: String, params: List<CharSequence>): Boolean =
        params.size == 2 && (
            (dc in URL_CONNECTION_CLASSES && (mn == "setRequestProperty" || mn == "addRequestProperty")) ||
                (dc == "Lokhttp3/Request\$Builder;" && (mn == "header" || mn == "addHeader"))
            )

    private fun isPotentialPrngCall(dc: String, mn: String): Boolean =
        dc == "Ljava/util/Random;" ||
            dc == "Ljava/util/concurrent/ThreadLocalRandom;" ||
            dc == "Lkotlin/random/Random;" ||
            dc == "Lkotlin/random/Random\$Default;" ||
            dc == "Ljava/math/BigInteger;" ||
            ((dc == "Ljava/lang/Math;" || dc == "Ljava/lang/StrictMath;") && mn == "random") ||
            !DexUtils.isFrameworkClass(dc)

    private fun isPureFrameworkByteReader(dc: String, mn: String): Boolean = when (dc) {
        "Ljavax/crypto/Cipher;" -> mn == "doFinal" || mn == "update" || mn == "updateAAD"
        "Ljava/security/MessageDigest;" -> mn == "update" || mn == "digest"
        "Ljavax/crypto/Mac;" -> mn == "update" || mn == "doFinal"
        "Ljava/security/Signature;" -> mn == "update" || mn == "verify"
        "Ljava/io/OutputStream;", "Ljava/io/FileOutputStream;", "Ljava/io/ByteArrayOutputStream;",
        "Ljava/io/DataOutputStream;", "Ljava/io/BufferedOutputStream;" -> mn == "write"
        "Ljava/util/Arrays;" -> mn == "equals" || mn == "hashCode" || mn == "toString"
        else -> false
    }

    companion object {
        private const val MAX_REVERSE_DEPTH = 6
        private const val MAX_CALL_DEPTH = 6
        private const val MAX_CALLERS_PER_CALLEE = 64
        private const val MAX_CONE_METHODS = 600
        private const val MAX_VISITS_PER_INS = 4
        private const val MAX_STEPS_PER_ROOT = 6000
        private const val MAX_MULTI = 4
        private const val MIN_PBE_ITERATIONS = 10_000L

        private val SYMMETRIC_BLOCK_CIPHERS = setOf(
            "AES", "DES", "DESEDE", "3DES", "BLOWFISH", "RC2", "IDEA",
            "TWOFISH", "SERPENT", "CAMELLIA", "CAST5", "CAST6", "SM4"
        )

        private val BROKEN_CIPHER_ALGORITHMS = setOf(
            "DES", "DESEDE", "3DES", "RC2", "RC4", "ARCFOUR", "RC5", "BLOWFISH", "IDEA"
        )

        private val WEAK_MAC_ALGORITHMS = setOf(
            "HMACMD2", "HMACMD4", "HMACMD5"
        )

        private val PRNG_NUMERIC_METHODS = setOf(
            "nextInt", "nextLong", "nextDouble", "nextFloat", "nextBoolean", "nextGaussian", "nextBits"
        )

        private val BOXED_PRIMITIVE_CLASSES = setOf(
            "Ljava/lang/Byte;",
            "Ljava/lang/Short;",
            "Ljava/lang/Integer;",
            "Ljava/lang/Long;",
            "Ljava/lang/Character;",
            "Ljava/lang/Boolean;"
        )

        private val MAP_CLASSES = setOf(
            "Ljava/util/Map;",
            "Ljava/util/HashMap;",
            "Ljava/util/LinkedHashMap;",
            "Ljava/util/TreeMap;",
            "Ljava/util/Hashtable;",
            "Ljava/util/concurrent/ConcurrentHashMap;",
            "Landroid/util/ArrayMap;",
            "Landroidx/collection/ArrayMap;"
        )

        private val LIST_CLASSES = setOf(
            "Ljava/util/List;",
            "Ljava/util/ArrayList;",
            "Ljava/util/LinkedList;",
            "Ljava/util/Vector;"
        )

        private val URL_CONNECTION_CLASSES = setOf(
            "Ljava/net/URLConnection;",
            "Ljava/net/HttpURLConnection;",
            "Ljavax/net/ssl/HttpsURLConnection;"
        )

        private val HTTP_AUTH_SESSION_HEADERS = setOf(
            "authorization", "cookie", "x-csrf-token", "x-xsrf-token"
        )
    }
}
