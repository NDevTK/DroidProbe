package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.VariableRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference

/**
 * CFG-based constant string-expression evaluator and `java.lang.reflect` call resolver.
 *
 * Resolves reflective class lookups (`Class.forName`, `ClassLoader.loadClass`, `obj.getClass()`,
 * `Method.getDeclaringClass()`, `List<Class>` elements), reflective constructor/method lookups
 * (`getConstructor`/`getDeclaredConstructor`, `getMethod`/`getDeclaredMethod`, `Method.getName()`,
 * `Method.getParameterTypes()`), constant string expressions (`String.concat`, `String.substring`,
 * `StringBuilder`/`StringBuffer` `append` + `reverse`, `Context.getString(resId)` via `resources.arsc`,
 * static/intraprocedural `String` fields), and reflective dispatch (`Method.invoke`, `Constructor.newInstance`)
 * including both inline varargs and pre-built `Object[]` / `Class[]` arrays.
 */
class ReflectionResolver(private val engine: InterproceduralTaintEngine) {

    data class ReflectedMethod(
        val ownerClass: String,
        val methodName: String,
        val paramTypes: List<String>? = null
    )

    data class ReflectedConstructor(
        val ownerClass: String,
        val paramTypes: List<String>? = null
    )

    data class ArraySlot(
        val srcReg: Int? = null,
        val constStr: String? = null,
        val clsType: String? = null,
        val writeIdx: Int = -1
    )

    data class ResolvedInvokeSite(
        val invokeIdx: Int,
        val moveResultIdx: Int,
        val moveResultReg: Int?,
        val receiverReg: Int?,
        val argsArrayReg: Int?,
        val ownerClass: String,
        val methodName: String,
        val paramTypes: List<String>?,
        val argSlots: List<ArraySlot>
    ) {
        val argRegs: List<Int?> get() = argSlots.map { it.srcReg }
        val argCount: Int get() = argSlots.size
    }

    data class ResolvedCtorSite(
        val invokeIdx: Int,
        val moveResultIdx: Int,
        val moveResultReg: Int?,
        val argsArrayReg: Int?,
        val ownerClass: String,
        val paramTypes: List<String>?,
        val argSlots: List<ArraySlot>
    )

    data class MethodReflectionInfo(
        val resolvedStrings: Array<Map<Int, String>?>,
        val classObjTypes: Array<Map<Int, String>?>,
        val instanceTypes: Array<Map<Int, String>?>,
        val invokeSites: Map<Int, ResolvedInvokeSite>,
        val ctorSites: Map<Int, ResolvedCtorSite>
    )

    private data class StringEvalState(
        val strReg: Map<Int, String> = emptyMap(),
        val sbKeyOfReg: Map<Int, String> = emptyMap(),
        val sbContent: Map<String, String> = emptyMap(),
        val fieldStr: Map<String, String> = emptyMap()
    ) {
        fun intersect(other: StringEvalState): StringEvalState = StringEvalState(
            strReg = intersectMap(strReg, other.strReg),
            sbKeyOfReg = intersectMap(sbKeyOfReg, other.sbKeyOfReg),
            sbContent = intersectMap(sbContent, other.sbContent),
            fieldStr = intersectMap(fieldStr, other.fieldStr)
        )
    }

    private data class StringCallOutcome(
        val handled: Boolean = false,
        val resStr: String? = null,
        val resSbKey: String? = null,
        val hasMoveResultOverride: Boolean = false
    )

    private data class RefState(
        val strReg: Map<Int, String> = emptyMap(),
        val sbKeyOfReg: Map<Int, String> = emptyMap(),
        val sbContent: Map<String, String> = emptyMap(),
        val clsReg: Map<Int, String> = emptyMap(),
        val instReg: Map<Int, String> = emptyMap(),
        val methodReg: Map<Int, ReflectedMethod> = emptyMap(),
        val ctorReg: Map<Int, ReflectedConstructor> = emptyMap(),
        val arrKeyOfReg: Map<Int, String> = emptyMap(),
        val arrLen: Map<String, Int> = emptyMap(),
        val arrElems: Map<String, Map<Int, ArraySlot>> = emptyMap(),
        val listKeyOfReg: Map<Int, String> = emptyMap(),
        val listClsElems: Map<String, List<String>> = emptyMap(),
        val fieldStr: Map<String, String> = emptyMap(),
        val fieldCls: Map<String, String> = emptyMap(),
        val fieldInst: Map<String, String> = emptyMap(),
        val fieldMethod: Map<String, ReflectedMethod> = emptyMap(),
        val fieldCtor: Map<String, ReflectedConstructor> = emptyMap()
    ) {
        fun intersect(other: RefState): RefState = RefState(
            strReg = intersectMap(strReg, other.strReg),
            sbKeyOfReg = intersectMap(sbKeyOfReg, other.sbKeyOfReg),
            sbContent = intersectMap(sbContent, other.sbContent),
            clsReg = intersectMap(clsReg, other.clsReg),
            instReg = intersectMap(instReg, other.instReg),
            methodReg = intersectMap(methodReg, other.methodReg),
            ctorReg = intersectMap(ctorReg, other.ctorReg),
            arrKeyOfReg = intersectMap(arrKeyOfReg, other.arrKeyOfReg),
            arrLen = intersectMap(arrLen, other.arrLen),
            arrElems = intersectNestedMap(arrElems, other.arrElems),
            listKeyOfReg = intersectMap(listKeyOfReg, other.listKeyOfReg),
            listClsElems = intersectMap(listClsElems, other.listClsElems),
            fieldStr = intersectMap(fieldStr, other.fieldStr),
            fieldCls = intersectMap(fieldCls, other.fieldCls),
            fieldInst = intersectMap(fieldInst, other.fieldInst),
            fieldMethod = intersectMap(fieldMethod, other.fieldMethod),
            fieldCtor = intersectMap(fieldCtor, other.fieldCtor)
        )
    }

    /** Fast O(n) pre-check: true only if [instructions] invokes any Java reflection API. */
    fun containsReflection(instructions: List<Instruction>): Boolean {
        for (ins in instructions) {
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            val dc = ref.definingClass
            val mn = ref.name
            if ((dc == "Ljava/lang/Class;" && mn in CLASS_REFLECTION_METHODS) ||
                (dc == "Ljava/lang/reflect/Method;" && (mn == "invoke" || mn == "getName" || mn == "getDeclaringClass" || mn == "getParameterTypes")) ||
                (dc == "Ljava/lang/reflect/Constructor;" && mn == "newInstance") ||
                (dc in CLASSLOADER_CLASSES && mn == "loadClass")
            ) {
                return true
            }
        }
        return false
    }

    /**
     * Fast O(n) pre-check: true if [instructions] builds or loads dynamic/resource/static-field
     * strings beyond plain `const-string` (e.g. `StringBuilder`, `String.concat`/`substring`,
     * `Context.getString(R.string.*)`, or non-framework static/instance `String` fields).
     */
    fun containsDynamicStringOps(instructions: List<Instruction>): Boolean {
        val hasResStrings = engine.resourceStringsById.isNotEmpty()
        for (ins in instructions) {
            if (ins !is ReferenceInstruction) continue
            val op = ins.opcode
            when (val ref = ins.reference) {
                is FieldReference -> {
                    if (ref.type == "Ljava/lang/String;" &&
                        (op == Opcode.SGET_OBJECT || op == Opcode.IPUT_OBJECT) &&
                        !DexUtils.isFrameworkClass(ref.definingClass)
                    ) {
                        return true
                    }
                }
                is MethodReference -> {
                    val dc = ref.definingClass
                    val mn = ref.name
                    if ((dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") &&
                        mn == "toString"
                    ) {
                        return true
                    }
                    if (dc == "Ljava/lang/String;" && (mn == "concat" || mn == "substring")) {
                        return true
                    }
                    if (hasResStrings && mn == "getString" && ref.parameterTypes.size == 1 &&
                        ref.parameterTypes[0].toString() == "I"
                    ) {
                        return true
                    }
                }
            }
        }
        return false
    }

    /**
     * Lean CFG must-agree string evaluator for methods without reflection.
     * Evaluates `const-string`, `StringBuilder`/`StringBuffer` (`append`/`reverse`/`toString`),
     * `String.concat`/`substring`, `Context.getString(R.string.*)` via `resources.arsc`,
     * static `String` fields (`SGET_OBJECT`), and intraprocedural `this.field` strings
     * strictly over [feasibleFlow] edges.
     */
    fun evaluateStrings(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult
    ): Array<Map<Int, String>?> {
        val n = instructions.size
        if (n == 0) return emptyArray()

        val states = arrayOfNulls<StringEvalState>(n)
        val visits = IntArray(n)
        val wl = ArrayDeque<Int>(n)
        val inWl = BooleanArray(n)

        states[0] = StringEvalState()
        wl.add(0)
        inWl[0] = true

        fun enqueue(target: Int, incoming: StringEvalState) {
            if (target !in 0 until n || !feasibleFlow.reachable[target]) return
            val old = states[target]
            val next = if (old == null) incoming else old.intersect(incoming)
            if (old == null || next != old) {
                states[target] = next
                if (!inWl[target] && visits[target] < MAX_VISITS_PER_INSTR) {
                    wl.add(target)
                    inWl[target] = true
                }
            }
        }

        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            visits[idx]++
            val pre = states[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val intervals = feasibleFlow.intervals[idx]

            var strReg: HashMap<Int, String>? = null
            var sbKeyOfReg: HashMap<Int, String>? = null
            var sbContent: HashMap<String, String>? = null
            var fieldStr: HashMap<String, String>? = null

            fun mutStr(): HashMap<Int, String> = strReg ?: HashMap(pre.strReg).also { strReg = it }
            fun mutSbKey(): HashMap<Int, String> = sbKeyOfReg ?: HashMap(pre.sbKeyOfReg).also { sbKeyOfReg = it }
            fun mutSbContent(): HashMap<String, String> = sbContent ?: HashMap(pre.sbContent).also { sbContent = it }
            fun mutFieldStr(): HashMap<String, String> = fieldStr ?: HashMap(pre.fieldStr).also { fieldStr = it }

            fun clearReg(r: Int) {
                if (r in (strReg ?: pre.strReg)) mutStr().remove(r)
                if (r in (sbKeyOfReg ?: pre.sbKeyOfReg)) mutSbKey().remove(r)
            }

            fun invalidateFields(fields: Set<String>) {
                if (fields.isEmpty()) return
                val cur = fieldStr ?: pre.fieldStr
                if (cur.isEmpty()) return
                for (f in fields) {
                    if (f in cur) mutFieldStr().remove(f)
                }
            }

            var resStr: String? = null
            var resSbKey: String? = null
            var hasMoveResultOverride = false

            when {
                (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    clearReg(ins.registerA)
                    (ins.reference as? StringReference)?.string?.let { mutStr()[ins.registerA] = it }
                }
                op == Opcode.NEW_INSTANCE && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    clearReg(ins.registerA)
                    val type = (ins.reference as? TypeReference)?.type
                    if (type == "Ljava/lang/StringBuilder;" || type == "Ljava/lang/StringBuffer;") {
                        val k = "SB:$idx"
                        mutSbKey()[ins.registerA] = k
                        mutSbContent()[k] = ""
                    } else if (type != null && !DexUtils.isFrameworkClass(type) && (fieldStr ?: pre.fieldStr).isNotEmpty()) {
                        invalidateFields(modifiedFieldsOfClinit(type))
                    }
                }
                DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction -> {
                    val src = ins.registerB
                    val dst = ins.registerA
                    clearReg(dst)
                    pre.strReg[src]?.let { mutStr()[dst] = it }
                    pre.sbKeyOfReg[src]?.let { mutSbKey()[dst] = it }
                }
                op == Opcode.CHECK_CAST -> Unit
                op == Opcode.IPUT_OBJECT && ins is TwoRegisterInstruction && ins is ReferenceInstruction -> {
                    pre.sbKeyOfReg[ins.registerA]?.let { if (it in (sbContent ?: pre.sbContent)) mutSbContent().remove(it) }
                    val fRef = ins.reference as? FieldReference
                    if (fRef != null && fRef.type == "Ljava/lang/String;" && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                        val fKey = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                        val v = pre.strReg[ins.registerA]
                        if (v != null) mutFieldStr()[fKey] = v
                        else if (fKey in (fieldStr ?: pre.fieldStr)) mutFieldStr().remove(fKey)
                    }
                }
                op == Opcode.SPUT_OBJECT && ins is OneRegisterInstruction -> {
                    pre.sbKeyOfReg[ins.registerA]?.let { if (it in (sbContent ?: pre.sbContent)) mutSbContent().remove(it) }
                    if (ins is ReferenceInstruction && (fieldStr ?: pre.fieldStr).isNotEmpty()) {
                        val fRef = ins.reference as? FieldReference
                        if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                            invalidateFields(modifiedFieldsOfClinit(fRef.definingClass))
                        }
                    }
                }
                op == Opcode.APUT_OBJECT && ins is ThreeRegisterInstruction -> {
                    pre.sbKeyOfReg[ins.registerA]?.let { if (it in (sbContent ?: pre.sbContent)) mutSbContent().remove(it) }
                }
                op == Opcode.IGET_OBJECT && ins is TwoRegisterInstruction && ins is ReferenceInstruction -> {
                    clearReg(ins.registerA)
                    val fRef = ins.reference as? FieldReference
                    if (fRef != null && fRef.type == "Ljava/lang/String;" && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                        val fKey = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                        pre.fieldStr[fKey]?.let { mutStr()[ins.registerA] = it }
                    }
                }
                op == Opcode.SGET_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    clearReg(ins.registerA)
                    val fRef = ins.reference as? FieldReference
                    if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                        if ((fieldStr ?: pre.fieldStr).isNotEmpty()) {
                            invalidateFields(modifiedFieldsOfClinit(fRef.definingClass))
                        }
                        if (fRef.type == "Ljava/lang/String;") {
                            engine.resolveStaticStringField(fRef)?.let { mutStr()[ins.registerA] = it }
                        }
                    }
                }
                (DexUtils.isSgetOpcode(op) || DexUtils.isSputOpcode(op)) && ins is ReferenceInstruction -> {
                    if ((fieldStr ?: pre.fieldStr).isNotEmpty()) {
                        val fRef = ins.reference as? FieldReference
                        if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                            invalidateFields(modifiedFieldsOfClinit(fRef.definingClass))
                        }
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val outcome = evalStringMethodCall(
                        idx = idx,
                        ins = ins,
                        ref = ref,
                        instructions = instructions,
                        cfg = cfg,
                        intervals = intervals,
                        preStr = pre.strReg,
                        preSbKeyOfReg = pre.sbKeyOfReg,
                        preSbContent = pre.sbContent,
                        mutSbContent = ::mutSbContent
                    )
                    if (outcome.hasMoveResultOverride) {
                        resStr = outcome.resStr
                        resSbKey = outcome.resSbKey
                        hasMoveResultOverride = true
                    } else if (!outcome.handled) {
                        invalidateEscapedStringBuilders(ins, ref, pre.sbKeyOfReg, sbContent ?: pre.sbContent, ::mutSbContent)
                        if (!DexUtils.isFrameworkClass(ref.definingClass) && (fieldStr ?: pre.fieldStr).isNotEmpty()) {
                            if (op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE) {
                                invalidateFields(modifiedFieldsOfClinit(ref.definingClass))
                            }
                            invalidateFields(modifiedFieldsOfMethod(ref))
                        }
                    }
                }
            }

            val handled = op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO ||
                op == Opcode.NEW_INSTANCE || DexUtils.isMoveObject(op) ||
                op == Opcode.IGET_OBJECT || op == Opcode.SGET_OBJECT
            if (!handled && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                clearReg(ins.registerA)
                if (op.setsWideRegister()) clearReg(ins.registerA + 1)
            }

            val post = if (strReg == null && sbKeyOfReg == null && sbContent == null && fieldStr == null) {
                pre
            } else {
                StringEvalState(
                    strReg = strReg ?: pre.strReg,
                    sbKeyOfReg = sbKeyOfReg ?: pre.sbKeyOfReg,
                    sbContent = sbContent ?: pre.sbContent,
                    fieldStr = fieldStr ?: pre.fieldStr
                )
            }

            val resReg = if (hasMoveResultOverride) DexUtils.getMoveResultRegister(instructions, idx) else null
            val normalSuccs = feasibleFlow.feasibleNormalSuccessors[idx]
            if (resReg != null && idx + 2 < n && (idx + 1) in normalSuccs) {
                val rStr = HashMap(post.strReg).apply { remove(resReg); resStr?.let { put(resReg, it) } }
                val rSb = HashMap(post.sbKeyOfReg).apply { remove(resReg); resSbKey?.let { put(resReg, it) } }
                val afterRes = post.copy(strReg = rStr, sbKeyOfReg = rSb)
                for (afterMove in feasibleFlow.feasibleSuccessors[idx + 1]) {
                    enqueue(afterMove, afterRes)
                }
                for (s in feasibleFlow.feasibleSuccessors[idx]) {
                    if (s != idx + 1) enqueue(s, pre)
                }
            } else {
                for (s in feasibleFlow.feasibleSuccessors[idx]) {
                    val isNormal = s in normalSuccs
                    enqueue(s, if (isNormal) post else pre)
                }
            }
        }

        return Array(n) { states[it]?.strReg }
    }

    /** Shared transfer function for `StringBuilder`/`StringBuffer`, `String.concat`/`substring`, and `getString(R.string.*)`. */
    private fun evalStringMethodCall(
        idx: Int,
        ins: Instruction,
        ref: MethodReference,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        intervals: Map<Int, IntInterval>?,
        preStr: Map<Int, String>,
        preSbKeyOfReg: Map<Int, String>,
        preSbContent: Map<String, String>,
        mutSbContent: () -> MutableMap<String, String>
    ): StringCallOutcome {
        val dc = ref.definingClass
        val mn = ref.name
        return when {
            (dc == "Ljava/lang/StringBuilder;" || dc == "Ljava/lang/StringBuffer;") -> {
                val recv = DexUtils.getArgReg(ins, 0)
                val sbKey = recv?.let { preSbKeyOfReg[it] }
                when (mn) {
                    "<init>" -> {
                        if (sbKey != null) {
                            if (ref.parameterTypes.isEmpty()) {
                                mutSbContent()[sbKey] = ""
                            } else if (ref.parameterTypes.size == 1 &&
                                (ref.parameterTypes[0].toString() == "Ljava/lang/String;" ||
                                    ref.parameterTypes[0].toString() == "Ljava/lang/CharSequence;")
                            ) {
                                val s = DexUtils.getArgReg(ins, 1)?.let { preStr[it] }
                                if (s != null) mutSbContent()[sbKey] = s else mutSbContent().remove(sbKey)
                            } else {
                                mutSbContent().remove(sbKey)
                            }
                        }
                        StringCallOutcome(handled = true)
                    }
                    "append" -> {
                        if (sbKey != null) {
                            val cur = preSbContent[sbKey]
                            val p0 = ref.parameterTypes.firstOrNull()?.toString()
                            val appended: String? = when (p0) {
                                "Ljava/lang/String;", "Ljava/lang/CharSequence;", "Ljava/lang/Object;" ->
                                    DexUtils.getArgReg(ins, 1)?.let { preStr[it] }
                                "C" -> DexUtils.getArgReg(ins, 1)?.let { intervals?.get(it)?.constVal()?.toChar()?.toString() }
                                "I" -> DexUtils.getArgReg(ins, 1)?.let { intervals?.get(it)?.constVal()?.toString() }
                                else -> null
                            }
                            if (cur != null && appended != null) {
                                mutSbContent()[sbKey] = cur + appended
                            } else {
                                mutSbContent().remove(sbKey)
                            }
                            StringCallOutcome(handled = true, resSbKey = sbKey, hasMoveResultOverride = true)
                        } else {
                            StringCallOutcome(handled = true)
                        }
                    }
                    "reverse" -> {
                        if (sbKey != null) {
                            val cur = preSbContent[sbKey]
                            if (cur != null) mutSbContent()[sbKey] = cur.reversed()
                            StringCallOutcome(handled = true, resSbKey = sbKey, hasMoveResultOverride = true)
                        } else {
                            StringCallOutcome(handled = true)
                        }
                    }
                    "toString" -> {
                        val s = sbKey?.let { preSbContent[it] }
                        if (s != null) StringCallOutcome(handled = true, resStr = s, hasMoveResultOverride = true)
                        else StringCallOutcome(handled = true)
                    }
                    "length", "capacity", "charAt", "codePointAt", "codePointBefore", "codePointCount",
                    "indexOf", "lastIndexOf", "substring", "subSequence", "getChars", "chars", "codePoints" ->
                        StringCallOutcome(handled = true)
                    else -> {
                        if (sbKey != null && sbKey in preSbContent) mutSbContent().remove(sbKey)
                        StringCallOutcome(handled = true)
                    }
                }
            }
            dc == "Ljava/lang/String;" && mn == "concat" && ref.parameterTypes.size == 1 -> {
                val s0 = DexUtils.getArgReg(ins, 0)?.let { preStr[it] }
                val s1 = DexUtils.getArgReg(ins, 1)?.let { preStr[it] }
                if (s0 != null && s1 != null) {
                    StringCallOutcome(handled = true, resStr = s0 + s1, hasMoveResultOverride = true)
                } else {
                    StringCallOutcome(handled = true)
                }
            }
            dc == "Ljava/lang/String;" && mn == "substring" -> {
                val s0 = DexUtils.getArgReg(ins, 0)?.let { preStr[it] }
                val start = DexUtils.getArgReg(ins, 1)?.let { intervals?.get(it)?.constVal() }
                if (s0 != null && start != null) {
                    val end = if (ref.parameterTypes.size == 2) {
                        DexUtils.getArgReg(ins, 2)?.let { intervals?.get(it)?.constVal() }
                    } else s0.length
                    if (end != null && start >= 0 && end >= start && end <= s0.length) {
                        StringCallOutcome(handled = true, resStr = s0.substring(start, end), hasMoveResultOverride = true)
                    } else {
                        StringCallOutcome(handled = true)
                    }
                } else {
                    StringCallOutcome(handled = true)
                }
            }
            mn == "getString" && ref.parameterTypes.size == 1 &&
                ref.parameterTypes[0].toString() == "I" && engine.resourceStringsById.isNotEmpty() -> {
                val idReg = DexUtils.getArgReg(ins, 1)
                val resId = idReg?.let { r ->
                    intervals?.get(r)?.constVal() ?: resolveStaticIntForReg(instructions, cfg, idx, r)
                }
                val s = resId?.let { engine.resourceStringsById[it] }
                if (s != null) {
                    StringCallOutcome(handled = true, resStr = s, hasMoveResultOverride = true)
                } else {
                    StringCallOutcome(handled = true)
                }
            }
            else -> StringCallOutcome(handled = false)
        }
    }

    /**
     * Soundness guard: if a tracked mutable `StringBuilder`/`StringBuffer` escapes into an
     * unhandled method/constructor (e.g. `new Formatter(buf)`, `helper(buf)`, or `Appendable.append`),
     * drop its tracked constant content so subsequent `.toString()` calls cannot masquerade as constants.
     */
    private fun invalidateEscapedStringBuilders(
        ins: Instruction,
        ref: MethodReference,
        preSbKeyOfReg: Map<Int, String>,
        curSbContent: Map<String, String>,
        mutSbContent: () -> MutableMap<String, String>
    ) {
        if (preSbKeyOfReg.isEmpty() || curSbContent.isEmpty()) return
        val dc = ref.definingClass
        val mn = ref.name
        if ((dc == "Ljava/lang/String;" && mn == "valueOf") ||
            (dc == "Ljava/lang/Object;" && (mn == "equals" || mn == "hashCode" || mn == "getClass")) ||
            (dc == "Ljava/lang/CharSequence;" && (mn == "length" || mn == "charAt" || mn == "subSequence"))
        ) {
            return
        }
        val count = DexUtils.getArgCount(ins)
        for (pos in 0 until count) {
            val r = DexUtils.getArgReg(ins, pos) ?: continue
            val sbKey = preSbKeyOfReg[r] ?: continue
            if (sbKey in curSbContent) mutSbContent().remove(sbKey)
        }
    }

    /**
     * Resolve target app [DexBackedMethod]s matching a reflective call site `(ownerClass, methodName, paramTypes, argCount)`.
     * Falls back to matching by `(ownerClass, methodName, argCount)` when `Class[]` parameter array was constructed dynamically.
     */
    fun resolveTargetMethods(
        ownerClass: String,
        methodName: String,
        paramTypes: List<String>?,
        argCount: Int
    ): List<DexBackedMethod> {
        if (DexUtils.isFrameworkClass(ownerClass)) return emptyList()
        if (paramTypes != null) {
            val exact = engine.resolveMethod(ownerClass, methodName, paramTypes)
            if (exact != null && exact.implementation != null) return listOf(exact)
        }
        // Match by name + arity walking up classHierarchy
        var cur: String? = ownerClass
        val visited = mutableSetOf<String>()
        val matches = mutableListOf<DexBackedMethod>()
        while (cur != null && visited.add(cur)) {
            val cls = engine.classIndex[cur]
            if (cls != null) {
                for (m in cls.methods) {
                    if (m.implementation != null && m.name == methodName && m.parameterTypes.size == argCount) {
                        matches.add(m)
                    }
                }
                if (matches.isNotEmpty()) return matches
            }
            cur = engine.classHierarchy[cur]
        }
        return matches
    }

    fun analyze(
        classType: String,
        method: DexBackedMethod,
        impl: MethodImplementation,
        instructions: List<Instruction>,
        cfg: MethodCFG,
        feasibleFlow: MethodCFG.FeasibleFlowResult
    ): MethodReflectionInfo {
        val n = instructions.size
        if (n == 0) {
            return MethodReflectionInfo(emptyArray(), emptyArray(), emptyArray(), emptyMap(), emptyMap())
        }

        val entryInst = HashMap<Int, String>()
        val isStaticMethod = (method.accessFlags and 0x0008) != 0
        val wordToReg = engine.parameterWordToReg(method, impl)
        if (!isStaticMethod) {
            wordToReg[0]?.let { entryInst[it] = classType }
        }
        var w = if (isStaticMethod) 0 else 1
        for (pt in method.parameterTypes) {
            val s = pt.toString()
            if (s.startsWith("L") && s.endsWith(";")) {
                wordToReg[w]?.let { entryInst[it] = s }
            }
            w += if (s == "J" || s == "D") 2 else 1
        }

        val states = arrayOfNulls<RefState>(n)
        val visits = IntArray(n)
        val wl = ArrayDeque<Int>(n)
        val inWl = BooleanArray(n)

        states[0] = RefState(instReg = entryInst)
        wl.add(0)
        inWl[0] = true

        val invokeSites = LinkedHashMap<Int, ResolvedInvokeSite>()
        val ctorSites = LinkedHashMap<Int, ResolvedCtorSite>()

        fun enqueue(target: Int, incoming: RefState) {
            if (target !in 0 until n || !feasibleFlow.reachable[target]) return
            val old = states[target]
            val next = if (old == null) incoming else old.intersect(incoming)
            if (old == null || next != old) {
                states[target] = next
                if (!inWl[target] && visits[target] < MAX_VISITS_PER_INSTR) {
                    wl.add(target)
                    inWl[target] = true
                }
            }
        }

        while (wl.isNotEmpty()) {
            val idx = wl.removeFirst()
            inWl[idx] = false
            visits[idx]++
            val pre = states[idx] ?: continue
            val ins = instructions[idx]
            val op = ins.opcode
            val intervals = feasibleFlow.intervals[idx]

            val strReg = HashMap(pre.strReg)
            val sbKeyOfReg = HashMap(pre.sbKeyOfReg)
            val sbContent = HashMap(pre.sbContent)
            val clsReg = HashMap(pre.clsReg)
            val instReg = HashMap(pre.instReg)
            val methodReg = HashMap(pre.methodReg)
            val ctorReg = HashMap(pre.ctorReg)
            val arrKeyOfReg = HashMap(pre.arrKeyOfReg)
            val arrLen = HashMap(pre.arrLen)
            val arrElems = HashMap<String, MutableMap<Int, ArraySlot>>(pre.arrElems.size)
            for ((k, m) in pre.arrElems) arrElems[k] = HashMap(m)
            val listKeyOfReg = HashMap(pre.listKeyOfReg)
            val listClsElems = HashMap<String, MutableList<String>>(pre.listClsElems.size)
            for ((k, l) in pre.listClsElems) listClsElems[k] = ArrayList(l)
            val fieldStr = HashMap(pre.fieldStr)
            val fieldCls = HashMap(pre.fieldCls)
            val fieldInst = HashMap(pre.fieldInst)
            val fieldMethod = HashMap(pre.fieldMethod)
            val fieldCtor = HashMap(pre.fieldCtor)

            fun clearReg(r: Int) {
                strReg.remove(r)
                sbKeyOfReg.remove(r)
                clsReg.remove(r)
                instReg.remove(r)
                methodReg.remove(r)
                ctorReg.remove(r)
                arrKeyOfReg.remove(r)
                listKeyOfReg.remove(r)
            }

            fun unpackArraySlots(arrReg: Int?): List<ArraySlot> {
                if (arrReg == null) return emptyList()
                val arrKey = pre.arrKeyOfReg[arrReg] ?: return emptyList()
                val len = pre.arrLen[arrKey]
                val elems = pre.arrElems[arrKey].orEmpty()
                val effectiveLen = len ?: ((elems.keys.maxOrNull() ?: -1) + 1)
                if (effectiveLen <= 0 || effectiveLen > 16) return emptyList()
                return (0 until effectiveLen).map { k -> elems[k] ?: ArraySlot() }
            }

            fun unpackClassArrayTypes(arrReg: Int?): List<String>? {
                if (arrReg == null) return null
                // const/4 v, 0 (null Class[]) -> 0-arg method!
                if (intervals?.get(arrReg)?.constVal() == 0) return emptyList()
                val arrKey = pre.arrKeyOfReg[arrReg] ?: return null
                val len = pre.arrLen[arrKey] ?: return null
                if (len == 0) return emptyList()
                val elems = pre.arrElems[arrKey] ?: return null
                val types = ArrayList<String>(len)
                for (k in 0 until len) {
                    val t = elems[k]?.clsType ?: return null
                    types.add(t)
                }
                return types
            }

            fun hasTrackedFields(): Boolean =
                fieldStr.isNotEmpty() || fieldCls.isNotEmpty() || fieldInst.isNotEmpty() ||
                    fieldMethod.isNotEmpty() || fieldCtor.isNotEmpty()

            fun invalidateFields(fields: Set<String>) {
                if (fields.isEmpty() || !hasTrackedFields()) return
                for (f in fields) {
                    fieldStr.remove(f)
                    fieldCls.remove(f)
                    fieldInst.remove(f)
                    fieldMethod.remove(f)
                    fieldCtor.remove(f)
                }
            }

            // Pending result overrides for immediately following MOVE_RESULT_OBJECT
            var resStr: String? = null
            var resSbKey: String? = null
            var resCls: String? = null
            var resInst: String? = null
            var resMethod: ReflectedMethod? = null
            var resCtor: ReflectedConstructor? = null
            var resArrKey: String? = null
            var hasMoveResultOverride = false

            when {
                (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) &&
                    ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    clearReg(ins.registerA)
                    (ins.reference as? StringReference)?.string?.let { strReg[ins.registerA] = it }
                }
                op == Opcode.CONST_CLASS && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    clearReg(ins.registerA)
                    (ins.reference as? TypeReference)?.type?.let { clsReg[ins.registerA] = it }
                }
                op == Opcode.NEW_INSTANCE && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    clearReg(ins.registerA)
                    val type = (ins.reference as? TypeReference)?.type
                    if (type != null) {
                        instReg[ins.registerA] = type
                        if (type == "Ljava/lang/StringBuilder;" || type == "Ljava/lang/StringBuffer;") {
                            val k = "SB:$idx"
                            sbKeyOfReg[ins.registerA] = k
                            sbContent[k] = ""
                        } else if (type in LIST_CLASSES) {
                            listKeyOfReg[ins.registerA] = "LIST:$idx"
                        } else if (!DexUtils.isFrameworkClass(type) && hasTrackedFields()) {
                            invalidateFields(modifiedFieldsOfClinit(type))
                        }
                    }
                }
                op == Opcode.NEW_ARRAY && ins is TwoRegisterInstruction -> {
                    clearReg(ins.registerA)
                    val k = "ARR:$idx"
                    arrKeyOfReg[ins.registerA] = k
                    intervals?.get(ins.registerB)?.constVal()?.takeIf { it >= 0 }?.let { arrLen[k] = it }
                    arrElems[k] = HashMap()
                }
                (op == Opcode.FILLED_NEW_ARRAY || op == Opcode.FILLED_NEW_ARRAY_RANGE) &&
                    ins is VariableRegisterInstruction -> {
                    val k = "ARR:${idx + 1}"
                    val count = DexUtils.getArgCount(ins)
                    arrLen[k] = count
                    val map = HashMap<Int, ArraySlot>()
                    for (pos in 0 until count) {
                        val r = DexUtils.getArgReg(ins, pos) ?: continue
                        map[pos] = ArraySlot(srcReg = r, constStr = pre.strReg[r], clsType = pre.clsReg[r], writeIdx = idx)
                    }
                    arrElems[k] = map
                    resArrKey = k
                    hasMoveResultOverride = true
                }
                DexUtils.isMoveObject(op) && ins is TwoRegisterInstruction -> {
                    val src = ins.registerB
                    val dst = ins.registerA
                    clearReg(dst)
                    pre.strReg[src]?.let { strReg[dst] = it }
                    pre.sbKeyOfReg[src]?.let { sbKeyOfReg[dst] = it }
                    pre.clsReg[src]?.let { clsReg[dst] = it }
                    pre.instReg[src]?.let { instReg[dst] = it }
                    pre.methodReg[src]?.let { methodReg[dst] = it }
                    pre.ctorReg[src]?.let { ctorReg[dst] = it }
                    pre.arrKeyOfReg[src]?.let { arrKeyOfReg[dst] = it }
                    pre.listKeyOfReg[src]?.let { listKeyOfReg[dst] = it }
                }
                op == Opcode.CHECK_CAST -> {
                    // Preserve reflective types across casts
                }
                op == Opcode.APUT_OBJECT && ins is ThreeRegisterInstruction -> {
                    pre.sbKeyOfReg[ins.registerA]?.let { sbContent.remove(it) }
                    val arrKey = pre.arrKeyOfReg[ins.registerB]
                    val cIdx = intervals?.get(ins.registerC)?.constVal()
                    if (arrKey != null && cIdx != null && cIdx >= 0) {
                        val slot = ArraySlot(
                            srcReg = ins.registerA,
                            constStr = pre.strReg[ins.registerA],
                            clsType = pre.clsReg[ins.registerA],
                            writeIdx = idx
                        )
                        arrElems.getOrPut(arrKey) { HashMap() }[cIdx] = slot
                    }
                }
                op == Opcode.AGET_OBJECT && ins is ThreeRegisterInstruction -> {
                    clearReg(ins.registerA)
                    val arrKey = pre.arrKeyOfReg[ins.registerB]
                    val cIdx = intervals?.get(ins.registerC)?.constVal()
                    if (arrKey != null && cIdx != null) {
                        val slot = pre.arrElems[arrKey]?.get(cIdx)
                        slot?.constStr?.let { strReg[ins.registerA] = it }
                        slot?.clsType?.let { clsReg[ins.registerA] = it }
                    }
                }
                op == Opcode.IPUT_OBJECT && ins is TwoRegisterInstruction && ins is ReferenceInstruction -> {
                    pre.sbKeyOfReg[ins.registerA]?.let { sbContent.remove(it) }
                    val fRef = ins.reference as? FieldReference
                    if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                        val fKey = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                        val v = ins.registerA
                        pre.strReg[v]?.let { fieldStr[fKey] = it } ?: fieldStr.remove(fKey)
                        pre.clsReg[v]?.let { fieldCls[fKey] = it } ?: fieldCls.remove(fKey)
                        pre.instReg[v]?.let { fieldInst[fKey] = it } ?: fieldInst.remove(fKey)
                        pre.methodReg[v]?.let { fieldMethod[fKey] = it } ?: fieldMethod.remove(fKey)
                        pre.ctorReg[v]?.let { fieldCtor[fKey] = it } ?: fieldCtor.remove(fKey)
                    }
                }
                op == Opcode.SPUT_OBJECT && ins is OneRegisterInstruction -> {
                    pre.sbKeyOfReg[ins.registerA]?.let { sbContent.remove(it) }
                    if (ins is ReferenceInstruction && hasTrackedFields()) {
                        val fRef = ins.reference as? FieldReference
                        if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                            invalidateFields(modifiedFieldsOfClinit(fRef.definingClass))
                        }
                    }
                }
                op == Opcode.IGET_OBJECT && ins is TwoRegisterInstruction && ins is ReferenceInstruction -> {
                    clearReg(ins.registerA)
                    val fRef = ins.reference as? FieldReference
                    if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                        val fKey = engine.canonicalFieldKey(fRef.definingClass, fRef.name)
                        pre.fieldStr[fKey]?.let { strReg[ins.registerA] = it }
                        pre.fieldCls[fKey]?.let { clsReg[ins.registerA] = it }
                        pre.fieldInst[fKey]?.let { instReg[ins.registerA] = it }
                        pre.fieldMethod[fKey]?.let { methodReg[ins.registerA] = it }
                        pre.fieldCtor[fKey]?.let { ctorReg[ins.registerA] = it }
                        if (fRef.type in LIST_CLASSES) {
                            listKeyOfReg[ins.registerA] = "FIELD_LIST:$fKey"
                        }
                        // Fallback to declared field type if no concrete type recorded yet
                        if (ins.registerA !in instReg && fRef.type.startsWith("L") && fRef.type.endsWith(";") &&
                            fRef.type != "Ljava/lang/Object;"
                        ) {
                            instReg[ins.registerA] = fRef.type
                        }
                    }
                }
                op == Opcode.SGET_OBJECT && ins is OneRegisterInstruction && ins is ReferenceInstruction -> {
                    clearReg(ins.registerA)
                    val fRef = ins.reference as? FieldReference
                    if (fRef != null) {
                        if (!DexUtils.isFrameworkClass(fRef.definingClass) && hasTrackedFields()) {
                            invalidateFields(modifiedFieldsOfClinit(fRef.definingClass))
                        }
                        val primType = BOXED_PRIMITIVE_TYPE_FIELD[fRef.definingClass to fRef.name]
                        if (primType != null) {
                            clsReg[ins.registerA] = primType
                        } else if (fRef.type == "Ljava/lang/String;" && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                            engine.resolveStaticStringField(fRef)?.let { strReg[ins.registerA] = it }
                        }
                    }
                }
                (DexUtils.isSgetOpcode(op) || DexUtils.isSputOpcode(op)) && ins is ReferenceInstruction -> {
                    if (hasTrackedFields()) {
                        val fRef = ins.reference as? FieldReference
                        if (fRef != null && !DexUtils.isFrameworkClass(fRef.definingClass)) {
                            invalidateFields(modifiedFieldsOfClinit(fRef.definingClass))
                        }
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val dc = ref.definingClass
                    val mn = ref.name
                    val isSt = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE

                    val stringOutcome = evalStringMethodCall(
                        idx = idx,
                        ins = ins,
                        ref = ref,
                        instructions = instructions,
                        cfg = cfg,
                        intervals = intervals,
                        preStr = pre.strReg,
                        preSbKeyOfReg = pre.sbKeyOfReg,
                        preSbContent = pre.sbContent,
                        mutSbContent = { sbContent }
                    )
                    if (stringOutcome.handled) {
                        if (stringOutcome.hasMoveResultOverride) {
                            resStr = stringOutcome.resStr
                            resSbKey = stringOutcome.resSbKey
                            hasMoveResultOverride = true
                        }
                    } else {
                        invalidateEscapedStringBuilders(ins, ref, pre.sbKeyOfReg, sbContent) { sbContent }
                        if (!DexUtils.isFrameworkClass(dc) && hasTrackedFields()) {
                            if (isSt) invalidateFields(modifiedFieldsOfClinit(dc))
                            invalidateFields(modifiedFieldsOfMethod(ref))
                        }
                        when {
                        // List<Class> add/get (e.g. cl.add(Activity2.class); cl.get(0))
                        dc in LIST_CLASSES && mn == "add" && ref.parameterTypes.size == 1 -> {
                            val lKey = DexUtils.getArgReg(ins, 0)?.let { pre.listKeyOfReg[it] }
                            val cType = DexUtils.getArgReg(ins, 1)?.let { pre.clsReg[it] }
                            if (lKey != null && cType != null) {
                                listClsElems.getOrPut(lKey) { ArrayList() }.add(cType)
                            }
                        }
                        dc in LIST_CLASSES && mn == "get" && ref.parameterTypes.size == 1 -> {
                            val lKey = DexUtils.getArgReg(ins, 0)?.let { pre.listKeyOfReg[it] }
                            val cIdx = DexUtils.getArgReg(ins, 1)?.let { intervals?.get(it)?.constVal() }
                            if (lKey != null && cIdx != null) {
                                pre.listClsElems[lKey]?.getOrNull(cIdx)?.let {
                                    resCls = it
                                    hasMoveResultOverride = true
                                }
                            }
                        }

                        // Class.forName(name) / ClassLoader.loadClass(name)
                        (dc == "Ljava/lang/Class;" && mn == "forName") ||
                            (dc in CLASSLOADER_CLASSES && mn == "loadClass") -> {
                            val nameReg = DexUtils.getArgReg(ins, if (isSt) 0 else 1)
                            val nameStr = nameReg?.let { pre.strReg[it] }
                            if (!nameStr.isNullOrEmpty()) {
                                resCls = toSmaliClass(nameStr)
                                hasMoveResultOverride = true
                            }
                        }

                        // obj.getClass()
                        mn == "getClass" && ref.parameterTypes.isEmpty() && !isSt -> {
                            val recv = DexUtils.getArgReg(ins, 0)
                            val instType = recv?.let { pre.instReg[it] }
                            if (instType != null) {
                                resCls = instType
                                hasMoveResultOverride = true
                            } else if (dc != "Ljava/lang/Object;") {
                                resCls = dc
                                hasMoveResultOverride = true
                            }
                        }

                        // Class.getName() / Class.getCanonicalName()
                        dc == "Ljava/lang/Class;" && (mn == "getName" || mn == "getCanonicalName") && !isSt -> {
                            val cType = DexUtils.getArgReg(ins, 0)?.let { pre.clsReg[it] }
                            if (cType != null && cType.startsWith("L") && cType.endsWith(";")) {
                                resStr = cType.removePrefix("L").removeSuffix(";").replace('/', '.')
                                hasMoveResultOverride = true
                            }
                        }

                        // Class.newInstance()
                        dc == "Ljava/lang/Class;" && mn == "newInstance" && !isSt -> {
                            val cType = DexUtils.getArgReg(ins, 0)?.let { pre.clsReg[it] }
                            if (cType != null) {
                                resInst = cType
                                hasMoveResultOverride = true
                            }
                        }

                        // Class.getConstructor(Class...) / getDeclaredConstructor(Class...)
                        dc == "Ljava/lang/Class;" && (mn == "getConstructor" || mn == "getDeclaredConstructor") && !isSt -> {
                            val cType = DexUtils.getArgReg(ins, 0)?.let { pre.clsReg[it] }
                            if (cType != null) {
                                val pTypes = if (ref.parameterTypes.size == 1) {
                                    unpackClassArrayTypes(DexUtils.getArgReg(ins, 1))
                                } else emptyList()
                                resCtor = ReflectedConstructor(cType, pTypes)
                                hasMoveResultOverride = true
                            }
                        }

                        // Class.getMethod(name, Class...) / getDeclaredMethod(name, Class...)
                        dc == "Ljava/lang/Class;" && (mn == "getMethod" || mn == "getDeclaredMethod") && !isSt -> {
                            val cType = DexUtils.getArgReg(ins, 0)?.let { pre.clsReg[it] }
                            val mName = DexUtils.getArgReg(ins, 1)?.let { pre.strReg[it] }
                            if (cType != null && !mName.isNullOrEmpty()) {
                                val pTypes = if (ref.parameterTypes.size >= 2) {
                                    unpackClassArrayTypes(DexUtils.getArgReg(ins, 2))
                                } else emptyList()
                                resMethod = ReflectedMethod(cType, mName, pTypes)
                                hasMoveResultOverride = true
                            }
                        }

                        // Method.getName() / Method.getDeclaringClass() / Method.getParameterTypes()
                        dc == "Ljava/lang/reflect/Method;" && mn == "getName" && !isSt -> {
                            val rm = DexUtils.getArgReg(ins, 0)?.let { pre.methodReg[it] }
                            if (rm != null) {
                                resStr = rm.methodName
                                hasMoveResultOverride = true
                            }
                        }
                        dc == "Ljava/lang/reflect/Method;" && mn == "getDeclaringClass" && !isSt -> {
                            val rm = DexUtils.getArgReg(ins, 0)?.let { pre.methodReg[it] }
                            if (rm != null) {
                                val resolvedDecl = if (!DexUtils.isFrameworkClass(rm.ownerClass) && rm.paramTypes != null) {
                                    engine.resolveMethod(rm.ownerClass, rm.methodName, rm.paramTypes)?.definingClass
                                } else null
                                resCls = resolvedDecl ?: rm.ownerClass
                                hasMoveResultOverride = true
                            }
                        }
                        dc == "Ljava/lang/reflect/Method;" && mn == "getParameterTypes" && !isSt -> {
                            val rm = DexUtils.getArgReg(ins, 0)?.let { pre.methodReg[it] }
                            val pts = rm?.paramTypes
                            if (pts != null) {
                                val k = "PARAMS:${idx + 1}"
                                arrLen[k] = pts.size
                                val map = HashMap<Int, ArraySlot>()
                                for ((pIdx, pt) in pts.withIndex()) map[pIdx] = ArraySlot(clsType = pt)
                                arrElems[k] = map
                                resArrKey = k
                                hasMoveResultOverride = true
                            }
                        }

                        // Constructor.newInstance(Object... args)
                        dc == "Ljava/lang/reflect/Constructor;" && mn == "newInstance" && !isSt -> {
                            val rc = DexUtils.getArgReg(ins, 0)?.let { pre.ctorReg[it] }
                            if (rc != null) {
                                val argsArrReg = if (ref.parameterTypes.size >= 1) DexUtils.getArgReg(ins, 1) else null
                                val slots = unpackArraySlots(argsArrReg)
                                val resReg = DexUtils.getMoveResultRegister(instructions, idx)
                                ctorSites[idx] = ResolvedCtorSite(
                                    invokeIdx = idx,
                                    moveResultIdx = idx + 1,
                                    moveResultReg = resReg,
                                    argsArrayReg = argsArrReg,
                                    ownerClass = rc.ownerClass,
                                    paramTypes = rc.paramTypes,
                                    argSlots = slots
                                )
                                resInst = rc.ownerClass
                                hasMoveResultOverride = true
                            }
                        }

                        // Method.invoke(Object receiver, Object... args)
                        dc == "Ljava/lang/reflect/Method;" && mn == "invoke" && !isSt -> {
                            val rm = DexUtils.getArgReg(ins, 0)?.let { pre.methodReg[it] }
                            if (rm != null) {
                                val recvReg = DexUtils.getArgReg(ins, 1)
                                val argsArrReg = if (ref.parameterTypes.size >= 2) DexUtils.getArgReg(ins, 2) else null
                                val slots = unpackArraySlots(argsArrReg)
                                val resReg = DexUtils.getMoveResultRegister(instructions, idx)
                                invokeSites[idx] = ResolvedInvokeSite(
                                    invokeIdx = idx,
                                    moveResultIdx = idx + 1,
                                    moveResultReg = resReg,
                                    receiverReg = recvReg,
                                    argsArrayReg = argsArrReg,
                                    ownerClass = rm.ownerClass,
                                    methodName = rm.methodName,
                                    paramTypes = rm.paramTypes,
                                    argSlots = slots
                                )
                            }
                        }
                        }
                    }
                }
            }

            // Kill overwritten register unless explicitly handled
            val handled = op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO ||
                op == Opcode.CONST_CLASS || op == Opcode.NEW_INSTANCE || op == Opcode.NEW_ARRAY ||
                DexUtils.isMoveObject(op) || op == Opcode.AGET_OBJECT || op == Opcode.IGET_OBJECT || op == Opcode.SGET_OBJECT
            if (!handled && DexUtils.writesNewValue(op) && ins is OneRegisterInstruction) {
                clearReg(ins.registerA)
                if (op.setsWideRegister()) clearReg(ins.registerA + 1)
            }

            val post = RefState(
                strReg = strReg,
                sbKeyOfReg = sbKeyOfReg,
                sbContent = sbContent,
                clsReg = clsReg,
                instReg = instReg,
                methodReg = methodReg,
                ctorReg = ctorReg,
                arrKeyOfReg = arrKeyOfReg,
                arrLen = arrLen,
                arrElems = arrElems,
                listKeyOfReg = listKeyOfReg,
                listClsElems = listClsElems,
                fieldStr = fieldStr,
                fieldCls = fieldCls,
                fieldInst = fieldInst,
                fieldMethod = fieldMethod,
                fieldCtor = fieldCtor
            )

            val resReg = if (hasMoveResultOverride) DexUtils.getMoveResultRegister(instructions, idx) else null
            val normalSuccs = feasibleFlow.feasibleNormalSuccessors[idx]
            if (resReg != null && idx + 2 < n && (idx + 1) in normalSuccs) {
                val rStr = HashMap(strReg).apply { remove(resReg); resStr?.let { put(resReg, it) } }
                val rSb = HashMap(sbKeyOfReg).apply { remove(resReg); resSbKey?.let { put(resReg, it) } }
                val rCls = HashMap(clsReg).apply { remove(resReg); resCls?.let { put(resReg, it) } }
                val rInst = HashMap(instReg).apply { remove(resReg); resInst?.let { put(resReg, it) } }
                val rMet = HashMap(methodReg).apply { remove(resReg); resMethod?.let { put(resReg, it) } }
                val rCtor = HashMap(ctorReg).apply { remove(resReg); resCtor?.let { put(resReg, it) } }
                val rArr = HashMap(arrKeyOfReg).apply { remove(resReg); resArrKey?.let { put(resReg, it) } }
                val rList = HashMap(listKeyOfReg).apply { remove(resReg) }
                val afterRes = post.copy(
                    strReg = rStr,
                    sbKeyOfReg = rSb,
                    clsReg = rCls,
                    instReg = rInst,
                    methodReg = rMet,
                    ctorReg = rCtor,
                    arrKeyOfReg = rArr,
                    listKeyOfReg = rList
                )
                for (afterMove in feasibleFlow.feasibleSuccessors[idx + 1]) {
                    enqueue(afterMove, afterRes)
                }
                for (s in feasibleFlow.feasibleSuccessors[idx]) {
                    if (s != idx + 1) enqueue(s, pre)
                }
            } else {
                for (s in feasibleFlow.feasibleSuccessors[idx]) {
                    val isNormal = s in normalSuccs
                    enqueue(s, if (isNormal) post else pre)
                }
            }
        }

        return MethodReflectionInfo(
            resolvedStrings = Array(n) { states[it]?.strReg },
            classObjTypes = Array(n) { states[it]?.clsReg },
            instanceTypes = Array(n) { states[it]?.instReg },
            invokeSites = invokeSites,
            ctorSites = ctorSites
        )
    }

    private val clinitModifiedFieldsCache = HashMap<String, Set<String>>()
    private val methodModifiedFieldsCache = HashMap<String, Set<String>>()

    private fun modifiedFieldsOfClinit(classType: String): Set<String> {
        if (DexUtils.isFrameworkClass(classType)) return emptySet()
        clinitModifiedFieldsCache[classType]?.let { return it }
        val result = HashSet<String>()
        val visitedClasses = HashSet<String>()
        val visitedMethods = HashSet<String>()
        var cur: String? = classType
        while (cur != null && !DexUtils.isFrameworkClass(cur) && visitedClasses.add(cur)) {
            val clinit = engine.classIndex[cur]?.methods?.firstOrNull {
                it.name == "<clinit>" && it.parameterTypes.isEmpty()
            }
            if (clinit != null) {
                collectModifiedAppFields(clinit, depth = 0, visitedMethods = visitedMethods, out = result)
            }
            cur = engine.classHierarchy[cur]
        }
        val finalSet = if (result.isEmpty()) emptySet() else result
        clinitModifiedFieldsCache[classType] = finalSet
        return finalSet
    }

    private fun modifiedFieldsOfMethod(ref: MethodReference): Set<String> {
        val dc = ref.definingClass
        if (DexUtils.isFrameworkClass(dc)) return emptySet()
        val key = DexUtils.methodRefKey(ref)
        methodModifiedFieldsCache[key]?.let { return it }
        val result = HashSet<String>()
        val visitedMethods = HashSet<String>()
        val resolved = engine.resolveMethod(dc, ref.name, ref.parameterTypes)
        if (resolved != null && resolved.implementation != null) {
            collectModifiedAppFields(resolved, depth = 0, visitedMethods = visitedMethods, out = result)
        }
        if (ref.name != "<init>" && ref.name != "<clinit>") {
            val queue = ArrayDeque<String>()
            val seenSub = HashSet<String>()
            seenSub.add(dc)
            engine.getDirectSubtypeClasses(dc).forEach { sub ->
                if (!DexUtils.isFrameworkClass(sub.type) && seenSub.add(sub.type)) queue.add(sub.type)
            }
            var checkedOverrides = 0
            while (queue.isNotEmpty() && checkedOverrides < 8) {
                val subType = queue.removeFirst()
                val override = engine.classIndex[subType]?.methods?.firstOrNull { m ->
                    m.implementation != null && m.name == ref.name &&
                        m.parameterTypes.size == ref.parameterTypes.size &&
                        m.parameterTypes.zip(ref.parameterTypes).all { (a, b) -> a.toString() == b.toString() }
                }
                if (override != null) {
                    checkedOverrides++
                    collectModifiedAppFields(override, depth = 0, visitedMethods = visitedMethods, out = result)
                }
                engine.getDirectSubtypeClasses(subType).forEach { sub ->
                    if (!DexUtils.isFrameworkClass(sub.type) && seenSub.add(sub.type)) queue.add(sub.type)
                }
            }
        }
        val finalSet = if (result.isEmpty()) emptySet() else result
        methodModifiedFieldsCache[key] = finalSet
        return finalSet
    }

    private fun collectModifiedAppFields(
        method: DexBackedMethod,
        depth: Int,
        visitedMethods: MutableSet<String>,
        out: MutableSet<String>
    ) {
        val mKey = "${method.definingClass}->${MethodContext.keyFor(method)}"
        if (!visitedMethods.add(mKey)) return
        val impl = method.implementation ?: return
        fun walkClinit(type: String) {
            if (depth >= 2 || DexUtils.isFrameworkClass(type)) return
            val clinit = engine.classIndex[type]?.methods?.firstOrNull {
                it.name == "<clinit>" && it.parameterTypes.isEmpty()
            }
            if (clinit != null) collectModifiedAppFields(clinit, depth + 1, visitedMethods, out)
        }
        for (ins in impl.instructions) {
            val op = ins.opcode
            when {
                op == Opcode.IPUT_OBJECT && ins is ReferenceInstruction -> {
                    val fRef = ins.reference as? FieldReference ?: continue
                    if (!DexUtils.isFrameworkClass(fRef.definingClass)) {
                        out.add(engine.canonicalFieldKey(fRef.definingClass, fRef.name))
                    }
                }
                (DexUtils.isSputOpcode(op) || DexUtils.isSgetOpcode(op)) && ins is ReferenceInstruction -> {
                    val fRef = ins.reference as? FieldReference ?: continue
                    if (!DexUtils.isFrameworkClass(fRef.definingClass)) {
                        if (op == Opcode.SPUT_OBJECT) {
                            out.add(engine.canonicalFieldKey(fRef.definingClass, fRef.name))
                        }
                        walkClinit(fRef.definingClass)
                    }
                }
                op == Opcode.NEW_INSTANCE && ins is ReferenceInstruction -> {
                    val type = (ins.reference as? TypeReference)?.type ?: continue
                    walkClinit(type)
                }
                ins is ReferenceInstruction && ins.reference is MethodReference && depth < 2 -> {
                    val ref = ins.reference as MethodReference
                    if (DexUtils.isFrameworkClass(ref.definingClass)) continue
                    if (op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE) {
                        walkClinit(ref.definingClass)
                    }
                    val callee = engine.resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                    if (callee != null && callee.implementation != null) {
                        collectModifiedAppFields(callee, depth + 1, visitedMethods, out)
                    }
                }
            }
        }
    }

    private fun resolveStaticIntForReg(
        instructions: List<Instruction>,
        cfg: MethodCFG,
        useIdx: Int,
        reg: Int
    ): Int? {
        for (defIdx in cfg.findReachingDefs(useIdx, reg)) {
            val def = instructions[defIdx]
            if (def.opcode == Opcode.SGET && def is ReferenceInstruction) {
                val fRef = def.reference as? FieldReference ?: continue
                engine.resolveStaticIntField(fRef)?.let { return it }
            }
        }
        return null
    }

    companion object {
        private const val MAX_VISITS_PER_INSTR = 24

        private val CLASS_REFLECTION_METHODS = setOf(
            "forName", "getMethod", "getDeclaredMethod",
            "getConstructor", "getDeclaredConstructor", "newInstance"
        )

        private val CLASSLOADER_CLASSES = setOf(
            "Ljava/lang/ClassLoader;",
            "Ldalvik/system/DexClassLoader;",
            "Ldalvik/system/PathClassLoader;",
            "Ldalvik/system/BaseDexClassLoader;",
            "Ldalvik/system/DelegateLastClassLoader;"
        )

        private val LIST_CLASSES = setOf(
            "Ljava/util/List;", "Ljava/util/ArrayList;", "Ljava/util/LinkedList;", "Ljava/util/Vector;"
        )

        private val BOXED_PRIMITIVE_TYPE_FIELD = mapOf(
            ("Ljava/lang/Integer;" to "TYPE") to "I",
            ("Ljava/lang/Boolean;" to "TYPE") to "Z",
            ("Ljava/lang/Byte;" to "TYPE") to "B",
            ("Ljava/lang/Short;" to "TYPE") to "S",
            ("Ljava/lang/Character;" to "TYPE") to "C",
            ("Ljava/lang/Long;" to "TYPE") to "J",
            ("Ljava/lang/Float;" to "TYPE") to "F",
            ("Ljava/lang/Double;" to "TYPE") to "D",
            ("Ljava/lang/Void;" to "TYPE") to "V"
        )

        fun toSmaliClass(name: String): String =
            if (name.startsWith("L") && name.endsWith(";")) name
            else if (name.startsWith("[")) name.replace('.', '/')
            else "L${name.replace('.', '/')};"

        private fun <K, V> intersectMap(a: Map<K, V>, b: Map<K, V>): Map<K, V> {
            if (a.isEmpty() || b.isEmpty()) return emptyMap()
            val out = HashMap<K, V>(minOf(a.size, b.size))
            for ((k, v) in a) {
                if (b[k] == v) out[k] = v
            }
            return out
        }

        private fun <K, IK, V> intersectNestedMap(a: Map<K, Map<IK, V>>, b: Map<K, Map<IK, V>>): Map<K, Map<IK, V>> {
            if (a.isEmpty() || b.isEmpty()) return emptyMap()
            val out = HashMap<K, Map<IK, V>>(minOf(a.size, b.size))
            for ((k, m1) in a) {
                val m2 = b[k] ?: continue
                val merged = intersectMap(m1, m2)
                if (merged.isNotEmpty()) out[k] = merged
            }
            return out
        }
    }
}
