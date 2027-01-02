package com.droidprobe.app.analysis.engine

import com.droidprobe.app.analysis.ir.DexBytecodeSource

/**
 * Semantic models for Android OS / JDK bootclasspath JSON APIs:
 * - `org.json.JSONObject`, `org.json.JSONArray`, `org.json.JSONStringer`, `org.json.JSONTokener`, `org.json.JSONObject$1` (`JSONObject.NULL`)
 * - `android.util.JsonWriter`, `android.util.JsonReader`
 * - `java.math.BigInteger`, `java.math.BigDecimal` (basic concrete value tracking for JSON number fidelity)
 */
internal class BootJsonModels(
    private val source: DexBytecodeSource,
    private val emitOne: (RuntimeModels.CallCtx, SymVal) -> ModelOutcome,
    private val appendWireChunk: (Int, String, RuntimeModels.CallCtx) -> Unit,
    private val boxPrimitiveObj: (String, SymVal, RuntimeModels.CallCtx) -> SymVal,
    private val formatObjectToString: (SymVal, PersistentIntMap<HeapObj>) -> String?
) {

    fun model(ctx: RuntimeModels.CallCtx): ModelOutcome? = when (ctx.dc) {
        "Lorg/json/JSONObject;" -> modelJsonObject(ctx)
        "Lorg/json/JSONObject\$1;" -> modelJsonNull(ctx)
        "Lorg/json/JSONArray;" -> modelJsonArray(ctx)
        "Lorg/json/JSONStringer;" -> modelJsonStringer(ctx)
        "Lorg/json/JSONTokener;" -> modelJsonTokener(ctx)
        "Landroid/util/JsonWriter;" -> modelJsonWriter(ctx)
        "Landroid/util/JsonReader;" -> modelJsonReader(ctx)
        "Ljava/math/BigInteger;", "Ljava/math/BigDecimal;" -> modelBigNumber(ctx)
        else -> null
    }

    // ==================== Shared JSON Null & Token Singletons ====================

    private fun getOrAllocJsonNull(ctx: RuntimeModels.CallCtx): SymVal {
        val existing = ctx.statics[RuntimeModels.SYNTH_JSON_NULL_FID]
        if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) return existing
        val oid = ctx.allocSiteId()
        val obj = HeapObj(
            concreteClassId = source.internClassId("Lorg/json/JSONObject\$1;"),
            fields = mapOf("\$jsonNull" to SymVal.intConst(1L)),
            stringContent = "null"
        )
        val v = SymVal.obj(oid)
        ctx.heap = ctx.heap.put(oid, obj)
        ctx.statics = ctx.statics.put(RuntimeModels.SYNTH_JSON_NULL_FID, v)
        return v
    }

    private fun getOrAllocJsonToken(name: String, ctx: RuntimeModels.CallCtx): SymVal {
        val ord = JSON_TOKEN_NAMES.indexOf(name).coerceAtLeast(0)
        val synthFid = RuntimeModels.SYNTH_JSON_TOKEN_BASE_FID - ord
        val existing = ctx.statics[synthFid]
        if (existing != null && existing.objId >= 0 && existing.objId in ctx.heap) return existing
        val oid = ctx.allocSiteId()
        val obj = HeapObj(
            concreteClassId = source.internClassId("Landroid/util/JsonToken;"),
            fields = mapOf(
                "\$enumName" to SymVal.strConst(name),
                "\$enumOrdinal" to SymVal.intConst(ord.toLong())
            ),
            stringContent = name
        )
        val v = SymVal.obj(oid)
        ctx.heap = ctx.heap.put(oid, obj)
        ctx.statics = ctx.statics.put(synthFid, v)
        return v
    }

    private fun isJsonNullSym(v: SymVal?, heap: PersistentIntMap<HeapObj>): Boolean {
        if (v == null || v.objId < 0) return false
        return heap[v.objId]?.fields?.get("\$jsonNull") != null
    }

    private fun modelJsonNull(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        return when (mn) {
            "equals" -> {
                ctx.mayThrow = false
                val o = args.getOrNull(1)
                val eq = o == null || o.isDefNull || isJsonNullSym(o, ctx.heap)
                emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
            }
            "hashCode" -> {
                ctx.mayThrow = false
                emitOne(ctx, SymVal.intConst(0L))
            }
            "toString" -> {
                ctx.mayThrow = false
                emitOne(ctx, SymVal.strConst("null"))
            }
            else -> null
        }
    }

    private fun modelBigNumber(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val cid = source.internClassId(ctx.dc)
        return when (mn) {
            "<init>" -> {
                val p0 = ctx.params.firstOrNull()
                val a1 = args.getOrNull(1)
                val s: String? = when (p0) {
                    "Ljava/lang/String;" -> {
                        if (a1?.isDefNull == true) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        DomainOps.exactStringOf(a1, ctx.heap)
                    }
                    "I" -> a1?.intVal?.toInt()?.toString()
                    "J" -> a1?.intVal?.toString()
                    "D" -> a1?.intVal?.let { java.lang.Double.longBitsToDouble(it).toString() }
                    else -> null
                }
                if (s != null) {
                    val normalized = try {
                        if (ctx.dc == "Ljava/math/BigInteger;") {
                            val rad = if (ctx.params.size == 2 && ctx.params[1] == "I") args.getOrNull(2)?.intVal?.toInt() else 10
                            if (rad != null) java.math.BigInteger(s, rad).toString() else null
                        } else {
                            java.math.BigDecimal(s).toString()
                        }
                    } catch (_: NumberFormatException) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    if (normalized != null) {
                        ctx.mayThrow = false
                        ctx.updateOrCreateObj(recv.objId, cid) { it.copy(stringContent = normalized) }
                    }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "toString" -> {
                ctx.mayThrow = false
                val s = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                emitOne(ctx, if (s != null) SymVal.strConst(s) else SymVal.NON_NULL_UNKNOWN)
            }
            else -> null
        }
    }

    // ==================== Pure Recursive-Descent JSON Parser ====================

    private sealed interface JVal {
        data object JNull : JVal
        data class JBool(val v: Boolean) : JVal
        data class JInt(val v: Int) : JVal
        data class JLong(val v: Long) : JVal
        data class JDouble(val v: Double) : JVal
        data class JStr(val v: String) : JVal
        data class JArr(val elems: List<JVal>) : JVal
        data class JObj(val entries: LinkedHashMap<String, JVal>) : JVal
    }

    private class OrgJsonParser(private val s: String) {
        var pos = 0

        fun parseTop(): JVal {
            if (pos == 0 && s.isNotEmpty() && s[0] == '\uFEFF') pos = 1
            val v = nextValue()
            skipWsAndComments()
            return v
        }

        private fun skipWsAndComments() {
            while (pos < s.length) {
                val c = s[pos]
                when {
                    c == ' ' || c == '\t' || c == '\r' || c == '\n' -> pos++
                    c == '/' && pos + 1 < s.length && s[pos + 1] == '/' -> {
                        pos += 2
                        while (pos < s.length && s[pos] != '\n' && s[pos] != '\r') pos++
                    }
                    c == '/' && pos + 1 < s.length && s[pos + 1] == '*' -> {
                        pos += 2
                        val end = s.indexOf("*/", pos)
                        if (end < 0) throw IllegalArgumentException("Unterminated comment")
                        pos = end + 2
                    }
                    c == '#' -> {
                        pos++
                        while (pos < s.length && s[pos] != '\n' && s[pos] != '\r') pos++
                    }
                    else -> return
                }
            }
        }

        fun nextValue(): JVal {
            skipWsAndComments()
            if (pos >= s.length) throw IllegalArgumentException("End of input")
            return when (val c = s[pos]) {
                '{' -> readObject()
                '[' -> readArray()
                '"', '\'' -> JVal.JStr(readQuotedString(c))
                else -> readLiteral()
            }
        }

        private fun readObject(): JVal.JObj {
            pos++ // '{'
            val map = LinkedHashMap<String, JVal>()
            skipWsAndComments()
            if (pos < s.length && s[pos] == '}') { pos++; return JVal.JObj(map) }
            while (true) {
                skipWsAndComments()
                if (pos >= s.length) throw IllegalArgumentException("Unterminated object")
                if (s[pos] == '}') { pos++; return JVal.JObj(map) }
                val key = when (val c = s[pos]) {
                    '"', '\'' -> readQuotedString(c)
                    else -> readUnquotedKey()
                }
                skipWsAndComments()
                if (pos >= s.length) throw IllegalArgumentException("Expected ':'")
                val sep = s[pos]
                if (sep == ':' || sep == '=') {
                    pos++
                    if (sep == '=' && pos < s.length && s[pos] == '>') pos++
                } else {
                    throw IllegalArgumentException("Expected ':'")
                }
                map[key] = nextValue()
                skipWsAndComments()
                if (pos >= s.length) throw IllegalArgumentException("Unterminated object")
                when (s[pos]) {
                    '}' -> { pos++; return JVal.JObj(map) }
                    ',', ';' -> pos++
                    else -> throw IllegalArgumentException("Expected ',' or '}'")
                }
            }
        }

        private fun readArray(): JVal.JArr {
            pos++ // '['
            val list = ArrayList<JVal>()
            var hasTrailing = false
            while (true) {
                skipWsAndComments()
                if (pos >= s.length) throw IllegalArgumentException("Unterminated array")
                when (s[pos]) {
                    ']' -> {
                        if (hasTrailing) list.add(JVal.JNull)
                        pos++
                        return JVal.JArr(list)
                    }
                    ',', ';' -> {
                        list.add(JVal.JNull)
                        pos++
                        hasTrailing = true
                        continue
                    }
                }
                list.add(nextValue())
                hasTrailing = false
                skipWsAndComments()
                if (pos >= s.length) throw IllegalArgumentException("Unterminated array")
                when (s[pos]) {
                    ']' -> { pos++; return JVal.JArr(list) }
                    ',', ';' -> { pos++; hasTrailing = true }
                    else -> throw IllegalArgumentException("Expected ',' or ']'")
                }
            }
        }

        private fun readQuotedString(quote: Char): String {
            pos++ // quote
            val sb = StringBuilder()
            while (pos < s.length) {
                val c = s[pos++]
                if (c == quote) return sb.toString()
                if (c == '\\') {
                    if (pos >= s.length) throw IllegalArgumentException("Unterminated escape")
                    when (val esc = s[pos++]) {
                        'u' -> {
                            if (pos + 4 > s.length) throw IllegalArgumentException("Short unicode escape")
                            val hex = s.substring(pos, pos + 4)
                            sb.append(hex.toInt(16).toChar())
                            pos += 4
                        }
                        't' -> sb.append('\t')
                        'b' -> sb.append('\b')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        'f' -> sb.append('\u000C')
                        else -> sb.append(esc)
                    }
                } else {
                    sb.append(c)
                }
            }
            throw IllegalArgumentException("Unterminated string")
        }

        private fun readUnquotedKey(): String {
            val start = pos
            while (pos < s.length && s[pos] !in ":=,;{}[]/\\#\t\r\n ") pos++
            if (pos == start) throw IllegalArgumentException("Missing key")
            return s.substring(start, pos)
        }

        private fun readLiteral(): JVal {
            val start = pos
            while (pos < s.length && s[pos] !in ",;{}[]/\\#:= \t\r\n") pos++
            val raw = s.substring(start, pos).trim()
            if (raw.isEmpty()) throw IllegalArgumentException("Empty literal")
            if (raw.equals("null", ignoreCase = true)) return JVal.JNull
            if (raw.equals("true", ignoreCase = true)) return JVal.JBool(true)
            if (raw.equals("false", ignoreCase = true)) return JVal.JBool(false)
            // Numeric parsing (including org.json hex 0x and octal 0 prefixes)
            if ('.' !in raw && 'e' !in raw && 'E' !in raw) {
                val parsedLong: Long? = when {
                    raw.startsWith("0x", ignoreCase = true) || raw.startsWith("-0x", ignoreCase = true) ->
                        runCatching { java.lang.Long.decode(raw) }.getOrNull()
                    raw.length > 1 && raw[0] == '0' && raw.all { it in '0'..'7' } ->
                        runCatching { raw.toLong(8) }.getOrNull()
                    else -> raw.toLongOrNull()
                }
                if (parsedLong != null) {
                    return if (parsedLong in Int.MIN_VALUE..Int.MAX_VALUE) JVal.JInt(parsedLong.toInt())
                    else JVal.JLong(parsedLong)
                }
            }
            val d = raw.toDoubleOrNull()
            if (d != null && d.isFinite()) return JVal.JDouble(d)
            return JVal.JStr(raw)
        }
    }

    private fun materializeJVal(v: JVal, ctx: RuntimeModels.CallCtx, taint: Long, tags: Set<String>): SymVal = when (v) {
        JVal.JNull -> getOrAllocJsonNull(ctx)
        is JVal.JBool -> boxPrimitiveObj("Ljava/lang/Boolean;", SymVal.intConst(if (v.v) 1L else 0L, taint, tags), ctx)
        is JVal.JInt -> boxPrimitiveObj("Ljava/lang/Integer;", SymVal.intConst(v.v.toLong(), taint, tags), ctx)
        is JVal.JLong -> boxPrimitiveObj("Ljava/lang/Long;", SymVal.intConst(v.v, taint, tags), ctx)
        is JVal.JDouble -> boxPrimitiveObj("Ljava/lang/Double;", SymVal.intConst(java.lang.Double.doubleToRawLongBits(v.v), taint, tags), ctx)
        is JVal.JStr -> SymVal.strConst(v.v, taint).copy(sourceTags = tags)
        is JVal.JArr -> {
            val id = ctx.allocSiteId()
            val elems = v.elems.map { materializeJVal(it, ctx, taint, tags) }
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.internClassId("Lorg/json/JSONArray;"),
                    fields = mapOf("\$jsonInited" to SymVal.intConst(1L)),
                    listEntries = elems,
                    taint = taint,
                    sourceTags = tags,
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
            )
            SymVal.obj(id, taint).copy(sourceTags = tags)
        }
        is JVal.JObj -> {
            val id = ctx.allocSiteId()
            val map = LinkedHashMap<String, SymVal>(v.entries.size)
            for ((k, ev) in v.entries) {
                map[k] = materializeJVal(ev, ctx, taint, tags)
            }
            ctx.heap = ctx.heap.put(
                id,
                HeapObj(
                    concreteClassId = source.internClassId("Lorg/json/JSONObject;"),
                    fields = mapOf("\$jsonInited" to SymVal.intConst(1L)),
                    mapEntries = map,
                    taint = taint,
                    sourceTags = tags,
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
            )
            SymVal.obj(id, taint).copy(sourceTags = tags)
        }
    }

    private fun boxJsonPutValue(v: SymVal, valDesc: String?, ctx: RuntimeModels.CallCtx): SymVal? {
        return when (valDesc) {
            "Z" -> boxPrimitiveObj("Ljava/lang/Boolean;", v.copy(nullness = Nullness.NON_NULL), ctx)
            "I" -> boxPrimitiveObj("Ljava/lang/Integer;", v.copy(nullness = Nullness.NON_NULL), ctx)
            "J" -> boxPrimitiveObj("Ljava/lang/Long;", v.copy(nullness = Nullness.NON_NULL), ctx)
            "D" -> {
                val bits = v.intVal
                if (bits != null) {
                    val d = java.lang.Double.longBitsToDouble(bits)
                    if (!d.isFinite()) return null // signals JSONException
                }
                boxPrimitiveObj("Ljava/lang/Double;", v.copy(nullness = Nullness.NON_NULL), ctx)
            }
            else -> {
                if (v.objId >= 0) {
                    val obj = ctx.heap[v.objId]
                    if (obj != null && obj.concreteClassId >= 0) {
                        val od = source.classDescriptor(obj.concreteClassId)
                        if (od == "Ljava/lang/Double;" || od == "Ljava/lang/Float;") {
                            val bits = obj.fields["\$val"]?.intVal
                            if (bits != null) {
                                val finite = if (od == "Ljava/lang/Float;") java.lang.Float.intBitsToFloat(bits.toInt()).isFinite()
                                else java.lang.Double.longBitsToDouble(bits).isFinite()
                                if (!finite) return null
                            }
                        }
                    }
                }
                v
            }
        }
    }

    // ==================== Coercions for org.json get* / opt* ====================

    private fun coerceJsonBoolean(v: SymVal?, heap: PersistentIntMap<HeapObj>): Boolean? {
        if (v == null || v.isDefNull || isJsonNullSym(v, heap)) return null
        val obj = if (v.objId >= 0) heap[v.objId] else null
        val od = obj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
        if (od == "Ljava/lang/Boolean;") return obj.fields["\$val"]?.intVal?.let { it != 0L }
        val s = DomainOps.exactStringOf(v, heap)
        if (s != null) {
            if (s.equals("true", ignoreCase = true)) return true
            if (s.equals("false", ignoreCase = true)) return false
        }
        return null
    }

    private fun coerceJsonDouble(v: SymVal?, heap: PersistentIntMap<HeapObj>): Double? {
        if (v == null || v.isDefNull || isJsonNullSym(v, heap)) return null
        val obj = if (v.objId >= 0) heap[v.objId] else null
        val od = obj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
        if (obj != null) {
            val bv = obj.fields["\$val"]?.intVal
            if (bv != null) {
                return when (od) {
                    "Ljava/lang/Double;" -> java.lang.Double.longBitsToDouble(bv)
                    "Ljava/lang/Float;" -> java.lang.Float.intBitsToFloat(bv.toInt()).toDouble()
                    "Ljava/lang/Integer;" -> bv.toInt().toDouble()
                    "Ljava/lang/Long;" -> bv.toDouble()
                    "Ljava/lang/Short;" -> bv.toInt().toShort().toDouble()
                    "Ljava/lang/Byte;" -> bv.toInt().toByte().toDouble()
                    else -> null
                }
            }
            if (od == "Ljava/math/BigInteger;" || od == "Ljava/math/BigDecimal;") {
                return obj.stringContent?.toDoubleOrNull()
            }
        }
        val s = DomainOps.exactStringOf(v, heap)
        return s?.toDoubleOrNull()
    }

    private fun coerceJsonInt(v: SymVal?, heap: PersistentIntMap<HeapObj>): Int? {
        if (v == null || v.isDefNull || isJsonNullSym(v, heap)) return null
        val obj = if (v.objId >= 0) heap[v.objId] else null
        val od = obj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
        if (obj != null) {
            val bv = obj.fields["\$val"]?.intVal
            if (bv != null) {
                return when (od) {
                    "Ljava/lang/Integer;" -> bv.toInt()
                    "Ljava/lang/Long;" -> bv.toInt()
                    "Ljava/lang/Short;" -> bv.toInt().toShort().toInt()
                    "Ljava/lang/Byte;" -> bv.toInt().toByte().toInt()
                    "Ljava/lang/Double;" -> java.lang.Double.longBitsToDouble(bv).toInt()
                    "Ljava/lang/Float;" -> java.lang.Float.intBitsToFloat(bv.toInt()).toInt()
                    else -> null
                }
            }
            if (od == "Ljava/math/BigInteger;" || od == "Ljava/math/BigDecimal;") {
                return obj.stringContent?.toDoubleOrNull()?.toInt()
            }
        }
        val s = DomainOps.exactStringOf(v, heap) ?: return null
        return s.toDoubleOrNull()?.toInt()
    }

    private fun coerceJsonLong(v: SymVal?, heap: PersistentIntMap<HeapObj>): Long? {
        if (v == null || v.isDefNull || isJsonNullSym(v, heap)) return null
        val obj = if (v.objId >= 0) heap[v.objId] else null
        val od = obj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
        if (obj != null) {
            val bv = obj.fields["\$val"]?.intVal
            if (bv != null) {
                return when (od) {
                    "Ljava/lang/Long;" -> bv
                    "Ljava/lang/Integer;" -> bv.toInt().toLong()
                    "Ljava/lang/Short;" -> bv.toInt().toShort().toLong()
                    "Ljava/lang/Byte;" -> bv.toInt().toByte().toLong()
                    "Ljava/lang/Double;" -> java.lang.Double.longBitsToDouble(bv).toLong()
                    "Ljava/lang/Float;" -> java.lang.Float.intBitsToFloat(bv.toInt()).toLong()
                    else -> null
                }
            }
            if (od == "Ljava/math/BigInteger;" || od == "Ljava/math/BigDecimal;") {
                return obj.stringContent?.toDoubleOrNull()?.toLong()
            }
        }
        val s = DomainOps.exactStringOf(v, heap) ?: return null
        return s.toDoubleOrNull()?.toLong()
    }

    private fun coerceJsonString(v: SymVal?, heap: PersistentIntMap<HeapObj>): String? {
        if (v == null || v.isDefNull || isJsonNullSym(v, heap)) return null
        val s = DomainOps.exactStringOf(v, heap)
        if (s != null) return s
        val obj = if (v.objId >= 0) heap[v.objId] else null
        if (obj != null && obj.concreteClassId >= 0) {
            val od = source.classDescriptor(obj.concreteClassId)
            if (od == "Lorg/json/JSONObject;") return serializeJsonObject(obj, heap, 0)
            if (od == "Lorg/json/JSONArray;") return serializeJsonArray(obj, heap, 0)
        }
        return formatObjectToString(v, heap)
    }

    private fun handleOrgJsonGetOpt(
        mn: String,
        found: SymVal?,
        isConcreteContainer: Boolean,
        fallbackArg: SymVal?,
        ctx: RuntimeModels.CallCtx
    ): ModelOutcome {
        val isOpt = mn.startsWith("opt")
        if (!isConcreteContainer && found == null) {
            if (isOpt) ctx.mayThrow = false
            return emitOne(ctx, SymVal.UNKNOWN)
        }
        val isMissing = found == null || found.isDefNull || isJsonNullSym(found, ctx.heap)
        fun failOrDefault(defaultVal: SymVal): ModelOutcome = if (isOpt) {
            ctx.mayThrow = false
            emitOne(ctx, defaultVal)
        } else {
            ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
        return when (mn) {
            "get" -> if (found == null || found.isDefNull) failOrDefault(SymVal.NULL) else { ctx.mayThrow = false; emitOne(ctx, found) }
            "opt" -> { ctx.mayThrow = false; emitOne(ctx, if (found == null || found.isDefNull) SymVal.NULL else found) }
            "getBoolean", "optBoolean" -> {
                val b = coerceJsonBoolean(found, ctx.heap)
                if (b != null) { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(if (b) 1L else 0L)) }
                else if (isMissing || found.objId >= 0 || found.strVal != null || found.intVal != null) failOrDefault(fallbackArg ?: SymVal.intConst(0L))
                else emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "getInt", "optInt" -> {
                val iv = coerceJsonInt(found, ctx.heap)
                if (iv != null) { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(iv.toLong())) }
                else failOrDefault(fallbackArg ?: SymVal.intConst(0L))
            }
            "getLong", "optLong" -> {
                val l = coerceJsonLong(found, ctx.heap)
                if (l != null) { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(l)) }
                else failOrDefault(fallbackArg ?: SymVal.intConst(0L))
            }
            "getDouble", "optDouble" -> {
                val d = coerceJsonDouble(found, ctx.heap)
                if (d != null) { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(java.lang.Double.doubleToRawLongBits(d))) }
                else failOrDefault(fallbackArg ?: SymVal.intConst(java.lang.Double.doubleToRawLongBits(Double.NaN)))
            }
            "getString", "optString" -> {
                if (isMissing) {
                    if (mn == "getString" && found != null && isJsonNullSym(found, ctx.heap)) {
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.strConst("null"))
                    }
                    if (mn == "optString" && found != null && isJsonNullSym(found, ctx.heap)) {
                        ctx.mayThrow = false
                        return emitOne(ctx, fallbackArg ?: SymVal.strConst("null"))
                    }
                    return failOrDefault(fallbackArg ?: SymVal.strConst(""))
                }
                val s = coerceJsonString(found, ctx.heap)
                if (s != null) { ctx.mayThrow = false; emitOne(ctx, SymVal.strConst(s)) }
                else emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
            }
            "getJSONObject", "optJSONObject" -> {
                val cid = found?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.concreteClassId } ?: -1
                if (cid >= 0 && source.classDescriptor(cid) == "Lorg/json/JSONObject;") {
                    ctx.mayThrow = false; emitOne(ctx, found!!)
                } else failOrDefault(SymVal.NULL)
            }
            "getJSONArray", "optJSONArray" -> {
                val cid = found?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.concreteClassId } ?: -1
                if (cid >= 0 && source.classDescriptor(cid) == "Lorg/json/JSONArray;") {
                    ctx.mayThrow = false; emitOne(ctx, found!!)
                } else failOrDefault(SymVal.NULL)
            }
            else -> emitOne(ctx, found ?: SymVal.UNKNOWN)
        }
    }

    // ==================== org.json.JSONObject ====================

    private fun modelJsonObject(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val recv = args.firstOrNull()
        val jsonCid = source.internClassId("Lorg/json/JSONObject;")
        when {
            mn == "<init>" -> {
                if (params.isEmpty()) {
                    ctx.mayThrow = false
                    ctx.updateOrCreateObj(recv?.objId ?: -1, jsonCid) { it.copy(fields = it.fields + ("\$jsonInited" to SymVal.intConst(1L))) }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                val p0 = params[0]
                val a1 = args.getOrNull(1)
                val t = DomainOps.combinedTaint(a1, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a1, ctx.heap)
                when (p0) {
                    "Ljava/lang/String;", "Lorg/json/JSONTokener;" -> {
                        if (a1 == null || a1.isDefNull) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val srcStr = DomainOps.exactStringOf(a1, ctx.heap)
                        if (srcStr != null) {
                            val parsed = try {
                                OrgJsonParser(srcStr).parseTop()
                            } catch (_: Exception) {
                                return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            if (parsed !is JVal.JObj) {
                                return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            val mat = materializeJVal(parsed, ctx, t, tags)
                            val matObj = ctx.heap[mat.objId]
                            ctx.mayThrow = false
                            ctx.updateOrCreateObj(recv?.objId ?: -1, jsonCid) { o ->
                                o.copy(
                                    fields = o.fields + ("\$jsonInited" to SymVal.intConst(1L)),
                                    mapEntries = matObj?.mapEntries ?: emptyMap(),
                                    taint = o.taint or t,
                                    sourceTags = o.sourceTags + tags
                                )
                            }
                            return emitOne(ctx, SymVal.UNKNOWN)
                        }
                        ctx.updateOrCreateObj(recv?.objId ?: -1, jsonCid) { o ->
                            o.copy(fields = o.fields + ("\$jsonInited" to SymVal.intConst(1L)), stringContent = DomainOps.stringOf(a1, ctx.heap), taint = o.taint or t, sourceTags = o.sourceTags + tags)
                        }
                        return emitOne(ctx, SymVal.UNKNOWN)
                    }
                    "Ljava/util/Map;" -> {
                        val srcMap = if (a1 != null && a1.objId >= 0) ctx.heap[a1.objId]?.mapEntries else null
                        if (a1?.isDefNull == true) {
                            ctx.mayThrow = false
                            ctx.updateOrCreateObj(recv?.objId ?: -1, jsonCid) { it.copy(fields = it.fields + ("\$jsonInited" to SymVal.intConst(1L))) }
                            return emitOne(ctx, SymVal.UNKNOWN)
                        }
                        if (srcMap != null) {
                            val wrapped = LinkedHashMap<String, SymVal>(srcMap.size)
                            for ((k, v) in srcMap) {
                                if (k.startsWith("\$box:") || k.startsWith("\$obj:") || k.startsWith("\$cls:")) {
                                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/ClassCastException;"), ctx.heap, ctx.statics, ctx.crypto)
                                }
                                wrapped[k] = if (v.isDefNull) getOrAllocJsonNull(ctx) else wrapForJson(v, ctx)
                            }
                            ctx.mayThrow = false
                            ctx.updateOrCreateObj(recv?.objId ?: -1, jsonCid) { o ->
                                o.copy(fields = o.fields + ("\$jsonInited" to SymVal.intConst(1L)), mapEntries = wrapped, taint = o.taint or t, sourceTags = o.sourceTags + tags)
                            }
                            return emitOne(ctx, SymVal.UNKNOWN)
                        }
                    }
                    "Lorg/json/JSONObject;" -> {
                        val copyFromObj = a1?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                        val namesArr = args.getOrNull(2)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                        if (copyFromObj != null && namesArr != null && namesArr.arrayLength != null) {
                            ctx.mayThrow = false
                            val outMap = LinkedHashMap<String, SymVal>()
                            for (k in 0 until minOf(namesArr.arrayLength, 256)) {
                                val nm = namesArr.arrayElems[k]?.let { DomainOps.exactStringOf(it, ctx.heap) } ?: continue
                                copyFromObj.mapEntries[nm]?.let { outMap[nm] = it }
                            }
                            ctx.updateOrCreateObj(recv?.objId ?: -1, jsonCid) { o ->
                                o.copy(fields = o.fields + ("\$jsonInited" to SymVal.intConst(1L)), mapEntries = outMap)
                            }
                            return emitOne(ctx, SymVal.UNKNOWN)
                        }
                    }
                }
                ctx.updateOrCreateObj(recv?.objId ?: -1, jsonCid) { it.copy(fields = it.fields + ("\$jsonInited" to SymVal.intConst(1L)), taint = it.taint or t, sourceTags = it.sourceTags + tags) }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            (mn == "put" || mn == "putOpt" || mn == "accumulate" || mn == "append") && args.size >= 3 -> {
                val keyArg = args[1]
                val rawV = args[2]
                val valDesc = params.getOrNull(1)
                if (mn == "putOpt") {
                    if (keyArg.isDefNull || rawV.isDefNull) {
                        ctx.mayThrow = false
                        return emitOne(ctx, recv ?: SymVal.UNKNOWN)
                    }
                } else if (keyArg.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto, "Names must be non-null")
                }
                val key = DomainOps.exactStringOf(keyArg, ctx.heap)
                val t = DomainOps.combinedTaint(rawV, ctx.heap)
                val tags = DomainOps.combinedSourceTags(rawV, ctx.heap)
                if (mn == "put" && valDesc == "Ljava/lang/Object;" && rawV.isDefNull) {
                    ctx.mayThrow = false
                    if (key != null) {
                        ctx.updateOrCreateObj(recv?.objId ?: -1, jsonCid) { obj ->
                            obj.copy(fields = obj.fields + ("\$jsonInited" to SymVal.intConst(1L)), mapEntries = obj.mapEntries - key)
                        }
                    }
                    return emitOne(ctx, recv ?: SymVal.UNKNOWN)
                }
                val boxed = boxJsonPutValue(rawV, valDesc, ctx)
                    ?: return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto, "Forbidden numeric value")
                if (mn == "accumulate" || mn == "append") {
                    if (key != null && recv != null && recv.objId >= 0) {
                        val curObj = ctx.heap[recv.objId]
                        val existing = curObj?.mapEntries?.get(key)
                        val exObj = existing?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                        val isExArr = exObj != null && exObj.concreteClassId >= 0 && source.classDescriptor(exObj.concreteClassId) == "Lorg/json/JSONArray;"
                        if (mn == "append") {
                            if (existing != null && !isExArr) {
                                return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            if (isExArr) {
                                ctx.updateObj(existing!!.objId) { it.copy(listEntries = it.listEntries + boxed) }
                            } else {
                                val arrId = ctx.allocSiteId()
                                ctx.heap = ctx.heap.put(arrId, HeapObj(source.internClassId("Lorg/json/JSONArray;"), fields = mapOf("\$jsonInited" to SymVal.intConst(1L)), listEntries = listOf(boxed), flags = ObjFlags.FRESH_LOCAL_NEW))
                                ctx.updateOrCreateObj(recv.objId, jsonCid) { obj ->
                                    obj.copy(fields = obj.fields + ("\$jsonInited" to SymVal.intConst(1L)), mapEntries = obj.mapEntries + (key to SymVal.obj(arrId)), taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                                }
                            }
                            ctx.mayThrow = false
                            return emitOne(ctx, recv)
                        }
                        // accumulate
                        when {
                            existing == null -> {
                                val vObj = boxed.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                                val isValArr = vObj != null && vObj.concreteClassId >= 0 && source.classDescriptor(vObj.concreteClassId) == "Lorg/json/JSONArray;"
                                val toStore = if (isValArr) {
                                    val arrId = ctx.allocSiteId()
                                    ctx.heap = ctx.heap.put(arrId, HeapObj(source.internClassId("Lorg/json/JSONArray;"), fields = mapOf("\$jsonInited" to SymVal.intConst(1L)), listEntries = listOf(boxed), flags = ObjFlags.FRESH_LOCAL_NEW))
                                    SymVal.obj(arrId)
                                } else boxed
                                ctx.updateOrCreateObj(recv.objId, jsonCid) { obj ->
                                    obj.copy(fields = obj.fields + ("\$jsonInited" to SymVal.intConst(1L)), mapEntries = obj.mapEntries + (key to toStore), taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                                }
                            }
                            isExArr -> {
                                ctx.updateObj(existing.objId) { it.copy(listEntries = it.listEntries + boxed) }
                            }
                            else -> {
                                val arrId = ctx.allocSiteId()
                                ctx.heap = ctx.heap.put(arrId, HeapObj(source.internClassId("Lorg/json/JSONArray;"), fields = mapOf("\$jsonInited" to SymVal.intConst(1L)), listEntries = listOf(existing, boxed), flags = ObjFlags.FRESH_LOCAL_NEW))
                                ctx.updateOrCreateObj(recv.objId, jsonCid) { obj ->
                                    obj.copy(fields = obj.fields + ("\$jsonInited" to SymVal.intConst(1L)), mapEntries = obj.mapEntries + (key to SymVal.obj(arrId)), taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                                }
                            }
                        }
                        ctx.mayThrow = false
                        return emitOne(ctx, recv)
                    }
                }
                if (recv?.isDefNonNull == true && (key != null || keyArg.isDefNonNull)) ctx.mayThrow = false
                ctx.updateOrCreateObj(recv?.objId ?: -1, jsonCid) { obj ->
                    val m = if (key != null) obj.mapEntries + (key to boxed) else obj.mapEntries
                    obj.copy(fields = obj.fields + ("\$jsonInited" to SymVal.intConst(1L)), mapEntries = m, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                }
                return emitOne(ctx, recv ?: SymVal.UNKNOWN)
            }
            mn == "remove" && args.size >= 2 -> {
                ctx.mayThrow = false
                val key = DomainOps.exactStringOf(args[1], ctx.heap)
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val prev = if (key != null) obj?.mapEntries?.get(key) else null
                if (key != null && recv != null && recv.objId >= 0) {
                    ctx.updateObj(recv.objId) { it.copy(mapEntries = it.mapEntries - key) }
                }
                return emitOne(ctx, prev ?: SymVal.NULL)
            }
            mn == "has" && args.size >= 2 -> {
                ctx.mayThrow = false
                val key = if (args[1].isDefNull) null else DomainOps.exactStringOf(args[1], ctx.heap)
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && obj.fields["\$jsonInited"]?.intVal == 1L) {
                    if (args[1].isDefNull) return emitOne(ctx, SymVal.intConst(0L))
                    if (key != null) return emitOne(ctx, SymVal.intConst(if (obj.mapEntries.containsKey(key)) 1L else 0L))
                }
                return emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            mn == "isNull" && args.size >= 2 -> {
                ctx.mayThrow = false
                val key = if (args[1].isDefNull) null else DomainOps.exactStringOf(args[1], ctx.heap)
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && obj.fields["\$jsonInited"]?.intVal == 1L) {
                    if (args[1].isDefNull) return emitOne(ctx, SymVal.intConst(1L))
                    if (key != null) {
                        val v = obj.mapEntries[key]
                        val isN = v == null || v.isDefNull || isJsonNullSym(v, ctx.heap)
                        return emitOne(ctx, SymVal.intConst(if (isN) 1L else 0L))
                    }
                }
                return emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            mn == "length" -> {
                ctx.mayThrow = false
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                return if (obj != null && obj.fields["\$jsonInited"]?.intVal == 1L) {
                    emitOne(ctx, SymVal.intConst(obj.mapEntries.size.toLong()))
                } else emitOne(ctx, SymVal.NON_NEG_INT)
            }
            mn == "keys" -> {
                ctx.mayThrow = false
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val entries = obj?.mapEntries?.keys?.map { SymVal.strConst(it) }.orEmpty()
                val id = ctx.allocSiteId()
                val iterFields = LinkedHashMap<String, SymVal>(4)
                iterFields["\$iterIdx"] = SymVal.intConst(0L)
                iterFields["\$iterLastIdx"] = SymVal.intConst(-1L)
                iterFields["\$iterKeyMode"] = SymVal.intConst(1L)
                if (recv != null && recv.objId >= 0) iterFields["\$iterOwner"] = recv
                ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Ljava/util/Iterator;"), listEntries = entries, fields = iterFields, flags = ObjFlags.FRESH_LOCAL_NEW))
                return emitOne(ctx, SymVal.obj(id))
            }
            mn == "names" -> {
                ctx.mayThrow = false
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && obj.fields["\$jsonInited"]?.intVal == 1L) {
                    if (obj.mapEntries.isEmpty()) return emitOne(ctx, SymVal.NULL)
                    val id = ctx.allocSiteId()
                    ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Lorg/json/JSONArray;"), fields = mapOf("\$jsonInited" to SymVal.intConst(1L)), listEntries = obj.mapEntries.keys.map { SymVal.strConst(it) }, flags = ObjFlags.FRESH_LOCAL_NEW))
                    return emitOne(ctx, SymVal.obj(id))
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "toJSONArray" && args.size >= 2 -> {
                ctx.mayThrow = false
                val namesArg = args[1]
                if (namesArg.isDefNull) return emitOne(ctx, SymVal.NULL)
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val namesObj = namesArg.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && namesObj != null &&
                    obj.fields["\$jsonInited"]?.intVal == 1L &&
                    namesObj.fields["\$jsonInited"]?.intVal == 1L
                ) {
                    if (namesObj.listEntries.isEmpty()) return emitOne(ctx, SymVal.NULL)
                    val out = ArrayList<SymVal>(namesObj.listEntries.size)
                    for (nv in namesObj.listEntries) {
                        val kStr = if (nv.isDefNull) null
                        else if (isJsonNullSym(nv, ctx.heap)) "null"
                        else coerceJsonString(nv, ctx.heap)
                        val mv = if (kStr != null) obj.mapEntries[kStr] else null
                        out.add(mv ?: SymVal.NULL)
                    }
                    val id = ctx.allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId("Lorg/json/JSONArray;"),
                            fields = mapOf("\$jsonInited" to SymVal.intConst(1L)),
                            listEntries = out,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    return emitOne(ctx, SymVal.obj(id))
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            (mn.startsWith("get") || mn.startsWith("opt")) && args.size >= 2 -> {
                val key = if (args[1].isDefNull) null else DomainOps.exactStringOf(args[1], ctx.heap)
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val isConcrete = obj != null && obj.fields["\$jsonInited"]?.intVal == 1L && (key != null || args[1].isDefNull)
                val mv = if (key != null) obj?.mapEntries?.get(key) else null
                return handleOrgJsonGetOpt(mn, mv, isConcrete, args.getOrNull(2), ctx)
            }
            mn == "toString" -> {
                val t = DomainOps.combinedTaint(recv, ctx.heap)
                val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val hasIndent = params.firstOrNull() == "I"
                val indent = if (hasIndent) args.getOrNull(1)?.intVal?.toInt() else null
                if (obj != null && obj.fields["\$jsonInited"]?.intVal == 1L) {
                    val json = serializeJsonObject(obj, ctx.heap, 0, indent)
                    if (json == null) {
                        if (hasIndent) {
                            return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.NULL)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.strConst(json, t).copy(sourceTags = tags))
                }
                ctx.mayThrow = false
                val json = if (obj != null) serializeJsonObject(obj, ctx.heap, 0, indent) else null
                return emitOne(ctx, if (json != null) SymVal.strConst(json, t).copy(sourceTags = tags) else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
            }
            mn == "quote" && args.isNotEmpty() -> {
                ctx.mayThrow = false
                val a0 = args[0]
                if (a0.isDefNull) return emitOne(ctx, SymVal.strConst("\"\""))
                val s = DomainOps.exactStringOf(a0, ctx.heap)
                return emitOne(ctx, if (s != null) SymVal.strConst(quoteJsonString(s, escapeSlash = false)) else SymVal.NON_NULL_UNKNOWN)
            }
            mn == "numberToString" && args.isNotEmpty() -> {
                val a0 = args[0]
                if (a0.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val formatted = formatOrgJsonNumber(a0, ctx.heap)
                if (formatted == "NON_FINITE") {
                    return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                if (formatted != null) {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.strConst(formatted))
                }
                return emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
            }
            mn == "wrap" && args.isNotEmpty() -> {
                ctx.mayThrow = false
                return emitOne(ctx, wrapForJson(args[0], ctx))
            }
            mn == "equals" && args.size >= 2 -> {
                ctx.mayThrow = false
                val eq = recv != null && recv.objId >= 0 && recv.objId == args[1].objId
                return emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
            }
            mn == "hashCode" -> {
                ctx.mayThrow = false
                val h = if (recv != null && recv.objId >= 0) ((recv.objId * 0x45d9f3b) xor 0x10203040).toLong() else null
                return emitOne(ctx, if (h != null) SymVal.intConst(h) else SymVal.INT_UNKNOWN)
            }
        }
        return null
    }

    private fun wrapForJson(v: SymVal, ctx: RuntimeModels.CallCtx): SymVal {
        if (v.isDefNull) return getOrAllocJsonNull(ctx)
        if (isJsonNullSym(v, ctx.heap)) return v
        if (v.strVal != null) return v
        val obj = (if (v.objId >= 0) ctx.heap[v.objId] else null) ?: return v
        val od = if (obj.concreteClassId >= 0) source.classDescriptor(obj.concreteClassId) else ""
        if (od == "Lorg/json/JSONObject;" || od == "Lorg/json/JSONArray;" || od == "Ljava/lang/String;" ||
            od == "Ljava/lang/Boolean;" || od == "Ljava/lang/Byte;" || od == "Ljava/lang/Character;" ||
            od == "Ljava/lang/Double;" || od == "Ljava/lang/Float;" || od == "Ljava/lang/Integer;" ||
            od == "Ljava/lang/Long;" || od == "Ljava/lang/Short;"
        ) return v
        if (od.startsWith("[")) {
            val len = obj.arrayLength ?: return v
            val elems = ArrayList<SymVal>(minOf(len, 256))
            for (k in 0 until minOf(len, 256)) {
                val ev = obj.arrayElems[k] ?: SymVal.NULL
                elems.add(wrapArrayElem(od, ev, ctx))
            }
            val id = ctx.allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Lorg/json/JSONArray;"), fields = mapOf("\$jsonInited" to SymVal.intConst(1L)), listEntries = elems, flags = ObjFlags.FRESH_LOCAL_NEW))
            return SymVal.obj(id)
        }
        if (od in COLLECTION_WRAP_CLASSES) {
            val elems = obj.listEntries.map { wrapForJson(it, ctx) }
            val id = ctx.allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Lorg/json/JSONArray;"), fields = mapOf("\$jsonInited" to SymVal.intConst(1L)), listEntries = elems, flags = ObjFlags.FRESH_LOCAL_NEW))
            return SymVal.obj(id)
        }
        if (od in MAP_WRAP_CLASSES) {
            val outMap = LinkedHashMap<String, SymVal>(obj.mapEntries.size)
            for ((k, mv) in obj.mapEntries) {
                outMap[k] = if (mv.isDefNull) getOrAllocJsonNull(ctx) else wrapForJson(mv, ctx)
            }
            val id = ctx.allocSiteId()
            ctx.heap = ctx.heap.put(id, HeapObj(source.internClassId("Lorg/json/JSONObject;"), fields = mapOf("\$jsonInited" to SymVal.intConst(1L)), mapEntries = outMap, flags = ObjFlags.FRESH_LOCAL_NEW))
            return SymVal.obj(id)
        }
        if (od.startsWith("Ljava/") || od.startsWith("Ljavax/")) {
            obj.fields["\$enumName"]?.strVal?.let { return SymVal.strConst(it) }
            val s = formatObjectToString(v, ctx.heap)
            return if (s != null) SymVal.strConst(s) else v
        }
        return SymVal.NULL
    }

    private fun wrapArrayElem(arrDesc: String, ev: SymVal, ctx: RuntimeModels.CallCtx): SymVal = when (arrDesc) {
        "[Z" -> boxPrimitiveObj("Ljava/lang/Boolean;", ev, ctx)
        "[B" -> boxPrimitiveObj("Ljava/lang/Byte;", ev, ctx)
        "[S" -> boxPrimitiveObj("Ljava/lang/Short;", ev, ctx)
        "[C" -> boxPrimitiveObj("Ljava/lang/Character;", ev, ctx)
        "[I" -> boxPrimitiveObj("Ljava/lang/Integer;", ev, ctx)
        "[J" -> boxPrimitiveObj("Ljava/lang/Long;", ev, ctx)
        "[F" -> boxPrimitiveObj("Ljava/lang/Float;", ev, ctx)
        "[D" -> boxPrimitiveObj("Ljava/lang/Double;", ev, ctx)
        else -> wrapForJson(ev, ctx)
    }

    // ==================== org.json.JSONArray ====================

    private fun modelJsonArray(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val params = ctx.params
        val args = ctx.args
        val recv = args.firstOrNull()
        val arrCid = source.internClassId("Lorg/json/JSONArray;")
        when {
            mn == "<init>" -> {
                if (params.isEmpty()) {
                    ctx.mayThrow = false
                    ctx.updateOrCreateObj(recv?.objId ?: -1, arrCid) { it.copy(fields = it.fields + ("\$jsonInited" to SymVal.intConst(1L))) }
                    return emitOne(ctx, SymVal.UNKNOWN)
                }
                val p0 = params[0]
                val a1 = args.getOrNull(1)
                val t = DomainOps.combinedTaint(a1, ctx.heap)
                val tags = DomainOps.combinedSourceTags(a1, ctx.heap)
                when (p0) {
                    "Ljava/lang/String;", "Lorg/json/JSONTokener;" -> {
                        if (a1 == null || a1.isDefNull) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val srcStr = DomainOps.exactStringOf(a1, ctx.heap)
                        if (srcStr != null) {
                            val parsed = try {
                                OrgJsonParser(srcStr).parseTop()
                            } catch (_: Exception) {
                                return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            if (parsed !is JVal.JArr) {
                                return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                            }
                            val mat = materializeJVal(parsed, ctx, t, tags)
                            val matObj = ctx.heap[mat.objId]
                            ctx.mayThrow = false
                            ctx.updateOrCreateObj(recv?.objId ?: -1, arrCid) { o ->
                                o.copy(fields = o.fields + ("\$jsonInited" to SymVal.intConst(1L)), listEntries = matObj?.listEntries ?: emptyList(), taint = o.taint or t, sourceTags = o.sourceTags + tags)
                            }
                            return emitOne(ctx, SymVal.UNKNOWN)
                        }
                    }
                    "Ljava/util/Collection;" -> {
                        if (a1?.isDefNull == true) {
                            ctx.mayThrow = false
                            ctx.updateOrCreateObj(recv?.objId ?: -1, arrCid) { it.copy(fields = it.fields + ("\$jsonInited" to SymVal.intConst(1L))) }
                            return emitOne(ctx, SymVal.UNKNOWN)
                        }
                        val srcList = a1?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.listEntries }
                        if (srcList != null) {
                            ctx.mayThrow = false
                            val wrapped = srcList.map { wrapForJson(it, ctx) }
                            ctx.updateOrCreateObj(recv?.objId ?: -1, arrCid) { o ->
                                o.copy(fields = o.fields + ("\$jsonInited" to SymVal.intConst(1L)), listEntries = wrapped, taint = o.taint or t, sourceTags = o.sourceTags + tags)
                            }
                            return emitOne(ctx, SymVal.UNKNOWN)
                        }
                    }
                    "Ljava/lang/Object;" -> {
                        if (a1 == null || a1.isDefNull) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val srcObj = a1.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                        val od = srcObj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) } ?: ""
                        if (!od.startsWith("[")) {
                            return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto, "Not a primitive array")
                        }
                        val len = srcObj?.arrayLength
                        if (len != null) {
                            val elems = ArrayList<SymVal>(minOf(len, 256))
                            for (k in 0 until minOf(len, 256)) {
                                val ev = srcObj.arrayElems[k] ?: if (od.length == 2) SymVal.intConst(0L) else SymVal.NULL
                                val boxed = wrapArrayElem(od, ev, ctx)
                                if (boxJsonPutValue(boxed, "Ljava/lang/Object;", ctx) == null) {
                                    return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                                }
                                elems.add(boxed)
                            }
                            ctx.mayThrow = false
                            ctx.updateOrCreateObj(recv?.objId ?: -1, arrCid) { o ->
                                o.copy(fields = o.fields + ("\$jsonInited" to SymVal.intConst(1L)), listEntries = elems, taint = o.taint or t, sourceTags = o.sourceTags + tags)
                            }
                            return emitOne(ctx, SymVal.UNKNOWN)
                        }
                    }
                }
                ctx.updateOrCreateObj(recv?.objId ?: -1, arrCid) { o ->
                    o.copy(fields = o.fields + ("\$jsonInited" to SymVal.intConst(1L)), stringContent = DomainOps.stringOf(a1, ctx.heap), taint = o.taint or t, sourceTags = o.sourceTags + tags)
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "put" && args.size >= 2 -> {
                val isIndexed = args.size >= 3 && params.firstOrNull() == "I"
                val idx = if (isIndexed) args[1].intVal?.toInt() else null
                if (isIndexed && idx != null && idx < 0) {
                    return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val rawV = args.last()
                val valDesc = params.lastOrNull()
                // In Android org.json.JSONArray, single-arg put(Object) does not reject NaN/Infinity (unlike put(double) / put(int, *)).
                val boxed = if (!isIndexed && valDesc == "Ljava/lang/Object;") {
                    rawV
                } else {
                    boxJsonPutValue(rawV, valDesc, ctx)
                        ?: return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val t = DomainOps.combinedTaint(rawV, ctx.heap)
                val tags = DomainOps.combinedSourceTags(rawV, ctx.heap)
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv?.objId ?: -1, arrCid) { obj ->
                    val nextList = if (isIndexed && idx != null && idx in 0..255) {
                        val m = obj.listEntries.toMutableList()
                        while (m.size <= idx) m.add(SymVal.NULL)
                        m[idx] = boxed
                        m
                    } else if (!isIndexed && obj.listEntries.size < 256) {
                        obj.listEntries + boxed
                    } else obj.listEntries
                    obj.copy(fields = obj.fields + ("\$jsonInited" to SymVal.intConst(1L)), listEntries = nextList, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
                }
                return emitOne(ctx, recv ?: SymVal.UNKNOWN)
            }
            mn == "remove" && args.size >= 2 -> {
                ctx.mayThrow = false
                val idx = args[1].intVal?.toInt()
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (idx != null && obj != null && idx in obj.listEntries.indices) {
                    val prev = obj.listEntries[idx]
                    val next = obj.listEntries.toMutableList().apply { removeAt(idx) }
                    ctx.updateObj(recv.objId) { it.copy(listEntries = next) }
                    return emitOne(ctx, prev)
                }
                return emitOne(ctx, SymVal.NULL)
            }
            mn == "length" -> {
                ctx.mayThrow = false
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                return if (obj != null && obj.fields["\$jsonInited"]?.intVal == 1L) {
                    emitOne(ctx, SymVal.intConst(obj.listEntries.size.toLong()))
                } else emitOne(ctx, SymVal.NON_NEG_INT)
            }
            mn == "isNull" && args.size >= 2 -> {
                ctx.mayThrow = false
                val idx = args[1].intVal?.toInt()
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && obj.fields["\$jsonInited"]?.intVal == 1L && idx != null) {
                    val ev = obj.listEntries.getOrNull(idx)
                    val isN = ev == null || ev.isDefNull || isJsonNullSym(ev, ctx.heap)
                    return emitOne(ctx, SymVal.intConst(if (isN) 1L else 0L))
                }
                return emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            (mn.startsWith("get") || mn.startsWith("opt")) && args.size >= 2 -> {
                val idx = args[1].intVal?.toInt()
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val isConcrete = obj != null && obj.fields["\$jsonInited"]?.intVal == 1L && idx != null
                val ev = if (idx != null && obj != null && idx in obj.listEntries.indices) obj.listEntries[idx] else null
                return handleOrgJsonGetOpt(mn, ev, isConcrete, args.getOrNull(2), ctx)
            }
            mn == "join" && args.size >= 2 -> {
                val sep = if (args[1].isDefNull) "null" else DomainOps.exactStringOf(args[1], ctx.heap)
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (sep != null && obj != null && obj.fields["\$jsonInited"]?.intVal == 1L) {
                    val sb = StringBuilder()
                    for (i in obj.listEntries.indices) {
                        if (i > 0) sb.append(sep)
                        val enc = serializeJsonValue(obj.listEntries[i], null, ctx.heap, 0, orgJsonMode = true)
                            ?: return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                        sb.append(enc)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.strConst(sb.toString()))
                }
                return emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
            }
            mn == "toJSONObject" && args.size >= 2 -> {
                val namesArg = args[1]
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (namesArg.isDefNull) {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.NULL)
                }
                val namesObj = namesArg.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && namesObj != null &&
                    obj.fields["\$jsonInited"]?.intVal == 1L &&
                    namesObj.fields["\$jsonInited"]?.intVal == 1L
                ) {
                    val len = minOf(namesObj.listEntries.size, obj.listEntries.size)
                    if (len == 0) {
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.NULL)
                    }
                    val outMap = LinkedHashMap<String, SymVal>(len)
                    for (i in 0 until len) {
                        val kVal = namesObj.listEntries[i]
                        val kStr = if (kVal.isDefNull) null
                        else if (isJsonNullSym(kVal, ctx.heap)) "null"
                        else coerceJsonString(kVal, ctx.heap)
                        if (kStr == null) {
                            return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val vVal = obj.listEntries[i]
                        if (vVal.isDefNull) {
                            outMap.remove(kStr)
                        } else {
                            outMap[kStr] = vVal
                        }
                    }
                    val id = ctx.allocSiteId()
                    ctx.heap = ctx.heap.put(
                        id,
                        HeapObj(
                            concreteClassId = source.internClassId("Lorg/json/JSONObject;"),
                            fields = mapOf("\$jsonInited" to SymVal.intConst(1L)),
                            mapEntries = outMap,
                            flags = ObjFlags.FRESH_LOCAL_NEW
                        )
                    )
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.obj(id))
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "toString" -> {
                val t = DomainOps.combinedTaint(recv, ctx.heap)
                val tags = DomainOps.combinedSourceTags(recv, ctx.heap)
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val hasIndent = params.firstOrNull() == "I"
                val indent = if (hasIndent) args.getOrNull(1)?.intVal?.toInt() else null
                if (obj != null && obj.fields["\$jsonInited"]?.intVal == 1L) {
                    val json = serializeJsonArray(obj, ctx.heap, 0, indent)
                    if (json == null) {
                        if (hasIndent) {
                            return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        ctx.mayThrow = false
                        return emitOne(ctx, SymVal.NULL)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.strConst(json, t).copy(sourceTags = tags))
                }
                ctx.mayThrow = false
                val json = if (obj != null) serializeJsonArray(obj, ctx.heap, 0, indent) else null
                return emitOne(ctx, if (json != null) SymVal.strConst(json, t).copy(sourceTags = tags) else SymVal(nullness = Nullness.NON_NULL, taint = t, sourceTags = tags))
            }
            mn == "equals" && args.size >= 2 -> {
                ctx.mayThrow = false
                val o = args[1]
                if (o.isDefNull) return emitOne(ctx, SymVal.intConst(0L))
                if (recv != null && recv.objId >= 0 && recv.objId == o.objId) return emitOne(ctx, SymVal.intConst(1L))
                val o0 = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val o1 = o.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (o0 != null && o1 != null && o0.concreteClassId == o1.concreteClassId) {
                    val s0 = serializeJsonArray(o0, ctx.heap, 0)
                    val s1 = serializeJsonArray(o1, ctx.heap, 0)
                    if (s0 != null && s1 != null) return emitOne(ctx, SymVal.intConst(if (s0 == s1) 1L else 0L))
                }
                return emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            mn == "hashCode" -> {
                ctx.mayThrow = false
                val o0 = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (o0 != null && o0.fields["\$jsonInited"]?.intVal == 1L) {
                    val s0 = serializeJsonArray(o0, ctx.heap, 0)
                    if (s0 != null) return emitOne(ctx, SymVal.intConst(s0.hashCode().toLong()))
                }
                return emitOne(ctx, SymVal.INT_UNKNOWN)
            }
        }
        return null
    }

    // ==================== org.json.JSONStringer & JSONTokener ====================

    private fun modelJsonTokener(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val cid = source.internClassId("Lorg/json/JSONTokener;")
        return when (mn) {
            "<init>" -> {
                val s = args.getOrNull(1)?.let { DomainOps.exactStringOf(it, ctx.heap) }
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) { it.copy(stringContent = s, fields = it.fields + ("\$jtPos" to SymVal.intConst(0L))) }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "nextValue" -> {
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val s = obj?.stringContent
                if (s != null) {
                    val p = OrgJsonParser(s)
                    p.pos = obj.fields["\$jtPos"]?.intVal?.toInt() ?: 0
                    val parsed = try {
                        p.nextValue()
                    } catch (_: Exception) {
                        return ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$jtPos" to SymVal.intConst(p.pos.toLong()))) }
                    ctx.mayThrow = false
                    return emitOne(ctx, materializeJVal(parsed, ctx, obj.taint, obj.sourceTags))
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelJsonStringer(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val cid = source.internClassId("Lorg/json/JSONStringer;")
        fun throwJsonEx(): ModelOutcome = ModelOutcome.Throws(source.internClassId("Lorg/json/JSONException;"), ctx.heap, ctx.statics, ctx.crypto)
        val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
        val stack = obj?.fields?.get("\$jsStack")?.strVal ?: ""
        val buf = obj?.stringContent ?: ""
        return when (mn) {
            "<init>" -> {
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) { it.copy(stringContent = "", fields = it.fields + ("\$jsStack" to SymVal.strConst(""))) }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "array", "object" -> {
                val isArr = mn == "array"
                if (stack == "N") return throwJsonEx() // already closed top-level
                val prefix = when (stack.lastOrNull()) {
                    null -> ""
                    'a' -> ""
                    'A' -> ","
                    'K' -> ""
                    else -> return throwJsonEx()
                }
                val nextStack = when (stack.lastOrNull()) {
                    null -> ""
                    'a' -> stack.dropLast(1) + 'A'
                    'A' -> stack
                    'K' -> stack.dropLast(1) + 'O'
                    else -> return throwJsonEx()
                } + (if (isArr) 'a' else 'o')
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) {
                    it.copy(stringContent = buf + prefix + (if (isArr) "[" else "{"), fields = it.fields + ("\$jsStack" to SymVal.strConst(nextStack)))
                }
                emitOne(ctx, recv)
            }
            "endArray", "endObject" -> {
                val isArr = mn == "endArray"
                val top = stack.lastOrNull() ?: return throwJsonEx()
                val ok = if (isArr) (top == 'a' || top == 'A') else (top == 'o' || top == 'O')
                if (!ok) return throwJsonEx()
                val popped = stack.dropLast(1)
                val nextStack = if (popped.isEmpty()) "N" else popped
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) {
                    it.copy(stringContent = buf + (if (isArr) "]" else "}"), fields = it.fields + ("\$jsStack" to SymVal.strConst(nextStack)))
                }
                emitOne(ctx, recv)
            }
            "key" -> {
                val keyArg = args.getOrNull(1)
                if (keyArg == null || keyArg.isDefNull) return throwJsonEx()
                val top = stack.lastOrNull() ?: return throwJsonEx()
                if (top != 'o' && top != 'O') return throwJsonEx()
                val keyStr = DomainOps.exactStringOf(keyArg, ctx.heap) ?: "{*}"
                val prefix = if (top == 'O') "," else ""
                val nextStack = stack.dropLast(1) + 'K'
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) {
                    it.copy(stringContent = buf + prefix + quoteJsonString(keyStr, escapeSlash = false) + ":", fields = it.fields + ("\$jsStack" to SymVal.strConst(nextStack)))
                }
                emitOne(ctx, recv)
            }
            "value" -> {
                val top = stack.lastOrNull() ?: return throwJsonEx()
                if (top != 'a' && top != 'A' && top != 'K') return throwJsonEx()
                val rawV = args.getOrNull(1)
                val valDesc = ctx.params.firstOrNull()
                if (valDesc == "D" && rawV?.intVal != null && !java.lang.Double.longBitsToDouble(rawV.intVal).isFinite()) {
                    return throwJsonEx()
                }
                if (valDesc == "Ljava/lang/Object;" && rawV != null && rawV.objId >= 0) {
                    val vObj = ctx.heap[rawV.objId]
                    val vd = vObj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
                    if ((vd == "Ljava/lang/Double;" || vd == "Ljava/lang/Float;") && vObj.fields["\$val"]?.intVal != null) {
                        val b = vObj.fields["\$val"]!!.intVal!!
                        val fin = if (vd == "Ljava/lang/Float;") java.lang.Float.intBitsToFloat(b.toInt()).isFinite() else java.lang.Double.longBitsToDouble(b).isFinite()
                        if (!fin) return throwJsonEx()
                    }
                }
                val prefix = if (top == 'A') "," else ""
                val encoded = serializeJsonValue(rawV, valDesc, ctx.heap, 0, orgJsonMode = true)
                    ?: return throwJsonEx()
                val nextStack = when (top) {
                    'a' -> stack.dropLast(1) + 'A'
                    'K' -> stack.dropLast(1) + 'O'
                    else -> stack
                }
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) {
                    it.copy(stringContent = buf + prefix + encoded, fields = it.fields + ("\$jsStack" to SymVal.strConst(nextStack)))
                }
                emitOne(ctx, recv)
            }
            "toString" -> {
                ctx.mayThrow = false
                return emitOne(ctx, if (buf.isEmpty()) SymVal.NULL else SymVal.strConst(buf))
            }
            else -> null
        }
    }

    // ==================== android.util.JsonWriter ====================

    private fun modelJsonWriter(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
        fun throwIse(): ModelOutcome = ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalStateException;"), ctx.heap, ctx.statics, ctx.crypto)
        fun throwIae(): ModelOutcome = ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
        fun throwNpe(): ModelOutcome = ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)

        when (mn) {
            "<init>" -> {
                val target = args.getOrNull(1)
                if (target == null || target.isDefNull) return throwNpe()
                ctx.mayThrow = false
                val targetObj = if (target.objId >= 0) ctx.heap[target.objId] else null
                if (recv.objId >= 0) {
                    ctx.updateObj(recv.objId) { o ->
                        var f = o.fields +
                            ("\$jwStack" to SymVal.strConst("D")) +
                            ("\$jwIndent" to SymVal.strConst("")) +
                            ("\$jwLenient" to SymVal.intConst(0L)) +
                            ("\$jwClosed" to SymVal.intConst(0L))
                        if (target.objId >= 0) f = f + ("\$wrappedOut" to target)
                        for (k in WIRE_PROP_KEYS) targetObj?.fields?.get(k)?.let { f = f + (k to it) }
                        o.copy(fields = f, stringContent = targetObj?.stringContent ?: o.stringContent)
                    }
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            "setIndent" -> {
                val indentArg = args.getOrNull(1)
                val s = if (indentArg == null || indentArg.isDefNull) "" else (DomainOps.exactStringOf(indentArg, ctx.heap) ?: "")
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$jwIndent" to SymVal.strConst(s))) }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            "setLenient" -> {
                val flag = args.getOrNull(1)?.intVal ?: 0L
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$jwLenient" to SymVal.intConst(if (flag != 0L) 1L else 0L))) }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            "isLenient" -> {
                ctx.mayThrow = false
                val l = obj?.fields?.get("\$jwLenient")?.intVal ?: 0L
                return emitOne(ctx, SymVal.intConst(l))
            }
            "flush" -> {
                if (obj?.fields?.get("\$jwClosed")?.intVal == 1L) return throwIse()
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            "close" -> {
                val stack = obj?.fields?.get("\$jwStack")?.strVal ?: "D"
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$jwClosed" to SymVal.intConst(1L))) }
                if (stack != "N" && stack != "D") {
                    return ModelOutcome.Throws(source.internClassId("Ljava/io/IOException;"), ctx.heap, ctx.statics, ctx.crypto, "Incomplete document")
                }
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.UNKNOWN)
            }
        }

        if (obj?.fields?.get("\$jwClosed")?.intVal == 1L) return throwIse()
        val stack = obj?.fields?.get("\$jwStack")?.strVal ?: "D"
        val indent = obj?.fields?.get("\$jwIndent")?.strVal ?: ""
        val lenient = obj?.fields?.get("\$jwLenient")?.intVal == 1L
        val deferredName = obj?.fields?.get("\$jwDefName")?.strVal
        fun nl(depth: Int): String = if (indent.isEmpty()) "" else "\n" + indent.repeat(depth)

        fun writeDeferredName(curStack: String, out: StringBuilder): String? {
            if (deferredName == null) return curStack
            val top = curStack.lastOrNull() ?: return null
            if (top == 'O') out.append(',')
            else if (top != 'o') return null
            out.append(nl(curStack.length - 1))
            out.append(quoteJsonString(deferredName, escapeSlash = false))
            out.append(if (indent.isEmpty()) ":" else ": ")
            return curStack.dropLast(1) + 'K'
        }

        fun beforeValue(curStack: String, isRootContainer: Boolean, out: StringBuilder): String? {
            return when (curStack.lastOrNull()) {
                'N' -> if (lenient) { out.append(' '); curStack } else null
                'D' -> if (!lenient && !isRootContainer) null else "N"
                'a' -> { out.append(nl(curStack.length - 1)); curStack.dropLast(1) + 'A' }
                'A' -> { out.append(',').append(nl(curStack.length - 1)); curStack }
                'K' -> curStack.dropLast(1) + 'O'
                else -> null
            }
        }

        return when (mn) {
            "name" -> {
                val keyArg = args.getOrNull(1)
                if (keyArg == null || keyArg.isDefNull) return throwNpe()
                if (deferredName != null) return throwIse()
                val top = stack.lastOrNull()
                if (top != 'o' && top != 'O') return throwIse()
                val key = DomainOps.exactStringOf(keyArg, ctx.heap) ?: "{*}"
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$jwDefName" to SymVal.strConst(key))) }
                emitOne(ctx, recv)
            }
            "beginObject", "beginArray" -> {
                val isObj = mn == "beginObject"
                val chunk = StringBuilder()
                val s1 = writeDeferredName(stack, chunk) ?: return throwIse()
                val s2 = beforeValue(s1, isRootContainer = true, chunk) ?: return throwIse()
                chunk.append(if (isObj) '{' else '[')
                val nextStack = s2 + (if (isObj) 'o' else 'a')
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { o ->
                    o.copy(fields = (o.fields - "\$jwDefName") + ("\$jwStack" to SymVal.strConst(nextStack)))
                }
                appendWireChunk(recv.objId, chunk.toString(), ctx)
                emitOne(ctx, recv)
            }
            "endObject", "endArray" -> {
                if (deferredName != null) return throwIse()
                val isObj = mn == "endObject"
                val top = stack.lastOrNull() ?: return throwIse()
                val ok = if (isObj) (top == 'o' || top == 'O') else (top == 'a' || top == 'A')
                if (!ok) return throwIse()
                val nextStack = stack.dropLast(1)
                val nonEmpty = top == 'O' || top == 'A'
                val chunk = (if (nonEmpty) nl(nextStack.length - 1) else "") + (if (isObj) "}" else "]")
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { o -> o.copy(fields = o.fields + ("\$jwStack" to SymVal.strConst(nextStack))) }
                appendWireChunk(recv.objId, chunk, ctx)
                emitOne(ctx, recv)
            }
            "value", "nullValue" -> {
                val rawV = if (mn == "nullValue") null else args.getOrNull(1)
                val valDesc = if (mn == "nullValue") null else ctx.params.firstOrNull()
                if (mn == "value" && valDesc == "D" && rawV?.intVal != null) {
                    val d = java.lang.Double.longBitsToDouble(rawV.intVal)
                    if (!lenient && !d.isFinite()) return throwIae()
                }
                if (mn == "value" && valDesc == "Ljava/lang/Number;" && rawV != null && !rawV.isDefNull && rawV.objId >= 0) {
                    val vObj = ctx.heap[rawV.objId]
                    val vd = vObj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
                    if (!lenient && (vd == "Ljava/lang/Double;" || vd == "Ljava/lang/Float;")) {
                        val b = vObj.fields["\$val"]?.intVal
                        if (b != null) {
                            val fin = if (vd == "Ljava/lang/Float;") java.lang.Float.intBitsToFloat(b.toInt()).isFinite()
                            else java.lang.Double.longBitsToDouble(b).isFinite()
                            if (!fin) return throwIae()
                        }
                    }
                }
                val chunk = StringBuilder()
                val s1 = writeDeferredName(stack, chunk) ?: return throwIse()
                val s2 = beforeValue(s1, isRootContainer = false, chunk) ?: return throwIse()
                val encoded = if (mn == "nullValue") "null"
                else (serializeJsonValue(rawV, valDesc, ctx.heap, 0, orgJsonMode = false) ?: "\"{*}\"" )
                chunk.append(encoded)
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { o ->
                    o.copy(fields = (o.fields - "\$jwDefName") + ("\$jwStack" to SymVal.strConst(s2)))
                }
                appendWireChunk(recv.objId, chunk.toString(), ctx)
                emitOne(ctx, recv)
            }
            else -> null
        }
    }

    // ==================== android.util.JsonReader ====================

    private fun modelJsonReader(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val cid = source.internClassId("Landroid/util/JsonReader;")
        fun throwIse(): ModelOutcome = ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalStateException;"), ctx.heap, ctx.statics, ctx.crypto)
        fun throwMalformed(): ModelOutcome = ModelOutcome.Throws(source.internClassId("Landroid/util/MalformedJsonException;"), ctx.heap, ctx.statics, ctx.crypto)
        fun throwEof(): ModelOutcome = ModelOutcome.Throws(source.internClassId("Ljava/io/EOFException;"), ctx.heap, ctx.statics, ctx.crypto)

        when (mn) {
            "<init>" -> {
                val rdr = args.getOrNull(1)
                if (rdr == null || rdr.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val text = rdr.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                    ?: DomainOps.exactStringOf(rdr, ctx.heap)
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) {
                    it.copy(
                        stringContent = text,
                        fields = it.fields +
                            ("\$jrPos" to SymVal.intConst(0L)) +
                            ("\$jrStack" to SymVal.strConst("D")) +
                            ("\$jrLenient" to SymVal.intConst(0L)) +
                            ("\$jrClosed" to SymVal.intConst(0L))
                    )
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            "setLenient" -> {
                val f = args.getOrNull(1)?.intVal ?: 0L
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$jrLenient" to SymVal.intConst(if (f != 0L) 1L else 0L))) }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            "isLenient" -> {
                ctx.mayThrow = false
                val l = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$jrLenient")?.intVal } ?: 0L
                return emitOne(ctx, SymVal.intConst(l))
            }
            "close" -> {
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$jrClosed" to SymVal.intConst(1L))) }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
        }

        val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] } ?: return emitOne(ctx, SymVal.UNKNOWN)
        if (obj.fields["\$jrClosed"]?.intVal == 1L) return throwIse()
        val text = obj.stringContent ?: return emitOne(ctx, SymVal.UNKNOWN)
        val state = JsonReaderCursor(
            s = text,
            pos = obj.fields["\$jrPos"]?.intVal?.toInt() ?: 0,
            stack = obj.fields["\$jrStack"]?.strVal ?: "D",
            lenient = obj.fields["\$jrLenient"]?.intVal == 1L
        )

        fun save() {
            ctx.updateObj(recv.objId) {
                it.copy(fields = it.fields + ("\$jrPos" to SymVal.intConst(state.pos.toLong())) + ("\$jrStack" to SymVal.strConst(state.stack)))
            }
        }

        return try {
            when (mn) {
                "peek" -> {
                    val tok = state.peekToken()
                    save()
                    ctx.mayThrow = false
                    emitOne(ctx, getOrAllocJsonToken(tok, ctx))
                }
                "hasNext" -> {
                    val tok = state.peekToken()
                    save()
                    ctx.mayThrow = false
                    val has = tok != "END_OBJECT" && tok != "END_ARRAY"
                    emitOne(ctx, SymVal.intConst(if (has) 1L else 0L))
                }
                "beginArray" -> {
                    state.beginArray(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.UNKNOWN)
                }
                "endArray" -> {
                    state.endArray(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.UNKNOWN)
                }
                "beginObject" -> {
                    state.beginObject(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.UNKNOWN)
                }
                "endObject" -> {
                    state.endObject(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.UNKNOWN)
                }
                "nextName" -> {
                    val name = state.nextName(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.strConst(name))
                }
                "nextString" -> {
                    val s = state.nextString(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.strConst(s))
                }
                "nextBoolean" -> {
                    val b = state.nextBoolean(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(if (b) 1L else 0L))
                }
                "nextNull" -> {
                    state.nextNull(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.UNKNOWN)
                }
                "nextDouble" -> {
                    val d = state.nextDouble(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(java.lang.Double.doubleToRawLongBits(d)))
                }
                "nextLong" -> {
                    val l = state.nextLong(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(l))
                }
                "nextInt" -> {
                    val i = state.nextInt(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(i.toLong()))
                }
                "skipValue" -> {
                    state.skipValue(); save(); ctx.mayThrow = false; emitOne(ctx, SymVal.UNKNOWN)
                }
                else -> null
            }
        } catch (_: JsonReaderStateErr) {
            throwIse()
        } catch (_: JsonReaderEofErr) {
            throwEof()
        } catch (_: JsonReaderSyntaxErr) {
            throwMalformed()
        } catch (_: NumberFormatException) {
            ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
        }
    }

    private class JsonReaderStateErr : RuntimeException()
    private class JsonReaderSyntaxErr : RuntimeException()
    private class JsonReaderEofErr : RuntimeException()

    private class JsonReaderCursor(
        private val s: String,
        var pos: Int,
        var stack: String,
        private val lenient: Boolean
    ) {
        private fun skipWs() {
            while (pos < s.length) {
                val c = s[pos]
                when {
                    c == ' ' || c == '\t' || c == '\r' || c == '\n' -> pos++
                    lenient && c == '/' && pos + 1 < s.length && s[pos + 1] == '/' -> {
                        pos += 2
                        while (pos < s.length && s[pos] != '\n' && s[pos] != '\r') pos++
                    }
                    lenient && c == '/' && pos + 1 < s.length && s[pos + 1] == '*' -> {
                        pos += 2
                        val end = s.indexOf("*/", pos)
                        if (end < 0) throw JsonReaderSyntaxErr()
                        pos = end + 2
                    }
                    lenient && c == '#' -> {
                        pos++
                        while (pos < s.length && s[pos] != '\n' && s[pos] != '\r') pos++
                    }
                    else -> return
                }
            }
        }

        private fun nextNonWsChar(throwOnEof: Boolean): Char {
            skipWs()
            if (pos >= s.length) {
                if (throwOnEof) throw JsonReaderEofErr()
                return '\u0000'
            }
            return s[pos]
        }

        fun peekToken(): String {
            val savedPos = pos
            val savedStack = stack
            val tok = advanceToToken(consume = false)
            pos = savedPos
            stack = savedStack
            return tok
        }

        private fun prepareContainer(top: Char): String? {
            if (top == 'a') {
                val c = nextNonWsChar(true)
                if (c == ']') return "END_ARRAY"
                if (c == ',' || c == ';') {
                    if (!lenient) throw JsonReaderSyntaxErr()
                    return "NULL"
                }
                return null
            }
            if (top == 'A') {
                val c = nextNonWsChar(true)
                if (c == ']') return "END_ARRAY"
                if (c == ',' || (lenient && c == ';')) {
                    pos++
                    val c2 = nextNonWsChar(true)
                    if (c2 == ']' || c2 == ',' || c2 == ';') {
                        if (!lenient) throw JsonReaderSyntaxErr()
                        return "NULL"
                    }
                    return null
                }
                throw JsonReaderSyntaxErr()
            }
            if (top == 'o' || top == 'O') {
                val c = nextNonWsChar(true)
                if (top == 'o' && c == '}') return "END_OBJECT"
                if (top == 'O') {
                    if (c == '}') return "END_OBJECT"
                    if (c == ',' || (lenient && c == ';')) pos++ else throw JsonReaderSyntaxErr()
                }
                val c2 = nextNonWsChar(true)
                if (c2 == '}') throw JsonReaderSyntaxErr()
                return "NAME"
            }
            if (top == 'K') {
                val c = nextNonWsChar(true)
                if (c == ':') pos++
                else if (lenient && c == '=') { pos++; if (pos < s.length && s[pos] == '>') pos++ }
                else throw JsonReaderSyntaxErr()
                return null
            }
            if (top == 'D') {
                if (lenient && pos == 0 && s.startsWith(")]}'\n")) pos = 5
                val c = nextNonWsChar(false)
                if (c == '\u0000') throw JsonReaderEofErr()
                if (!lenient && c != '{' && c != '[') throw JsonReaderSyntaxErr()
                return null
            }
            if (top == 'N') {
                val c = nextNonWsChar(false)
                if (c == '\u0000') return "END_DOCUMENT"
                if (!lenient) throw JsonReaderSyntaxErr()
                return null
            }
            throw JsonReaderStateErr()
        }

        private fun advanceToToken(consume: Boolean): String {
            val top = stack.lastOrNull() ?: throw JsonReaderStateErr()
            val special = prepareContainer(top)
            if (special != null) return special
            val c = nextNonWsChar(true)
            return when {
                c == '[' -> "BEGIN_ARRAY"
                c == '{' -> "BEGIN_OBJECT"
                c == '"' -> "STRING"
                c == '\'' -> if (lenient) "STRING" else throw JsonReaderSyntaxErr()
                else -> classifyLiteral(readRawLiteral(peekOnly = !consume))
            }
        }

        private fun classifyLiteral(raw: String): String {
            if (raw.isEmpty()) throw JsonReaderSyntaxErr()
            if (raw.equals("null", ignoreCase = true)) {
                if (!lenient && raw != "null") throw JsonReaderSyntaxErr()
                return "NULL"
            }
            if (raw.equals("true", ignoreCase = true) || raw.equals("false", ignoreCase = true)) {
                if (!lenient && raw != "true" && raw != "false") throw JsonReaderSyntaxErr()
                return "BOOLEAN"
            }
            if (isValidJsonNumber(raw)) return "NUMBER"
            if (lenient) return "STRING"
            throw JsonReaderSyntaxErr()
        }

        private fun isValidJsonNumber(raw: String): Boolean {
            if (lenient && (raw == "NaN" || raw == "Infinity" || raw == "-Infinity")) return true
            var i = 0
            if (i < raw.length && raw[i] == '-') i++
            if (i >= raw.length) return false
            if (raw[i] == '0') {
                i++
                if (i < raw.length && raw[i] in '0'..'9') return false // no leading zeros in strict JSON
            } else if (raw[i] in '1'..'9') {
                while (i < raw.length && raw[i] in '0'..'9') i++
            } else return false
            if (i < raw.length && raw[i] == '.') {
                i++
                if (i >= raw.length || raw[i] !in '0'..'9') return false
                while (i < raw.length && raw[i] in '0'..'9') i++
            }
            if (i < raw.length && (raw[i] == 'e' || raw[i] == 'E')) {
                i++
                if (i < raw.length && (raw[i] == '+' || raw[i] == '-')) i++
                if (i >= raw.length || raw[i] !in '0'..'9') return false
                while (i < raw.length && raw[i] in '0'..'9') i++
            }
            return i == raw.length
        }

        private fun readRawLiteral(peekOnly: Boolean): String {
            val start = pos
            var i = pos
            while (i < s.length && s[i] !in ",;{}[]/\\#:= \t\r\n") i++
            if (!peekOnly) pos = i
            return s.substring(start, i)
        }

        private fun readQuoted(quote: Char): String {
            pos++
            val sb = StringBuilder()
            while (pos < s.length) {
                val c = s[pos++]
                if (c == quote) return sb.toString()
                if (c == '\\') {
                    if (pos >= s.length) throw JsonReaderSyntaxErr()
                    when (val e = s[pos++]) {
                        'u' -> {
                            if (pos + 4 > s.length) throw JsonReaderSyntaxErr()
                            val code = try { s.substring(pos, pos + 4).toInt(16) } catch (_: NumberFormatException) { throw JsonReaderSyntaxErr() }
                            sb.append(code.toChar())
                            pos += 4
                        }
                        't' -> sb.append('\t')
                        'b' -> sb.append('\b')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        'f' -> sb.append('\u000C')
                        '"', '\'', '\\', '/' -> sb.append(e)
                        else -> if (lenient) sb.append(e) else throw JsonReaderSyntaxErr()
                    }
                } else {
                    if (!lenient && c < ' ') throw JsonReaderSyntaxErr()
                    sb.append(c)
                }
            }
            throw JsonReaderSyntaxErr()
        }

        private fun finishValue() {
            val top = stack.lastOrNull() ?: return
            stack = when (top) {
                'D' -> "N"
                'a' -> stack.dropLast(1) + 'A'
                'K' -> stack.dropLast(1) + 'O'
                else -> stack
            }
        }

        fun beginArray() {
            val top = stack.lastOrNull() ?: throw JsonReaderStateErr()
            val sp = prepareContainer(top)
            if (sp != null) throw JsonReaderStateErr()
            if (nextNonWsChar(true) != '[') throw JsonReaderStateErr()
            pos++
            finishValue()
            stack += 'a'
        }

        fun endArray() {
            val top = stack.lastOrNull() ?: throw JsonReaderStateErr()
            if (top != 'a' && top != 'A') throw JsonReaderStateErr()
            val c = nextNonWsChar(true)
            if (c != ']') throw JsonReaderStateErr()
            pos++
            stack = stack.dropLast(1)
        }

        fun beginObject() {
            val top = stack.lastOrNull() ?: throw JsonReaderStateErr()
            val sp = prepareContainer(top)
            if (sp != null) throw JsonReaderStateErr()
            if (nextNonWsChar(true) != '{') throw JsonReaderStateErr()
            pos++
            finishValue()
            stack += 'o'
        }

        fun endObject() {
            val top = stack.lastOrNull() ?: throw JsonReaderStateErr()
            if (top != 'o' && top != 'O') throw JsonReaderStateErr()
            val c = nextNonWsChar(true)
            if (c != '}') throw JsonReaderStateErr()
            pos++
            stack = stack.dropLast(1)
        }

        fun nextName(): String {
            val top = stack.lastOrNull() ?: throw JsonReaderStateErr()
            if (prepareContainer(top) != "NAME") throw JsonReaderStateErr()
            val c = nextNonWsChar(true)
            val name = when {
                c == '"' -> readQuoted('"')
                c == '\'' && lenient -> readQuoted('\'')
                lenient -> readRawLiteral(peekOnly = false).also { if (it.isEmpty()) throw JsonReaderSyntaxErr() }
                else -> throw JsonReaderSyntaxErr()
            }
            stack = stack.dropLast(1) + 'K'
            return name
        }

        fun nextString(): String {
            val top = stack.lastOrNull() ?: throw JsonReaderStateErr()
            if (prepareContainer(top) != null) throw JsonReaderStateErr()
            val c = nextNonWsChar(true)
            val res = when {
                c == '"' -> readQuoted('"')
                c == '\'' && lenient -> readQuoted('\'')
                else -> {
                    val raw = readRawLiteral(peekOnly = false)
                    val tok = classifyLiteral(raw)
                    if (tok != "STRING" && tok != "NUMBER") throw JsonReaderStateErr()
                    raw
                }
            }
            finishValue()
            return res
        }

        fun nextBoolean(): Boolean {
            val top = stack.lastOrNull() ?: throw JsonReaderStateErr()
            if (prepareContainer(top) != null) throw JsonReaderStateErr()
            val raw = readRawLiteral(peekOnly = false)
            if (classifyLiteral(raw) != "BOOLEAN") throw JsonReaderStateErr()
            finishValue()
            return raw.equals("true", ignoreCase = true)
        }

        fun nextNull() {
            val top = stack.lastOrNull() ?: throw JsonReaderStateErr()
            val sp = prepareContainer(top)
            if (sp == "NULL") { finishValue(); return }
            if (sp != null) throw JsonReaderStateErr()
            val raw = readRawLiteral(peekOnly = false)
            if (classifyLiteral(raw) != "NULL") throw JsonReaderStateErr()
            finishValue()
        }

        private fun readNumericToken(): String {
            val top = stack.lastOrNull() ?: throw JsonReaderStateErr()
            if (prepareContainer(top) != null) throw JsonReaderStateErr()
            val c = nextNonWsChar(true)
            val raw = when {
                c == '"' -> readQuoted('"')
                c == '\'' && lenient -> readQuoted('\'')
                else -> {
                    val r = readRawLiteral(peekOnly = false)
                    val tok = classifyLiteral(r)
                    if (tok != "NUMBER" && tok != "STRING") throw JsonReaderStateErr()
                    r
                }
            }
            finishValue()
            return raw
        }

        fun nextDouble(): Double {
            val raw = readNumericToken()
            val d = raw.toDouble()
            if (!lenient && !d.isFinite()) throw JsonReaderSyntaxErr()
            return d
        }

        fun nextLong(): Long {
            val raw = readNumericToken()
            raw.toLongOrNull()?.let { return it }
            val d = raw.toDouble()
            val asLong = d.toLong()
            if (asLong.toDouble() != d) throw NumberFormatException("Expected a long but was $raw")
            return asLong
        }

        fun nextInt(): Int {
            val l = nextLong()
            if (l < Int.MIN_VALUE || l > Int.MAX_VALUE) throw NumberFormatException("Expected an int but was $l")
            return l.toInt()
        }

        fun skipValue() {
            var depth = 0
            do {
                when (peekToken()) {
                    "BEGIN_ARRAY" -> { beginArray(); depth++ }
                    "BEGIN_OBJECT" -> { beginObject(); depth++ }
                    "END_ARRAY" -> { if (depth == 0) throw JsonReaderStateErr(); endArray(); depth-- }
                    "END_OBJECT" -> { if (depth == 0) throw JsonReaderStateErr(); endObject(); depth-- }
                    "NAME" -> nextName()
                    "STRING", "NUMBER" -> nextString()
                    "BOOLEAN" -> nextBoolean()
                    "NULL" -> nextNull()
                    "END_DOCUMENT" -> return
                }
            } while (depth > 0)
        }
    }

    // ==================== Serialization (Fixes Primitive-vs-Null & $val Bugs) ====================

    private fun formatOrgJsonNumber(v: SymVal, heap: PersistentIntMap<HeapObj>): String? {
        val obj = (if (v.objId >= 0) heap[v.objId] else null) ?: return null
        val cls = if (obj.concreteClassId >= 0) source.classDescriptor(obj.concreteClassId) else return null
        val bv = obj.fields["\$val"]?.intVal
        return when (cls) {
            "Ljava/lang/Byte;" -> bv?.toInt()?.toByte()?.toString()
            "Ljava/lang/Short;" -> bv?.toInt()?.toShort()?.toString()
            "Ljava/lang/Integer;" -> bv?.toInt()?.toString()
            "Ljava/lang/Long;" -> bv?.toString()
            "Ljava/lang/Float;" -> bv?.let {
                val f = java.lang.Float.intBitsToFloat(it.toInt())
                if (!f.isFinite()) "NON_FINITE" else formatDoubleOrgJson(f.toDouble())
            }
            "Ljava/lang/Double;" -> bv?.let {
                val d = java.lang.Double.longBitsToDouble(it)
                if (!d.isFinite()) "NON_FINITE" else formatDoubleOrgJson(d)
            }
            "Ljava/math/BigInteger;", "Ljava/math/BigDecimal;" -> obj.stringContent
            else -> null
        }
    }

    private fun formatDoubleOrgJson(d: Double): String {
        val asLong = d.toLong()
        return if (d == asLong.toDouble() && java.lang.Double.doubleToRawLongBits(d) != java.lang.Double.doubleToRawLongBits(-0.0)) {
            asLong.toString()
        } else if (java.lang.Double.doubleToRawLongBits(d) == java.lang.Double.doubleToRawLongBits(-0.0)) {
            "-0"
        } else {
            d.toString()
        }
    }

    internal fun serializeJsonObject(
        obj: HeapObj,
        heap: PersistentIntMap<HeapObj>,
        depth: Int,
        indentSpaces: Int? = null
    ): String? {
        if (depth > 8) return "{}"
        if (obj.mapEntries.isNotEmpty()) {
            val sb = StringBuilder(64).append('{')
            val ind = indentSpaces?.takeIf { it > 0 }
            val pad = if (ind != null) "\n" + " ".repeat(ind * (depth + 1)) else ""
            val closePad = if (ind != null) "\n" + " ".repeat(ind * depth) else ""
            var first = true
            for ((k, v) in obj.mapEntries) {
                if (sb.length > 8000) break
                if (!first) sb.append(',')
                first = false
                sb.append(pad).append(quoteJsonString(k, escapeSlash = false))
                sb.append(if (ind != null) ": " else ":")
                val valDesc = obj.fields["\$jt:$k"]?.strVal
                val encoded = serializeJsonValue(v, valDesc, heap, depth + 1, orgJsonMode = true, indentSpaces = indentSpaces)
                    ?: return null
                sb.append(encoded)
            }
            return sb.append(closePad).append('}').toString()
        }
        if (obj.stringContent != null) return obj.stringContent
        return if (obj.fields["\$jsonInited"]?.intVal == 1L) "{}" else null
    }

    internal fun serializeJsonArray(
        obj: HeapObj,
        heap: PersistentIntMap<HeapObj>,
        depth: Int,
        indentSpaces: Int? = null
    ): String? {
        if (depth > 8) return "[]"
        if (obj.listEntries.isNotEmpty()) {
            val sb = StringBuilder(64).append('[')
            val ind = indentSpaces?.takeIf { it > 0 }
            val pad = if (ind != null) "\n" + " ".repeat(ind * (depth + 1)) else ""
            val closePad = if (ind != null) "\n" + " ".repeat(ind * depth) else ""
            for (i in obj.listEntries.indices) {
                if (sb.length > 8000) break
                if (i > 0) sb.append(',')
                sb.append(pad)
                val valDesc = obj.fields["\$jt:$i"]?.strVal
                val encoded = serializeJsonValue(obj.listEntries[i], valDesc, heap, depth + 1, orgJsonMode = true, indentSpaces = indentSpaces)
                    ?: return null
                sb.append(encoded)
            }
            return sb.append(closePad).append(']').toString()
        }
        if (obj.stringContent != null) return obj.stringContent
        return if (obj.fields["\$jsonInited"]?.intVal == 1L) "[]" else null
    }

    private fun serializeJsonValue(
        v: SymVal?,
        valDesc: String?,
        heap: PersistentIntMap<HeapObj>,
        depth: Int,
        orgJsonMode: Boolean,
        indentSpaces: Int? = null
    ): String? {
        if (v == null) return "\"{*}\""
        // Check primitive descriptors BEFORE isDefNull because const/4 0 has isDefNull == true in Dalvik!
        when (valDesc) {
            "Z" -> return v.intVal?.let { if (it != 0L) "true" else "false" } ?: "\"{*}\""
            "B" -> return v.intVal?.toInt()?.toByte()?.toString() ?: "\"{*}\""
            "S" -> return v.intVal?.toInt()?.toShort()?.toString() ?: "\"{*}\""
            "I" -> return v.intVal?.toInt()?.toString() ?: "\"{*}\""
            "J" -> return v.intVal?.toString() ?: "\"{*}\""
            "F" -> {
                val f = v.intVal?.let { java.lang.Float.intBitsToFloat(it.toInt()) }
                    ?: v.fpRange?.takeIf { it.min == it.max && !it.minExclusive && !it.maxExclusive }?.min?.toFloat()
                if (f != null) {
                    if (orgJsonMode && !f.isFinite()) return null
                    return if (orgJsonMode) formatDoubleOrgJson(f.toDouble()) else f.toString()
                }
                return "\"{*}\""
            }
            "D" -> {
                val d = v.intVal?.let { java.lang.Double.longBitsToDouble(it) }
                    ?: v.fpRange?.takeIf { it.min == it.max && !it.minExclusive && !it.maxExclusive }?.min
                if (d != null) {
                    if (orgJsonMode && !d.isFinite()) return null
                    return if (orgJsonMode) formatDoubleOrgJson(d) else d.toString()
                }
                return "\"{*}\""
            }
        }
        if (v.isDefNull) return "null"
        if (v.objId >= 0) {
            val obj = heap[v.objId]
            if (obj != null) {
                if (obj.fields["\$jsonNull"] != null) return "null"
                val cls = if (obj.concreteClassId >= 0) source.classDescriptor(obj.concreteClassId) else ""
                if (cls == "Lorg/json/JSONObject;") return serializeJsonObject(obj, heap, depth, indentSpaces)
                if (cls == "Lorg/json/JSONArray;") return serializeJsonArray(obj, heap, depth, indentSpaces)
                if (cls == "Ljava/lang/Boolean;") {
                    val bv = obj.fields["\$val"]?.intVal
                    if (bv != null) return if (bv != 0L) "true" else "false"
                }
                if (cls == "Ljava/lang/Integer;" || cls == "Ljava/lang/Short;" || cls == "Ljava/lang/Byte;") {
                    val iv = obj.fields["\$val"]?.intVal
                    if (iv != null) return iv.toInt().toString()
                }
                if (cls == "Ljava/lang/Long;") {
                    val lv = obj.fields["\$val"]?.intVal
                    if (lv != null) return lv.toString()
                }
                if (cls == "Ljava/lang/Double;" || cls == "Ljava/lang/Float;") {
                    val bv = obj.fields["\$val"]
                    val dv = bv?.intVal?.let {
                        if (cls == "Ljava/lang/Float;") java.lang.Float.intBitsToFloat(it.toInt()).toDouble()
                        else java.lang.Double.longBitsToDouble(it)
                    } ?: bv?.fpRange?.takeIf { it.min == it.max && !it.minExclusive && !it.maxExclusive }?.min
                    if (dv != null) {
                        if (orgJsonMode && !dv.isFinite()) return null
                        return if (orgJsonMode) formatDoubleOrgJson(dv) else dv.toString()
                    }
                }
                if (cls == "Ljava/math/BigInteger;" || cls == "Ljava/math/BigDecimal;") {
                    obj.stringContent?.let { return it }
                }
            }
        }
        val str = DomainOps.exactStringOf(v, heap) ?: DomainOps.stringOf(v, heap) ?: DomainOps.stringOrTemplateOf(v, heap)
        if (str != null) return quoteJsonString(str, escapeSlash = false)
        val objStr = formatObjectToString(v, heap)
        if (objStr != null) return quoteJsonString(objStr, escapeSlash = false)
        if (v.intVal != null) return v.intVal.toString()
        val fp = v.fpRange?.takeIf { it.min == it.max && !it.minExclusive && !it.maxExclusive }?.min
        if (fp != null && fp.isFinite()) return fp.toString()
        return "\"{*}\""
    }

    private fun quoteJsonString(s: String, escapeSlash: Boolean): String {
        val sb = StringBuilder(s.length + 2).append('"')
        for (c in s) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '/' -> if (escapeSlash) sb.append("\\/") else sb.append('/')
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\u2028' -> sb.append("\\u2028")
                '\u2029' -> sb.append("\\u2029")
                else -> {
                    if (c.code < 0x20) {
                        sb.append("\\u").append(c.code.toString(16).padStart(4, '0'))
                    } else {
                        sb.append(c)
                    }
                }
            }
        }
        return sb.append('"').toString()
    }

    companion object {
        val JSON_TOKEN_NAMES = listOf(
            "BEGIN_ARRAY", "END_ARRAY", "BEGIN_OBJECT", "END_OBJECT", "NAME",
            "STRING", "NUMBER", "BOOLEAN", "NULL", "END_DOCUMENT"
        )

        private val WIRE_PROP_KEYS = listOf(
            "\$isSocketOut", "\$host", "\$port", "\$isTls",
            "\$httpConn", "\$httpUrl", "\$contentType", "\$httpMethod", "\$template"
        )

        private val COLLECTION_WRAP_CLASSES = setOf(
            "Ljava/util/Collection;", "Ljava/util/AbstractCollection;",
            "Ljava/util/List;", "Ljava/util/AbstractList;", "Ljava/util/ArrayList;",
            "Ljava/util/LinkedList;", "Ljava/util/Vector;", "Ljava/util/Stack;",
            "Ljava/util/ArrayDeque;", "Ljava/util/Set;", "Ljava/util/AbstractSet;",
            "Ljava/util/HashSet;", "Ljava/util/LinkedHashSet;", "Ljava/util/TreeSet;",
            "Ljava/util/Arrays\$ArrayList;", "Ljava/util/Collections\$SingletonList;",
            "Ljava/util/Collections\$EmptyList;", "Ljava/util/Collections\$UnmodifiableList;",
            "Ljava/util/Collections\$SingletonSet;", "Ljava/util/Collections\$EmptySet;",
            "Ljava/util/ImmutableCollections\$ListN;", "Ljava/util/ImmutableCollections\$List12;"
        )

        private val MAP_WRAP_CLASSES = setOf(
            "Ljava/util/Map;", "Ljava/util/AbstractMap;", "Ljava/util/HashMap;",
            "Ljava/util/LinkedHashMap;", "Ljava/util/TreeMap;", "Ljava/util/Hashtable;",
            "Ljava/util/WeakHashMap;", "Ljava/util/IdentityHashMap;",
            "Ljava/util/concurrent/ConcurrentHashMap;", "Landroid/util/ArrayMap;",
            "Ljava/util/Collections\$SingletonMap;", "Ljava/util/Collections\$EmptyMap;",
            "Ljava/util/Collections\$UnmodifiableMap;"
        )
    }
}
