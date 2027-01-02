package com.droidprobe.app.analysis.engine

import com.droidprobe.app.analysis.ir.ArithOp
import com.droidprobe.app.analysis.ir.CmpCond
import com.droidprobe.app.analysis.ir.DexBytecodeSource

/**
 * 64-bit taint & cryptographic byte-origin bitmask carried along every exact BFS path.
 */
object TaintBits {
    const val NONE: Long = 0L

    // --- Attacker-controlled IPC / external input (bits 0..7) ---
    const val INTENT_EXTRA: Long = 1L shl 0
    const val URI_INPUT: Long = 1L shl 1
    const val PROVIDER_PARAM: Long = 1L shl 2
    const val WEBVIEW_JS_INPUT: Long = 1L shl 3
    const val NETWORK_INPUT: Long = 1L shl 4
    const val CLIPBOARD_INPUT: Long = 1L shl 5
    const val EDIT_TEXT_INPUT: Long = 1L shl 6
    const val EXTERNAL_STORAGE_DATA: Long = 1L shl 7
    const val ATTACKER_MASK: Long =
        INTENT_EXTRA or URI_INPUT or PROVIDER_PARAM or WEBVIEW_JS_INPUT or NETWORK_INPUT or CLIPBOARD_INPUT

    // --- Sensitive device / user data sources (bits 8..15) ---
    const val SENSITIVE_DEVICE_ID: Long = 1L shl 8
    const val SENSITIVE_LOCATION: Long = 1L shl 9
    const val SENSITIVE_CONTACTS: Long = 1L shl 10
    const val SENSITIVE_CREDENTIAL: Long = 1L shl 11
    const val SENSITIVE_SMS_CALL_LOG: Long = 1L shl 12
    const val SENSITIVE_ACCOUNT: Long = 1L shl 13
    const val SENSITIVE_DATA_MASK: Long =
        SENSITIVE_DEVICE_ID or SENSITIVE_LOCATION or SENSITIVE_CONTACTS or
            SENSITIVE_CREDENTIAL or SENSITIVE_SMS_CALL_LOG or SENSITIVE_ACCOUNT

    // --- Sanitization / validation provenance (bits 16..23) ---
    const val CANONICAL_PATH_CHECKED: Long = 1L shl 16
    const val URL_HOST_VALIDATED: Long = 1L shl 17
    const val SQL_PARAMETERIZED: Long = 1L shl 18
    const val URL_ENCODED_ATTACKER: Long = 1L shl 19

    // --- Cryptographic byte-array / key / IV / salt / seed origin (bits 24..31) ---
    const val BYTE_CONSTANT: Long = 1L shl 24
    const val BYTE_ZERO_INIT: Long = 1L shl 25
    const val BYTE_INSECURE_RANDOM: Long = 1L shl 26
    const val BYTE_PREDICTABLE_SEED: Long = 1L shl 27
    const val BYTE_SECURE_RANDOM: Long = 1L shl 28
    const val BYTE_UNKNOWN: Long = 1L shl 29
    const val BYTE_ORIGIN_MASK: Long =
        BYTE_CONSTANT or BYTE_ZERO_INIT or BYTE_INSECURE_RANDOM or
            BYTE_PREDICTABLE_SEED or BYTE_SECURE_RANDOM or BYTE_UNKNOWN

    // --- Sensitive literal / API key marker (bit 32) ---
    const val SENSITIVE_KEY_LITERAL: Long = 1L shl 32

    // --- Storage-root provenance (bit 33; not attacker/sensitive data) ---
    const val EXTERNAL_STORAGE_PATH: Long = 1L shl 33

    // --- Security-relevant taint (excludes crypto byte-origin & sanitization flags) ---
    const val SECURITY_TAINT_MASK: Long =
        ATTACKER_MASK or EXTERNAL_STORAGE_DATA or SENSITIVE_DATA_MASK or
            SENSITIVE_KEY_LITERAL or EXTERNAL_STORAGE_PATH

    fun hasAttackerInput(bits: Long): Boolean = (bits and ATTACKER_MASK) != 0L
    fun hasSensitiveData(bits: Long): Boolean = (bits and SENSITIVE_DATA_MASK) != 0L
    fun hasSecurityTaint(bits: Long): Boolean = (bits and SECURITY_TAINT_MASK) != 0L
    fun byteOriginOf(bits: Long): Long = bits and BYTE_ORIGIN_MASK

    fun highestSensitivityTier(bits: Long): Int = when {
        (bits and (SENSITIVE_CREDENTIAL or SENSITIVE_ACCOUNT)) != 0L -> 0
        (bits and (SENSITIVE_SMS_CALL_LOG or SENSITIVE_CONTACTS)) != 0L -> 1
        (bits and (SENSITIVE_DEVICE_ID or SENSITIVE_LOCATION)) != 0L -> 2
        else -> 3
    }
}

/** Semantic object role flags attached to exact [HeapObj] instances. */
object ObjFlags {
    const val NONE: Int = 0
    const val INTENT_INCOMING: Int = 1 shl 0
    const val INTENT_EXPLICIT: Int = 1 shl 1
    const val URI_INCOMING: Int = 1 shl 2
    const val SHARED_PREFS: Int = 1 shl 3
    const val FILE_EXTERNAL: Int = 1 shl 4
    const val PASSWORD_VIEW: Int = 1 shl 5
    const val EDIT_TEXT_VIEW: Int = 1 shl 6
    const val WEBVIEW_JS_ENABLED: Int = 1 shl 7
    const val WEBVIEW_FILE_ACCESS: Int = 1 shl 8
    const val WEBVIEW_UNIVERSAL_FILE: Int = 1 shl 9
    const val PRNG_SECURE: Int = 1 shl 10
    const val PRNG_INSECURE: Int = 1 shl 11
    const val PRNG_PREDICTABLE: Int = 1 shl 12
    const val HTTP_CONNECTION: Int = 1 shl 13
    const val FRESH_LOCAL_NEW: Int = 1 shl 14
    const val CARRY_FIELDS: Int = 1 shl 15
    const val SAVED_STATE_BUNDLE: Int = 1 shl 16
    const val PREINIT_CONSTRUCTED: Int = 1 shl 17
    const val STATIC_ESCAPED: Int = 1 shl 18
    const val WEBVIEW_FILE_ACCESS_DISABLED: Int = 1 shl 19
    const val SSL_ENDPOINT_ID_VERIFIED: Int = 1 shl 20
    const val SSL_SOCKET_FACTORY: Int = 1 shl 21
    const val STREAM_IV_USED: Int = 1 shl 22
}

enum class Nullness {
    NULL,
    NON_NULL,
    MAYBE_NULL
}

/**
 * Exact symbolic/concrete value held by a register, field, or array/collection slot along a
 * single fair-BFS execution path.
 *
 * Zero widening, zero finite-set smashing, zero lossy joins across branches.
 */
data class DoubleRange(
    val min: Double,
    val max: Double,
    val minExclusive: Boolean = false,
    val maxExclusive: Boolean = false
)

data class SymVal(
    val nullness: Nullness = Nullness.MAYBE_NULL,
    val intVal: Long? = null,
    val intMin: Long = Long.MIN_VALUE,
    val intMax: Long = Long.MAX_VALUE,
    val strVal: String? = null,
    val objId: Int = -1,
    val classId: Int = -1,
    val exactClassId: Int = -1,
    val taint: Long = TaintBits.NONE,
    val sourceTags: Set<String> = emptySet(),
    val extraKeyTag: String? = null,
    val extraOwnerClassId: Int = -1,
    val fpRange: DoubleRange? = null,
    val guardedCanonicalFileObjId: Int = -1
) : Fingerprint128 {
    private var cachedHash: Int = 0
    private var fpComputed: Boolean = false
    private var _fpHi: Long = 0L
    private var _fpLo: Long = 0L

    override val fpHi: Long
        get() {
            if (!fpComputed) computeFp()
            return _fpHi
        }

    override val fpLo: Long
        get() {
            if (!fpComputed) computeFp()
            return _fpLo
        }

    private fun computeFp() {
        var h1 = Hash128.SEED_HI
        var h2 = Hash128.SEED_LO
        val pack = (nullness.ordinal.toLong()) or
            ((if (intVal != null) 1L else 0L) shl 4) or
            (objId.toLong() shl 8) or
            (classId.toLong() shl 36)
        h1 = Hash128.combineHi(h1, pack)
        h2 = Hash128.combineLo(h2, pack)
        if (exactClassId >= 0) {
            h1 = Hash128.combineHi(h1, exactClassId.toLong() xor 0x3C6EF372FE94F82AL)
            h2 = Hash128.combineLo(h2, exactClassId.toLong())
        }
        if (guardedCanonicalFileObjId >= 0) {
            h1 = Hash128.combineHi(h1, guardedCanonicalFileObjId.toLong() xor 0x517CC1B727220A95L)
            h2 = Hash128.combineLo(h2, guardedCanonicalFileObjId.toLong())
        }
        if (intVal != null) {
            h1 = Hash128.combineHi(h1, intVal)
            h2 = Hash128.combineLo(h2, intVal)
        }
        if (intMin != Long.MIN_VALUE || intMax != Long.MAX_VALUE) {
            h1 = Hash128.combineHi(h1, intMin)
            h2 = Hash128.combineLo(h2, intMax)
        }
        if (strVal != null) {
            h1 = Hash128.combineHi(h1, Hash128.stringHi(strVal))
            h2 = Hash128.combineLo(h2, Hash128.stringLo(strVal))
        }
        if (taint != 0L) {
            h1 = Hash128.combineHi(h1, taint)
            h2 = Hash128.combineLo(h2, taint)
        }
        if (extraKeyTag != null) {
            h1 = Hash128.combineHi(h1, Hash128.stringHi(extraKeyTag) xor extraOwnerClassId.toLong())
            h2 = Hash128.combineLo(h2, Hash128.stringLo(extraKeyTag))
        }
        if (fpRange != null) {
            val fFlags = (if (fpRange.minExclusive) 1L else 0L) or (if (fpRange.maxExclusive) 2L else 0L)
            h1 = Hash128.combineHi(h1, java.lang.Double.doubleToRawLongBits(fpRange.min) xor fFlags)
            h2 = Hash128.combineLo(h2, java.lang.Double.doubleToRawLongBits(fpRange.max))
        }
        if (sourceTags.isNotEmpty()) {
            var t1 = 0L
            var t2 = 0L
            for (tag in sourceTags) {
                t1 += Hash128.stringHi(tag)
                t2 += Hash128.stringLo(tag)
            }
            h1 = Hash128.combineHi(h1, t1)
            h2 = Hash128.combineLo(h2, t2)
        }
        _fpHi = h1
        _fpLo = h2
        fpComputed = true
    }

    val isDefNull: Boolean get() = nullness == Nullness.NULL
    val isDefNonNull: Boolean get() = nullness == Nullness.NON_NULL
    val hasBoundedRange: Boolean get() = intMin != Long.MIN_VALUE || intMax != Long.MAX_VALUE

    fun withTaint(extraTaint: Long, extraTags: Set<String> = emptySet()): SymVal {
        if (extraTaint == 0L && extraTags.isEmpty()) return this
        val nextTaint = taint or extraTaint
        val nextTags = if (extraTags.isEmpty()) sourceTags else if (sourceTags.isEmpty()) extraTags else (sourceTags + extraTags)
        return copy(taint = nextTaint, sourceTags = nextTags)
    }

    fun withExtraProvenance(key: String?, ownerClassId: Int): SymVal =
        if (key == null) this else copy(extraKeyTag = key, extraOwnerClassId = ownerClassId)

    override fun hashCode(): Int {
        var h = cachedHash
        if (h == 0) {
            h = nullness.ordinal
            h = 31 * h + (intVal?.hashCode() ?: 0)
            h = 31 * h + intMin.hashCode()
            h = 31 * h + intMax.hashCode()
            h = 31 * h + (strVal?.hashCode() ?: 0)
            h = 31 * h + objId
            h = 31 * h + classId
            h = 31 * h + exactClassId
            h = 31 * h + taint.hashCode()
            h = 31 * h + sourceTags.hashCode()
            h = 31 * h + (extraKeyTag?.hashCode() ?: 0)
            h = 31 * h + extraOwnerClassId
            h = 31 * h + (fpRange?.hashCode() ?: 0)
            h = 31 * h + guardedCanonicalFileObjId
            if (h == 0) h = 1
            cachedHash = h
        }
        return h
    }

    companion object {
        val UNKNOWN = SymVal()
        val NULL = SymVal(nullness = Nullness.NULL)
        val NON_NULL_UNKNOWN = SymVal(nullness = Nullness.NON_NULL)
        val INT_UNKNOWN = SymVal(nullness = Nullness.NON_NULL)
        val BOOL_UNKNOWN = SymVal(nullness = Nullness.NON_NULL, intMin = 0L, intMax = 1L)
        val NON_NEG_INT = SymVal(nullness = Nullness.NON_NULL, intMin = 0L, intMax = Int.MAX_VALUE.toLong())

        val INT_CONST_ZERO_NULL = SymVal(nullness = Nullness.NULL, intVal = 0L, intMin = 0L, intMax = 0L)
        private const val SMALL_INT_MIN = -128
        private const val SMALL_INT_MAX = 1024
        private val SMALL_INT_CACHE: Array<SymVal> = Array(SMALL_INT_MAX - SMALL_INT_MIN + 1) { idx ->
            val v = (idx + SMALL_INT_MIN).toLong()
            SymVal(nullness = Nullness.NON_NULL, intVal = v, intMin = v, intMax = v)
        }

        fun intConst(v: Long, taint: Long = TaintBits.NONE, tags: Set<String> = emptySet()): SymVal {
            if (taint == TaintBits.NONE && tags.isEmpty() && v in SMALL_INT_MIN.toLong()..SMALL_INT_MAX.toLong()) {
                return SMALL_INT_CACHE[(v - SMALL_INT_MIN).toInt()]
            }
            return SymVal(
                nullness = Nullness.NON_NULL,
                intVal = v,
                intMin = v,
                intMax = v,
                taint = taint,
                sourceTags = tags
            )
        }

        fun intRange(min: Long, max: Long, taint: Long = TaintBits.NONE, tags: Set<String> = emptySet()): SymVal =
            if (min == max) intConst(min, taint, tags)
            else SymVal(
                nullness = Nullness.NON_NULL,
                intMin = min,
                intMax = max,
                taint = taint,
                sourceTags = tags
            )

        fun strConst(s: String, taint: Long = TaintBits.NONE, tag: String? = null): SymVal =
            SymVal(
                nullness = Nullness.NON_NULL,
                strVal = s,
                taint = taint or TaintBits.BYTE_CONSTANT,
                sourceTags = if (tag != null) setOf(tag) else emptySet()
            )

        fun classConst(classId: Int): SymVal =
            SymVal(nullness = Nullness.NON_NULL, classId = classId)

        fun obj(id: Int, taint: Long = TaintBits.NONE, tag: String? = null): SymVal =
            SymVal(
                nullness = Nullness.NON_NULL,
                objId = id,
                taint = taint,
                sourceTags = if (tag != null) setOf(tag) else emptySet()
            )

        fun tainted(
            bits: Long,
            tag: String? = null,
            extraKey: String? = null,
            ownerClassId: Int = -1,
            nullness: Nullness = Nullness.MAYBE_NULL
        ): SymVal = SymVal(
            nullness = nullness,
            taint = bits,
            sourceTags = if (tag != null) setOf(tag) else emptySet(),
            extraKeyTag = extraKey,
            extraOwnerClassId = ownerClassId
        )
    }
}

/**
 * Exact per-object heap state along a single fair-BFS execution path.
 *
 * Arrays (`arrayElems`), lists (`listEntries`), and maps (`mapEntries`) are unbounded and exact
 * with zero artificial index/entry caps.
 */
data class HeapObj(
    val concreteClassId: Int,
    val fields: Map<String, SymVal> = emptyMap(),
    val arrayElems: PersistentIntMap<SymVal> = PersistentIntMap.empty(),
    val arrayUnknown: SymVal? = null,
    val arrayLength: Int? = null,
    val mapEntries: Map<String, SymVal> = emptyMap(),
    val mapUnknown: SymVal? = null,
    val listEntries: List<SymVal> = emptyList(),
    val listUnknown: SymVal? = null,
    val taint: Long = TaintBits.NONE,
    val sourceTags: Set<String> = emptySet(),
    val stringContent: String? = null,
    val flags: Int = ObjFlags.NONE,
    val cryptoAlgo: String? = null
) : Fingerprint128 {
    private var cachedHash: Int = 0
    private var fpComputed: Boolean = false
    private var _fpHi: Long = 0L
    private var _fpLo: Long = 0L

    override val fpHi: Long
        get() {
            if (!fpComputed) computeFp()
            return _fpHi
        }

    override val fpLo: Long
        get() {
            if (!fpComputed) computeFp()
            return _fpLo
        }

    private fun computeFp() {
        var h1 = Hash128.combineHi(Hash128.SEED_HI, (concreteClassId.toLong() shl 32) xor flags.toLong())
        var h2 = Hash128.combineLo(Hash128.SEED_LO, (arrayLength ?: -1).toLong() xor taint)
        if (taint != 0L) h1 = Hash128.combineHi(h1, taint)
        if (stringContent != null) {
            h1 = Hash128.combineHi(h1, Hash128.stringHi(stringContent))
            h2 = Hash128.combineLo(h2, Hash128.stringLo(stringContent))
        }
        if (cryptoAlgo != null) {
            h1 = Hash128.combineHi(h1, Hash128.stringHi(cryptoAlgo))
            h2 = Hash128.combineLo(h2, Hash128.stringLo(cryptoAlgo))
        }
        if (arrayElems.isNotEmpty()) {
            h1 = Hash128.combineHi(h1, arrayElems.fpHi)
            h2 = Hash128.combineLo(h2, arrayElems.fpLo)
        }
        if (arrayUnknown != null) {
            h1 = Hash128.combineHi(h1, arrayUnknown.fpHi)
            h2 = Hash128.combineLo(h2, arrayUnknown.fpLo)
        }
        if (fields.isNotEmpty()) {
            var f1 = 0L
            var f2 = 0L
            for ((k, v) in fields) {
                f1 += Hash128.mix64(Hash128.stringHi(k) xor v.fpHi)
                f2 += Hash128.mix64(Hash128.stringLo(k) xor v.fpLo)
            }
            h1 = Hash128.combineHi(h1, f1)
            h2 = Hash128.combineLo(h2, f2)
        }
        if (mapEntries.isNotEmpty()) {
            var m1 = 0L
            var m2 = 0L
            for ((k, v) in mapEntries) {
                m1 += Hash128.mix64(Hash128.stringHi(k) xor v.fpHi)
                m2 += Hash128.mix64(Hash128.stringLo(k) xor v.fpLo)
            }
            h1 = Hash128.combineHi(h1, m1)
            h2 = Hash128.combineLo(h2, m2)
        }
        if (mapUnknown != null) {
            h1 = Hash128.combineHi(h1, mapUnknown.fpHi)
            h2 = Hash128.combineLo(h2, mapUnknown.fpLo)
        }
        if (listEntries.isNotEmpty()) {
            for (v in listEntries) {
                h1 = Hash128.combineHi(h1, v.fpHi)
                h2 = Hash128.combineLo(h2, v.fpLo)
            }
        }
        if (listUnknown != null) {
            h1 = Hash128.combineHi(h1, listUnknown.fpHi)
            h2 = Hash128.combineLo(h2, listUnknown.fpLo)
        }
        if (sourceTags.isNotEmpty()) {
            var t1 = 0L
            var t2 = 0L
            for (tag in sourceTags) {
                t1 += Hash128.stringHi(tag)
                t2 += Hash128.stringLo(tag)
            }
            h1 = Hash128.combineHi(h1, t1)
            h2 = Hash128.combineLo(h2, t2)
        }
        _fpHi = h1
        _fpLo = h2
        fpComputed = true
    }

    override fun hashCode(): Int {
        var h = cachedHash
        if (h == 0) {
            if (!fpComputed) computeFp()
            h = (_fpHi xor (_fpHi ushr 32) xor _fpLo xor (_fpLo ushr 32)).toInt()
            if (h == 0) h = 1
            cachedHash = h
        }
        return h
    }
}

/**
 * Compact immutable register file backed by `Array<SymVal?>` of length `registerCount + 2`
 * (penultimate slot = pending `MOVE_RESULT`, last slot = pending `MOVE_EXCEPTION`).
 */
class RegFile(val slots: Array<SymVal?>) : Fingerprint128 {
    private var cachedHash: Int = 0
    private var fpComputed: Boolean = false
    private var _fpHi: Long = 0L
    private var _fpLo: Long = 0L

    override val fpHi: Long
        get() {
            if (!fpComputed) computeFp()
            return _fpHi
        }

    override val fpLo: Long
        get() {
            if (!fpComputed) computeFp()
            return _fpLo
        }

    private fun computeFp() {
        var h1 = Hash128.combineHi(Hash128.SEED_HI, slots.size.toLong())
        var h2 = Hash128.combineLo(Hash128.SEED_LO, slots.size.toLong())
        for (i in slots.indices) {
            val v = slots[i] ?: continue
            h1 = Hash128.combineHi(h1, (i.toLong() shl 48) xor v.fpHi)
            h2 = Hash128.combineLo(h2, (i.toLong() * 0x517cc1b727220a95L) xor v.fpLo)
        }
        _fpHi = h1
        _fpLo = h2
        fpComputed = true
    }

    val resultSlot: Int get() = slots.size - 2
    val exceptionSlot: Int get() = slots.size - 1

    operator fun get(reg: Int): SymVal? = if (reg in 0 until slots.size) slots[reg] else null

    fun getOrUnknown(reg: Int): SymVal = get(reg) ?: SymVal.UNKNOWN

    fun resultOrUnknown(): SymVal = slots[resultSlot] ?: SymVal.UNKNOWN

    fun exceptionOrUnknown(): SymVal = slots[exceptionSlot] ?: SymVal.UNKNOWN

    fun withReg(reg: Int, value: SymVal?): RegFile {
        if (reg !in 0 until slots.size) return this
        if (slots[reg] == value) return this
        val copy = slots.copyOf()
        copy[reg] = value
        return RegFile(copy)
    }

    fun withResult(value: SymVal?): RegFile = withReg(resultSlot, value)

    fun withException(value: SymVal?): RegFile = withReg(exceptionSlot, value)

    fun liveTaintMask(): Long {
        var mask = 0L
        for (i in slots.indices) {
            val v = slots[i]
            if (v != null) mask = mask or v.taint
        }
        return mask
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RegFile) return false
        if (hashCode() != other.hashCode()) return false
        return slots.contentEquals(other.slots)
    }

    override fun hashCode(): Int {
        var h = cachedHash
        if (h == 0) {
            h = slots.contentHashCode()
            if (h == 0) h = 1
            cachedHash = h
        }
        return h
    }

    companion object {
        fun empty(registerCount: Int): RegFile = RegFile(arrayOfNulls(registerCount + 2))
    }
}

/** Immutable per-path pending crypto site records (copy-on-write across BFS forks). */
data class PathCipherSite(
    val classId: Int,
    val methodName: String,
    val algo: String,
    val used: Boolean = false,
    val escaped: Boolean = false
) : Fingerprint128 {
    override val fpHi: Long = Hash128.combineHi(
        Hash128.combineHi(classId.toLong(), Hash128.stringHi(algo)),
        (if (used) 1L else 0L) or (if (escaped) 2L else 0L)
    )
    override val fpLo: Long = Hash128.combineLo(Hash128.stringLo(methodName), Hash128.stringLo(algo))
}

data class PathIvSite(
    val classId: Int,
    val methodName: String,
    val apiName: String,
    val originBits: Long,
    val usedInEncryptOrOther: Boolean = false,
    val usedInDecryptOnly: Boolean = false,
    val ivBytesObjId: Int = -1,
    val reusedStreamIv: Boolean = false
) : Fingerprint128 {
    override val fpHi: Long = Hash128.combineHi(
        Hash128.combineHi(classId.toLong(), originBits),
        (if (usedInEncryptOrOther) 1L else 0L) or
            (if (usedInDecryptOnly) 2L else 0L) or
            (if (reusedStreamIv) 4L else 0L)
    )
    override val fpLo: Long = Hash128.combineLo(Hash128.stringLo(methodName), Hash128.stringLo(apiName))
}

data class PathDigestSite(
    val classId: Int,
    val methodName: String,
    val algo: String,
    val used: Boolean = false,
    val escaped: Boolean = false
) : Fingerprint128 {
    override val fpHi: Long = Hash128.combineHi(
        Hash128.combineHi(classId.toLong(), Hash128.stringHi(algo)),
        (if (used) 1L else 0L) or (if (escaped) 2L else 0L)
    )
    override val fpLo: Long = Hash128.combineLo(Hash128.stringLo(methodName), Hash128.stringLo(algo))
}

data class PathSslSocketSite(
    val classId: Int,
    val methodName: String,
    val verified: Boolean = false,
    val escaped: Boolean = false,
    val ioUsed: Boolean = false
) : Fingerprint128 {
    override val fpHi: Long = Hash128.combineHi(
        classId.toLong(),
        (if (verified) 1L else 0L) or (if (escaped) 2L else 0L) or (if (ioUsed) 4L else 0L)
    )
    override val fpLo: Long = Hash128.stringLo(methodName)
}

data class PathWebSettingsSite(
    val classId: Int,
    val methodName: String,
    val apiName: String,
    val fileAccessDisabled: Boolean = false
) : Fingerprint128 {
    override val fpHi: Long = Hash128.combineHi(
        Hash128.combineHi(classId.toLong(), Hash128.stringHi(apiName)),
        if (fileAccessDisabled) 1L else 0L
    )
    override val fpLo: Long = Hash128.combineLo(Hash128.stringLo(methodName), Hash128.stringLo(apiName))
}

data class PathCryptoState(
    val ciphers: PersistentIntMap<PathCipherSite> = PersistentIntMap.empty(),
    val ivs: PersistentIntMap<PathIvSite> = PersistentIntMap.empty(),
    val digests: PersistentIntMap<PathDigestSite> = PersistentIntMap.empty(),
    val sslSockets: PersistentIntMap<PathSslSocketSite> = PersistentIntMap.empty(),
    val webSettings: PersistentIntMap<PathWebSettingsSite> = PersistentIntMap.empty()
) : Fingerprint128 {
    override val fpHi: Long
        get() = Hash128.combineHi(
            Hash128.combineHi(Hash128.combineHi(ciphers.fpHi, ivs.fpHi), digests.fpHi),
            Hash128.combineHi(sslSockets.fpHi, webSettings.fpHi)
        )
    override val fpLo: Long
        get() = Hash128.combineLo(
            Hash128.combineLo(Hash128.combineLo(ciphers.fpLo, ivs.fpLo), digests.fpLo),
            Hash128.combineLo(sslSockets.fpLo, webSettings.fpLo)
        )

    val isEmpty: Boolean
        get() = ciphers.isEmpty() && ivs.isEmpty() && digests.isEmpty() && sslSockets.isEmpty() && webSettings.isEmpty()

    fun withCipher(id: Int, site: PathCipherSite): PathCryptoState = copy(ciphers = ciphers.put(id, site))
    fun withIv(id: Int, site: PathIvSite): PathCryptoState = copy(ivs = ivs.put(id, site))
    fun withDigest(id: Int, site: PathDigestSite): PathCryptoState = copy(digests = digests.put(id, site))
    fun withSslSocket(id: Int, site: PathSslSocketSite): PathCryptoState = copy(sslSockets = sslSockets.put(id, site))
    fun withWebSettings(id: Int, site: PathWebSettingsSite): PathCryptoState = copy(webSettings = webSettings.put(id, site))

    fun markCipherUsed(id: Int): PathCryptoState {
        val prev = ciphers[id] ?: return this
        return if (prev.used) this else copy(ciphers = ciphers.put(id, prev.copy(used = true)))
    }

    fun markCipherEscaped(id: Int): PathCryptoState {
        val prev = ciphers[id] ?: return this
        return if (prev.escaped) this else copy(ciphers = ciphers.put(id, prev.copy(escaped = true)))
    }

    fun markDigestUsed(id: Int): PathCryptoState {
        val prev = digests[id] ?: return this
        return if (prev.used) this else copy(digests = digests.put(id, prev.copy(used = true)))
    }

    fun markDigestEscaped(id: Int): PathCryptoState {
        val prev = digests[id] ?: return this
        return if (prev.escaped) this else copy(digests = digests.put(id, prev.copy(escaped = true)))
    }

    fun markSslSocketVerified(id: Int): PathCryptoState {
        val prev = sslSockets[id] ?: return this
        return if (prev.verified) this else copy(sslSockets = sslSockets.put(id, prev.copy(verified = true)))
    }

    fun markSslSocketIoUsed(id: Int): PathCryptoState {
        val prev = sslSockets[id] ?: return this
        return if (prev.ioUsed) this else copy(sslSockets = sslSockets.put(id, prev.copy(ioUsed = true)))
    }

    fun markAllSslSocketsVerified(): PathCryptoState {
        if (sslSockets.isEmpty()) return this
        var next = sslSockets
        sslSockets.forEach { id, site ->
            if (!site.verified) next = next.put(id, site.copy(verified = true))
        }
        return if (next === sslSockets) this else copy(sslSockets = next)
    }

    fun markSslSocketEscaped(id: Int): PathCryptoState {
        val prev = sslSockets[id] ?: return this
        return if (prev.escaped) this else copy(sslSockets = sslSockets.put(id, prev.copy(escaped = true)))
    }

    fun markWebSettingsFileAccess(id: Int, disabled: Boolean): PathCryptoState {
        val prev = webSettings[id] ?: return this
        return if (prev.fileAccessDisabled == disabled) this else copy(webSettings = webSettings.put(id, prev.copy(fileAccessDisabled = disabled)))
    }

    fun markIvUsed(id: Int, strictlyDecrypt: Boolean): PathCryptoState {
        val prev = ivs[id] ?: return this
        val next = if (strictlyDecrypt) {
            if (prev.usedInDecryptOnly) return this else prev.copy(usedInDecryptOnly = true)
        } else {
            if (prev.usedInEncryptOrOther) return this else prev.copy(usedInEncryptOrOther = true)
        }
        return copy(ivs = ivs.put(id, next))
    }

    fun markIvReusedStream(id: Int): PathCryptoState {
        val prev = ivs[id] ?: return this
        return if (prev.reusedStreamIv) this else copy(ivs = ivs.put(id, prev.copy(reusedStreamIv = true, usedInEncryptOrOther = true)))
    }

    companion object {
        val EMPTY = PathCryptoState()
    }
}

object DomainOps {

    /** Exact string value of [v] directly or from its referenced `StringBuilder`/`byte[]`/`char[]` heap object. */
    fun stringOf(v: SymVal?, heap: PersistentIntMap<HeapObj>): String? {
        if (v == null) return null
        if (v.strVal != null) return v.strVal
        if (v.objId >= 0) return heap[v.objId]?.stringContent
        return null
    }

    /** Exact non-null string value for sound constant-folding of string predicates (`isEmpty`/`equals`). */
    fun exactStringOf(v: SymVal?, heap: PersistentIntMap<HeapObj>): String? {
        if (v == null || v.nullness != Nullness.NON_NULL) return null
        return stringOf(v, heap)
    }

    /** Exact string value of [v], or partial string template (`$template`) with `{*}` placeholders when symbolic parts were concatenated. */
    fun stringOrTemplateOf(v: SymVal?, heap: PersistentIntMap<HeapObj>): String? {
        stringOf(v, heap)?.let { return it }
        if (v != null && v.objId >= 0) {
            return heap[v.objId]?.fields?.get("\$template")?.strVal
        }
        return null
    }

    /** Combined taint & crypto byte-origin bitmask across [v] and its reachable heap subgraph. */
    fun combinedTaint(v: SymVal?, heap: PersistentIntMap<HeapObj>): Long {
        if (v == null) return 0L
        var bits = v.taint
        if (v.objId < 0) return bits
        val obj = heap[v.objId] ?: return bits
        bits = bits or obj.taint
        if (obj.fields.isEmpty() && obj.arrayElems.isEmpty() && obj.arrayUnknown == null &&
            obj.mapEntries.isEmpty() && obj.mapUnknown == null && obj.listEntries.isEmpty() && obj.listUnknown == null
        ) {
            return bits
        }
        val visited = HashSet<Int>(8)
        visited.add(v.objId)
        val stack = ArrayList<HeapObj>(8)
        stack.add(obj)
        while (stack.isNotEmpty()) {
            val cur = stack.removeAt(stack.size - 1)
            bits = bits or cur.taint
            fun visitChild(cv: SymVal?) {
                if (cv == null) return
                bits = bits or cv.taint
                if (cv.objId >= 0 && visited.add(cv.objId)) {
                    heap[cv.objId]?.let { stack.add(it) }
                }
            }
            for (fv in cur.fields.values) visitChild(fv)
            cur.arrayElems.forEach { _, ev -> visitChild(ev) }
            visitChild(cur.arrayUnknown)
            for (mv in cur.mapEntries.values) visitChild(mv)
            visitChild(cur.mapUnknown)
            for (lv in cur.listEntries) visitChild(lv)
            visitChild(cur.listUnknown)
        }
        return bits
    }

    /** Combined provenance source tags across [v] and its reachable heap subgraph. */
    fun combinedSourceTags(v: SymVal?, heap: PersistentIntMap<HeapObj>): Set<String> {
        if (v == null) return emptySet()
        if (v.objId < 0) return v.sourceTags
        val obj = heap[v.objId] ?: return v.sourceTags
        if (obj.fields.isEmpty() && obj.arrayElems.isEmpty() && obj.arrayUnknown == null &&
            obj.mapEntries.isEmpty() && obj.mapUnknown == null && obj.listEntries.isEmpty() && obj.listUnknown == null
        ) {
            return when {
                v.sourceTags.isEmpty() -> obj.sourceTags
                obj.sourceTags.isEmpty() -> v.sourceTags
                else -> v.sourceTags + obj.sourceTags
            }
        }
        val out = LinkedHashSet<String>()
        out.addAll(v.sourceTags)
        val visited = HashSet<Int>(8)
        visited.add(v.objId)
        val stack = ArrayList<HeapObj>(8)
        stack.add(obj)
        while (stack.isNotEmpty()) {
            val cur = stack.removeAt(stack.size - 1)
            out.addAll(cur.sourceTags)
            fun visitChild(cv: SymVal?) {
                if (cv == null) return
                out.addAll(cv.sourceTags)
                if (cv.objId >= 0 && visited.add(cv.objId)) {
                    heap[cv.objId]?.let { stack.add(it) }
                }
            }
            for (fv in cur.fields.values) visitChild(fv)
            cur.arrayElems.forEach { _, ev -> visitChild(ev) }
            visitChild(cur.arrayUnknown)
            for (mv in cur.mapEntries.values) visitChild(mv)
            visitChild(cur.mapUnknown)
            for (lv in cur.listEntries) visitChild(lv)
            visitChild(cur.listUnknown)
        }
        return out
    }

    fun evalUnary(op: ArithOp, v: SymVal): SymVal {
        val baseTaint = v.taint
        val n = v.intVal ?: return SymVal(nullness = Nullness.NON_NULL, taint = baseTaint, sourceTags = v.sourceTags)
        val res = when (op) {
            ArithOp.NEG_INT -> (-n.toInt()).toLong()
            ArithOp.NOT_INT -> n.toInt().inv().toLong()
            ArithOp.NEG_LONG -> -n
            ArithOp.NOT_LONG -> n.inv()
            ArithOp.NEG_FLOAT -> java.lang.Float.floatToRawIntBits(-java.lang.Float.intBitsToFloat(n.toInt())).toLong()
            ArithOp.NEG_DOUBLE -> java.lang.Double.doubleToRawLongBits(-java.lang.Double.longBitsToDouble(n))
            ArithOp.INT_TO_LONG -> n.toInt().toLong()
            ArithOp.INT_TO_FLOAT -> java.lang.Float.floatToRawIntBits(n.toInt().toFloat()).toLong()
            ArithOp.INT_TO_DOUBLE -> java.lang.Double.doubleToRawLongBits(n.toInt().toDouble())
            ArithOp.LONG_TO_INT -> n.toInt().toLong()
            ArithOp.LONG_TO_FLOAT -> java.lang.Float.floatToRawIntBits(n.toFloat()).toLong()
            ArithOp.LONG_TO_DOUBLE -> java.lang.Double.doubleToRawLongBits(n.toDouble())
            ArithOp.FLOAT_TO_INT -> java.lang.Float.intBitsToFloat(n.toInt()).toInt().toLong()
            ArithOp.FLOAT_TO_LONG -> java.lang.Float.intBitsToFloat(n.toInt()).toLong()
            ArithOp.FLOAT_TO_DOUBLE -> java.lang.Double.doubleToRawLongBits(java.lang.Float.intBitsToFloat(n.toInt()).toDouble())
            ArithOp.DOUBLE_TO_INT -> java.lang.Double.longBitsToDouble(n).toInt().toLong()
            ArithOp.DOUBLE_TO_LONG -> java.lang.Double.longBitsToDouble(n).toLong()
            ArithOp.DOUBLE_TO_FLOAT -> java.lang.Float.floatToRawIntBits(java.lang.Double.longBitsToDouble(n).toFloat()).toLong()
            ArithOp.INT_TO_BYTE -> n.toInt().toByte().toLong()
            ArithOp.INT_TO_CHAR -> n.toInt().toChar().code.toLong()
            ArithOp.INT_TO_SHORT -> n.toInt().toShort().toLong()
            else -> return SymVal(nullness = Nullness.NON_NULL, taint = baseTaint, sourceTags = v.sourceTags)
        }
        return SymVal.intConst(res, baseTaint, v.sourceTags)
    }

    private fun fpRangeOf(v: SymVal, isDouble: Boolean): DoubleRange? {
        if (v.fpRange != null) return v.fpRange
        val bits = v.intVal ?: return null
        val d = if (isDouble) java.lang.Double.longBitsToDouble(bits) else java.lang.Float.intBitsToFloat(bits.toInt()).toDouble()
        if (d.isNaN()) return null
        return DoubleRange(d, d)
    }

    private fun evalFpCmp(op: ArithOp, a: SymVal, b: SymVal, taint: Long, tags: Set<String>): SymVal {
        val isDouble = op == ArithOp.CMPL_DOUBLE || op == ArithOp.CMPG_DOUBLE
        val nanRes = if (op == ArithOp.CMPG_FLOAT || op == ArithOp.CMPG_DOUBLE) 1L else -1L
        val aBits = a.intVal
        val bBits = b.intVal
        if (aBits != null) {
            val ad = if (isDouble) java.lang.Double.longBitsToDouble(aBits) else java.lang.Float.intBitsToFloat(aBits.toInt()).toDouble()
            if (ad.isNaN()) return SymVal.intConst(nanRes, taint, tags)
        }
        if (bBits != null) {
            val bd = if (isDouble) java.lang.Double.longBitsToDouble(bBits) else java.lang.Float.intBitsToFloat(bBits.toInt()).toDouble()
            if (bd.isNaN()) return SymVal.intConst(nanRes, taint, tags)
        }
        val ar = fpRangeOf(a, isDouble)
        val br = fpRangeOf(b, isDouble)
        if (ar != null && br != null) {
            val aExact = ar.min == ar.max && !ar.minExclusive && !ar.maxExclusive
            val bExact = br.min == br.max && !br.minExclusive && !br.maxExclusive
            if (aExact && bExact) {
                val c = when {
                    ar.min < br.min -> -1L
                    ar.min > br.min -> 1L
                    else -> 0L
                }
                return SymVal.intConst(c, taint, tags)
            }
            if (ar.max < br.min || (ar.max == br.min && (ar.maxExclusive || br.minExclusive))) {
                return SymVal.intConst(-1L, taint, tags)
            }
            if (ar.min > br.max || (ar.min == br.max && (ar.minExclusive || br.maxExclusive))) {
                return SymVal.intConst(1L, taint, tags)
            }
            if (ar.min >= br.max) {
                return SymVal.intRange(0L, 1L, taint, tags)
            }
            if (ar.max <= br.min) {
                return SymVal.intRange(-1L, 0L, taint, tags)
            }
        }
        return SymVal.intRange(-1L, 1L, taint, tags)
    }

    fun evalBinary(op: ArithOp, a: SymVal, b: SymVal): SymVal {
        val taint = a.taint or b.taint
        val tags = if (a.sourceTags.isEmpty()) b.sourceTags else if (b.sourceTags.isEmpty()) a.sourceTags else (a.sourceTags + b.sourceTags)
        if (op == ArithOp.CMPL_FLOAT || op == ArithOp.CMPG_FLOAT || op == ArithOp.CMPL_DOUBLE || op == ArithOp.CMPG_DOUBLE) {
            return evalFpCmp(op, a, b, taint, tags)
        }
        if (op == ArithOp.CMP_LONG && (a.intVal == null || b.intVal == null)) {
            if (a.hasBoundedRange || b.hasBoundedRange) {
                if (a.intMax < b.intMin) return SymVal.intConst(-1L, taint, tags)
                if (a.intMin > b.intMax) return SymVal.intConst(1L, taint, tags)
                if (a.intMin >= b.intMax) return SymVal.intRange(0L, 1L, taint, tags)
                if (a.intMax <= b.intMin) return SymVal.intRange(-1L, 0L, taint, tags)
            }
            return SymVal.intRange(-1L, 1L, taint, tags)
        }
        val x = a.intVal
        val y = b.intVal
        if (x == null || y == null) {
            return SymVal(nullness = Nullness.NON_NULL, taint = taint, sourceTags = tags)
        }
        val res = when (op) {
            ArithOp.ADD_INT -> (x.toInt() + y.toInt()).toLong()
            ArithOp.SUB_INT -> (x.toInt() - y.toInt()).toLong()
            ArithOp.RSUB_INT -> (y.toInt() - x.toInt()).toLong()
            ArithOp.MUL_INT -> (x.toInt() * y.toInt()).toLong()
            ArithOp.DIV_INT -> if (y.toInt() != 0) (x.toInt() / y.toInt()).toLong() else return SymVal(nullness = Nullness.NON_NULL, taint = taint, sourceTags = tags)
            ArithOp.REM_INT -> if (y.toInt() != 0) (x.toInt() % y.toInt()).toLong() else return SymVal(nullness = Nullness.NON_NULL, taint = taint, sourceTags = tags)
            ArithOp.AND_INT -> (x.toInt() and y.toInt()).toLong()
            ArithOp.OR_INT -> (x.toInt() or y.toInt()).toLong()
            ArithOp.XOR_INT -> (x.toInt() xor y.toInt()).toLong()
            ArithOp.SHL_INT -> (x.toInt() shl y.toInt()).toLong()
            ArithOp.SHR_INT -> (x.toInt() shr y.toInt()).toLong()
            ArithOp.USHR_INT -> (x.toInt() ushr y.toInt()).toLong()
            ArithOp.ADD_LONG -> x + y
            ArithOp.SUB_LONG -> x - y
            ArithOp.MUL_LONG -> x * y
            ArithOp.DIV_LONG -> if (y != 0L) x / y else return SymVal(nullness = Nullness.NON_NULL, taint = taint, sourceTags = tags)
            ArithOp.REM_LONG -> if (y != 0L) x % y else return SymVal(nullness = Nullness.NON_NULL, taint = taint, sourceTags = tags)
            ArithOp.AND_LONG -> x and y
            ArithOp.OR_LONG -> x or y
            ArithOp.XOR_LONG -> x xor y
            ArithOp.SHL_LONG -> x shl y.toInt()
            ArithOp.SHR_LONG -> x shr y.toInt()
            ArithOp.USHR_LONG -> x ushr y.toInt()
            ArithOp.ADD_FLOAT -> java.lang.Float.floatToRawIntBits(java.lang.Float.intBitsToFloat(x.toInt()) + java.lang.Float.intBitsToFloat(y.toInt())).toLong()
            ArithOp.SUB_FLOAT -> java.lang.Float.floatToRawIntBits(java.lang.Float.intBitsToFloat(x.toInt()) - java.lang.Float.intBitsToFloat(y.toInt())).toLong()
            ArithOp.MUL_FLOAT -> java.lang.Float.floatToRawIntBits(java.lang.Float.intBitsToFloat(x.toInt()) * java.lang.Float.intBitsToFloat(y.toInt())).toLong()
            ArithOp.DIV_FLOAT -> java.lang.Float.floatToRawIntBits(java.lang.Float.intBitsToFloat(x.toInt()) / java.lang.Float.intBitsToFloat(y.toInt())).toLong()
            ArithOp.REM_FLOAT -> java.lang.Float.floatToRawIntBits(java.lang.Float.intBitsToFloat(x.toInt()) % java.lang.Float.intBitsToFloat(y.toInt())).toLong()
            ArithOp.ADD_DOUBLE -> java.lang.Double.doubleToRawLongBits(java.lang.Double.longBitsToDouble(x) + java.lang.Double.longBitsToDouble(y))
            ArithOp.SUB_DOUBLE -> java.lang.Double.doubleToRawLongBits(java.lang.Double.longBitsToDouble(x) - java.lang.Double.longBitsToDouble(y))
            ArithOp.MUL_DOUBLE -> java.lang.Double.doubleToRawLongBits(java.lang.Double.longBitsToDouble(x) * java.lang.Double.longBitsToDouble(y))
            ArithOp.DIV_DOUBLE -> java.lang.Double.doubleToRawLongBits(java.lang.Double.longBitsToDouble(x) / java.lang.Double.longBitsToDouble(y))
            ArithOp.REM_DOUBLE -> java.lang.Double.doubleToRawLongBits(java.lang.Double.longBitsToDouble(x) % java.lang.Double.longBitsToDouble(y))
            ArithOp.CMP_LONG -> x.compareTo(y).toLong()
            else -> return SymVal(nullness = Nullness.NON_NULL, taint = taint, sourceTags = tags)
        }
        return SymVal.intConst(res, taint, tags)
    }

    fun isInstanceOfProxy(obj: HeapObj, targetClassId: Int, source: DexBytecodeSource): Boolean {
        val targetDesc = source.classDescriptor(targetClassId)
        if (targetDesc == "Ljava/lang/Object;" || targetDesc == "Ljava/lang/reflect/Proxy;") return true
        val ifacesCsv = obj.fields["\$proxyInterfaces"]?.strVal
        if (ifacesCsv != null && ifacesCsv.isNotEmpty()) {
            var start = 0
            while (start <= ifacesCsv.length) {
                val comma = ifacesCsv.indexOf(',', start)
                val end = if (comma < 0) ifacesCsv.length else comma
                if (end > start) {
                    val icid = ifacesCsv.substring(start, end).toIntOrNull()
                    if (icid != null && icid >= 0 && source.isSubclassOfId(icid, targetClassId)) {
                        return true
                    }
                }
                if (comma < 0) break
                start = comma + 1
            }
            return false
        }
        return obj.concreteClassId >= 0 && source.isSubclassOfId(obj.concreteClassId, targetClassId)
    }

    fun evalInstanceOf(v: SymVal, targetClassId: Int, heap: PersistentIntMap<HeapObj>, source: DexBytecodeSource): SymVal {
        if (v.isDefNull) return SymVal.intConst(0L)
        if (v.objId >= 0) {
            val obj = heap[v.objId]
            if (obj != null && obj.fields["\$proxyHandler"] != null) {
                return SymVal.intConst(if (isInstanceOfProxy(obj, targetClassId, source)) 1L else 0L)
            }
        }
        val exactCid = when {
            v.objId >= 0 -> heap[v.objId]?.concreteClassId ?: -1
            v.exactClassId >= 0 -> v.exactClassId
            v.strVal != null -> source.classIdOf("Ljava/lang/String;")
            v.classId >= 0 -> source.classIdOf("Ljava/lang/Class;")
            else -> -1
        }
        if (exactCid < 0) return SymVal.BOOL_UNKNOWN
        val isSub = source.isSubclassOfId(exactCid, targetClassId)
        if (!isSub) return SymVal.intConst(0L)
        return if (v.isDefNonNull || v.objId >= 0) SymVal.intConst(1L) else SymVal.BOOL_UNKNOWN
    }

    fun evalIfCmp(cond: CmpCond, regA: Int, regB: Int, a: SymVal, b: SymVal): Boolean? {
        if (regA == regB) {
            return when (cond) {
                CmpCond.EQ, CmpCond.GE, CmpCond.LE -> true
                CmpCond.NE, CmpCond.LT, CmpCond.GT -> false
            }
        }
        val ai = a.intVal
        val bi = b.intVal
        if (ai != null && bi != null) {
            val x = ai.toInt()
            val y = bi.toInt()
            return when (cond) {
                CmpCond.EQ -> x == y
                CmpCond.NE -> x != y
                CmpCond.LT -> x < y
                CmpCond.GE -> x >= y
                CmpCond.GT -> x > y
                CmpCond.LE -> x <= y
            }
        }
        if (a.hasBoundedRange || b.hasBoundedRange) {
            val aMin = a.intMin
            val aMax = a.intMax
            val bMin = b.intMin
            val bMax = b.intMax
            when (cond) {
                CmpCond.LT -> when {
                    aMax < bMin -> return true
                    aMin >= bMax -> return false
                }
                CmpCond.LE -> when {
                    aMax <= bMin -> return true
                    aMin > bMax -> return false
                }
                CmpCond.GT -> when {
                    aMin > bMax -> return true
                    aMax <= bMin -> return false
                }
                CmpCond.GE -> when {
                    aMin >= bMax -> return true
                    aMax < bMin -> return false
                }
                CmpCond.EQ -> if (aMax < bMin || aMin > bMax) return false
                CmpCond.NE -> if (aMax < bMin || aMin > bMax) return true
            }
        }
        if (cond == CmpCond.EQ || cond == CmpCond.NE) {
            if (a.isDefNull && b.isDefNull) return cond == CmpCond.EQ
            if ((a.isDefNull && b.isDefNonNull) || (b.isDefNull && a.isDefNonNull)) return cond == CmpCond.NE
            if (a.objId >= 0 && b.objId >= 0 && a.isDefNonNull && b.isDefNonNull) {
                return if (cond == CmpCond.EQ) a.objId == b.objId else a.objId != b.objId
            }
            if (a.classId >= 0 && b.classId >= 0 && a.isDefNonNull && b.isDefNonNull) {
                return if (cond == CmpCond.EQ) a.classId == b.classId else a.classId != b.classId
            }
            if (a.objId < 0 && b.objId < 0 && a.strVal != null && b.strVal != null && a.isDefNonNull && b.isDefNonNull) {
                return if (cond == CmpCond.EQ) a.strVal == b.strVal else a.strVal != b.strVal
            }
            if (((a.objId >= 0 && b.objId < 0 && b.strVal != null) ||
                    (b.objId >= 0 && a.objId < 0 && a.strVal != null) ||
                    (a.objId >= 0 && a.classId < 0 && b.classId >= 0) ||
                    (b.objId >= 0 && b.classId < 0 && a.classId >= 0) ||
                    (a.strVal != null && a.classId < 0 && b.classId >= 0) ||
                    (b.strVal != null && b.classId < 0 && a.classId >= 0)) &&
                a.isDefNonNull && b.isDefNonNull
            ) {
                return cond == CmpCond.NE
            }
        }
        return null
    }

    fun evalIfZero(cond: CmpCond, v: SymVal): Boolean? {
        val vi = v.intVal
        if (vi != null) {
            val x = vi.toInt()
            return when (cond) {
                CmpCond.EQ -> x == 0
                CmpCond.NE -> x != 0
                CmpCond.LT -> x < 0
                CmpCond.GE -> x >= 0
                CmpCond.GT -> x > 0
                CmpCond.LE -> x <= 0
            }
        }
        if (v.hasBoundedRange) {
            when (cond) {
                CmpCond.LT -> when {
                    v.intMax < 0L -> return true
                    v.intMin >= 0L -> return false
                }
                CmpCond.LE -> when {
                    v.intMax <= 0L -> return true
                    v.intMin > 0L -> return false
                }
                CmpCond.GT -> when {
                    v.intMin > 0L -> return true
                    v.intMax <= 0L -> return false
                }
                CmpCond.GE -> when {
                    v.intMin >= 0L -> return true
                    v.intMax < 0L -> return false
                }
                CmpCond.EQ -> if (0L < v.intMin || 0L > v.intMax) return false
                CmpCond.NE -> if (0L < v.intMin || 0L > v.intMax) return true
            }
        }
        if (cond == CmpCond.EQ || cond == CmpCond.NE) {
            if (v.isDefNull) return cond == CmpCond.EQ
            if (v.isDefNonNull && (v.objId >= 0 || v.strVal != null || v.classId >= 0 || v.exactClassId >= 0)) {
                return cond == CmpCond.NE
            }
        }
        return null
    }

    fun refineNonNull(regs: RegFile, reg: Int, v: SymVal): RegFile =
        if (v.nullness == Nullness.MAYBE_NULL) regs.withReg(reg, v.copy(nullness = Nullness.NON_NULL)) else regs

    fun refineNull(regs: RegFile, reg: Int, v: SymVal): RegFile =
        if (v.nullness == Nullness.MAYBE_NULL) regs.withReg(reg, SymVal.NULL.withTaint(v.taint, v.sourceTags)) else regs

    fun negateCond(cond: CmpCond): CmpCond = when (cond) {
        CmpCond.EQ -> CmpCond.NE
        CmpCond.NE -> CmpCond.EQ
        CmpCond.LT -> CmpCond.GE
        CmpCond.GE -> CmpCond.LT
        CmpCond.GT -> CmpCond.LE
        CmpCond.LE -> CmpCond.GT
    }

    private fun narrowIntRange(v: SymVal, newMin: Long, newMax: Long): SymVal {
        val lo = maxOf(v.intMin, newMin)
        val hi = minOf(v.intMax, newMax)
        if (lo > hi) return v
        if (lo == v.intMin && hi == v.intMax && v.nullness == Nullness.NON_NULL) return v
        return if (lo == hi) {
            v.copy(nullness = Nullness.NON_NULL, intVal = lo, intMin = lo, intMax = hi)
        } else {
            v.copy(nullness = Nullness.NON_NULL, intMin = lo, intMax = hi)
        }
    }

    private fun isSafeIdentifierConstChar(c: Long): Boolean =
        (c in 48L..57L) || (c in 65L..90L) || (c in 97L..122L) || c == 95L

    private fun stripAttackerMaskIfSafeConst(v: SymVal, constVal: Long): SymVal {
        val narrowed = narrowIntRange(v, constVal, constVal)
        return if ((narrowed.taint and TaintBits.ATTACKER_MASK) != 0L && isSafeIdentifierConstChar(constVal)) {
            narrowed.copy(taint = narrowed.taint and TaintBits.ATTACKER_MASK.inv())
        } else {
            narrowed
        }
    }

    /** Refines a scalar char register proven by `Character.isLetter`/`isDigit`/`isLetterOrDigit` to be purely alphanumeric. */
    fun refineSafeAlphanumericChar(regs: RegFile, charReg: Int): RegFile {
        if (charReg < 0) return regs
        val v = regs.getOrUnknown(charReg)
        val nextTaint = v.taint and TaintBits.ATTACKER_MASK.inv()
        return if (nextTaint != v.taint) regs.withReg(charReg, v.copy(taint = nextTaint)) else regs
    }

    fun refineIntZero(regs: RegFile, cond: CmpCond, reg: Int, v: SymVal): RegFile {
        return when (cond) {
            CmpCond.NE -> when {
                v.hasBoundedRange && v.intMin == 0L && v.intMax >= 1L ->
                    regs.withReg(reg, narrowIntRange(v, 1L, v.intMax))
                v.hasBoundedRange && v.intMax == 0L && v.intMin <= -1L ->
                    regs.withReg(reg, narrowIntRange(v, v.intMin, -1L))
                else -> refineNonNull(regs, reg, v)
            }
            CmpCond.EQ -> if (v.hasBoundedRange || (v.nullness == Nullness.NON_NULL && v.objId < 0 && v.strVal == null && v.classId < 0)) {
                regs.withReg(reg, narrowIntRange(v, 0L, 0L))
            } else {
                refineNull(regs, reg, v)
            }
            CmpCond.LT -> regs.withReg(reg, narrowIntRange(v, Long.MIN_VALUE, -1L))
            CmpCond.LE -> regs.withReg(reg, narrowIntRange(v, Long.MIN_VALUE, 0L))
            CmpCond.GT -> regs.withReg(reg, narrowIntRange(v, 1L, Long.MAX_VALUE))
            CmpCond.GE -> regs.withReg(reg, narrowIntRange(v, 0L, Long.MAX_VALUE))
        }
    }

    fun refineIntCmp(regs: RegFile, cond: CmpCond, regA: Int, a: SymVal, regB: Int, b: SymVal): RegFile {
        var out = regs
        if (cond == CmpCond.NE && b.isDefNull) return refineNonNull(out, regA, a)
        if (cond == CmpCond.EQ && b.isDefNull) return refineNull(out, regA, a)
        if (cond == CmpCond.NE && a.isDefNull) return refineNonNull(out, regB, b)
        if (cond == CmpCond.EQ && a.isDefNull) return refineNull(out, regB, b)
        val ai = a.intVal
        val bi = b.intVal
        if (bi != null && ai == null) {
            val refined = when (cond) {
                CmpCond.EQ -> stripAttackerMaskIfSafeConst(a, bi)
                CmpCond.LT -> if (bi > Long.MIN_VALUE) narrowIntRange(a, Long.MIN_VALUE, bi - 1L) else a
                CmpCond.LE -> narrowIntRange(a, Long.MIN_VALUE, bi)
                CmpCond.GT -> if (bi < Long.MAX_VALUE) narrowIntRange(a, bi + 1L, Long.MAX_VALUE) else a
                CmpCond.GE -> narrowIntRange(a, bi, Long.MAX_VALUE)
                CmpCond.NE -> when {
                    a.hasBoundedRange && bi == a.intMin && bi < Long.MAX_VALUE -> narrowIntRange(a, bi + 1L, a.intMax)
                    a.hasBoundedRange && bi == a.intMax && bi > Long.MIN_VALUE -> narrowIntRange(a, a.intMin, bi - 1L)
                    else -> a
                }
            }
            if (refined != a) out = out.withReg(regA, refined)
        } else if (ai != null && bi == null) {
            val flipped = when (cond) {
                CmpCond.EQ -> CmpCond.EQ
                CmpCond.NE -> CmpCond.NE
                CmpCond.LT -> CmpCond.GT
                CmpCond.LE -> CmpCond.GE
                CmpCond.GT -> CmpCond.LT
                CmpCond.GE -> CmpCond.LE
            }
            val refined = when (flipped) {
                CmpCond.EQ -> stripAttackerMaskIfSafeConst(b, ai)
                CmpCond.LT -> if (ai > Long.MIN_VALUE) narrowIntRange(b, Long.MIN_VALUE, ai - 1L) else b
                CmpCond.LE -> narrowIntRange(b, Long.MIN_VALUE, ai)
                CmpCond.GT -> if (ai < Long.MAX_VALUE) narrowIntRange(b, ai + 1L, Long.MAX_VALUE) else b
                CmpCond.GE -> narrowIntRange(b, ai, Long.MAX_VALUE)
                CmpCond.NE -> when {
                    b.hasBoundedRange && ai == b.intMin && ai < Long.MAX_VALUE -> narrowIntRange(b, ai + 1L, b.intMax)
                    b.hasBoundedRange && ai == b.intMax && ai > Long.MIN_VALUE -> narrowIntRange(b, b.intMin, ai - 1L)
                    else -> b
                }
            }
            if (refined != b) out = out.withReg(regB, refined)
        }
        return out
    }

    private fun intersectFpRange(cur: DoubleRange?, addMin: Double, addMax: Double, addMinExcl: Boolean, addMaxExcl: Boolean): DoubleRange? {
        val lo: Double
        val loExcl: Boolean
        if (cur == null || addMin > cur.min) {
            lo = addMin; loExcl = addMinExcl
        } else if (addMin < cur.min) {
            lo = cur.min; loExcl = cur.minExclusive
        } else {
            lo = cur.min; loExcl = cur.minExclusive || addMinExcl
        }
        val hi: Double
        val hiExcl: Boolean
        if (cur == null || addMax < cur.max) {
            hi = addMax; hiExcl = addMaxExcl
        } else if (addMax > cur.max) {
            hi = cur.max; hiExcl = cur.maxExclusive
        } else {
            hi = cur.max; hiExcl = cur.maxExclusive || addMaxExcl
        }
        if (lo > hi || (lo == hi && (loExcl || hiExcl))) return null
        return DoubleRange(lo, hi, loExcl, hiExcl)
    }

    fun refineCmpOrigin(regs: RegFile, cond: CmpCond, op: ArithOp, regB: Int, regC: Int): RegFile {
        val a = regs.getOrUnknown(regB)
        val b = regs.getOrUnknown(regC)
        if (op == ArithOp.CMP_LONG) {
            return refineIntCmp(regs, cond, regB, a, regC, b)
        }
        val isDouble = op == ArithOp.CMPL_DOUBLE || op == ArithOp.CMPG_DOUBLE
        val isNaNGreater = op == ArithOp.CMPG_FLOAT || op == ArithOp.CMPG_DOUBLE
        // When checking cmpg < 0 (a < b, not NaN) or cmpl > 0 (a > b, not NaN) etc., narrow fpRange against constant RHS.
        val rhsConst = b.intVal?.let {
            val d = if (isDouble) java.lang.Double.longBitsToDouble(it) else java.lang.Float.intBitsToFloat(it.toInt()).toDouble()
            if (d.isNaN()) null else d
        }
        if (rhsConst != null && a.intVal == null) {
            val next = when (cond) {
                CmpCond.LT -> if (isNaNGreater) intersectFpRange(a.fpRange, Double.NEGATIVE_INFINITY, rhsConst, false, true) else null
                CmpCond.LE -> if (isNaNGreater) intersectFpRange(a.fpRange, Double.NEGATIVE_INFINITY, rhsConst, false, false) else null
                CmpCond.GT -> if (!isNaNGreater) intersectFpRange(a.fpRange, rhsConst, Double.POSITIVE_INFINITY, true, false) else null
                CmpCond.GE -> if (!isNaNGreater) intersectFpRange(a.fpRange, rhsConst, Double.POSITIVE_INFINITY, false, false) else null
                CmpCond.EQ -> intersectFpRange(a.fpRange, rhsConst, rhsConst, false, false)
                CmpCond.NE -> null
            }
            if (next != null) return regs.withReg(regB, a.copy(nullness = Nullness.NON_NULL, fpRange = next))
        }
        return regs
    }
}
