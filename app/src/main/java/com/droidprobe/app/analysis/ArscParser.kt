package com.droidprobe.app.analysis

import android.util.Log
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

/**
 * Bounds-safe binary parser for Android `resources.arsc` (RES_TABLE_TYPE).
 *
 * Resolves compiled resource IDs (`0x7fXXYYYY`) to their string values and
 * obfuscated XML resource paths (e.g., `res/zz.xml` produced by AAPT2 resource
 * path shortening), and collects named string resources (`google_api_key`,
 * `firebase_database_url`, etc.).
 *
 * Supports standard 32-bit offsets, `FLAG_SPARSE` (0x01), `FLAG_OFFSET16` (0x02),
 * and Android 14+ compact entries (`FLAG_COMPACT` 0x0008).
 */
object ArscParser {

    private const val TAG = "ArscParser"

    data class ArscData(
        /** Resource ID (e.g. 0x7f130001) -> resolved string value or APK resource path. */
        val idToString: Map<Int, String> = emptyMap(),
        /** Named `string` resource (entry key name -> value, default locale preferred). */
        val namedStrings: Map<String, String> = emptyMap()
    ) {
        /**
         * Resolve an attribute string that may be a `@0xXXXXXXXX` resource reference
         * into its concrete string value from `resources.arsc`.
         */
        fun resolveReference(raw: String?): String? {
            if (raw == null) return null
            if (!raw.startsWith("@0x")) return raw
            val id = raw.substring(3).toLongOrNull(16)?.toInt() ?: return null
            return idToString[id]
        }

        fun resolveId(resId: Int): String? = idToString[resId]
    }

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_TABLE_TYPE = 0x0002
    private const val RES_TABLE_PACKAGE_TYPE = 0x0200
    private const val RES_TABLE_TYPE_TYPE = 0x0201

    private const val FLAG_SPARSE = 0x01
    private const val FLAG_OFFSET16 = 0x02

    private const val ENTRY_FLAG_COMPLEX = 0x0001
    private const val ENTRY_FLAG_COMPACT = 0x0008

    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03

    private val INTERESTING_RESOURCE_TYPES = setOf("xml", "string", "raw", "layout")

    fun parseFromApks(apkPaths: List<String>): ArscData {
        if (apkPaths.size == 1) return parseFromApk(apkPaths[0])
        val mergedIds = LinkedHashMap<Int, String>()
        val mergedNames = LinkedHashMap<String, String>()
        for (apkPath in apkPaths) {
            val part = parseFromApk(apkPath)
            for ((id, value) in part.idToString) {
                mergedIds.putIfAbsent(id, value)
            }
            for ((name, value) in part.namedStrings) {
                mergedNames.putIfAbsent(name, value)
            }
        }
        return ArscData(mergedIds, mergedNames)
    }

    fun parseFromApk(apkPath: String): ArscData {
        return try {
            ZipFile(File(apkPath)).use { zip ->
                val entry = zip.getEntry("resources.arsc") ?: return ArscData()
                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                parse(bytes)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to parse resources.arsc from $apkPath", e)
            ArscData()
        }
    }

    fun parse(data: ByteArray): ArscData {
        if (data.size < 12) return ArscData()
        val buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)

        val fileType = buf.short.toInt() and 0xFFFF
        val headerSize = buf.short.toInt() and 0xFFFF
        val fileSize = buf.int
        if (fileType != RES_TABLE_TYPE || headerSize < 12 || headerSize > data.size) {
            return ArscData()
        }
        val tableEnd = if (fileSize in headerSize..data.size) fileSize else data.size

        var globalStrings: List<String> = emptyList()
        val idToString = mutableMapOf<Int, String>()
        val idIsDefault = mutableSetOf<Int>()
        val idToRef = mutableMapOf<Int, Int>()
        val namedStrings = mutableMapOf<String, String>()
        val namedIsDefault = mutableSetOf<String>()

        var pos = headerSize
        while (pos + 8 <= tableEnd) {
            buf.position(pos)
            val chunkType = buf.short.toInt() and 0xFFFF
            val chunkHeaderSize = buf.short.toInt() and 0xFFFF
            val chunkSize = buf.int
            if (chunkSize < 8 || pos + chunkSize > tableEnd) break
            val chunkEnd = pos + chunkSize

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    if (globalStrings.isEmpty()) {
                        globalStrings = parseStringPool(buf, pos, chunkEnd)
                    }
                }
                RES_TABLE_PACKAGE_TYPE -> {
                    parsePackage(
                        buf = buf,
                        pkgStart = pos,
                        pkgHeaderSize = chunkHeaderSize,
                        pkgEnd = chunkEnd,
                        globalStrings = globalStrings,
                        idToString = idToString,
                        idIsDefault = idIsDefault,
                        idToRef = idToRef,
                        namedStrings = namedStrings,
                        namedIsDefault = namedIsDefault
                    )
                }
            }

            pos = chunkEnd
        }

        // Resolve chained resource references (e.g. @string/a -> @string/b -> "value")
        for ((resId, targetId) in idToRef) {
            if (resId in idToString) continue
            var cur = targetId
            val visited = HashSet<Int>()
            while (visited.add(cur)) {
                val direct = idToString[cur]
                if (direct != null) {
                    idToString[resId] = direct
                    break
                }
                cur = idToRef[cur] ?: break
            }
        }

        return ArscData(idToString = idToString, namedStrings = namedStrings)
    }

    private fun parsePackage(
        buf: ByteBuffer,
        pkgStart: Int,
        pkgHeaderSize: Int,
        pkgEnd: Int,
        globalStrings: List<String>,
        idToString: MutableMap<Int, String>,
        idIsDefault: MutableSet<Int>,
        idToRef: MutableMap<Int, Int>,
        namedStrings: MutableMap<String, String>,
        namedIsDefault: MutableSet<String>
    ) {
        if (pkgHeaderSize < 284 || pkgStart + pkgHeaderSize > pkgEnd) return
        val packageId = buf.getInt(pkgStart + 8)
        // name[128] UTF-16LE occupies bytes +12..+267
        val typeStringsOffset = buf.getInt(pkgStart + 268)
        val keyStringsOffset = buf.getInt(pkgStart + 276)
        val typeIdOffset = if (pkgHeaderSize >= 288) buf.getInt(pkgStart + 284) else 0

        val typeStrings = if (typeStringsOffset > 0 && pkgStart + typeStringsOffset + 8 <= pkgEnd) {
            val tsPos = pkgStart + typeStringsOffset
            val tsSize = buf.getInt(tsPos + 4)
            if (tsSize >= 8 && tsPos + tsSize <= pkgEnd) {
                parseStringPool(buf, tsPos, tsPos + tsSize)
            } else emptyList()
        } else emptyList()

        val keyStrings = if (keyStringsOffset > 0 && pkgStart + keyStringsOffset + 8 <= pkgEnd) {
            val ksPos = pkgStart + keyStringsOffset
            val ksSize = buf.getInt(ksPos + 4)
            if (ksSize >= 8 && ksPos + ksSize <= pkgEnd) {
                parseStringPool(buf, ksPos, ksPos + ksSize)
            } else emptyList()
        } else emptyList()

        var pos = pkgStart + pkgHeaderSize
        while (pos + 8 <= pkgEnd) {
            val chunkType = buf.getShort(pos).toInt() and 0xFFFF
            val chunkHeaderSize = buf.getShort(pos + 2).toInt() and 0xFFFF
            val chunkSize = buf.getInt(pos + 4)
            if (chunkSize < 8 || pos + chunkSize > pkgEnd) break
            val chunkEnd = pos + chunkSize

            if (chunkType == RES_TABLE_TYPE_TYPE && chunkHeaderSize >= 20) {
                parseTypeChunk(
                    buf = buf,
                    typeStart = pos,
                    typeHeaderSize = chunkHeaderSize,
                    typeEnd = chunkEnd,
                    packageId = packageId,
                    typeIdOffset = typeIdOffset,
                    typeStrings = typeStrings,
                    keyStrings = keyStrings,
                    globalStrings = globalStrings,
                    idToString = idToString,
                    idIsDefault = idIsDefault,
                    idToRef = idToRef,
                    namedStrings = namedStrings,
                    namedIsDefault = namedIsDefault
                )
            }

            pos = chunkEnd
        }
    }

    private fun parseTypeChunk(
        buf: ByteBuffer,
        typeStart: Int,
        typeHeaderSize: Int,
        typeEnd: Int,
        packageId: Int,
        typeIdOffset: Int,
        typeStrings: List<String>,
        keyStrings: List<String>,
        globalStrings: List<String>,
        idToString: MutableMap<Int, String>,
        idIsDefault: MutableSet<Int>,
        idToRef: MutableMap<Int, Int>,
        namedStrings: MutableMap<String, String>,
        namedIsDefault: MutableSet<String>
    ) {
        val rawTypeId = buf.get(typeStart + 8).toInt() and 0xFF
        val flags = buf.get(typeStart + 9).toInt() and 0xFF
        val entryCount = buf.getInt(typeStart + 12)
        val entriesStart = buf.getInt(typeStart + 16)

        if (rawTypeId == 0 || entryCount <= 0 || entriesStart < typeHeaderSize) return

        val typeNameIdx = rawTypeId - 1 + typeIdOffset
        val typeName = typeStrings.getOrNull(typeNameIdx)
        if (typeName != null && typeName !in INTERESTING_RESOURCE_TYPES) return

        // Check ResTable_config locale (bytes +28..+31: language[2], country[2])
        val isDefaultLocale = if (typeHeaderSize >= 32 && typeStart + 32 <= typeEnd) {
            val configSize = buf.getInt(typeStart + 20)
            if (configSize >= 12) {
                buf.get(typeStart + 28).toInt() == 0 &&
                    buf.get(typeStart + 29).toInt() == 0 &&
                    buf.get(typeStart + 30).toInt() == 0 &&
                    buf.get(typeStart + 31).toInt() == 0
            } else true
        } else true

        val offsetsStart = typeStart + typeHeaderSize
        val dataBase = typeStart + entriesStart
        if (dataBase > typeEnd) return

        val isSparse = (flags and FLAG_SPARSE) != 0
        val isOffset16 = (flags and FLAG_OFFSET16) != 0
        val offsetStride = if (isOffset16 && !isSparse) 2 else 4
        val maxEntries = ((dataBase - offsetsStart) / offsetStride).coerceAtLeast(0)
        val safeCount = minOf(entryCount, maxEntries)

        val pkgPrefix = ((packageId and 0xFF) shl 24) or ((rawTypeId and 0xFF) shl 16)

        for (i in 0 until safeCount) {
            val offPos = offsetsStart + i * offsetStride
            val entryId: Int
            val relOffset: Int
            when {
                isSparse -> {
                    entryId = buf.getShort(offPos).toInt() and 0xFFFF
                    val off16 = buf.getShort(offPos + 2).toInt() and 0xFFFF
                    relOffset = if (off16 == 0xFFFF) -1 else off16 * 4
                }
                isOffset16 -> {
                    entryId = i
                    val off16 = buf.getShort(offPos).toInt() and 0xFFFF
                    relOffset = if (off16 == 0xFFFF) -1 else off16 * 4
                }
                else -> {
                    entryId = i
                    relOffset = buf.getInt(offPos)
                }
            }
            if (relOffset < 0) continue

            val entryPos = dataBase + relOffset
            if (entryPos < dataBase || entryPos + 8 > typeEnd) continue

            val field0 = buf.getShort(entryPos).toInt() and 0xFFFF
            val entryFlags = buf.getShort(entryPos + 2).toInt() and 0xFFFF
            val isCompact = (entryFlags and ENTRY_FLAG_COMPACT) != 0
            val isComplex = !isCompact && (entryFlags and ENTRY_FLAG_COMPLEX) != 0
            if (isComplex) continue

            val keyIdx: Int
            val dataType: Int
            val dataVal: Int
            if (isCompact) {
                keyIdx = field0
                dataType = (entryFlags ushr 8) and 0xFF
                dataVal = buf.getInt(entryPos + 4)
            } else {
                val entrySize = field0
                if (entrySize < 8) continue
                keyIdx = buf.getInt(entryPos + 4)
                val valPos = entryPos + entrySize
                if (valPos + 8 > typeEnd) continue
                dataType = buf.get(valPos + 3).toInt() and 0xFF
                dataVal = buf.getInt(valPos + 4)
            }

            val resId = pkgPrefix or (entryId and 0xFFFF)

            when (dataType) {
                TYPE_STRING -> {
                    if (dataVal !in globalStrings.indices) continue
                    val value = globalStrings[dataVal]
                    if (value.isEmpty()) continue

                    if (resId !in idToString || (isDefaultLocale && resId !in idIsDefault)) {
                        idToString[resId] = value
                        if (isDefaultLocale) idIsDefault.add(resId)
                    }

                    if (typeName == "string" && keyIdx in keyStrings.indices) {
                        val keyName = keyStrings[keyIdx]
                        if (keyName.isNotEmpty() &&
                            (keyName !in namedStrings || (isDefaultLocale && keyName !in namedIsDefault))
                        ) {
                            namedStrings[keyName] = value
                            if (isDefaultLocale) namedIsDefault.add(keyName)
                        }
                    }
                }
                TYPE_REFERENCE -> {
                    if (dataVal != 0 && (resId !in idToRef || isDefaultLocale)) {
                        idToRef[resId] = dataVal
                    }
                }
            }
        }
    }

    private fun parseStringPool(buf: ByteBuffer, chunkStart: Int, chunkEnd: Int): List<String> {
        if (chunkStart + 28 > chunkEnd) return emptyList()
        val stringCount = buf.getInt(chunkStart + 8)
        val flags = buf.getInt(chunkStart + 16)
        val stringsStart = buf.getInt(chunkStart + 20)
        if (stringCount <= 0 || stringCount > (chunkEnd - chunkStart) / 4) return emptyList()

        val isUtf8 = (flags and 0x100) != 0
        val offsetsStart = chunkStart + 28
        val poolDataStart = chunkStart + stringsStart
        if (offsetsStart + stringCount * 4 > chunkEnd || poolDataStart < chunkStart || poolDataStart > chunkEnd) {
            return emptyList()
        }

        val result = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val offset = poolDataStart + buf.getInt(offsetsStart + i * 4)
            if (offset < poolDataStart || offset >= chunkEnd) {
                result.add("")
                continue
            }
            result.add(
                try {
                    if (isUtf8) readUtf8String(buf, offset, chunkEnd)
                    else readUtf16String(buf, offset, chunkEnd)
                } catch (_: IndexOutOfBoundsException) {
                    ""
                } catch (_: IllegalArgumentException) {
                    ""
                }
            )
        }
        return result
    }

    private fun readUtf8String(buf: ByteBuffer, start: Int, limit: Int): String {
        var pos = start
        if (pos >= limit) return ""
        // Skip UTF-16 char length (1-2 bytes)
        val b0 = buf.get(pos++).toInt() and 0xFF
        if ((b0 and 0x80) != 0) pos++
        if (pos >= limit) return ""
        // Read UTF-8 byte length (1-2 bytes)
        val b1 = buf.get(pos++).toInt() and 0xFF
        val byteLen = if ((b1 and 0x80) != 0) {
            if (pos >= limit) return ""
            ((b1 and 0x7F) shl 8) or (buf.get(pos++).toInt() and 0xFF)
        } else b1
        if (byteLen <= 0 || pos + byteLen > limit) return ""
        val bytes = ByteArray(byteLen)
        val oldPos = buf.position()
        buf.position(pos)
        buf.get(bytes)
        buf.position(oldPos)
        return String(bytes, Charsets.UTF_8)
    }

    private fun readUtf16String(buf: ByteBuffer, start: Int, limit: Int): String {
        var pos = start
        if (pos + 2 > limit) return ""
        var charLen = buf.getShort(pos).toInt() and 0xFFFF
        pos += 2
        if ((charLen and 0x8000) != 0) {
            if (pos + 2 > limit) return ""
            charLen = ((charLen and 0x7FFF) shl 16) or (buf.getShort(pos).toInt() and 0xFFFF)
            pos += 2
        }
        val byteLen = charLen * 2
        if (charLen <= 0 || byteLen < 0 || pos + byteLen > limit) return ""
        val bytes = ByteArray(byteLen)
        val oldPos = buf.position()
        buf.position(pos)
        buf.get(bytes)
        buf.position(oldPos)
        return String(bytes, Charsets.UTF_16LE)
    }
}
