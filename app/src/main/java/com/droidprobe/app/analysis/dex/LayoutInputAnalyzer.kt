package com.droidprobe.app.analysis.dex

import android.util.Log
import com.droidprobe.app.analysis.AxmlParser
import java.io.File
import java.util.zip.ZipFile

/**
 * Extracts compiled password-input View resource IDs (`0x7fXXXXXX`) from binary layout XMLs
 * across all APKs (`base` + split APKs).
 *
 * Uses Android's standard `InputType` bitmask semantics (`TYPE_TEXT_VARIATION_PASSWORD`,
 * `TYPE_TEXT_VARIATION_VISIBLE_PASSWORD`, `TYPE_TEXT_VARIATION_WEB_PASSWORD`,
 * `TYPE_NUMBER_VARIATION_PASSWORD`) and legacy `android:password="true"` so password
 * inputs are identified cleanly even under aggressive R8/ProGuard obfuscation where
 * resource names, field names, and class names are stripped.
 */
object LayoutInputAnalyzer {

    private const val TAG = "LayoutInputAnalyzer"

    // Android android.text.InputType bitmask constants
    private const val TYPE_MASK_CLASS = 0x0000000f
    private const val TYPE_MASK_VARIATION = 0x00000ff0

    private const val TYPE_CLASS_TEXT = 0x00000001
    private const val TYPE_CLASS_NUMBER = 0x00000002

    private const val TYPE_TEXT_VARIATION_PASSWORD = 0x00000080
    private const val TYPE_TEXT_VARIATION_VISIBLE_PASSWORD = 0x00000090
    private const val TYPE_TEXT_VARIATION_WEB_PASSWORD = 0x000000e0
    private const val TYPE_NUMBER_VARIATION_PASSWORD = 0x00000010

    private val PASSWORD_XML_HINT_STRINGS = setOf("inputType", "password", "autofillHints", "hint")

    private val PASSWORD_HINT_WORDS = setOf("password", "passphrase", "passcode")
    private val PASSWORD_HINT_MODIFIERS = setOf(
        "enter", "your", "new", "old", "current", "confirm", "retype", "repeat",
        "user", "account", "login", "app", "master", "secret", "encrypt", "decrypt"
    )

    internal fun isPasswordHintText(hint: String?): Boolean {
        if (hint.isNullOrBlank() || hint.length > 48) return false
        val words = hint.lowercase().split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }
        if (words.isEmpty() || words.size > 4) return false
        if (words.none { it in PASSWORD_HINT_WORDS }) return false
        return words.all { it in PASSWORD_HINT_WORDS || it in PASSWORD_HINT_MODIFIERS }
    }

    /**
     * Returns true iff [flags] represents an Android `InputType` password variation.
     */
    fun isPasswordInputType(flags: Int): Boolean {
        val cls = flags and TYPE_MASK_CLASS
        val variation = flags and TYPE_MASK_VARIATION
        return when (cls) {
            TYPE_CLASS_TEXT -> variation == TYPE_TEXT_VARIATION_PASSWORD ||
                variation == TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                variation == TYPE_TEXT_VARIATION_WEB_PASSWORD
            TYPE_CLASS_NUMBER -> variation == TYPE_NUMBER_VARIATION_PASSWORD
            else -> false
        }
    }

    /**
     * Parse an `android:inputType` attribute decoded by [AxmlParser] (integer, `0x...` hex,
     * or raw pipe-delimited string flags) and determine whether it designates a password field.
     */
    fun isPasswordInputTypeAttr(raw: String?): Boolean {
        if (raw.isNullOrBlank()) return false
        val trimmed = raw.trim()
        val parsed = if (trimmed.startsWith("0x", ignoreCase = true)) {
            trimmed.substring(2).toLongOrNull(16)?.toInt()
        } else {
            trimmed.toIntOrNull()
        }
        if (parsed != null) return isPasswordInputType(parsed)
        val low = trimmed.lowercase()
        return low.contains("textpassword") ||
            low.contains("textvisiblepassword") ||
            low.contains("textwebpassword") ||
            low.contains("numberpassword")
    }

    /**
     * Scan compiled layout XMLs across [apkPaths] and return the set of Android `android:id`
     * resource IDs (`0x7fXXXXXX`) declared on password input views.
     */
    fun extractPasswordViewIds(
        apkPaths: List<String>,
        resourceStringsById: Map<Int, String> = emptyMap()
    ): Set<Int> {
        val parser = AxmlParser()
        val result = linkedSetOf<Int>()
        for (apkPath in apkPaths) {
            try {
                ZipFile(File(apkPath)).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        val name = entry.name
                        if (!name.endsWith(".xml")) continue
                        // Layout XMLs live in res/layout*/... or AAPT2-shortened top-level res/<short>.xml
                        val isLayoutCandidate = name.startsWith("res/layout") ||
                            (name.startsWith("res/") && name.count { it == '/' } == 1)
                        if (!isLayoutCandidate) continue

                        val bytes = try {
                            zip.getInputStream(entry).use { it.readBytes() }
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed to read XML entry $name from $apkPath", e)
                            continue
                        }
                        val events = parser.parseIfContainsAny(bytes, PASSWORD_XML_HINT_STRINGS) ?: continue
                        extractFromEvents(events, result, resourceStringsById)
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to scan layout XMLs in $apkPath", e)
            }
        }
        return result
    }

    /**
     * Extract password view resource IDs from already-parsed [AxmlParser.XmlEvent]s.
     */
    fun extractFromEvents(
        events: List<AxmlParser.XmlEvent>,
        out: MutableSet<Int>,
        resourceStringsById: Map<Int, String> = emptyMap()
    ) {
        for (ev in events) {
            if (ev !is AxmlParser.XmlEvent.StartElement) continue
            val attrs = ev.attributes
            val autofill = attrs["autofillHints"]?.lowercase()
            val hasPasswordAutofill = autofill != null &&
                (autofill == "password" || autofill == "newpassword" || autofill.split(',', '|', ' ').any { it == "password" || it == "newpassword" })
            val isEditText = ev.name.substringAfterLast('.').endsWith("EditText")
            val hasPasswordHint = if (isEditText) {
                val rawHint = attrs["hint"]
                val resolvedHint = rawHint?.let { h ->
                    val refId = if (h.startsWith("@0x", ignoreCase = true) || h.startsWith("0x", ignoreCase = true)) {
                        parseResourceIdRef(h)
                    } else null
                    if (refId != null) resourceStringsById[refId] else h
                }
                isPasswordHintText(resolvedHint)
            } else false
            val isPassword = isPasswordInputTypeAttr(attrs["inputType"]) ||
                attrs["password"].equals("true", ignoreCase = true) ||
                hasPasswordAutofill ||
                hasPasswordHint
            if (!isPassword) continue
            val idRaw = attrs["id"] ?: continue
            parseResourceIdRef(idRaw)?.let { out.add(it) }
        }
    }

    private fun parseResourceIdRef(raw: String): Int? {
        val trimmed = raw.trim()
        return when {
            trimmed.startsWith("@0x", ignoreCase = true) ->
                trimmed.substring(3).toLongOrNull(16)?.toInt()
            trimmed.startsWith("0x", ignoreCase = true) ->
                trimmed.substring(2).toLongOrNull(16)?.toInt()
            else -> trimmed.toIntOrNull()
        }
    }
}
