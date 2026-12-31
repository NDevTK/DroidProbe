package com.droidprobe.app.analysis

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction12x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21s
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction23x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction3rc
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction51l
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableTypeReference
import com.droidprobe.app.analysis.dex.DexUtils
import com.droidprobe.app.analysis.dex.FileProviderExtractor
import com.droidprobe.app.analysis.dex.IntentExtraExtractor
import com.droidprobe.app.analysis.dex.MethodCFG
import com.droidprobe.app.analysis.dex.OrderedBroadcastExtractor
import com.droidprobe.app.analysis.dex.SecurityPatternDetector
import com.droidprobe.app.analysis.dex.SensitiveStringFlowAnalyzer
import com.droidprobe.app.analysis.dex.UriPatternExtractor
import com.droidprobe.app.analysis.dex.UrlExtractor
import com.droidprobe.app.analysis.manifest.BinaryManifestParser
import com.droidprobe.app.data.model.ApiEndpoint
import com.droidprobe.app.data.model.CrossAppSummary
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.DiscoveryMethod
import com.droidprobe.app.data.model.DiscoveryParameter
import com.droidprobe.app.data.model.ExportedComponent
import com.droidprobe.app.data.model.FileProviderInfo
import com.droidprobe.app.data.model.IntentInfo
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.ProviderComponent
import com.droidprobe.app.interaction.ApiSpecFetcher
import com.droidprobe.app.ui.fileprovider.FileProviderViewModel
import com.google.common.truth.Truth.assertThat
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Focused unit tests covering binary resource parsing (ArscParser / AxmlParser),
 * MethodCFG dataflow & reaching defs, SecurityPatternDetector CFG register taint,
 * SecurityAnalyzer rules, FileProviderViewModel root matching, BinaryManifestParser,
 * and ApiSpecFetcher request construction.
 */
class LearningUpgradesUnitTest {

    // ==================== ArscParser ====================

    @Test
    fun `ArscParser decodes standard 32-bit entries and prefers default locale`() {
        val bytes = buildSyntheticArsc(
            globalStrings = listOf("res/zz.xml", "https://demo.firebaseio.com", "https://fr.example.com"),
            typeNames = listOf("xml", "string"),
            keyNames = listOf("file_paths", "firebase_database_url"),
            types = listOf(
                // typeId=1 ("xml"), default config, entry 0 -> "res/zz.xml"
                TypeSpec(typeId = 1, flags = 0, language = "", entries = listOf(EntrySpec(0, 0, TYPE_STRING, 0))),
                // typeId=2 ("string"), French locale comes FIRST
                TypeSpec(typeId = 2, flags = 0, language = "fr", entries = listOf(EntrySpec(0, 1, TYPE_STRING, 2))),
                // typeId=2 ("string"), default locale comes SECOND -> must win over French
                TypeSpec(typeId = 2, flags = 0, language = "", entries = listOf(EntrySpec(0, 1, TYPE_STRING, 1)))
            )
        )

        val arsc = ArscParser.parse(bytes)
        assertThat(arsc.idToString[0x7f010000]).isEqualTo("res/zz.xml")
        assertThat(arsc.resolveReference("@0x7f010000")).isEqualTo("res/zz.xml")
        assertThat(arsc.idToString[0x7f020000]).isEqualTo("https://demo.firebaseio.com")
        assertThat(arsc.namedStrings["firebase_database_url"]).isEqualTo("https://demo.firebaseio.com")
    }

    @Test
    fun `ArscParser decodes FLAG_OFFSET16 and Android 14 compact entries`() {
        val bytes = buildSyntheticArsc(
            globalStrings = listOf("res/h2.xml", "AIzaSyCompactKeyTestValue00000000000000"),
            typeNames = listOf("xml", "string"),
            keyNames = listOf("provider_paths", "google_api_key"),
            types = listOf(
                // FLAG_OFFSET16 (0x02) + compact entry (FLAG_COMPACT = 0x0008)
                TypeSpec(
                    typeId = 1,
                    flags = 0x02,
                    language = "",
                    entries = listOf(EntrySpec(0, 0, TYPE_STRING, 0, compact = true))
                ),
                // FLAG_SPARSE (0x01) + compact entry at non-zero entry index 5
                TypeSpec(
                    typeId = 2,
                    flags = 0x01,
                    language = "",
                    entries = listOf(EntrySpec(5, 1, TYPE_STRING, 1, compact = true))
                )
            )
        )

        val arsc = ArscParser.parse(bytes)
        assertThat(arsc.idToString[0x7f010000]).isEqualTo("res/h2.xml")
        assertThat(arsc.idToString[0x7f020005]).isEqualTo("AIzaSyCompactKeyTestValue00000000000000")
        assertThat(arsc.namedStrings["google_api_key"]).isEqualTo("AIzaSyCompactKeyTestValue00000000000000")
    }

    @Test
    fun `ArscParser resolves chained TYPE_REFERENCE and guards cycles`() {
        val bytes = buildSyntheticArsc(
            globalStrings = listOf("res/actual.xml"),
            typeNames = listOf("xml"),
            keyNames = listOf("real", "alias", "cycle_a", "cycle_b"),
            types = listOf(
                TypeSpec(
                    typeId = 1,
                    flags = 0,
                    language = "",
                    entries = listOf(
                        EntrySpec(0, 0, TYPE_STRING, 0),
                        EntrySpec(1, 1, TYPE_REFERENCE, 0x7f010000),
                        EntrySpec(2, 2, TYPE_REFERENCE, 0x7f010003),
                        EntrySpec(3, 3, TYPE_REFERENCE, 0x7f010002)
                    )
                )
            )
        )

        val arsc = ArscParser.parse(bytes)
        assertThat(arsc.resolveReference("@0x7f010001")).isEqualTo("res/actual.xml")
        assertThat(arsc.resolveReference("@0x7f010002")).isNull()
    }

    @Test
    fun `ArscParser and AxmlParser safely reject truncated or corrupt input`() {
        assertThat(ArscParser.parse(ByteArray(0)).idToString).isEmpty()
        assertThat(ArscParser.parse(byteArrayOf(0x02, 0x00, 0x0C, 0x00, 0xFF.toByte(), 0x7F)).idToString).isEmpty()

        val axml = AxmlParser()
        assertThat(axml.parse(ByteArray(0))).isNull()
        assertThat(axml.parse(byteArrayOf(0x00, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00))).isNull()
        assertThat(axml.parse(byteArrayOf(0x03, 0x00, 0x08, 0x00, 0x00, 0x10, 0x00, 0x00))).isEmpty()
        assertThat(axml.parseIfContainsAny(byteArrayOf(0x03, 0x00, 0x08, 0x00), setOf("files-path"))).isNull()
    }

    // ==================== MethodCFG ====================

    @Test
    fun `MethodCFG propagates MOVE_OBJECT and invalidates both registers on wide write`() {
        val instructions = listOf(
            // 0: const-string v0, "first"
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("first")),
            // 1: const-string v1, "second"
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("second")),
            // 2: move-object v2, v0   -> v2 = "first"
            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 2, 0),
            // 3: const-wide v0, 42L -> writes wide pair (v0, v1)! Must kill BOTH v0 and v1, keep v2
            ImmutableInstruction51l(Opcode.CONST_WIDE, 0, 42L),
            // 4: return-void
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val states = MethodCFG(instructions).computeStringRegisters()
        assertThat(states[3]).containsEntry(0, "first")
        assertThat(states[3]).containsEntry(1, "second")
        assertThat(states[3]).containsEntry(2, "first")
        assertThat(states[4]).doesNotContainKey(0)
        assertThat(states[4]).doesNotContainKey(1)
        assertThat(states[4]).containsEntry(2, "first")
    }

    @Test
    fun `MethodCFG must-agree merge retains agreeing strings and drops conflicting strings`() {
        val instructions = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("shared")),
            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
            ImmutableInstruction21t(Opcode.IF_EQZ, 2, 5),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("branchA")),
            ImmutableInstruction10t(Opcode.GOTO, 3),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("branchB")),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val states = MethodCFG(instructions).computeStringRegisters()
        assertThat(states[6]).containsEntry(0, "shared")
        assertThat(states[6]).doesNotContainKey(1)
    }

    @Test
    fun `MethodCFG computeIntRegisters tracks moves, wide writes, and branch merges`() {
        // idx 0 (addr 0, 1u): const/4 v0, 7
        // idx 1 (addr 1, 2u): const/16 v1, 42
        // idx 2 (addr 3, 1u): move v2, v1             -> v2 = 42
        // idx 3 (addr 4, 2u): if-eqz v0, +5 -> addr 9 (idx 6)
        // idx 4 (addr 6, 2u): const/16 v3, 100
        // idx 5 (addr 8, 1u): goto +3 -> addr 11 (idx 7)
        // idx 6 (addr 9, 2u): const/16 v3, 200
        // idx 7 (addr 11, 5u): const-wide v0, 99L     -> kills (v0, v1)
        // idx 8 (addr 16, 1u): return-void
        val instructions = listOf(
            ImmutableInstruction11n(Opcode.CONST_4, 0, 7),
            ImmutableInstruction21s(Opcode.CONST_16, 1, 42),
            ImmutableInstruction12x(Opcode.MOVE, 2, 1),
            ImmutableInstruction21t(Opcode.IF_EQZ, 0, 5),
            ImmutableInstruction21s(Opcode.CONST_16, 3, 100),
            ImmutableInstruction10t(Opcode.GOTO, 3),
            ImmutableInstruction21s(Opcode.CONST_16, 3, 200),
            ImmutableInstruction51l(Opcode.CONST_WIDE, 0, 99L),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val ints = MethodCFG(instructions).computeIntRegisters()
        // At merge point idx 7 (before const-wide): v0=7, v1=42, v2=42, v3 dropped (100 != 200)
        assertThat(ints[7]).containsEntry(0, 7)
        assertThat(ints[7]).containsEntry(1, 42)
        assertThat(ints[7]).containsEntry(2, 42)
        assertThat(ints[7]).doesNotContainKey(3)
        // After const-wide v0, 99L: v0=99 (low int) and v1 killed, v2 preserved
        assertThat(ints[8]).containsEntry(0, 99)
        assertThat(ints[8]).doesNotContainKey(1)
        assertThat(ints[8]).containsEntry(2, 42)
    }

    @Test
    fun `MethodCFG findReachingDefs traces across branches and move-object aliases`() {
        // idx 0 (addr 0, 1u): const/4 v5, 0
        // idx 1 (addr 1, 2u): if-eqz v5, +5 -> addr 6 (idx 4)
        // idx 2 (addr 3, 2u): const-string v0, "left"
        // idx 3 (addr 5, 1u): goto +3 -> addr 8 (idx 5)
        // idx 4 (addr 6, 2u): const-string v0, "right"
        // idx 5 (addr 8, 1u): move-object v1, v0
        // idx 6 (addr 9, 1u): return-void
        val instructions = listOf(
            ImmutableInstruction11n(Opcode.CONST_4, 5, 0),
            ImmutableInstruction21t(Opcode.IF_EQZ, 5, 5),
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("left")),
            ImmutableInstruction10t(Opcode.GOTO, 3),
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("right")),
            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 1, 0),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val defs = MethodCFG(instructions).findReachingDefs(6, 1)
        assertThat(defs).containsExactly(2, 4)
    }

    @Test
    fun `MethodCFG preserves string register and reaching defs across CHECK_CAST`() {
        val instructions = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("hello")),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 0, ImmutableTypeReference("Ljava/lang/CharSequence;")),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val strings = cfg.computeStringRegisters()
        assertThat(strings[2]).containsEntry(0, "hello")
        assertThat(cfg.findReachingDefs(2, 0)).containsExactly(0)
    }

    @Test
    fun `DexUtils detectUriMatcherDispatch traces moved match register and excludes convergence tail`() {
        val matchRef = ImmutableMethodReference(
            "Landroid/content/UriMatcher;", "match",
            listOf("Landroid/net/Uri;"), "I"
        )
        // idx 0 (addr 0, 3u): invoke-virtual {v5, v6}, UriMatcher.match(Uri)I
        // idx 1 (addr 3, 1u): move-result v0
        // idx 2 (addr 4, 1u): move v4, v0
        // idx 3 (addr 5, 1u): const/4 v1, 1
        // idx 4 (addr 6, 2u): if-ne v4, v1, +5 -> addr 11 (idx 7)
        // idx 5 (addr 8, 2u): const-string v2, "col_a"      (match code 1)
        // idx 6 (addr 10, 1u): goto +6 -> addr 16 (idx 10)
        // idx 7 (addr 11, 1u): const/4 v1, 2
        // idx 8 (addr 12, 2u): if-ne v4, v1, +4 -> addr 16 (idx 10)
        // idx 9 (addr 14, 2u): const-string v2, "col_b"     (match code 2)
        // idx 10 (addr 16, 2u): const-string v3, "shared_tail"
        // idx 11 (addr 18, 1u): return-void
        val instructions = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 6, 0, 0, 0, matchRef),
            ImmutableInstruction11x(Opcode.MOVE_RESULT, 0),
            ImmutableInstruction12x(Opcode.MOVE, 4, 0),
            ImmutableInstruction11n(Opcode.CONST_4, 1, 1),
            ImmutableInstruction22t(Opcode.IF_NE, 4, 1, 5),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("col_a")),
            ImmutableInstruction10t(Opcode.GOTO, 6),
            ImmutableInstruction11n(Opcode.CONST_4, 1, 2),
            ImmutableInstruction22t(Opcode.IF_NE, 4, 1, 4),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("col_b")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("shared_tail")),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val dispatch = DexUtils.detectUriMatcherDispatch(instructions, cfg)
        assertThat(dispatch).isNotNull()
        assertThat(dispatch!!.matchCodesAt(5)).containsExactly(1)
        assertThat(dispatch.matchCodesAt(9)).containsExactly(2)
        assertThat(dispatch.matchCodesAt(10)).isEmpty()
    }

    // ==================== SensitiveStringFlowAnalyzer ====================

    @Test
    fun `SensitiveStringFlowAnalyzer scopes URLs to tainted sink receiver and survives CHECK_CAST`() {
        val builderInit = ImmutableMethodReference(
            "Lokhttp3/Request\$Builder;", "<init>", emptyList(), "V"
        )
        val builderUrl = ImmutableMethodReference(
            "Lokhttp3/Request\$Builder;", "url",
            listOf("Ljava/lang/String;"), "Lokhttp3/Request\$Builder;"
        )
        val builderAddHeader = ImmutableMethodReference(
            "Lokhttp3/Request\$Builder;", "addHeader",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Lokhttp3/Request\$Builder;"
        )
        val secret = "sk_live_test_1234567890"
        val instructions = listOf(
            // Builder 1: payments URL + tainted header after CHECK_CAST
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, builderInit),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("https://payments.example.com/v1/charge")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, builderUrl),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("X-Api-Key")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference(secret)),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 3, ImmutableTypeReference("Ljava/lang/String;")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 2, 3, 0, 0, builderAddHeader),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
            // Builder 2: unrelated telemetry URL in the same method (must NOT be associated!)
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 4, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 4, 0, 0, 0, 0, builderInit),
            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("https://telemetry.example.com/ping")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 5, 0, 0, 0, builderUrl),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val result = mutableMapOf<String, MutableSet<String>>()
        SensitiveStringFlowAnalyzer(emptyMap()).analyzeMethod(
            instructions = instructions,
            tryBlocks = null,
            sensitiveValues = setOf(secret),
            result = result
        )

        assertThat(result[secret]).containsExactly("https://payments.example.com/v1/charge")
    }

    @Test
    fun `SensitiveStringFlowAnalyzer links parameter builder and URL openConnection after CHECK_CAST`() {
        val builderUrl = ImmutableMethodReference(
            "Lokhttp3/Request\$Builder;", "url",
            listOf("Ljava/lang/String;"), "Lokhttp3/Request\$Builder;"
        )
        val builderAddHeader = ImmutableMethodReference(
            "Lokhttp3/Request\$Builder;", "addHeader",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Lokhttp3/Request\$Builder;"
        )
        val urlInit = ImmutableMethodReference(
            "Ljava/net/URL;", "<init>", listOf("Ljava/lang/String;"), "V"
        )
        val openConn = ImmutableMethodReference(
            "Ljava/net/URL;", "openConnection", emptyList(), "Ljava/net/URLConnection;"
        )
        val setReqProp = ImmutableMethodReference(
            "Ljava/net/HttpURLConnection;", "setRequestProperty",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "V"
        )
        val secretA = "tok_param_builder_secret"
        val secretB = "tok_url_conn_secret"
        val instructions = listOf(
            // Parameter-passed builder in v7: addHeader BEFORE url()
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("Authorization")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference(secretA)),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 7, 1, 2, 0, 0, builderAddHeader),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 7),
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("https://api.example.com/orders")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 7, 3, 0, 0, 0, builderUrl),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 7),
            // Separate HttpURLConnection in v4 -> openConnection -> CHECK_CAST -> setRequestProperty
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 4, ImmutableTypeReference("Ljava/net/URL;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("https://upload.example.com/blob")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 4, 5, 0, 0, 0, urlInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, openConn),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 4, ImmutableTypeReference("Ljava/net/HttpURLConnection;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference(secretB)),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 1, 6, 0, 0, setReqProp),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val result = mutableMapOf<String, MutableSet<String>>()
        SensitiveStringFlowAnalyzer(emptyMap()).analyzeMethod(
            instructions = instructions,
            tryBlocks = null,
            sensitiveValues = setOf(secretA, secretB),
            result = result
        )

        assertThat(result[secretA]).containsExactly("https://api.example.com/orders")
        assertThat(result[secretB]).containsExactly("https://upload.example.com/blob")
    }

    // ==================== UrlExtractor (R8 Loop-Aware Fingerprinting) ====================

    @Test
    fun `UrlExtractor fingerprints obfuscated Retrofit annotations inside a loop with scheduled const`() {
        val parseHttpMethodAndPath = ImmutableMethodReference(
            "Lo/RF;", "a",
            listOf("Ljava/lang/String;", "Ljava/lang/String;", "Z"), "V"
        )
        // Loop over annotations with a const/4 scheduled between instance-of and if-eqz,
        // plus a loop back-edge (idx 10 -> idx 0) that previously wiped trueReach - falseReach.
        val instructions = listOf(
            // idx 0 (addr 0, 2u): instance-of v1, v5, Lo/GetAnno;
            ImmutableInstruction22c(Opcode.INSTANCE_OF, 1, 5, ImmutableTypeReference("Lo/GetAnno;")),
            // idx 1 (addr 2, 1u): const/4 v4, 0
            ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
            // idx 2 (addr 3, 2u): if-eqz v1, +8 -> addr 11 (idx 6)
            ImmutableInstruction21t(Opcode.IF_EQZ, 1, 8),
            // idx 3 (addr 5, 2u): const-string v2, "GET"
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("GET")),
            // idx 4 (addr 7, 3u): invoke-direct {v0, v2, v3, v4}, parseHttpMethodAndPath
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 4, 0, 2, 3, 4, 0, parseHttpMethodAndPath),
            // idx 5 (addr 10, 1u): goto +10 -> addr 20 (idx 10)
            ImmutableInstruction10t(Opcode.GOTO, 10),
            // idx 6 (addr 11, 2u): instance-of v1, v5, Lo/PostAnno;
            ImmutableInstruction22c(Opcode.INSTANCE_OF, 1, 5, ImmutableTypeReference("Lo/PostAnno;")),
            // idx 7 (addr 13, 2u): if-eqz v1, +7 -> addr 20 (idx 10)
            ImmutableInstruction21t(Opcode.IF_EQZ, 1, 7),
            // idx 8 (addr 15, 2u): const-string v2, "POST"
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("POST")),
            // idx 9 (addr 17, 3u): invoke-direct {v0, v2, v3, v4}, parseHttpMethodAndPath
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 4, 0, 2, 3, 4, 0, parseHttpMethodAndPath),
            // idx 10 (addr 20, 2u): if-nez v6, -20 -> addr 0 (loop back-edge!)
            ImmutableInstruction21t(Opcode.IF_NEZ, 6, -20),
            // idx 11 (addr 22, 1u): return-void
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val extractor = UrlExtractor(emptyMap())
        extractor.fingerprintRetrofitAnnotationsFromMethod(
            ImmutableMethodImplementation(7, instructions, emptyList(), emptyList())
        )

        val discovered = extractor.getRetrofitAnnotationsSnapshot()
        assertThat(discovered).containsEntry("Lo/GetAnno;", "GET")
        assertThat(discovered).containsEntry("Lo/PostAnno;", "POST")
    }

    @Test
    fun `UrlExtractor scopes OkHttp verbs and headers per Request Builder object`() {
        val builderInit = ImmutableMethodReference("Lokhttp3/Request\$Builder;", "<init>", emptyList(), "V")
        val builderUrl = ImmutableMethodReference(
            "Lokhttp3/Request\$Builder;", "url",
            listOf("Ljava/lang/String;"), "Lokhttp3/Request\$Builder;"
        )
        val builderGet = ImmutableMethodReference(
            "Lokhttp3/Request\$Builder;", "get", emptyList(), "Lokhttp3/Request\$Builder;"
        )
        val builderPost = ImmutableMethodReference(
            "Lokhttp3/Request\$Builder;", "post",
            listOf("Lokhttp3/RequestBody;"), "Lokhttp3/Request\$Builder;"
        )
        val builderAddHeader = ImmutableMethodReference(
            "Lokhttp3/Request\$Builder;", "addHeader",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Lokhttp3/Request\$Builder;"
        )

        val instructions = listOf(
            // Builder 1: GET https://public.example.com/status + Accept header
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, builderInit),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("https://public.example.com/status")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, builderUrl),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, builderGet),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("Accept")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("application/json")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 2, 3, 0, 0, builderAddHeader),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
            // Builder 2: POST https://admin.example.com/delete + Authorization header
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 4, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 4, 0, 0, 0, 0, builderInit),
            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("https://admin.example.com/delete")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 5, 0, 0, 0, builderUrl),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 6, 0, 0, 0, builderPost),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("Authorization")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("Bearer tok")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 2, 3, 0, 0, builderAddHeader),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val extractor = UrlExtractor(emptyMap())
        extractor.processOkHttpCalls(instructions, cfg, cfg.computeStringRegisters(), "Lcom/example/Net;")
        val byUrl = extractor.getResults().associateBy { it.fullUrl }

        val pub = byUrl["https://public.example.com/status"]!!
        assertThat(pub.httpMethod).isEqualTo("GET")
        assertThat(pub.hasBody).isFalse()
        assertThat(pub.headerParams).containsExactly("Accept")

        val adm = byUrl["https://admin.example.com/delete"]!!
        assertThat(adm.httpMethod).isEqualTo("POST")
        assertThat(adm.hasBody).isTrue()
        assertThat(adm.headerParams).containsExactly("Authorization")
    }

    @Test
    fun `UrlExtractor scopes HttpURLConnection verbs and headers per URL instance`() {
        val urlInit = ImmutableMethodReference("Ljava/net/URL;", "<init>", listOf("Ljava/lang/String;"), "V")
        val openConn = ImmutableMethodReference("Ljava/net/URL;", "openConnection", emptyList(), "Ljava/net/URLConnection;")
        val setMethod = ImmutableMethodReference("Ljava/net/HttpURLConnection;", "setRequestMethod", listOf("Ljava/lang/String;"), "V")
        val setProp = ImmutableMethodReference(
            "Ljava/net/HttpURLConnection;", "setRequestProperty",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "V"
        )

        val instructions = listOf(
            // Connection 1: GET https://cdn.example.com/asset + If-None-Match
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/net/URL;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("https://cdn.example.com/asset")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, urlInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, openConn),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 0, ImmutableTypeReference("Ljava/net/HttpURLConnection;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("GET")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 2, 0, 0, 0, setMethod),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("If-None-Match")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("etag1")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 2, 3, 0, 0, setProp),
            // Connection 2: PUT https://upload.example.com/file + X-Upload-Token
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 4, ImmutableTypeReference("Ljava/net/URL;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("https://upload.example.com/file")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 4, 5, 0, 0, 0, urlInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, openConn),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 4, ImmutableTypeReference("Ljava/net/HttpURLConnection;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("PUT")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 2, 0, 0, 0, setMethod),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("X-Upload-Token")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("up_123")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 2, 3, 0, 0, setProp),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val extractor = UrlExtractor(emptyMap())
        extractor.processHttpUrlConnectionCalls(instructions, cfg, cfg.computeStringRegisters(), "Lcom/example/Conn;")
        val byUrl = extractor.getResults().associateBy { it.fullUrl }

        val cdn = byUrl["https://cdn.example.com/asset"]!!
        assertThat(cdn.httpMethod).isEqualTo("GET")
        assertThat(cdn.hasBody).isFalse()
        assertThat(cdn.headerParams).containsExactly("If-None-Match")

        val up = byUrl["https://upload.example.com/file"]!!
        assertThat(up.httpMethod).isEqualTo("PUT")
        assertThat(up.hasBody).isTrue()
        assertThat(up.headerParams).containsExactly("X-Upload-Token")
    }

    @Test
    fun `MethodCFG computeClassRegisters and computeParamRegisters handle merges and CHECK_CAST`() {
        val instructions = listOf(
            // idx 0 (addr 0, 2u): const-class v0, Lpkg/Shared;
            ImmutableInstruction21c(Opcode.CONST_CLASS, 0, ImmutableTypeReference("Lpkg/Shared;")),
            // idx 1 (addr 2, 1u): const/4 v3, 0
            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
            // idx 2 (addr 3, 2u): if-eqz v3, +5 -> addr 8 (idx 5)
            ImmutableInstruction21t(Opcode.IF_EQZ, 3, 5),
            // idx 3 (addr 5, 2u): const-class v1, Lpkg/BranchA;
            ImmutableInstruction21c(Opcode.CONST_CLASS, 1, ImmutableTypeReference("Lpkg/BranchA;")),
            // idx 4 (addr 7, 1u): goto +3 -> addr 10 (idx 6)
            ImmutableInstruction10t(Opcode.GOTO, 3),
            // idx 5 (addr 8, 2u): const-class v1, Lpkg/BranchB;
            ImmutableInstruction21c(Opcode.CONST_CLASS, 1, ImmutableTypeReference("Lpkg/BranchB;")),
            // idx 6 (addr 10, 2u): check-cast v0, Ljava/lang/Class;
            ImmutableInstruction21c(Opcode.CHECK_CAST, 0, ImmutableTypeReference("Ljava/lang/Class;")),
            // idx 7 (addr 12, 1u): move-object v2, v0
            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 2, 0),
            // idx 8 (addr 13, 1u): return-void
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val classes = cfg.computeClassRegisters()
        assertThat(classes[8]).containsEntry(0, "Lpkg/Shared;")
        assertThat(classes[8]).containsEntry(2, "Lpkg/Shared;")
        assertThat(classes[8]).doesNotContainKey(1)

        val params = cfg.computeParamRegisters(mapOf(4 to 1, 1 to 2))
        assertThat(params[8]).containsEntry(4, 1)
        assertThat(params[8]).doesNotContainKey(1) // overwritten by const-class on both branches
    }

    // ==================== SecurityPatternDetector (Real Register Taint) ====================

    @Test
    fun `SecurityPatternDetector flags true Intent redirection taint flow`() {
        val getParcelable = ImmutableMethodReference(
            "Landroid/content/Intent;", "getParcelableExtra",
            listOf("Ljava/lang/String;"), "Landroid/os/Parcelable;"
        )
        val startActivity = ImmutableMethodReference(
            "Landroid/app/Activity;", "startActivity",
            listOf("Landroid/content/Intent;"), "V"
        )
        val instructions = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("next_intent")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, getParcelable),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 3, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 4, 3),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 4, 0, 0, 0, startActivity),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val detector = SecurityPatternDetector(emptyMap())
        detector.processMethod("Lcom/example/RedirectActivity;", "onCreate", instructions, isProvider = false)
        val warnings = detector.getResults()
        assertThat(warnings.map { it.category }).containsExactly("INTENT_REDIRECTION")
    }

    @Test
    fun `SecurityPatternDetector ignores unrelated getParcelableExtra and startActivity`() {
        val getParcelable = ImmutableMethodReference(
            "Landroid/content/Intent;", "getParcelableExtra",
            listOf("Ljava/lang/String;"), "Landroid/os/Parcelable;"
        )
        val intentInit = ImmutableMethodReference(
            "Landroid/content/Intent;", "<init>",
            listOf("Ljava/lang/String;"), "V"
        )
        val startActivity = ImmutableMethodReference(
            "Landroid/app/Activity;", "startActivity",
            listOf("Landroid/content/Intent;"), "V"
        )
        // v3 holds a Uri parcelable; startActivity launches a totally separate Intent in v5!
        val instructions = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("extra_uri")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, getParcelable),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 3, ImmutableTypeReference("Landroid/net/Uri;")),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 5, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference("android.intent.action.VIEW")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 5, 6, 0, 0, 0, intentInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 5, 0, 0, 0, startActivity),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val detector = SecurityPatternDetector(emptyMap())
        detector.processMethod("Lcom/example/SafeActivity;", "onCreate", instructions, isProvider = false)
        assertThat(detector.getResults()).isEmpty()
    }

    @Test
    fun `SecurityPatternDetector distinguishes real path traversal from numeric ID parsing`() {
        val getLastSegment = ImmutableMethodReference(
            "Landroid/net/Uri;", "getLastPathSegment", emptyList(), "Ljava/lang/String;"
        )
        val parseLong = ImmutableMethodReference(
            "Ljava/lang/Long;", "parseLong", listOf("Ljava/lang/String;"), "J"
        )
        val fileInit = ImmutableMethodReference(
            "Ljava/io/File;", "<init>", listOf("Ljava/io/File;", "Ljava/lang/String;"), "V"
        )

        // Positive case: Uri.getLastPathSegment() -> File(dir, segment)
        val vulnerable = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getLastSegment),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/io/File;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 3, 0, 2, 0, 0, fileInit),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val vulnDetector = SecurityPatternDetector(emptyMap())
        vulnDetector.processMethod("Lcom/example/VulnProvider;", "openFile", vulnerable, isProvider = true)
        assertThat(vulnDetector.getResults().map { it.category }).containsExactly("PATH_TRAVERSAL")

        // Negative case: Uri.getLastPathSegment() -> Long.parseLong(seg), and separate static File(dir, "db.sqlite")
        val safe = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getLastSegment),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0, parseLong),
            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("db.sqlite")),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/io/File;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 3, 0, 4, 0, 0, fileInit),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val safeDetector = SecurityPatternDetector(emptyMap())
        safeDetector.processMethod("Lcom/example/SafeProvider;", "openFile", safe, isProvider = true)
        assertThat(safeDetector.getResults()).isEmpty()
    }

    // ==================== SecurityAnalyzer ====================

    @Test
    fun `SecurityAnalyzer reports PERMISSION_ESCALATION in single-app analyze and handles multi-authority providers`() {
        val manifest = ManifestAnalysis(
            packageName = "com.example.app",
            activities = listOf(
                ExportedComponent("com.example.app.PublicActivity", isExported = true, permission = null, intentFilters = emptyList()),
                ExportedComponent("com.example.app.PrivateActivity", isExported = false, permission = "com.example.PERM_ADMIN", intentFilters = emptyList())
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = listOf(
                ProviderComponent(
                    name = "com.example.app.MultiAuthProvider",
                    authority = "com.example.auth1;com.example.auth2",
                    isExported = true,
                    permission = null,
                    readPermission = null,
                    writePermission = null,
                    grantUriPermissions = true,
                    pathPermissions = emptyList()
                )
            ),
            customPermissions = emptyList()
        )
        val dex = DexAnalysis(
            packageName = "com.example.app",
            contentProviderUris = emptyList(),
            intentExtras = listOf(
                IntentInfo(
                    extraKey = "target",
                    extraType = "String",
                    associatedAction = null,
                    associatedComponent = "com.example.app.PrivateActivity",
                    sourceClass = "Lcom/example/app/PublicActivity;",
                    sourceMethod = "onCreate"
                )
            ),
            fileProviderPaths = listOf(
                FileProviderInfo(
                    authority = "com.example.auth2",
                    pathType = "root-path",
                    path = "/",
                    name = "all"
                )
            ),
            rawContentUriStrings = emptyList()
        )

        val singleAppWarnings = SecurityAnalyzer().analyze(manifest, dex, dexPatterns = emptyList())
        assertThat(singleAppWarnings.any { it.category == "PERMISSION_ESCALATION" }).isTrue()
        assertThat(singleAppWarnings.any {
            it.category == "BROAD_FILE_PROVIDER" &&
                it.componentName == "com.example.app.MultiAuthProvider" &&
                it.description.contains("com.example.auth2")
        }).isTrue()

        val other = CrossAppSummary(
            packageName = "com.other.app",
            appName = "OtherApp",
            rawContentUriStrings = listOf("content://com.example.auth2/secret")
        )
        val crossWarnings = SecurityAnalyzer().analyzeCrossApp(manifest, dex, listOf(other))
        assertThat(crossWarnings.any {
            it.category == "CROSS_APP_PROVIDER_ACCESS" && it.evidence?.contains("com.example.auth2") == true
        }).isTrue()
    }

    // ==================== FileProviderViewModel ====================

    @Test
    fun `FileProviderViewModel matches code refs by storageRootHint and strips subdir prefix`() {
        val infos = listOf(
            FileProviderInfo("com.ex.fp", "files-path", ".", "my_files"),
            FileProviderInfo("com.ex.fp", "cache-path", "export/", "exports"),
            FileProviderInfo("com.ex.fp", "cache-path", "tmp/", "temp"),
            FileProviderInfo("com.ex.fp", "code-reference", "", "report.pdf", filePath = "report.pdf", storageRootHint = "files-path"),
            FileProviderInfo("com.ex.fp", "code-reference", "", "data.csv", filePath = "export/data.csv", storageRootHint = "cache-path")
        )

        val paths = FileProviderViewModel.buildProbablePaths(infos)
        val uris = paths.map { it.uri }
        assertThat(uris).contains("content://com.ex.fp/my_files/report.pdf")
        assertThat(uris).contains("content://com.ex.fp/exports/data.csv")
        // Must NOT produce Cartesian cross-root garbage
        assertThat(uris).doesNotContain("content://com.ex.fp/exports/report.pdf")
        assertThat(uris).doesNotContain("content://com.ex.fp/temp/report.pdf")
        assertThat(uris).doesNotContain("content://com.ex.fp/my_files/export/data.csv")
        assertThat(uris).doesNotContain("content://com.ex.fp/temp/export/data.csv")
        // Unused root "temp" remains available as a root-only probe target
        assertThat(uris).contains("content://com.ex.fp/temp/")
    }

    // ==================== ApiSpecFetcher ====================

    @Test
    fun `ApiSpecFetcher synthesizeFromEndpoints handles dynamic Url and avoids servicePath doubling`() {
        val fetcher = ApiSpecFetcher()
        val endpoints = listOf(
            ApiEndpoint(
                fullUrl = "https://api.example.com/v1/users/{id}",
                baseUrl = "https://api.example.com",
                path = "/v1/users/{id}",
                httpMethod = "GET",
                sourceClass = "Lcom/example/UserApi;",
                sourceType = "retrofit",
                pathParams = listOf("id"),
                queryParams = listOf("expand"),
                headerParams = listOf("X-Client-Version")
            ),
            ApiEndpoint(
                fullUrl = "https://api.example.com/v1/users/list",
                baseUrl = "https://api.example.com",
                path = "/v1/users/list",
                httpMethod = "GET",
                sourceClass = "Lcom/example/UserApi;",
                sourceType = "retrofit"
            ),
            ApiEndpoint(
                fullUrl = "https://api.example.com",
                baseUrl = "https://api.example.com",
                path = "",
                httpMethod = "GET",
                sourceClass = "Lcom/example/UserApi;",
                sourceType = "retrofit",
                methodName = "fetchResource",
                isDynamicUrl = true
            )
        )

        val doc = fetcher.synthesizeFromEndpoints("https://api.example.com", endpoints)
        assertThat(doc).isNotNull()
        assertThat(doc!!.servicePath).isEqualTo("/")
        assertThat(doc.resources).containsKey("dynamic")
        assertThat(doc.resources["dynamic"]!!.methods).containsKey("GET @Url fetchResource")

        val userMethod = doc.resources.values.flatMap { it.methods.values }
            .first { it.path == "/v1/users/{id}" }

        // Non-Google API with apiKey: must use Authorization: Bearer and NOT leak ?key= in URL
        val nonGoogleSpec = fetcher.buildRequestSpec(
            rootUrl = doc.rootUrl,
            servicePath = doc.servicePath,
            method = userMethod,
            params = mapOf(
                "id" to "42",
                "expand" to "profile",
                "X-Client-Version" to "2.0"
            ),
            apiKey = "tok_live_123"
        )
        assertThat(nonGoogleSpec.url).isEqualTo("https://api.example.com/v1/users/42?expand=profile")
        assertThat(nonGoogleSpec.url).doesNotContain("key=")
        assertThat(nonGoogleSpec.url).doesNotContain("X-Client-Version")
        assertThat(nonGoogleSpec.headers).containsEntry("X-Client-Version", "2.0")
        assertThat(nonGoogleSpec.headers).containsEntry("Authorization", "Bearer tok_live_123")

        // Google API with apiKey: sends both ?key= and X-Goog-Api-Key
        val googleSpec = fetcher.buildRequestSpec(
            rootUrl = "https://maps.googleapis.com",
            servicePath = "/maps/api",
            method = DiscoveryMethod(
                id = "geocode",
                httpMethod = "GET",
                path = "geocode/json",
                description = "",
                parameters = emptyMap(),
                parameterOrder = emptyList(),
                scopes = emptyList()
            ),
            params = emptyMap(),
            apiKey = "AIzaTestKey"
        )
        assertThat(googleSpec.url).isEqualTo("https://maps.googleapis.com/maps/api/geocode/json?key=AIzaTestKey")
        assertThat(googleSpec.headers).containsEntry("X-Goog-Api-Key", "AIzaTestKey")
        assertThat(googleSpec.headers).doesNotContainKey("Authorization")

        // Even if a remote doc provides a matching servicePath prefix, buildRequestSpec must not double it
        val nonDoubled = fetcher.buildRequestSpec(
            rootUrl = "https://api.example.com",
            servicePath = "/v1/",
            method = DiscoveryMethod(
                id = "m1",
                httpMethod = "GET",
                path = "/v1/users/{id}",
                description = "",
                parameters = mapOf(
                    "id" to DiscoveryParameter("id", "string", "path", true, "", null, emptyList())
                ),
                parameterOrder = listOf("id"),
                scopes = emptyList()
            ),
            params = mapOf("id" to "99"),
            apiKey = null
        )
        assertThat(nonDoubled.url).isEqualTo("https://api.example.com/v1/users/99")
    }

    // ==================== BinaryManifestParser on testapp.apk ====================

    @Test
    fun `BinaryManifestParser extracts filters, aliasTargets, and FileProvider metadata from testapp`() {
        val stream = javaClass.getResourceAsStream("/testapp.apk")
            ?: error("testapp.apk missing from test resources")
        val tmp = File.createTempFile("testapp-manifest", ".apk")
        tmp.deleteOnExit()
        stream.use { input -> tmp.outputStream().use { input.copyTo(it) } }

        val parsed = BinaryManifestParser().parseFromApk(tmp.absolutePath)
        assertThat(parsed.filters).isNotEmpty()
        assertThat(parsed.aliasTargets).isNotEmpty()
        assertThat(parsed.providerFilePaths).isNotEmpty()
        assertThat(parsed.providerFilePaths.any { it.resolvedZipPath != null }).isTrue()
    }

    // ==================== Reusable CFG Object-ID Tracking & Extractor Scoping ====================

    @Test
    fun `MethodCFG computeObjectIds tracks allocations aliases CHECK_CAST and branch merges`() {
        val fluentRef = ImmutableMethodReference("Lpkg/Builder;", "step", emptyList(), "Lpkg/Builder;")
        val fieldRef = ImmutableFieldReference("Lpkg/Holder;", "cached", "Lpkg/Builder;")

        val instructions = listOf(
            // idx 0 (addr 0, 1u): if-eqz v5, +5 -> addr 5 (idx 3)
            ImmutableInstruction21t(Opcode.IF_EQZ, 5, 5),
            // idx 1 (addr 2, 2u): new-instance v0, Lpkg/Builder; (ID = 1)
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lpkg/Builder;")),
            // idx 2 (addr 4, 1u): goto +3 -> addr 7 (idx 4)
            ImmutableInstruction10t(Opcode.GOTO, 3),
            // idx 3 (addr 5, 2u): iget-object v0, v6, Lpkg/Holder;->cached:Lpkg/Builder; (ID = 3)
            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 6, fieldRef),
            // idx 4 (addr 7, 1u): move-object v1, v0 -> {1, 3}
            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 1, 0),
            // idx 5 (addr 8, 2u): check-cast v1, Lpkg/Builder; (preserves {1, 3})
            ImmutableInstruction21c(Opcode.CHECK_CAST, 1, ImmutableTypeReference("Lpkg/Builder;")),
            // idx 6 (addr 10, 3u): invoke-virtual {v1}, Lpkg/Builder;->step()Lpkg/Builder;
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, fluentRef),
            // idx 7 (addr 13, 1u): move-result-object v2 -> {1, 3} via resolveCallResult
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            // idx 8 (addr 14, 1u): return-void
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val objs = cfg.computeObjectIds(
            initialSeedRegs = setOf(7),
            allocateUnknownCallResults = true,
            resolveCallResult = { _, prev, prevRef, pre ->
                if (prevRef.returnType == prevRef.definingClass) {
                    DexUtils.getArgReg(prev, 0)?.let { pre[it] }
                } else null
            }
        )

        assertThat(objs[8]?.get(2)).containsExactly(1, 3)
        assertThat(objs[8]?.get(7)).containsExactly(-8)
    }

    @Test
    fun `OrderedBroadcastExtractor scopes Bundle keys strictly to result-extras Bundles`() {
        val bundleInit = ImmutableMethodReference("Landroid/os/Bundle;", "<init>", emptyList(), "V")
        val bundlePutStr = ImmutableMethodReference(
            "Landroid/os/Bundle;", "putString", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "V"
        )
        val bundlePutAll = ImmutableMethodReference(
            "Landroid/os/Bundle;", "putAll", listOf("Landroid/os/Bundle;"), "V"
        )
        val getResultExtras = ImmutableMethodReference(
            "Landroid/content/BroadcastReceiver;", "getResultExtras", listOf("Z"), "Landroid/os/Bundle;"
        )
        val setResultExtras = ImmutableMethodReference(
            "Landroid/content/BroadcastReceiver;", "setResultExtras", listOf("Landroid/os/Bundle;"), "V"
        )

        val instructions = listOf(
            // Unrelated Bundle (v0): must NOT leak "unrelated_key"
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/os/Bundle;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, bundleInit),
            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("unrelated_key")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference("v")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 5, 6, 0, 0, bundlePutStr),

            // Temp Bundle (v1) copied via putAll into result Bundle (v2): MUST collect "copied_key"
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Landroid/os/Bundle;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, bundleInit),
            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("copied_key")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 5, 6, 0, 0, bundlePutStr),

            // Result Bundle (v2) passed to setResultExtras(v2): MUST collect "direct_key"
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Landroid/os/Bundle;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 2, 0, 0, 0, 0, bundleInit),
            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("direct_key")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 5, 6, 0, 0, bundlePutStr),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, bundlePutAll),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 7, 2, 0, 0, 0, setResultExtras),

            // Mutated getResultExtras(true) Bundle (v3): MUST collect "mutated_key"
            ImmutableInstruction11n(Opcode.CONST_4, 4, 1),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 7, 4, 0, 0, 0, getResultExtras),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("mutated_key")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 5, 6, 0, 0, bundlePutStr),

            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val extractor = OrderedBroadcastExtractor(emptyMap())
        val keys = extractor.extractResultBundleKeys(instructions, cfg, cfg.computeStringRegisters())
        assertThat(keys).containsExactly("copied_key", "direct_key", "mutated_key")
    }

    @Test
    fun `UriPatternExtractor findQueryParamMapIds distinguishes query-param Maps from unrelated Maps`() {
        val getNames = ImmutableMethodReference("Landroid/net/Uri;", "getQueryParameterNames", emptyList(), "Ljava/util/Set;")
        val setIter = ImmutableMethodReference("Ljava/util/Set;", "iterator", emptyList(), "Ljava/util/Iterator;")
        val iterNext = ImmutableMethodReference("Ljava/util/Iterator;", "next", emptyList(), "Ljava/lang/Object;")
        val getParam = ImmutableMethodReference("Landroid/net/Uri;", "getQueryParameter", listOf("Ljava/lang/String;"), "Ljava/lang/String;")
        val mapInit = ImmutableMethodReference("Ljava/util/HashMap;", "<init>", emptyList(), "V")
        val mapPut = ImmutableMethodReference("Ljava/util/Map;", "put", listOf("Ljava/lang/Object;", "Ljava/lang/Object;"), "Ljava/lang/Object;")
        val unmodMap = ImmutableMethodReference("Ljava/util/Collections;", "unmodifiableMap", listOf("Ljava/util/Map;"), "Ljava/util/Map;")

        val instructions = listOf(
            // Unrelated Map in v0 (ID = 0)
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/util/HashMap;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, mapInit),
            ImmutableInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference("cfg_key")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 7, ImmutableStringReference("cfg_val")),
            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 0, 6, 7, 0, 0, mapPut),

            // Query-param Map in v1 (ID = 5)
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/util/HashMap;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, mapInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 8, 0, 0, 0, 0, getNames),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 2, 0, 0, 0, 0, setIter),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 2, 0, 0, 0, 0, iterNext),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 3, ImmutableTypeReference("Ljava/lang/String;")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 8, 3, 0, 0, 0, getParam),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 1, 3, 4, 0, 0, mapPut),
            // Wrapped via Collections.unmodifiableMap(v1) -> v5 aliases ID 5
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, unmodMap),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val extractor = UriPatternExtractor(
            ManifestAnalysis("com.example", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        )
        val (regObjectsAt, paramMapIds) = extractor.findQueryParamMapIds(instructions, cfg)

        assertThat(paramMapIds).containsExactly(5)
        assertThat(regObjectsAt[19]?.get(5)).containsExactly(5)
        assertThat(regObjectsAt[19]?.get(0)).containsExactly(0)
    }

    @Test
    fun `FileProviderExtractor skips unlinked XML scan once all manifest authorities are resolved`() {
        val stream = javaClass.getResourceAsStream("/testapp.apk")
            ?: error("testapp.apk missing from test resources")
        val testApk = File.createTempFile("fp-src", ".apk")
        testApk.deleteOnExit()
        stream.use { input -> testApk.outputStream().use { input.copyTo(it) } }

        val (manifestXmlBytes, pathsXmlBytes) = java.util.zip.ZipFile(testApk).use { zf ->
            val m = zf.getInputStream(zf.getEntry("AndroidManifest.xml")).use { it.readBytes() }
            val p = zf.getInputStream(zf.getEntry("res/xml/file_paths.xml")).use { it.readBytes() }
            m to p
        }

        val synthApk = File.createTempFile("fp-synth", ".apk")
        synthApk.deleteOnExit()
        java.util.zip.ZipOutputStream(synthApk.outputStream()).use { zos ->
            zos.putNextEntry(java.util.zip.ZipEntry("res/xml/resolved_empty.xml"))
            zos.write(manifestXmlBytes)
            zos.closeEntry()
            zos.putNextEntry(java.util.zip.ZipEntry("res/xml/unreferenced_paths.xml"))
            zos.write(pathsXmlBytes)
            zos.closeEntry()
        }

        val manifest = ManifestAnalysis(
            packageName = "com.example.fp",
            activities = emptyList(),
            services = emptyList(),
            receivers = emptyList(),
            providers = listOf(
                ProviderComponent(
                    name = "androidx.core.content.FileProvider",
                    authority = "com.example.fp.provider",
                    isExported = false,
                    readPermission = null,
                    writePermission = null,
                    permission = null,
                    grantUriPermissions = true,
                    pathPermissions = emptyList()
                )
            ),
            customPermissions = emptyList()
        )
        val emptyArsc = ArscParser.ArscData(emptyMap(), emptyMap())

        // Case 1: Manifest metadata resolved the sole FileProvider authority -> unreferenced XML must NOT be scanned
        val resolvedManifest = BinaryManifestParser.ParseResult(
            filters = emptyMap(),
            aliasTargets = emptyMap(),
            providerFilePaths = listOf(
                BinaryManifestParser.ProviderFilePathsRef(
                    providerName = "androidx.core.content.FileProvider",
                    authorities = listOf("com.example.fp.provider"),
                    resourceRef = "@0x7f010001",
                    resolvedZipPath = "res/xml/resolved_empty.xml"
                )
            )
        )
        val resolvedExtractor = FileProviderExtractor(manifest)
        resolvedExtractor.processApkResources(listOf(synthApk.absolutePath), emptyArsc, resolvedManifest)
        assertThat(resolvedExtractor.getResults()).isEmpty()

        // Case 2: Manifest metadata missing -> fallback scans unreferenced XML for the unresolved authority
        val unresolvedManifest = BinaryManifestParser.ParseResult(
            filters = emptyMap(),
            aliasTargets = emptyMap(),
            providerFilePaths = emptyList()
        )
        val fallbackExtractor = FileProviderExtractor(manifest)
        fallbackExtractor.processApkResources(listOf(synthApk.absolutePath), emptyArsc, unresolvedManifest)
        assertThat(fallbackExtractor.getResults()).isNotEmpty()
        assertThat(fallbackExtractor.getResults().all { it.authority == "com.example.fp.provider" }).isTrue()
    }

    @Test
    fun `IntentExtraExtractor computeIntentTargets preserves diamond actions and links putExtra before setClass`() {
        val intentInit = ImmutableMethodReference("Landroid/content/Intent;", "<init>", emptyList(), "V")
        val putExtra = ImmutableMethodReference(
            "Landroid/content/Intent;", "putExtra", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/Intent;"
        )
        val setAction = ImmutableMethodReference(
            "Landroid/content/Intent;", "setAction", listOf("Ljava/lang/String;"), "Landroid/content/Intent;"
        )
        val setClass = ImmutableMethodReference(
            "Landroid/content/Intent;", "setClass", listOf("Landroid/content/Context;", "Ljava/lang/Class;"), "Landroid/content/Intent;"
        )

        val instructions = listOf(
            // idx 0 (addr 0, 2u): new-instance v0, Intent
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
            // idx 1 (addr 2, 3u): invoke-direct {v0}, Intent.<init>()V
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, intentInit),
            // idx 2 (addr 5, 2u): const-string v2, "k"
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("k")),
            // idx 3 (addr 7, 3u): putExtra BEFORE setAction / setClass
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 2, 2, 0, 0, putExtra),
            // idx 4 (addr 10, 2u): if-eqz v5, +8 -> addr 18 (idx 8)
            ImmutableInstruction21t(Opcode.IF_EQZ, 5, 8),
            // idx 5 (addr 12, 2u): const-string v3, "ACTION_A"
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("ACTION_A")),
            // idx 6 (addr 14, 3u): invoke-virtual {v0, v3}, setAction
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0, setAction),
            // idx 7 (addr 17, 1u): goto +6 -> addr 23 (idx 10)
            ImmutableInstruction10t(Opcode.GOTO, 6),
            // idx 8 (addr 18, 2u): const-string v3, "ACTION_B"
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("ACTION_B")),
            // idx 9 (addr 20, 3u): invoke-virtual {v0, v3}, setAction
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0, setAction),
            // idx 10 (addr 23, 2u): const-class v4, Lpkg/DestActivity;
            ImmutableInstruction21c(Opcode.CONST_CLASS, 4, ImmutableTypeReference("Lpkg/DestActivity;")),
            // idx 11 (addr 25, 3u): invoke-virtual {v0, v6, v4}, setClass
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 6, 4, 0, 0, setClass),
            // idx 12 (addr 28, 1u): return-void
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val extractor = IntentExtraExtractor(emptyMap(), emptySet())
        val targets = extractor.computeIntentTargets(
            instructions, cfg, cfg.computeStringRegisters(), cfg.computeClassRegisters()
        )

        assertThat(targets[3]?.get(0)).containsExactly(
            IntentExtraExtractor.IntentTargetInfo("Lpkg/DestActivity;", "ACTION_A"),
            IntentExtraExtractor.IntentTargetInfo("Lpkg/DestActivity;", "ACTION_B")
        )
    }

    @Test
    fun `FileProviderExtractor assembleStringBuilder tracks fluent append aliases and rejects conflicting branches`() {
        val sbInit = ImmutableMethodReference("Ljava/lang/StringBuilder;", "<init>", emptyList(), "V")
        val sbAppend = ImmutableMethodReference(
            "Ljava/lang/StringBuilder;", "append", listOf("Ljava/lang/String;"), "Ljava/lang/StringBuilder;"
        )
        val sbToString = ImmutableMethodReference("Ljava/lang/StringBuilder;", "toString", emptyList(), "Ljava/lang/String;")
        val getPkg = ImmutableMethodReference("Landroid/content/Context;", "getPackageName", emptyList(), "Ljava/lang/String;")

        val extractor = FileProviderExtractor(
            ManifestAnalysis("com.example.app", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        )

        // Case A: fluent append() returns reassigned across v0 -> v1 -> v2
        val fluentInstrs = listOf(
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, sbInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getPkg),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0, sbAppend),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference(".fileprovider")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 4, 0, 0, 0, sbAppend),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, sbToString),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val fluentCfg = MethodCFG(fluentInstrs)
        assertThat(
            extractor.assembleStringBuilder(fluentInstrs, fluentCfg, fluentCfg.computeStringRegisters(), 9, 2, "com.example.app")
        ).isEqualTo("com.example.app.fileprovider")

        // Case B: mutually exclusive branches append different suffixes -> must return null, never ".debug.release"
        val branchInstrs = listOf(
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, sbInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getPkg),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0, sbAppend),
            ImmutableInstruction21t(Opcode.IF_EQZ, 6, 8),
            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference(".debug")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 4, 0, 0, 0, sbAppend),
            ImmutableInstruction10t(Opcode.GOTO, 6),
            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference(".release")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 4, 0, 0, 0, sbAppend),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, sbToString),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val branchCfg = MethodCFG(branchInstrs)
        assertThat(
            extractor.assembleStringBuilder(branchInstrs, branchCfg, branchCfg.computeStringRegisters(), 11, 0, "com.example.app")
        ).isNull()
    }

    @Test
    fun `DexUtils extractStringArray follows move-object aliases and orders by array slot index`() {
        val instructions = listOf(
            ImmutableInstruction11n(Opcode.CONST_4, 5, 2),
            ImmutableInstruction22c(Opcode.NEW_ARRAY, 0, 5, ImmutableTypeReference("[Ljava/lang/String;")),
            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 1, 0),
            // Write slot 1 first via alias v1
            ImmutableInstruction11n(Opcode.CONST_4, 2, 1),
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("second")),
            ImmutableInstruction23x(Opcode.APUT_OBJECT, 3, 1, 2),
            // Write slot 0 second via original v0
            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("first")),
            ImmutableInstruction23x(Opcode.APUT_OBJECT, 3, 0, 2),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val elems = DexUtils.extractStringArray(instructions, cfg, cfg.computeStringRegisters(), 9, 1)
        assertThat(elems).containsExactly("first", "second").inOrder()
    }

    @Test
    fun `SecurityPatternDetector propagates taint across 6-argument invoke-range calls`() {
        val getLastSeg = ImmutableMethodReference(
            "Landroid/net/Uri;", "getLastPathSegment", emptyList(), "Ljava/lang/String;"
        )
        val stringsKtCall = ImmutableMethodReference(
            "Lkotlin/text/StringsKt;",
            "replace\$default",
            listOf("Ljava/lang/String;", "Ljava/lang/String;", "Ljava/lang/String;", "Z", "I", "Ljava/lang/Object;"),
            "Ljava/lang/String;"
        )
        val fileInit = ImmutableMethodReference("Ljava/io/File;", "<init>", listOf("Ljava/lang/String;"), "V")

        val instructions = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 8, 0, 0, 0, 0, getLastSeg),
            // Tainted value placed in v5 = 6th argument slot (index 5) of invoke-static/range {v0..v5}
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
            ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 0, 6, stringsKtCall),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 6),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 7, ImmutableTypeReference("Ljava/io/File;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 7, 6, 0, 0, 0, fileInit),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val detector = SecurityPatternDetector(emptyMap())
        detector.processMethod("Lcom/example/Prov;", "openFile", instructions, isProvider = true)
        assertThat(detector.getResults().map { it.category }).containsExactly("PATH_TRAVERSAL")
    }

    @Test
    fun `UrlExtractor processOkHttpUrlBuilder preserves diamond hosts and common conflicted path prefix`() {
        val initRef = ImmutableMethodReference("Lokhttp3/HttpUrl\$Builder;", "<init>", emptyList(), "V")
        val schemeRef = ImmutableMethodReference(
            "Lokhttp3/HttpUrl\$Builder;", "scheme", listOf("Ljava/lang/String;"), "Lokhttp3/HttpUrl\$Builder;"
        )
        val hostRef = ImmutableMethodReference(
            "Lokhttp3/HttpUrl\$Builder;", "host", listOf("Ljava/lang/String;"), "Lokhttp3/HttpUrl\$Builder;"
        )
        val segRef = ImmutableMethodReference(
            "Lokhttp3/HttpUrl\$Builder;", "addPathSegment", listOf("Ljava/lang/String;"), "Lokhttp3/HttpUrl\$Builder;"
        )
        val buildRef = ImmutableMethodReference("Lokhttp3/HttpUrl\$Builder;", "build", emptyList(), "Lokhttp3/HttpUrl;")

        val instructions = listOf(
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lokhttp3/HttpUrl\$Builder;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, initRef),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("https")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, schemeRef),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("v1")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, segRef),
            ImmutableInstruction21t(Opcode.IF_EQZ, 5, 13),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("alpha.example.com")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, hostRef),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("users")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, segRef),
            ImmutableInstruction10t(Opcode.GOTO, 11),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("beta.example.com")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, hostRef),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("orders")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, segRef),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, buildRef),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val cfg = MethodCFG(instructions)
        val extractor = UrlExtractor(emptyMap())
        extractor.processOkHttpUrlBuilder(
            instructions, cfg.successors, cfg.computeStringRegisters(), cfg.computeIntRegisters(), "Lcom/example/Client;"
        )
        assertThat(extractor.getResults().map { it.fullUrl }).containsExactly(
            "https://alpha.example.com/v1/{segment}",
            "https://beta.example.com/v1/{segment}"
        )
    }

    // ==================== Synthetic resources.arsc builder ====================

    private data class EntrySpec(
        val entryIndex: Int,
        val keyIndex: Int,
        val dataType: Int,
        val data: Int,
        val compact: Boolean = false
    )

    private data class TypeSpec(
        val typeId: Int,
        val flags: Int,
        val language: String,
        val entries: List<EntrySpec>
    )

    private fun buildSyntheticArsc(
        globalStrings: List<String>,
        typeNames: List<String>,
        keyNames: List<String>,
        types: List<TypeSpec>
    ): ByteArray {
        val globalPool = buildStringPoolChunk(globalStrings)
        val typePool = buildStringPoolChunk(typeNames)
        val keyPool = buildStringPoolChunk(keyNames)
        val typeChunks = types.map { buildTypeChunk(it) }

        val pkgHeaderSize = 288
        val pkgBody = ByteArrayOutputStream().apply {
            write(typePool)
            write(keyPool)
            for (tc in typeChunks) write(tc)
        }.toByteArray()
        val pkgTotalSize = pkgHeaderSize + pkgBody.size

        val pkgBuf = ByteBuffer.allocate(pkgTotalSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0200) // RES_TABLE_PACKAGE_TYPE
            putShort(pkgHeaderSize.toShort())
            putInt(pkgTotalSize)
            putInt(0x7f) // package id
            // 128 UTF-16LE chars (256 bytes) package name
            val nameBytes = ByteArray(256)
            "com.example.test".forEachIndexed { idx, c ->
                nameBytes[idx * 2] = c.code.toByte()
            }
            put(nameBytes)
            putInt(pkgHeaderSize) // typeStrings offset from package start
            putInt(typeNames.size) // lastPublicType
            putInt(pkgHeaderSize + typePool.size) // keyStrings offset from package start
            putInt(keyNames.size) // lastPublicKey
            putInt(0) // typeIdOffset
            put(pkgBody)
        }.array()

        val tableHeaderSize = 12
        val tableTotalSize = tableHeaderSize + globalPool.size + pkgBuf.size
        return ByteBuffer.allocate(tableTotalSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0002) // RES_TABLE_TYPE
            putShort(tableHeaderSize.toShort())
            putInt(tableTotalSize)
            putInt(1) // packageCount
            put(globalPool)
            put(pkgBuf)
        }.array()
    }

    private fun buildStringPoolChunk(strings: List<String>): ByteArray {
        val offsets = IntArray(strings.size)
        val strData = ByteArrayOutputStream()
        for ((idx, s) in strings.withIndex()) {
            offsets[idx] = strData.size()
            val utf8 = s.toByteArray(Charsets.UTF_8)
            strData.write(s.length)
            strData.write(utf8.size)
            strData.write(utf8)
            strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val strBytes = strData.toByteArray()

        val headerSize = 28
        val stringsStart = headerSize + strings.size * 4
        val chunkSize = stringsStart + strBytes.size

        return ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0001) // RES_STRING_POOL_TYPE
            putShort(headerSize.toShort())
            putInt(chunkSize)
            putInt(strings.size)
            putInt(0) // styleCount
            putInt(0x00000100) // UTF-8 flag
            putInt(stringsStart)
            putInt(0) // stylesStart
            for (off in offsets) putInt(off)
            put(strBytes)
        }.array()
    }

    private fun buildTypeChunk(spec: TypeSpec): ByteArray {
        val isSparse = (spec.flags and 0x01) != 0
        val isOffset16 = (spec.flags and 0x02) != 0
        val entryCount = if (isSparse) {
            spec.entries.size
        } else {
            (spec.entries.maxOfOrNull { it.entryIndex } ?: -1) + 1
        }

        val entriesStream = ByteArrayOutputStream()
        val entryOffsets = mutableMapOf<Int, Int>()
        for (e in spec.entries) {
            while (entriesStream.size() % 4 != 0) entriesStream.write(0)
            entryOffsets[e.entryIndex] = entriesStream.size()
            if (e.compact) {
                val buf = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putShort(e.keyIndex.toShort())
                    putShort((0x0008 or ((e.dataType and 0xff) shl 8)).toShort())
                    putInt(e.data)
                }.array()
                entriesStream.write(buf)
            } else {
                val buf = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
                    putShort(8) // entry header size
                    putShort(0) // flags
                    putInt(e.keyIndex)
                    putShort(8) // Res_value size
                    put(0) // res0
                    put(e.dataType.toByte())
                    putInt(e.data)
                }.array()
                entriesStream.write(buf)
            }
        }
        val entryBytes = entriesStream.toByteArray()

        val offsetTable = ByteArrayOutputStream()
        if (isSparse) {
            val bb = ByteBuffer.allocate(spec.entries.size * 4).order(ByteOrder.LITTLE_ENDIAN)
            for (e in spec.entries) {
                bb.putShort(e.entryIndex.toShort())
                bb.putShort((entryOffsets[e.entryIndex]!! / 4).toShort())
            }
            offsetTable.write(bb.array())
        } else if (isOffset16) {
            val bb = ByteBuffer.allocate(entryCount * 2).order(ByteOrder.LITTLE_ENDIAN)
            for (idx in 0 until entryCount) {
                val off = entryOffsets[idx]
                bb.putShort(if (off == null) 0xFFFF.toShort() else (off / 4).toShort())
            }
            offsetTable.write(bb.array())
            while (offsetTable.size() % 4 != 0) offsetTable.write(0)
        } else {
            val bb = ByteBuffer.allocate(entryCount * 4).order(ByteOrder.LITTLE_ENDIAN)
            for (idx in 0 until entryCount) {
                val off = entryOffsets[idx]
                bb.putInt(off ?: -1)
            }
            offsetTable.write(bb.array())
        }
        val offsetBytes = offsetTable.toByteArray()

        val configSize = 64
        val headerSize = 20 + configSize
        val entriesStart = headerSize + offsetBytes.size
        val chunkSize = entriesStart + entryBytes.size

        return ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0201) // RES_TABLE_TYPE_TYPE
            putShort(headerSize.toShort())
            putInt(chunkSize)
            put(spec.typeId.toByte())
            put(spec.flags.toByte())
            putShort(0) // reserved
            putInt(entryCount)
            putInt(entriesStart)
            // ResTable_config (64 bytes): size at +0, language[2] at +8..+9
            val cfg = ByteArray(configSize)
            ByteBuffer.wrap(cfg).order(ByteOrder.LITTLE_ENDIAN).putInt(0, configSize)
            if (spec.language.length == 2) {
                cfg[8] = spec.language[0].code.toByte()
                cfg[9] = spec.language[1].code.toByte()
            }
            put(cfg)
            put(offsetBytes)
            put(entryBytes)
        }.array()
    }

    companion object {
        private const val TYPE_REFERENCE = 0x01
        private const val TYPE_STRING = 0x03
    }
}
