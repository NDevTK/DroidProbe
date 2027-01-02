package com.droidprobe.app.analysis

import com.droidprobe.app.analysis.dex.DexAnalyzer
import com.droidprobe.app.analysis.engine.ChannelStore
import com.droidprobe.app.analysis.engine.DomainOps
import com.droidprobe.app.analysis.engine.DoubleRange
import com.droidprobe.app.analysis.engine.HeapObj
import com.droidprobe.app.analysis.engine.ModelOutcome
import com.droidprobe.app.analysis.engine.Nullness
import com.droidprobe.app.analysis.engine.ObjFlags
import com.droidprobe.app.analysis.engine.PathCryptoState
import com.droidprobe.app.analysis.engine.PathIvSite
import com.droidprobe.app.analysis.engine.PathSslSocketSite
import com.droidprobe.app.analysis.engine.PathWebSettingsSite
import com.droidprobe.app.analysis.engine.PersistentIntMap
import com.droidprobe.app.analysis.engine.RegFile
import com.droidprobe.app.analysis.engine.RuntimeModels
import com.droidprobe.app.analysis.engine.SummaryMemoizer
import com.droidprobe.app.analysis.engine.SymVal
import com.droidprobe.app.analysis.engine.TaintBits
import com.droidprobe.app.analysis.ir.ArithOp
import com.droidprobe.app.analysis.ir.CmpCond
import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.analysis.ir.IrCfg
import com.droidprobe.app.analysis.ir.IrInstr
import com.droidprobe.app.analysis.ir.IrOp
import com.droidprobe.app.analysis.observers.ApkResourceContext
import com.droidprobe.app.analysis.observers.DataAndApiObserver
import com.droidprobe.app.analysis.observers.ObserverEvent
import com.droidprobe.app.analysis.observers.SecurityFindingObserver
import com.droidprobe.app.data.model.ApiEndpoint
import com.droidprobe.app.data.model.CrossAppActivityAffinity
import com.droidprobe.app.data.model.CrossAppGenericActionTarget
import com.droidprobe.app.data.model.CrossAppOutgoingIntent
import com.droidprobe.app.data.model.CrossAppSummary
import com.droidprobe.app.data.model.DexAnalysis
import com.droidprobe.app.data.model.ExportedComponent
import com.droidprobe.app.data.model.IntentFilterInfo
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.OutgoingIntentInfo
import com.droidprobe.app.data.model.ProviderComponent
import com.droidprobe.app.interaction.ApiSpecFetcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

class UnifiedEngineUnitTest {

    @Test
    fun `PersistentIntMap supports O(1) immutable forking, unbounded exact indices, and structural equality`() {
        var m1 = PersistentIntMap.empty<String>()
        for (i in 0 until 200) {
            m1 = m1.put(i, "v$i")
        }
        assertEquals(200, m1.size)
        assertEquals("v0", m1[0])
        assertEquals("v199", m1[199])
        assertNull(m1[200])

        // Fork m1 into two independent path states without mutating m1
        val branchA = m1.put(42, "branchA").put(5000, "sparseA")
        val branchB = m1.put(42, "branchB").put(5000, "sparseB")

        assertEquals("v42", m1[42])
        assertNull(m1[5000])
        assertEquals("branchA", branchA[42])
        assertEquals("sparseA", branchA[5000])
        assertEquals("branchB", branchB[42])
        assertEquals("sparseB", branchB[5000])
        assertNotEquals(branchA, branchB)

        // Structural equality & hashCode match across independently constructed maps
        var m2 = PersistentIntMap.empty<String>()
        for (i in 199 downTo 0) {
            m2 = m2.put(i, "v$i")
        }
        assertEquals(m1, m2)
        assertEquals(m1.hashCode(), m2.hashCode())
    }

    @Test
    fun `IntMinHeap pops in strict priority order and deduplicates`() {
        val priorities = intArrayOf(30, 10, 20, 5, 25)
        val heap = IrCfg.IntMinHeap(priorities)
        assertTrue(heap.add(0))
        assertTrue(heap.add(1))
        assertFalse(heap.add(1)) // dedup
        assertTrue(heap.add(3))
        assertTrue(heap.add(2))
        assertTrue(heap.add(4))

        val popped = buildList {
            while (heap.isNotEmpty()) add(heap.poll())
        }
        assertEquals(listOf(3, 1, 2, 4, 0), popped)
    }

    @Test
    fun `IrCfg builds exact normal vs exception successors and block leaders`() {
        val instrs = arrayOf(
            IrInstr(IrOp.CONST_INT, regA = 0, longLit = 1L),
            IrInstr(IrOp.IF_ZERO, regA = 0, targetIdx = 3),
            IrInstr(IrOp.GOTO, targetIdx = 4),
            IrInstr(IrOp.CONST_INT, regA = 1, longLit = 2L),
            IrInstr(IrOp.RETURN_VOID)
        )
        val cfg = IrCfg(instrs, emptyList(), emptyList())
        assertEquals(listOf(1), cfg.normalSuccessors[0].toList())
        assertEquals(listOf(2, 3), cfg.normalSuccessors[1].toList())
        assertEquals(listOf(4), cfg.normalSuccessors[2].toList())
        assertEquals(listOf(4), cfg.normalSuccessors[3].toList())
        assertTrue(cfg.normalSuccessors[4].isEmpty())
        assertTrue(cfg.isBlockLeader[0])
        assertTrue(cfg.isBlockLeader[3])
        assertTrue(cfg.isBlockLeader[4])
    }

    @Test
    fun `SymVal and HeapObj remain exact and un-widened with unbounded array elements`() {
        var elems = PersistentIntMap.empty<SymVal>()
        for (i in 0..100) {
            elems = elems.put(i, SymVal.strConst("elem_$i", if (i == 99) TaintBits.SENSITIVE_DEVICE_ID else 0L))
        }
        val arr = HeapObj(concreteClassId = 1, arrayElems = elems, arrayLength = 101)
        val heap = PersistentIntMap.empty<HeapObj>().put(1, arr)

        // Exact element at index > 32 (zero smashing cap!)
        val e99 = arr.arrayElems[99]
        val e50 = arr.arrayElems[50]
        assertEquals("elem_99", DomainOps.stringOf(e99, heap))
        assertTrue(TaintBits.hasSensitiveData(DomainOps.combinedTaint(e99, heap)))
        assertEquals("elem_50", DomainOps.stringOf(e50, heap))
        assertFalse(TaintBits.hasSensitiveData(DomainOps.combinedTaint(e50, heap)))

        // Exact integer arithmetic and bounded mathematical range comparison (no widening)
        val sum = DomainOps.evalBinary(ArithOp.ADD_INT, SymVal.intConst(40), SymVal.intConst(2))
        assertEquals(42L, sum.intVal)
        val randRange = SymVal.intRange(0L, 9L)
        assertEquals(true, DomainOps.evalIfCmp(CmpCond.LT, 0, 1, randRange, SymVal.intConst(10L)))
        assertEquals(false, DomainOps.evalIfCmp(CmpCond.GE, 0, 1, randRange, SymVal.intConst(10L)))
        assertNull(DomainOps.evalIfCmp(CmpCond.EQ, 0, 1, randRange, SymVal.intConst(5L)))
    }

    @Test
    fun `ChannelStore stores exact distinct flattened facts and wakes continuations only on new facts`() {
        val channels = ChannelStore()
        val key = ChannelStore.prefKey("prefs", "token")
        val reader1 = object : ChannelStore.ReaderContinuation {}

        assertTrue(channels.registerReader(key, reader1).isEmpty())

        val heap = PersistentIntMap.empty<HeapObj>().put(
            7,
            HeapObj(
                concreteClassId = 1,
                stringContent = "secret_value",
                taint = TaintBits.SENSITIVE_CREDENTIAL,
                sourceTags = setOf("AccountManager.getPassword()")
            )
        )

        // First publish wakes reader1 with flattened heap-independent ChannelFact
        val pub1 = channels.publish(key, SymVal.obj(7), heap)
        assertNotNull(pub1)
        assertEquals(0, pub1!!.factIndex)
        assertEquals(listOf(reader1), pub1.readers)
        assertEquals(-1, pub1.fact.value.objId)
        assertEquals("secret_value", pub1.fact.value.strVal)
        assertTrue((pub1.fact.value.taint and TaintBits.SENSITIVE_CREDENTIAL) != 0L)

        // Identical publish returns null (exact dedup, zero duplicate wakeup)
        assertNull(channels.publish(key, SymVal.obj(7), heap))

        // Distinct second fact wakes reader1 without joining/widening with fact 1
        val pub2 = channels.publish(key, SymVal.strConst("other_value"), heap)
        assertNotNull(pub2)
        assertEquals(1, pub2!!.factIndex)
        assertEquals(listOf(reader1), pub2.readers)
        val allFacts = channels.readFacts(key)
        assertEquals(2, allFacts.size)
        assertEquals(setOf("secret_value", "other_value"), allFacts.mapNotNull { it.value.strVal }.toSet())
    }

    @Test
    fun `DexBytecodeSource interns dense Int IDs and decodes IR lazily`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue("Expected testapp.apk at ${apk.absolutePath}", apk.exists())

        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        assertTrue(source.dexClassIds.isNotEmpty())
        var rawStringCount = 0
        source.forEachRawDexString { rawStringCount++ }
        assertTrue(rawStringCount > 0)

        val cid = source.classIdOf("Lcom/droidprobe/testapp/activities/ValueScanActivity;")
        assertTrue(cid >= 0)
        assertTrue(source.isDefinedInDex(cid))
        assertTrue(source.isSubclassOf(cid, "Landroid/app/Activity;"))

        val meta = source.classMeta(cid)
        val onCreateId = meta.methodIds.first { source.methodMeta(it).name == "onCreate" }
        val ir = source.decodeMethod(onCreateId)
        assertNotNull(ir)
        assertTrue(ir!!.instructions.isNotEmpty())
        assertEquals(ir.instructions.size, ir.cfg.size)
    }

    @Test
    fun `SecurityAnalyzer analyzeCrossApp links verified IPC and detects privilege boundaries without false generic edges`() {
        val selfManifest = ManifestAnalysis(
            packageName = "com.example.hub",
            activities = listOf(
                ExportedComponent(
                    name = "com.example.hub.ProxyActivity",
                    isExported = true,
                    permission = null,
                    intentFilters = listOf(
                        IntentFilterInfo(
                            actions = listOf("com.example.hub.ACTION_OPEN"),
                            categories = listOf("android.intent.category.DEFAULT"),
                            dataSchemes = emptyList(),
                            dataAuthorities = emptyList(),
                            dataPaths = emptyList(),
                            mimeTypes = emptyList()
                        )
                    )
                ),
                ExportedComponent(
                    name = "com.example.hub.PrivilegedActivity",
                    isExported = true,
                    permission = "com.example.hub.PERM_ADMIN",
                    intentFilters = emptyList()
                )
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = listOf(
                ProviderComponent(
                    name = "com.example.hub.SecretProvider",
                    authority = "com.example.hub.secret",
                    isExported = true,
                    permission = "com.example.hub.PERM_ADMIN",
                    readPermission = null,
                    writePermission = null,
                    grantUriPermissions = false,
                    pathPermissions = emptyList()
                )
            ),
            customPermissions = listOf("com.example.hub.PERM_ADMIN")
        )

        val selfDex = DexAnalysis(
            packageName = "com.example.hub",
            contentProviderUris = emptyList(),
            intentExtras = emptyList(),
            fileProviderPaths = emptyList(),
            rawContentUriStrings = emptyList(),
            outgoingIntents = listOf(
                OutgoingIntentInfo(
                    sourceClass = "Lcom/example/hub/ProxyActivity;",
                    sourceMethod = "onCreate",
                    launchMethod = "startActivity",
                    targetPackage = "com.example.worker",
                    targetComponent = "com.example.worker.RunActivity",
                    action = "com.example.worker.ACTION_RUN",
                    carriesIncomingData = true,
                    sourceExportedComponent = "com.example.hub.ProxyActivity"
                ),
                OutgoingIntentInfo(
                    sourceClass = "Lcom/example/hub/ProxyActivity;",
                    sourceMethod = "share",
                    launchMethod = "startActivity",
                    action = "android.intent.action.SEND",
                    extraKeys = listOf("android.intent.extra.TEXT"),
                    mimeType = "text/plain"
                )
            )
        )

        val workerSummary = CrossAppSummary(
            packageName = "com.example.worker",
            appName = "Worker",
            requestedPermissions = listOf("com.example.hub.PERM_ADMIN"),
            exportedCustomActions = listOf("com.example.worker.ACTION_RUN"),
            outgoingIntents = listOf(
                CrossAppOutgoingIntent(
                    sourceClass = "Lcom/example/worker/ExposedHelper;",
                    sourceExportedComponent = "com.example.worker.ExposedHelper",
                    launchMethod = "startActivity",
                    targetPackage = "com.example.hub",
                    targetComponent = "com.example.hub.PrivilegedActivity"
                )
            ),
            activityAffinities = listOf(
                CrossAppActivityAffinity(
                    activityName = "com.example.worker.HijackActivity",
                    taskAffinity = "com.example.hub",
                    isExplicitCustom = true,
                    allowTaskReparenting = true
                )
            )
        )

        val unrelatedShareApp = CrossAppSummary(
            packageName = "com.example.notes",
            appName = "Notes",
            exportedGenericActionTargets = listOf(
                CrossAppGenericActionTarget(
                    componentName = "com.example.notes.ShareReceiver",
                    actions = listOf("android.intent.action.SEND"),
                    mimeTypes = listOf("text/plain"),
                    customExtraKeys = listOf("notes_custom_folder_id")
                )
            )
        )

        val res = SecurityAnalyzer().analyzeCrossApp(selfManifest, selfDex, listOf(workerSummary, unrelatedShareApp))

        assertTrue(res.ipcLinks.any { it.direction == "OUTBOUND_INTENT" && it.otherPackage == "com.example.worker" })
        assertTrue(res.ipcLinks.any { it.direction == "INBOUND_INTENT" && it.otherPackage == "com.example.worker" })
        assertFalse(res.ipcLinks.any { it.otherPackage == "com.example.notes" })

        val categories = res.warnings.map { it.category }.toSet()
        assertTrue("CROSS_APP_REDIRECT_CHAIN" in categories)
        assertTrue("CROSS_APP_PERMISSION_BYPASS" in categories)
        assertTrue("CROSS_APP_TASK_HIJACKING" in categories)
    }

    @Test
    fun `DomainOps evaluates IEEE-754 DoubleRange comparisons and branch refinement accurately`() {
        val unitRand = SymVal(
            nullness = Nullness.NON_NULL,
            fpRange = DoubleRange(0.0, 1.0, minExclusive = false, maxExclusive = true)
        )
        val zero = SymVal.intConst(java.lang.Double.doubleToRawLongBits(0.0))
        val half = SymVal.intConst(java.lang.Double.doubleToRawLongBits(0.5))
        val one = SymVal.intConst(java.lang.Double.doubleToRawLongBits(1.0))

        // [0.0, 1.0) is strictly less than 1.0 and >= 0.0
        assertEquals(-1L, DomainOps.evalBinary(ArithOp.CMPG_DOUBLE, unitRand, one).intVal)
        val cmpZero = DomainOps.evalBinary(ArithOp.CMPL_DOUBLE, unitRand, zero)
        assertNull(cmpZero.intVal)
        assertEquals(0L, cmpZero.intMin)
        assertEquals(1L, cmpZero.intMax)

        // [0.0, 1.0) vs 0.5 is indeterminate until refined by branch condition
        val cmpHalf = DomainOps.evalBinary(ArithOp.CMPG_DOUBLE, unitRand, half)
        assertNull(cmpHalf.intVal)
        assertEquals(-1L, cmpHalf.intMin)
        assertEquals(1L, cmpHalf.intMax)

        val regs = RegFile(arrayOf(unitRand, half))
        val ltHalf = DomainOps.refineCmpOrigin(regs, CmpCond.LT, ArithOp.CMPG_DOUBLE, 0, 1)
        val ltRange = ltHalf[0]?.fpRange
        assertNotNull(ltRange)
        assertEquals(0.0, ltRange!!.min, 0.0)
        assertEquals(0.5, ltRange.max, 0.0)
        assertTrue(ltRange.maxExclusive)
        assertEquals(-1L, DomainOps.evalBinary(ArithOp.CMPG_DOUBLE, ltHalf[0]!!, half).intVal)

        val gtHalf = DomainOps.refineCmpOrigin(regs, CmpCond.GT, ArithOp.CMPL_DOUBLE, 0, 1)
        val gtRange = gtHalf[0]?.fpRange
        assertNotNull(gtRange)
        assertEquals(0.5, gtRange!!.min, 0.0)
        assertTrue(gtRange.minExclusive)
        assertEquals(1.0, gtRange.max, 0.0)
        assertEquals(1L, DomainOps.evalBinary(ArithOp.CMPL_DOUBLE, gtHalf[0]!!, half).intVal)
    }

    @Test
    fun `SummaryMemoizer extractTemplate rejects pre-existing external object references to preserve identity`() {
        val heap = PersistentIntMap.empty<HeapObj>()
            .put(1, HeapObj(concreteClassId = 10)) // receiver `this`
            .put(2, HeapObj(concreteClassId = 20)) // pre-existing external object (< entryNextAllocId)
            .put(5, HeapObj(concreteClassId = 30)) // freshly allocated inside callee (>= entryNextAllocId)

        // Returning or storing a pre-existing non-this object must abort template extraction
        assertNull(
            SummaryMemoizer.extractTemplate(
                heap = heap,
                pinnedThisObjId = 1,
                returnVal = SymVal.obj(2),
                thisFieldsWritten = emptyMap(),
                writtenStatics = emptyList(),
                entryNextAllocId = 5
            )
        )
        assertNull(
            SummaryMemoizer.extractTemplate(
                heap = heap,
                pinnedThisObjId = 1,
                returnVal = SymVal.UNKNOWN,
                thisFieldsWritten = mapOf("cached" to SymVal.obj(2)),
                writtenStatics = emptyList(),
                entryNextAllocId = 5
            )
        )

        // Returning pinned `this` or a newly allocated object succeeds cleanly
        val selfTpl = SummaryMemoizer.extractTemplate(
            heap = heap,
            pinnedThisObjId = 1,
            returnVal = SymVal.obj(1),
            thisFieldsWritten = mapOf("fresh" to SymVal.obj(5)),
            writtenStatics = emptyList(),
            entryNextAllocId = 5
        )
        assertNotNull(selfTpl)
        assertEquals(SummaryMemoizer.TEMPLATE_THIS_ID, selfTpl!!.returnVal.objId)
        assertEquals(0, selfTpl.thisFieldsWritten["fresh"]?.objId)
        assertEquals(1, selfTpl.templateObjs.size)
        assertEquals(30, selfTpl.templateObjs[0].concreteClassId)
    }

    @Test
    fun `ChannelStore scopes fields by ownerScopeId, preserves FRESH_LOCAL_NEW scalars and exact typed lists, and strips PREINIT_CONSTRUCTED`() {
        val channels = ChannelStore()
        val keyCompA = ChannelStore.fieldKey(fieldId = 10, receiverClassId = 20, ownerScopeId = 100)
        val keyCompB = ChannelStore.fieldKey(fieldId = 10, receiverClassId = 20, ownerScopeId = 200)
        assertNotEquals(keyCompA, keyCompB)

        val elemObj = HeapObj(concreteClassId = 77, stringContent = "item")
        val nestedObj = HeapObj(concreteClassId = 88)
        val mapObj = HeapObj(
            concreteClassId = 55,
            flags = ObjFlags.FRESH_LOCAL_NEW or ObjFlags.PREINIT_CONSTRUCTED,
            fields = mapOf(
                "mSize" to SymVal.intConst(0L),
                "\$internal" to SymVal.intConst(99L),
                "nested" to SymVal.obj(3)
            ),
            listEntries = listOf(SymVal.obj(2)),
            listUnknown = null
        )
        val heap = PersistentIntMap.empty<HeapObj>()
            .put(1, mapObj)
            .put(2, elemObj)
            .put(3, nestedObj)

        val pub = channels.publish(keyCompA, SymVal.obj(1), heap)
        assertNotNull(pub)
        val fact = pub!!.fact
        assertEquals(0, fact.flags and ObjFlags.PREINIT_CONSTRUCTED)
        assertEquals(ObjFlags.FRESH_LOCAL_NEW, fact.flags and ObjFlags.FRESH_LOCAL_NEW)
        assertEquals(0L, fact.fields["mSize"]?.intVal)
        assertNull(fact.fields["\$internal"])
        assertNull(fact.fields["nested"])
        assertTrue(fact.hasExactList)
        assertEquals(1, fact.listEntries.size)
        assertEquals("item", fact.listEntries[0].value.strVal)
        assertEquals(77, fact.listEntries[0].concreteClassId)
        assertTrue(channels.readFacts(keyCompB).isEmpty())

        // Reactive activity-result bounce tracking
        channels.recordActivityResultSentExtra(callerClassId = 1, targetClassId = 2, extraKey = "secret")
        assertFalse(channels.doesActivityResultBounceIncoming(2))
        channels.recordActivityResultBouncesIncoming(2)
        assertTrue(channels.doesActivityResultBounceIncoming(2))
        assertEquals(setOf(1 to "secret"), channels.activityResultSentExtrasFor(2))
        assertNotEquals(
            ChannelStore.activityTargetResultKey(2, "secret"),
            ChannelStore.activityCallExtraKey(1, 2, "secret")
        )
    }

    @Test
    fun `OutgoingIntentInfo preserves sourceComponent and categories for intra-app ICC resolution`() {
        val intent = OutgoingIntentInfo(
            sourceClass = "Lcom/example/app/Utils;",
            sourceMethod = "startIntent",
            launchMethod = "startActivity",
            action = "action.first.ctx",
            categories = listOf("category.ctx"),
            extraKeys = listOf("payload"),
            sourceComponent = "com.example.app.Source3WithCtx"
        )
        assertEquals("com.example.app.Source3WithCtx", intent.sourceComponent)
        assertEquals(listOf("category.ctx"), intent.categories)
        assertEquals("action.first.ctx", intent.action)
    }

    @Test
    fun `PersistentIntMap forEachUpdatedSince reports only changed existing keys and skips shared or new subtrees`() {
        var base = PersistentIntMap.empty<String>()
        for (i in 0 until 128) base = base.put(i, "v$i")

        val updated = base
            .put(5, "v5_changed")
            .put(64, "v64_changed")
            .put(127, "v127") // identical value, must NOT be reported
            .put(500, "brand_new") // newly inserted key, must NOT be reported

        val diffs = HashMap<Int, Pair<String, String>>()
        updated.forEachUpdatedSince(base) { k, oldV, newV ->
            diffs[k] = oldV to newV
        }
        assertEquals(
            mapOf(
                5 to ("v5" to "v5_changed"),
                64 to ("v64" to "v64_changed")
            ),
            diffs
        )

        // Identical map reference produces zero diff callbacks
        var count = 0
        base.forEachUpdatedSince(base) { _, _, _ -> count++ }
        assertEquals(0, count)
    }

    @Test
    fun `SummaryMemoizer preserves static singleton identity via staticRefFids and validates caller statics`() {
        val heap = PersistentIntMap.empty<HeapObj>()
            .put(1, HeapObj(concreteClassId = 10)) // receiver `this`
            .put(2, HeapObj(concreteClassId = 20, stringContent = "ENUM_SINGLETON")) // pre-existing static singleton
            .put(5, HeapObj(concreteClassId = 30, fields = mapOf("mode" to SymVal.obj(2)))) // fresh wrapper holding static ref
        val statics = PersistentIntMap.empty<SymVal>().put(77, SymVal.obj(2))

        val tpl = SummaryMemoizer.extractTemplate(
            heap = heap,
            pinnedThisObjId = 1,
            returnVal = SymVal.obj(5),
            thisFieldsWritten = mapOf("singleton" to SymVal.obj(2)),
            writtenStatics = emptyList(),
            entryNextAllocId = 5,
            statics = statics
        )
        assertNotNull(tpl)
        assertEquals(listOf(77), tpl!!.staticRefFids.toList())
        assertEquals(1, tpl.templateObjs.size) // singleton (id 2) was NOT cloned

        // Instantiate in a caller whose static field 77 holds objId 99
        val callerHeap = PersistentIntMap.empty<HeapObj>()
            .put(10, HeapObj(concreteClassId = 10))
            .put(99, HeapObj(concreteClassId = 20, stringContent = "ENUM_SINGLETON"))
        val callerStatics = PersistentIntMap.empty<SymVal>().put(77, SymVal.obj(99))
        val inst = SummaryMemoizer.instantiateTemplate(
            baseHeap = callerHeap,
            baseStatics = callerStatics,
            baseNextAllocId = 200,
            callerThisObjId = 10,
            returnVal = tpl.returnVal,
            thisFieldsWritten = tpl.thisFieldsWritten,
            writtenStatics = tpl.writtenStatics,
            templateObjs = tpl.templateObjs,
            staticRefFids = tpl.staticRefFids
        )
        assertEquals(200, inst.returnVal.objId)
        assertEquals(99, inst.heap[200]?.fields?.get("mode")?.objId)
        assertEquals(99, inst.heap[10]?.fields?.get("singleton")?.objId)
        assertEquals(201, inst.nextAllocId)

        // matchesCaller verifies static singleton presence in caller's statics & heap
        val apk = File("src/test/resources/testapp.apk")
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val summary = SummaryMemoizer.MethodReturnSummary(
            dispatchedSigs = IntArray(0),
            expectedTargets = IntArray(0),
            instanceOfClassIds = IntArray(0),
            instanceOfExpected = BooleanArray(0),
            returnVal = tpl.returnVal,
            thisFieldsWritten = tpl.thisFieldsWritten,
            writtenStatics = tpl.writtenStatics,
            templateObjs = tpl.templateObjs,
            staticRefFids = tpl.staticRefFids,
            initClasses = IntArray(0),
            fpHi = 1L,
            fpLo = 2L
        )
        assertTrue(summary.matchesCaller(source, -1, callerStatics, callerHeap))
        assertFalse(summary.matchesCaller(source, -1, PersistentIntMap.empty(), callerHeap))
        assertFalse(summary.matchesCaller(source, -1, callerStatics, PersistentIntMap.empty()))
    }

    @Test
    fun `DomainOps refines boolean and char predicates accurately while preserving sensitive data taint`() {
        // Boolean [0, 1] refined by != 0 becomes exact 1L; == 0 becomes exact 0L
        val boolRegs = RegFile(arrayOf(SymVal.BOOL_UNKNOWN))
        assertEquals(1L, DomainOps.refineIntZero(boolRegs, CmpCond.NE, 0, SymVal.BOOL_UNKNOWN)[0]?.intVal)
        assertEquals(0L, DomainOps.refineIntZero(boolRegs, CmpCond.EQ, 0, SymVal.BOOL_UNKNOWN)[0]?.intVal)

        // Endpoint narrowing on NE: [0, 2] != 0 -> [1, 2]; [1, 2] != 2 -> exact 1L
        val rangeVal = SymVal.intRange(0L, 2L)
        val r1 = DomainOps.refineIntCmp(RegFile(arrayOf(rangeVal, SymVal.intConst(0L))), CmpCond.NE, 0, rangeVal, 1, SymVal.intConst(0L))
        assertEquals(1L, r1[0]?.intMin)
        assertEquals(2L, r1[0]?.intMax)
        val r2 = DomainOps.refineIntCmp(RegFile(arrayOf(r1[0]!!, SymVal.intConst(2L))), CmpCond.NE, 0, r1[0]!!, 1, SymVal.intConst(2L))
        assertEquals(1L, r2[0]?.intVal)

        // Equality against safe ASCII identifier char strips ATTACKER_MASK but preserves SENSITIVE_DATA_MASK
        val taintedChar = SymVal.intRange(0L, 65535L, taint = TaintBits.URI_INPUT or TaintBits.SENSITIVE_CREDENTIAL)
        val eqA = DomainOps.refineIntCmp(
            RegFile(arrayOf(taintedChar, SymVal.intConst('a'.code.toLong()))),
            CmpCond.EQ, 0, taintedChar, 1, SymVal.intConst('a'.code.toLong())
        )[0]!!
        assertEquals('a'.code.toLong(), eqA.intVal)
        assertFalse(TaintBits.hasAttackerInput(eqA.taint))
        assertTrue(TaintBits.hasSensitiveData(eqA.taint))

        // Equality against metacharacter '\'' keeps ATTACKER_MASK
        val eqQuote = DomainOps.refineIntCmp(
            RegFile(arrayOf(taintedChar, SymVal.intConst('\''.code.toLong()))),
            CmpCond.EQ, 0, taintedChar, 1, SymVal.intConst('\''.code.toLong())
        )[0]!!
        assertTrue(TaintBits.hasAttackerInput(eqQuote.taint))

        // Alphanumeric char predicate refinement strips ATTACKER_MASK while keeping SENSITIVE_DATA_MASK
        val refinedAlpha = DomainOps.refineSafeAlphanumericChar(RegFile(arrayOf(taintedChar)), 0)[0]!!
        assertFalse(TaintBits.hasAttackerInput(refinedAlpha.taint))
        assertTrue(TaintBits.hasSensitiveData(refinedAlpha.taint))

        // URL_ENCODED_ATTACKER is distinct from ATTACKER_MASK and SENSITIVE_DATA_MASK
        assertFalse(TaintBits.hasAttackerInput(TaintBits.URL_ENCODED_ATTACKER))
        assertFalse(TaintBits.hasSensitiveData(TaintBits.URL_ENCODED_ATTACKER))
    }

    @Test
    fun `PathCryptoState tracks SSLSocket verification and WebSettings file-access toggles immutably`() {
        val s0 = PathCryptoState.EMPTY
        assertTrue(s0.isEmpty)

        val s1 = s0
            .withSslSocket(10, PathSslSocketSite(classId = 1, methodName = "connect"))
            .withWebSettings(20, PathWebSettingsSite(classId = 2, methodName = "setup", apiName = "setAllowUniversalAccessFromFileURLs"))
        assertFalse(s1.isEmpty)
        assertFalse(s1.sslSockets[10]!!.verified)
        assertFalse(s1.sslSockets[10]!!.escaped)
        assertFalse(s1.webSettings[20]!!.fileAccessDisabled)

        val sVerified = s1.markSslSocketVerified(10)
        val sEscaped = s1.markSslSocketEscaped(10)
        val sWebDisabled = s1.markWebSettingsFileAccess(20, disabled = true)

        assertTrue(sVerified.sslSockets[10]!!.verified)
        assertFalse(sEscaped.sslSockets[10]!!.verified)
        assertTrue(sEscaped.sslSockets[10]!!.escaped)
        assertTrue(sWebDisabled.webSettings[20]!!.fileAccessDisabled)
        // Original s1 remains untouched across forks
        assertFalse(s1.sslSockets[10]!!.verified)
        assertFalse(s1.webSettings[20]!!.fileAccessDisabled)
        assertNotEquals(s1.fpHi, sVerified.fpHi)
        assertNotEquals(s1.fpHi, sWebDisabled.fpHi)
    }

    @Test
    fun `SecurityAnalyzer flags normal-level and undefined self-namespaced custom permissions without false positives`() {
        val manifest = ManifestAnalysis(
            packageName = "com.example.app",
            activities = listOf(
                ExportedComponent(
                    name = "com.example.app.NormalPermActivity",
                    isExported = true,
                    permission = "com.example.app.PERM_NORMAL",
                    intentFilters = emptyList()
                ),
                ExportedComponent(
                    name = "com.example.app.UndefinedPermActivity",
                    isExported = true,
                    permission = "com.example.app.PERM_TYPO",
                    intentFilters = emptyList()
                ),
                ExportedComponent(
                    name = "com.example.app.SigPermActivity",
                    isExported = true,
                    permission = "com.example.app.PERM_SIG",
                    intentFilters = emptyList()
                ),
                ExportedComponent(
                    name = "com.example.app.DeclaredFallbackActivity",
                    isExported = true,
                    permission = "com.example.app.PERM_DECLARED_ONLY",
                    intentFilters = emptyList()
                ),
                ExportedComponent(
                    name = "com.example.app.ExternalPermActivity",
                    isExported = true,
                    permission = "com.other.vendor.PERM_EXTERNAL",
                    intentFilters = emptyList()
                )
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = listOf("com.example.app.PERM_DECLARED_ONLY"),
            customPermissionProtectionLevels = mapOf(
                "com.example.app.PERM_NORMAL" to "normal",
                "com.example.app.PERM_SIG" to "signature"
            )
        )

        val warnings = SecurityAnalyzer().gradeFindings(
            manifest = manifest,
            detected = emptyList(),
            fileProviderPaths = emptyList(),
            dynamicReceivers = emptyList(),
            webViewBridges = emptyList()
        )
        val weakPermComps = warnings
            .filter { it.category == "WEAK_CUSTOM_PERMISSION" }
            .mapNotNull { it.componentName }
            .toSet()

        assertEquals(
            setOf(
                "com.example.app.NormalPermActivity",
                "com.example.app.UndefinedPermActivity"
            ),
            weakPermComps
        )
    }

    @Test
    fun `DomainOps evalInstanceOf resolves exactClassId and Object supertypes without phantom forks`() {
        val apk = File("src/test/resources/testapp.apk")
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val strCid = source.internClassId("Ljava/lang/String;")
        val objCid = source.internClassId("Ljava/lang/Object;")
        val csCid = source.internClassId("Ljava/lang/CharSequence;")
        val activityCid = source.classIdOf("Lcom/droidprobe/testapp/activities/ValueScanActivity;")
        assertTrue(activityCid >= 0)

        assertTrue(source.isSubclassOfId(strCid, objCid))
        assertTrue(source.isSubclassOfId(strCid, csCid))
        assertTrue(source.isSubclassOfId(activityCid, objCid))
        assertFalse(source.isSubclassOfId(strCid, activityCid))

        val emptyHeap = PersistentIntMap.empty<HeapObj>()
        // Symbolic (non-literal) MAYBE_NULL String is guaranteed NOT an instance of a DEX Activity class
        val maybeNullSymStr = SymVal(nullness = Nullness.MAYBE_NULL, exactClassId = strCid, taint = TaintBits.INTENT_EXTRA)
        assertEquals(0L, DomainOps.evalInstanceOf(maybeNullSymStr, activityCid, emptyHeap, source).intVal)
        // MAYBE_NULL String instanceof String is indeterminate boolean [0, 1]
        val maybeStrRes = DomainOps.evalInstanceOf(maybeNullSymStr, strCid, emptyHeap, source)
        assertNull(maybeStrRes.intVal)
        assertEquals(0L, maybeStrRes.intMin)
        assertEquals(1L, maybeStrRes.intMax)

        // NON_NULL symbolic String is guaranteed instanceof String, CharSequence, Object, and NOT Activity
        val nonNullSymStr = maybeNullSymStr.copy(nullness = Nullness.NON_NULL)
        assertEquals(1L, DomainOps.evalInstanceOf(nonNullSymStr, strCid, emptyHeap, source).intVal)
        assertEquals(1L, DomainOps.evalInstanceOf(nonNullSymStr, csCid, emptyHeap, source).intVal)
        assertEquals(1L, DomainOps.evalInstanceOf(nonNullSymStr, objCid, emptyHeap, source).intVal)
        assertEquals(0L, DomainOps.evalInstanceOf(nonNullSymStr, activityCid, emptyHeap, source).intVal)
    }

    @Test
    fun `DexAnalyzer analyzeStream runs on dedicated background thread, streams snapshots, and cancels cooperatively`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue("Expected testapp.apk at ${apk.absolutePath}", apk.exists())
        val manifest = ManifestAnalysis(
            packageName = "com.droidprobe.testapp",
            activities = listOf(
                ExportedComponent(
                    name = "com.droidprobe.testapp.activities.ValueScanActivity",
                    isExported = true,
                    permission = null,
                    intentFilters = emptyList()
                )
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList()
        )
        val callerThreadName = Thread.currentThread().name
        val workerThreadName = AtomicReference<String?>(null)
        val customExecutor = Executors.newSingleThreadExecutor { r ->
            Thread({
                workerThreadName.set(Thread.currentThread().name)
                r.run()
            }, "Test-DroidProbe-Worker").apply { isDaemon = true }
        }
        try {
            val analyzer = DexAnalyzer(customExecutor.asCoroutineDispatcher())
            val updates = runBlocking {
                analyzer.analyzeStream(listOf(apk.absolutePath), manifest)
                    .take(3)
                    .toList()
            }
            assertEquals("Test-DroidProbe-Worker", workerThreadName.get())
            assertNotEquals(callerThreadName, workerThreadName.get())
            assertTrue(updates.first() is DexAnalyzer.DexAnalysisUpdate.Progress)
            assertTrue(updates.any { it is DexAnalyzer.DexAnalysisUpdate.Snapshot })

            // Also verify default DexAnalyzer spawns the dedicated lower-priority DroidProbe-Analyzer daemon thread
            val defaultSnapshots = ArrayList<DexAnalyzer.DexAnalysisUpdate.Snapshot>()
            runBlocking {
                withTimeoutOrNull(15_000L) {
                    DexAnalyzer().analyzeStream(listOf(apk.absolutePath), manifest)
                        .take(4)
                        .collect { u ->
                            if (u is DexAnalyzer.DexAnalysisUpdate.Snapshot) defaultSnapshots.add(u)
                        }
                }
            }
            assertTrue("Expected at least one streamed snapshot", defaultSnapshots.isNotEmpty())
            val bgThread = Thread.getAllStackTraces().keys.firstOrNull { it.name.startsWith("DroidProbe-Analyzer") }
            assertNotNull("Expected dedicated DroidProbe-Analyzer background thread", bgThread)
            assertTrue("Background analyzer thread must be a daemon", bgThread!!.isDaemon)
            assertTrue(
                "Background analyzer thread priority (${bgThread.priority}) should be below normal (${Thread.NORM_PRIORITY})",
                bgThread.priority < Thread.NORM_PRIORITY
            )
        } finally {
            customExecutor.shutdownNow()
        }
    }

    @Test
    fun `UnifiedEngine Group-CFS executes primary entrypoints before exhausting background class scans`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue("Expected testapp.apk at ${apk.absolutePath}", apk.exists())
        val manifest = ManifestAnalysis(
            packageName = "com.droidprobe.testapp",
            activities = listOf(
                ExportedComponent(
                    name = "com.droidprobe.testapp.activities.ValueScanActivity",
                    isExported = true,
                    permission = null,
                    intentFilters = emptyList()
                )
            ),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList()
        )
        val session = DexAnalyzer().openSession(listOf(apk.absolutePath), manifest)
        try {
            val engine = session.engine
            assertTrue("Expected multiple DEX classes in testapp.apk", engine.totalClassCount > 10)

            // Step until execution begins (after high-priority depth <= 1 metadata scans finish)
            var quanta = 0
            while (engine.totalStepsExecuted == 0L && quanta < engine.totalClassCount && engine.stepQuantum()) {
                quanta++
            }
            assertTrue("Execution should begin without scanning all background classes first", engine.totalStepsExecuted > 0L)
            assertTrue(
                "Expected execution to start before all ${engine.totalClassCount} classes were scanned (scanned=${engine.exploredClassCount})",
                engine.exploredClassCount < engine.totalClassCount
            )

            // Continue stepping and verify BOTH execution steps and background class scans advance together,
            // while every GroupBucket queue stays free of duplicate EntrypointQueue entries and
            // groupVruntime advances monotonically.
            val schedGroupsField = engine.javaClass.getDeclaredField("schedGroups").apply { isAccessible = true }
            val schedGroups = schedGroupsField.get(engine) as Array<*>
            val prevGroupVrt = LongArray(schedGroups.size)
            val scannedBefore = engine.exploredClassCount
            val stepsBefore = engine.totalStepsExecuted
            repeat(256) {
                engine.stepQuantum()
                for ((idx, bucket) in schedGroups.withIndex()) {
                    val gv = bucket!!.javaClass.getDeclaredField("groupVruntime").apply { isAccessible = true }.getLong(bucket)
                    assertTrue("groupVruntime must never decrease (group=$idx prev=${prevGroupVrt[idx]} cur=$gv)", gv >= prevGroupVrt[idx])
                    prevGroupVrt[idx] = gv
                    if ((it and 31) == 31) {
                        val bq = bucket.javaClass.getDeclaredField("queue").apply { isAccessible = true }.get(bucket) as java.util.PriorityQueue<*>
                        val uniqueIds = java.util.IdentityHashMap<Any, Boolean>(bq.size)
                        for (ep in bq) {
                            assertTrue("Duplicate EntrypointQueue detected in SchedGroup $idx", uniqueIds.put(ep!!, true) == null)
                        }
                    }
                }
            }
            assertTrue(
                "Expected execution steps to keep advancing (${engine.totalStepsExecuted} > $stepsBefore)",
                engine.totalStepsExecuted > stepsBefore
            )
            assertTrue(
                "Expected interleaved background scanning to keep advancing (${engine.exploredClassCount} > $scannedBefore)",
                engine.exploredClassCount > scannedBefore
            )
            assertTrue(
                "exploredClassCount (${engine.exploredClassCount}) must never exceed DEX totalClassCount (${engine.totalClassCount})",
                engine.exploredClassCount <= engine.totalClassCount
            )
        } finally {
            session.close()
        }
    }

    @Test
    fun `DataAndApiObserver and ApiSpecFetcher populate query, header, and path dropdown examples for API Explorer`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue("Expected testapp.apk at ${apk.absolutePath}", apk.exists())
        val manifest = ManifestAnalysis(
            packageName = "com.droidprobe.testapp",
            activities = emptyList(),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            customPermissions = emptyList()
        )
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val observer = DataAndApiObserver(source, resources, ChannelStore())

        val callerCid = source.dexClassIds.first()
        val callerMid = source.classMeta(callerCid).methodIds.first()
        val urlStr = "https://api.example.com/v1/items?limit=25&mode=full"
        val connHeap = PersistentIntMap.empty<HeapObj>()
            .put(1, HeapObj(concreteClassId = source.internClassId("Ljavax/net/ssl/HttpsURLConnection;"), stringContent = urlStr))
        val connRef = SymVal.obj(1)

        // 1. Bootclasspath HttpURLConnection headers + verb + query examples
        observer.onEvent(
            ObserverEvent.InvokeEvent(
                callerMethodId = callerMid,
                callerClassId = callerCid,
                rootMethodId = callerMid,
                rootClassId = callerCid,
                instrIdx = 1,
                calleeOwner = "Ljava/net/HttpURLConnection;",
                calleeName = "setRequestProperty",
                paramDescriptors = arrayOf("Ljava/lang/String;", "Ljava/lang/String;"),
                returnDescriptor = "V",
                args = listOf(connRef, SymVal.strConst("Accept"), SymVal.strConst("application/json")),
                heap = connHeap,
                returnVal = SymVal.UNKNOWN,
                emitSinks = true,
                cryptoState = PathCryptoState.EMPTY
            )
        )
        observer.onEvent(
            ObserverEvent.InvokeEvent(
                callerMethodId = callerMid,
                callerClassId = callerCid,
                rootMethodId = callerMid,
                rootClassId = callerCid,
                instrIdx = 2,
                calleeOwner = "Ljava/net/HttpURLConnection;",
                calleeName = "setRequestMethod",
                paramDescriptors = arrayOf("Ljava/lang/String;"),
                returnDescriptor = "V",
                args = listOf(connRef, SymVal.strConst("POST")),
                heap = connHeap,
                returnVal = SymVal.UNKNOWN,
                emitSinks = true,
                cryptoState = PathCryptoState.EMPTY
            )
        )

        // 2. Bootclasspath SSLSocket OutputStream HTTP/1.1 wire write (library-agnostic)
        val wireReq = "GET /v2/search?q=android&page=3 HTTP/1.1\r\nHost: api.example.com\r\nX-Client: droidprobe\r\n\r\n"
        val sockOutHeap = PersistentIntMap.empty<HeapObj>().put(
            2,
            HeapObj(
                concreteClassId = source.internClassId("Ljava/io/OutputStream;"),
                fields = mapOf(
                    "\$isSocketOut" to SymVal.intConst(1L),
                    "\$isTls" to SymVal.intConst(1L),
                    "\$host" to SymVal.strConst("api.example.com"),
                    "\$wireBuf" to SymVal.strConst(wireReq)
                )
            )
        )
        observer.onEvent(
            ObserverEvent.InvokeEvent(
                callerMethodId = callerMid,
                callerClassId = callerCid,
                rootMethodId = callerMid,
                rootClassId = callerCid,
                instrIdx = 3,
                calleeOwner = "Ljava/io/OutputStream;",
                calleeName = "write",
                paramDescriptors = arrayOf("[B"),
                returnDescriptor = "V",
                args = listOf(SymVal.obj(2), SymVal.strConst(wireReq)),
                heap = sockOutHeap,
                returnVal = SymVal.UNKNOWN,
                emitSinks = true,
                cryptoState = PathCryptoState.EMPTY
            )
        )

        val endpoints = observer.snapshotApiEndpoints()
        val connEp = endpoints.firstOrNull { it.baseUrl == "https://api.example.com" && it.path == "/v1/items" }
        assertNotNull("Expected HttpURLConnection endpoint to be extracted", connEp)
        assertEquals("POST", connEp!!.httpMethod)
        assertTrue(connEp.hasBody)
        assertEquals(listOf("25"), connEp.queryParamExamples["limit"])
        assertEquals(listOf("full"), connEp.queryParamExamples["mode"])
        assertEquals(listOf("application/json"), connEp.headerParamExamples["Accept"])

        val wireEp = endpoints.firstOrNull { it.baseUrl == "https://api.example.com" && it.path == "/v2/search" }
        assertNotNull("Expected SSLSocket HTTP/1.1 wire endpoint to be extracted", wireEp)
        assertEquals("GET", wireEp!!.httpMethod)
        assertEquals(listOf("android"), wireEp.queryParamExamples["q"])
        assertEquals(listOf("3"), wireEp.queryParamExamples["page"])
        assertEquals(listOf("droidprobe"), wireEp.headerParamExamples["X-Client"])

        // Verify ApiSpecFetcher wires query, header, and path examples into DiscoveryParameter.enumValues for UI dropdowns
        val withPathEx = ApiEndpoint(
            fullUrl = "https://api.example.com/v1/users/{id}",
            baseUrl = "https://api.example.com",
            path = "/v1/users/{id}",
            httpMethod = "GET",
            sourceClass = "Lcom/example/Api;",
            sourceType = "HTTP",
            methodName = "getUser",
            pathParams = listOf("id"),
            queryParams = listOf("fields"),
            headerParams = listOf("X-Client"),
            pathParamExamples = mapOf("id" to listOf("42", "admin")),
            queryParamExamples = mapOf("fields" to listOf("profile")),
            headerParamExamples = mapOf("X-Client" to listOf("android"))
        )
        val doc = ApiSpecFetcher().synthesizeFromEndpoints("https://api.example.com", listOf(connEp, wireEp, withPathEx))
        assertNotNull(doc)
        val allMethods = doc!!.resources.values.flatMap { it.methods.values }
        val userMethod = allMethods.first { it.path == "/v1/users/{id}" }
        assertEquals(listOf("42", "admin"), userMethod.parameters["id"]?.enumValues)
        assertEquals("42", userMethod.parameters["id"]?.default)
        assertEquals(listOf("profile"), userMethod.parameters["fields"]?.enumValues)
        assertEquals(listOf("android"), userMethod.parameters["X-Client"]?.enumValues)
        val itemsMethod = allMethods.first { it.path == "/v1/items" }
        assertEquals(listOf("25"), itemsMethod.parameters["limit"]?.enumValues)
        assertEquals(listOf("application/json"), itemsMethod.parameters["Accept"]?.enumValues)
    }

    @Test
    fun `SecurityFindingObserver aggregates SSLSocket verification across try-catch paths and flags unverified I-O`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val manifest = ManifestAnalysis("com.droidprobe.testapp", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val observer = SecurityFindingObserver(source, resources, ChannelStore())

        val cid = source.dexClassIds.first()
        val mids = source.classMeta(cid).methodIds
        val verifiedRoot = mids[0]
        val unverifiedRoot = mids.getOrElse(1) { mids[0] }

        // Root 1: Path A takes a caught exception before verify (ioUsed=false); Path B verifies normally -> MUST NOT emit FP
        observer.onEvent(
            ObserverEvent.PathFinishedEvent(
                rootMethodId = verifiedRoot,
                rootClassId = cid,
                returnVal = SymVal.UNKNOWN,
                heap = PersistentIntMap.empty(),
                threwException = false,
                reachedReturn = true,
                cryptoState = PathCryptoState.EMPTY.withSslSocket(10, PathSslSocketSite(cid, "verifiedMethod", verified = false, ioUsed = false)),
                emitSinks = true,
                allPathsForRootDone = false
            )
        )
        observer.onEvent(
            ObserverEvent.PathFinishedEvent(
                rootMethodId = verifiedRoot,
                rootClassId = cid,
                returnVal = SymVal.UNKNOWN,
                heap = PersistentIntMap.empty(),
                threwException = false,
                reachedReturn = true,
                cryptoState = PathCryptoState.EMPTY.withSslSocket(10, PathSslSocketSite(cid, "verifiedMethod", verified = true, ioUsed = true)),
                emitSinks = true,
                allPathsForRootDone = true
            )
        )
        assertTrue(
            "Verified SSLSocket with caught-exception path must not emit UNVERIFIED_SSL_SOCKET",
            observer.snapshotFindings().none { it.category == "UNVERIFIED_SSL_SOCKET" }
        )

        // Root 2: Never verified on any path -> emits UNVERIFIED_SSL_SOCKET once allPathsForRootDone fires
        observer.onEvent(
            ObserverEvent.PathFinishedEvent(
                rootMethodId = unverifiedRoot,
                rootClassId = cid,
                returnVal = SymVal.UNKNOWN,
                heap = PersistentIntMap.empty(),
                threwException = false,
                reachedReturn = true,
                cryptoState = PathCryptoState.EMPTY.withSslSocket(20, PathSslSocketSite(cid, "unverifiedMethod", verified = false, ioUsed = false)),
                emitSinks = true,
                allPathsForRootDone = false
            )
        )
        observer.onEvent(
            ObserverEvent.PathFinishedEvent(
                rootMethodId = unverifiedRoot,
                rootClassId = cid,
                returnVal = SymVal.UNKNOWN,
                heap = PersistentIntMap.empty(),
                threwException = false,
                reachedReturn = false,
                cryptoState = PathCryptoState.EMPTY,
                emitSinks = true,
                allPathsForRootDone = true
            )
        )
        assertTrue(
            "Unverified SSLSocket must emit UNVERIFIED_SSL_SOCKET on root completion",
            observer.snapshotFindings().any { it.category == "UNVERIFIED_SSL_SOCKET" && it.sourceMethod == "unverifiedMethod" }
        )
    }

    @Test
    fun `SecurityFindingObserver detects NullCipher, weak PBE, Keystore ECB, Runtime exec envp, and ignores empty SecretKeySpec`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val manifest = ManifestAnalysis("com.droidprobe.testapp", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val observer = SecurityFindingObserver(source, resources, ChannelStore())

        val cid = source.dexClassIds.first()
        val mid = source.classMeta(cid).methodIds.first()
        fun emit(owner: String, name: String, args: List<SymVal>, heap: PersistentIntMap<HeapObj> = PersistentIntMap.empty()) {
            observer.onEvent(
                ObserverEvent.InvokeEvent(
                    callerMethodId = mid,
                    callerClassId = cid,
                    rootMethodId = mid,
                    rootClassId = cid,
                    instrIdx = 1,
                    calleeOwner = owner,
                    calleeName = name,
                    paramDescriptors = emptyArray(),
                    returnDescriptor = "V",
                    args = args,
                    heap = heap,
                    returnVal = SymVal.UNKNOWN,
                    emitSinks = true,
                    cryptoState = PathCryptoState.EMPTY
                )
            )
        }

        // Empty byte[0] key in SecretKeySpec throws IllegalArgumentException per JCA spec -> must NOT emit HARDCODED_CRYPTO_KEY
        val emptyKeyHeap = PersistentIntMap.empty<HeapObj>()
            .put(1, HeapObj(concreteClassId = source.internClassId("[B"), arrayLength = 0, taint = TaintBits.BYTE_CONSTANT))
        emit("Ljavax/crypto/spec/SecretKeySpec;", "<init>", listOf(SymVal.obj(99), SymVal.obj(1), SymVal.strConst("AES")), emptyKeyHeap)
        assertTrue(observer.snapshotFindings().none { it.category == "HARDCODED_CRYPTO_KEY" })

        // NullCipher
        emit("Ljavax/crypto/NullCipher;", "<init>", listOf(SymVal.obj(2)))
        assertTrue(observer.snapshotFindings().any { it.category == "WEAK_CRYPTO_ALGORITHM" && "NullCipher" in it.title })

        // Weak PBE SecretKeyFactory
        emit("Ljavax/crypto/SecretKeyFactory;", "getInstance", listOf(SymVal.strConst("PBEWithMD5AndDES")))
        assertTrue(observer.snapshotFindings().any { it.category == "WEAK_CRYPTO_ALGORITHM" && "PBE" in it.title })

        // Short PBE salt (2 bytes < 8)
        val shortSaltHeap = PersistentIntMap.empty<HeapObj>()
            .put(3, HeapObj(concreteClassId = source.internClassId("[B"), arrayLength = 2, taint = TaintBits.BYTE_SECURE_RANDOM))
        emit("Ljavax/crypto/spec/PBEParameterSpec;", "<init>", listOf(SymVal.obj(98), SymVal.obj(3), SymVal.intConst(2048L)), shortSaltHeap)
        assertTrue(observer.snapshotFindings().any { it.category == "WEAK_PBE_PARAMETERS" && "Short PBE Salt" in it.title })

        // Android Keystore KeyGenParameterSpec.Builder.setBlockModes("ECB")
        val ecbArrHeap = PersistentIntMap.empty<HeapObj>()
            .put(4, HeapObj(concreteClassId = source.internClassId("[Ljava/lang/String;"), arrayElems = PersistentIntMap.empty<SymVal>().put(0, SymVal.strConst("ECB"))))
        emit("Landroid/security/keystore/KeyGenParameterSpec\$Builder;", "setBlockModes", listOf(SymVal.obj(97), SymVal.obj(4)), ecbArrHeap)
        assertTrue(observer.snapshotFindings().any { it.category == "ECB_CIPHER_MODE" && "Keystore" in it.title })

        // Runtime.exec(cleanCmd, taintedEnvp)
        val taintedEnv = SymVal.tainted(TaintBits.INTENT_EXTRA, "Intent.getStringExtra(env)")
        emit("Ljava/lang/Runtime;", "exec", listOf(SymVal.obj(96), SymVal.strConst("/bin/sh"), taintedEnv))
        assertTrue(observer.snapshotFindings().any { it.category == "COMMAND_INJECTION" })
    }

    @Test
    fun `DomainOps NON_NEG_INT bounds prove negative length branches infeasible`() {
        assertEquals(false, DomainOps.evalIfCmp(CmpCond.EQ, 0, 1, SymVal.NON_NEG_INT, SymVal.intConst(-1L)))
        assertEquals(true, DomainOps.evalIfCmp(CmpCond.NE, 0, 1, SymVal.NON_NEG_INT, SymVal.intConst(-1L)))
        assertEquals(false, DomainOps.evalIfCmp(CmpCond.LT, 0, 1, SymVal.NON_NEG_INT, SymVal.intConst(0L)))
        assertEquals(true, DomainOps.evalIfCmp(CmpCond.GE, 0, 1, SymVal.NON_NEG_INT, SymVal.intConst(0L)))
        assertNull(DomainOps.evalIfCmp(CmpCond.EQ, 0, 1, SymVal.NON_NEG_INT, SymVal.intConst(0L)))
    }

    @Test
    fun `RuntimeModels preserves ObjectOutput serialization, boxed Map key equality, and String length bounds`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val manifest = ManifestAnalysis("com.droidprobe.testapp", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val channels = ChannelStore()
        val models = RuntimeModels(source, resources, channels) {}
        val cid = source.dexClassIds.first()
        val mid = source.classMeta(cid).methodIds.first()
        var nextId = 100
        val alloc = { nextId++ }

        var heap = PersistentIntMap.empty<HeapObj>()
        var statics = PersistentIntMap.empty<SymVal>()
        var crypto = PathCryptoState.EMPTY
        fun invoke(owner: String, name: String, params: Array<String>, ret: String, args: List<SymVal>, isStatic: Boolean = false): SymVal {
            val res = models.modelBootclasspathSpecific(
                callerMethodId = mid,
                callerClassId = cid,
                rootMethodId = mid,
                rootClassId = cid,
                instrIdx = 0,
                dc = owner,
                mn = name,
                params = params,
                retDesc = ret,
                isStaticInvoke = isStatic,
                args = args,
                heap = heap,
                statics = statics,
                cryptoState = crypto,
                emitSinks = true,
                allocSiteId = alloc
            )
            assertTrue("Expected RuntimeModels to handle $owner.$name", res is ModelOutcome.Handled)
            val r = res as ModelOutcome.Handled
            heap = r.heap
            statics = r.statics
            crypto = r.cryptoState
            return r.returnVals.first()
        }

        // 1. Unknown String.length() -> NON_NEG_INT; unknown String.isEmpty() -> BOOL_UNKNOWN
        val symStr = SymVal.tainted(TaintBits.SENSITIVE_DEVICE_ID, "Build.getSerial()")
        val lenVal = invoke("Ljava/lang/String;", "length", emptyArray(), "I", listOf(symStr))
        assertEquals(0L, lenVal.intMin)
        assertEquals(Int.MAX_VALUE.toLong(), lenVal.intMax)
        assertEquals(false, DomainOps.evalIfCmp(CmpCond.EQ, 0, 1, lenVal, SymVal.intConst(-1L)))

        // 2. Boxed Integer Map key value equality (distinct Integer objects with same int value)
        val mapId = alloc()
        heap = heap.put(mapId, HeapObj(source.internClassId("Ljava/util/HashMap;")))
        val mapRef = SymVal.obj(mapId)
        val k1 = invoke("Ljava/lang/Integer;", "valueOf", arrayOf("I"), "Ljava/lang/Integer;", listOf(SymVal.intConst(2L)), isStatic = true)
        val k2 = invoke("Ljava/lang/Integer;", "valueOf", arrayOf("I"), "Ljava/lang/Integer;", listOf(SymVal.intConst(2L)), isStatic = true)
        assertNotEquals("Distinct Integer.valueOf allocations should have distinct objIds", k1.objId, k2.objId)
        val secretVal = SymVal.tainted(TaintBits.INTENT_EXTRA, "Intent.getStringExtra(k)")
        invoke("Ljava/util/Map;", "put", arrayOf("Ljava/lang/Object;", "Ljava/lang/Object;"), "Ljava/lang/Object;", listOf(mapRef, k1, secretVal))
        val got = invoke("Ljava/util/Map;", "get", arrayOf("Ljava/lang/Object;"), "Ljava/lang/Object;", listOf(mapRef, k2))
        assertEquals(TaintBits.INTENT_EXTRA, got.taint and TaintBits.ATTACKER_MASK)

        // 3. ObjectOutput -> ByteArrayOutputStream -> ByteArrayInputStream -> ObjectInput exact round-trip
        val baosId = alloc()
        heap = heap.put(baosId, HeapObj(source.internClassId("Ljava/io/ByteArrayOutputStream;")))
        val baosRef = SymVal.obj(baosId)
        val oosId = alloc()
        heap = heap.put(oosId, HeapObj(source.internClassId("Ljava/io/ObjectOutputStream;")))
        val oosRef = SymVal.obj(oosId)
        invoke("Ljava/io/ObjectOutputStream;", "<init>", arrayOf("Ljava/io/OutputStream;"), "V", listOf(oosRef, baosRef))
        invoke("Ljava/io/ObjectOutput;", "writeObject", arrayOf("Ljava/lang/Object;"), "V", listOf(oosRef, SymVal.strConst("hardcoded_key_16", TaintBits.INTENT_EXTRA, "src")))
        val bytesRef = invoke("Ljava/io/ByteArrayOutputStream;", "toByteArray", emptyArray(), "[B", listOf(baosRef))
        val baisId = alloc()
        heap = heap.put(baisId, HeapObj(source.internClassId("Ljava/io/ByteArrayInputStream;")))
        val baisRef = SymVal.obj(baisId)
        invoke("Ljava/io/ByteArrayInputStream;", "<init>", arrayOf("[B"), "V", listOf(baisRef, bytesRef))
        val oisId = alloc()
        heap = heap.put(oisId, HeapObj(source.internClassId("Ljava/io/ObjectInputStream;")))
        val oisRef = SymVal.obj(oisId)
        invoke("Ljava/io/ObjectInputStream;", "<init>", arrayOf("Ljava/io/InputStream;"), "V", listOf(oisRef, baisRef))
        val readBack = invoke("Ljava/io/ObjectInput;", "readObject", emptyArray(), "Ljava/lang/Object;", listOf(oisRef))
        assertEquals("hardcoded_key_16", DomainOps.stringOf(readBack, heap))
        assertEquals(TaintBits.INTENT_EXTRA, DomainOps.combinedTaint(readBack, heap) and TaintBits.ATTACKER_MASK)
    }

    @Test
    fun `DomainOps implements exact IEEE-754 float-double ops and NaN CMPL-CMPG semantics`() {
        val nanF = SymVal.intConst(java.lang.Float.floatToRawIntBits(Float.NaN).toLong())
        val oneF = SymVal.intConst(java.lang.Float.floatToRawIntBits(1.0f).toLong())
        val twoF = SymVal.intConst(java.lang.Float.floatToRawIntBits(2.0f).toLong())
        assertEquals(-1L, DomainOps.evalBinary(ArithOp.CMPL_FLOAT, nanF, oneF).intVal)
        assertEquals(1L, DomainOps.evalBinary(ArithOp.CMPG_FLOAT, nanF, oneF).intVal)
        assertEquals(-1L, DomainOps.evalBinary(ArithOp.CMPL_FLOAT, oneF, twoF).intVal)

        val sumF = DomainOps.evalBinary(ArithOp.ADD_FLOAT, oneF, twoF).intVal!!
        assertEquals(3.0f, java.lang.Float.intBitsToFloat(sumF.toInt()), 0.0f)

        val nanD = SymVal.intConst(java.lang.Double.doubleToRawLongBits(Double.NaN))
        val piD = SymVal.intConst(java.lang.Double.doubleToRawLongBits(3.5))
        assertEquals(-1L, DomainOps.evalBinary(ArithOp.CMPL_DOUBLE, nanD, piD).intVal)
        assertEquals(1L, DomainOps.evalBinary(ArithOp.CMPG_DOUBLE, nanD, piD).intVal)
        assertEquals(0L, DomainOps.evalUnary(ArithOp.DOUBLE_TO_INT, nanD).intVal)
        assertEquals(3L, DomainOps.evalUnary(ArithOp.DOUBLE_TO_INT, piD).intVal)

        // Exact bootclasspath hierarchy and URL literal signal helper
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        assertTrue(source.isSubclassOf(source.internClassId("Ljava/util/ListIterator;"), "Ljava/util/Iterator;"))
        assertTrue(source.isSubclassOf(source.internClassId("Ljavax/net/ssl/SSLSocket;"), "Ljava/net/Socket;"))
        assertTrue(source.isSubclassOf(source.internClassId("Ljava/util/concurrent/locks/ReentrantLock;"), "Ljava/util/concurrent/locks/Lock;"))
        assertTrue(source.isSubclassOf(source.internClassId("Landroid/app/Activity;"), "Landroid/content/Context;"))
        assertTrue(source.isSubclassOf(source.internClassId("Landroid/app/Service;"), "Landroid/content/Context;"))
        assertTrue(source.isSubclassOf(source.internClassId("Landroid/app/Application;"), "Landroid/content/Context;"))
        assertTrue(source.isSubclassOf(source.internClassId("Landroid/webkit/WebView;"), "Landroid/view/View;"))
        assertTrue(source.isSubclassOf(source.internClassId("Landroid/content/Intent;"), "Landroid/os/Parcelable;"))
        assertTrue(source.isSubclassOf(source.internClassId("Landroid/os/Binder;"), "Landroid/os/IBinder;"))
        assertTrue(DexBytecodeSource.isHttpUrlLiteral("https://api.example.org/v1/items"))
        assertFalse(DexBytecodeSource.isHttpUrlLiteral("https://"))
        assertFalse(DexBytecodeSource.isHttpUrlLiteral("http://schemas.android.com/apk/res/android"))
    }

    @Test
    fun `RuntimeModels supports Unsafe reflection, Pattern-Matcher, PackageInfo, and Socket HTTP wire API extraction`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val manifest = ManifestAnalysis("com.droidprobe.testapp", emptyList(), emptyList(), emptyList(), emptyList(), emptyList(), targetSdkVersion = 34)
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val channels = ChannelStore()
        val dataObs = DataAndApiObserver(source, resources, channels)
        val models = RuntimeModels(source, resources, channels) { ev -> dataObs.onEvent(ev) }
        val cid = source.dexClassIds.first()
        val mid = source.classMeta(cid).methodIds.first()
        var nextId = 200
        val alloc = { nextId++ }
        var heap = PersistentIntMap.empty<HeapObj>()
        var statics = PersistentIntMap.empty<SymVal>()
        var crypto = PathCryptoState.EMPTY

        fun call(owner: String, name: String, params: Array<String>, ret: String, args: List<SymVal>, isStatic: Boolean = false): SymVal {
            val res = models.modelBootclasspathSpecific(
                callerMethodId = mid,
                callerClassId = cid,
                rootMethodId = mid,
                rootClassId = cid,
                instrIdx = 0,
                dc = owner,
                mn = name,
                params = params,
                retDesc = ret,
                isStaticInvoke = isStatic,
                args = args,
                heap = heap,
                statics = statics,
                cryptoState = crypto,
                emitSinks = true,
                allocSiteId = alloc
            )
            assertTrue("Expected RuntimeModels to handle $owner.$name", res is ModelOutcome.Handled)
            val h = res as ModelOutcome.Handled
            heap = h.heap
            statics = h.statics
            crypto = h.cryptoState
            return h.returnVals.first()
        }

        // 1. Android System.getProperty("java.version") == "0"
        val jver = call("Ljava/lang/System;", "getProperty", arrayOf("Ljava/lang/String;"), "Ljava/lang/String;", listOf(SymVal.strConst("java.version")), isStatic = true)
        assertEquals("0", jver.strVal)

        // 2. sun.misc.Unsafe reflective lookup + array/CAS semantics (used by desugared ConcurrentHashMap)
        val unsafeCid = source.internClassId("Lsun/misc/Unsafe;")
        val fieldsArr = call("Ljava/lang/Class;", "getDeclaredFields", emptyArray(), "[Ljava/lang/reflect/Field;", listOf(SymVal.classConst(unsafeCid)))
        val field0 = heap[fieldsArr.objId]?.arrayElems?.get(0)
        assertNotNull("Unsafe.getDeclaredFields should expose theUnsafe", field0)
        val mods = call("Ljava/lang/reflect/Field;", "getModifiers", emptyArray(), "I", listOf(field0!!))
        assertEquals(1L, call("Ljava/lang/reflect/Modifier;", "isStatic", arrayOf("I"), "Z", listOf(mods), isStatic = true).intVal)
        val unsafeObj = call("Ljava/lang/reflect/Field;", "get", arrayOf("Ljava/lang/Object;"), "Ljava/lang/Object;", listOf(field0, SymVal.NULL))
        assertTrue(unsafeObj.objId >= 0)
        val abase = call("Lsun/misc/Unsafe;", "arrayBaseOffset", arrayOf("Ljava/lang/Class;"), "I", listOf(unsafeObj, SymVal.classConst(source.internClassId("[Ljava/lang/Object;")))).intVal!!
        val scale = call("Lsun/misc/Unsafe;", "arrayIndexScale", arrayOf("Ljava/lang/Class;"), "I", listOf(unsafeObj, SymVal.classConst(source.internClassId("[Ljava/lang/Object;")))).intVal!!
        assertEquals(16L, abase)
        assertEquals(4L, scale)
        val arrId = alloc()
        heap = heap.put(arrId, HeapObj(source.internClassId("[Ljava/lang/Object;"), arrayLength = 4))
        val slotOff = abase + 2 * scale
        val casOk = call(
            "Lsun/misc/Unsafe;", "compareAndSwapObject",
            arrayOf("Ljava/lang/Object;", "J", "Ljava/lang/Object;", "Ljava/lang/Object;"), "Z",
            listOf(unsafeObj, SymVal.obj(arrId), SymVal.intConst(slotOff), SymVal.NULL, SymVal.strConst("node_2"))
        )
        assertEquals(1L, casOk.intVal)
        val readSlot = call("Lsun/misc/Unsafe;", "getObjectVolatile", arrayOf("Ljava/lang/Object;", "J"), "Ljava/lang/Object;", listOf(unsafeObj, SymVal.obj(arrId), SymVal.intConst(slotOff)))
        assertEquals("node_2", readSlot.strVal)

        // 3. Pattern / Matcher & String.regionMatches
        val pat = call("Ljava/util/regex/Pattern;", "compile", arrayOf("Ljava/lang/String;"), "Ljava/util/regex/Pattern;", listOf(SymVal.strConst("v(\\d+)\\.(\\d+)")), isStatic = true)
        val mat = call("Ljava/util/regex/Pattern;", "matcher", arrayOf("Ljava/lang/CharSequence;"), "Ljava/util/regex/Matcher;", listOf(pat, SymVal.strConst("release v2.14")))
        assertEquals(1L, call("Ljava/util/regex/Matcher;", "find", emptyArray(), "Z", listOf(mat)).intVal)
        assertEquals("2", call("Ljava/util/regex/Matcher;", "group", arrayOf("I"), "Ljava/lang/String;", listOf(mat, SymVal.intConst(1L))).strVal)
        assertEquals(1L, call(
            "Ljava/lang/String;", "regionMatches",
            arrayOf("Z", "I", "Ljava/lang/String;", "I", "I"), "Z",
            listOf(SymVal.strConst("https://api.example.org"), SymVal.intConst(1L), SymVal.intConst(0L), SymVal.strConst("HTTPS:"), SymVal.intConst(0L), SymVal.intConst(6L))
        ).intVal)

        // 4. PackageManager.getPackageInfo populates manifest versionName/versionCode
        val pmId = alloc()
        heap = heap.put(pmId, HeapObj(source.internClassId("Landroid/content/pm/PackageManager;")))
        val pkgInfo = call("Landroid/content/pm/PackageManager;", "getPackageInfo", arrayOf("Ljava/lang/String;", "I"), "Landroid/content/pm/PackageInfo;", listOf(SymVal.obj(pmId), SymVal.strConst("com.droidprobe.testapp"), SymVal.intConst(0L)))
        assertEquals("1.0.0", heap[pkgInfo.objId]?.fields?.get("versionName")?.strVal)

        // 5. SSLSocket -> getOutputStream() -> write(byte[], off, len) extracts HTTP verb, URL, query & header examples
        val sockFactory = call("Ljavax/net/ssl/SSLSocketFactory;", "getDefault", emptyArray(), "Ljavax/net/SocketFactory;", emptyList(), isStatic = true)
        val sslSock = call(
            "Ljavax/net/ssl/SSLSocketFactory;", "createSocket",
            arrayOf("Ljava/lang/String;", "I"), "Ljava/net/Socket;",
            listOf(sockFactory, SymVal.strConst("api.example.org"), SymVal.intConst(443L))
        )
        val outStream = call("Ljavax/net/ssl/SSLSocket;", "getOutputStream", emptyArray(), "Ljava/io/OutputStream;", listOf(sslSock))
        val wireReq = "GET /v2/items?sort=asc HTTP/1.1\r\nHost: api.example.org\r\nUser-Agent: TestClient/1.0\r\nX-Mode: fast\r\n\r\n"
        val wireBytes = wireReq.toByteArray(Charsets.UTF_8)
        val bufId = alloc()
        var bElems = PersistentIntMap.empty<SymVal>()
        for (i in wireBytes.indices) bElems = bElems.put(i, SymVal.intConst(wireBytes[i].toLong()))
        heap = heap.put(bufId, HeapObj(source.internClassId("[B"), arrayElems = bElems, arrayLength = wireBytes.size))
        call("Ljava/io/OutputStream;", "write", arrayOf("[B", "I", "I"), "V", listOf(outStream, SymVal.obj(bufId), SymVal.intConst(0L), SymVal.intConst(wireBytes.size.toLong())))

        val ep = dataObs.snapshotApiEndpoints().firstOrNull { it.sourceType == "Socket" }
        assertNotNull("Socket wire write should produce a Socket API endpoint", ep)
        assertEquals("GET", ep!!.httpMethod)
        assertEquals("https://api.example.org/v2/items", ep.fullUrl)
        assertEquals(listOf("asc"), ep.queryParamExamples["sort"])
        assertEquals(listOf("TestClient/1.0"), ep.headerParamExamples["User-Agent"])
        assertEquals(listOf("fast"), ep.headerParamExamples["X-Mode"])
    }

    @Test
    fun `RuntimeModels and DataAndApiObserver extract multi-value JSONObject, JsonWriter, GZIPOutputStream, and SSLSocket form bodies`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val manifest = ManifestAnalysis("com.droidprobe.testapp", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val channels = ChannelStore()
        val dataObs = DataAndApiObserver(source, resources, channels)
        val models = RuntimeModels(source, resources, channels) { ev -> dataObs.onEvent(ev) }

        val cid = source.dexClassIds.first()
        val mid = source.classMeta(cid).methodIds.first()
        var nextId = 500
        val alloc = { nextId++ }
        var heap = PersistentIntMap.empty<HeapObj>()
        var statics = PersistentIntMap.empty<SymVal>()
        var crypto = PathCryptoState.EMPTY

        fun call(
            owner: String,
            name: String,
            params: Array<String>,
            ret: String,
            args: List<SymVal>,
            isStatic: Boolean = false
        ): SymVal {
            val res = models.modelBootclasspathSpecific(
                callerMethodId = mid,
                callerClassId = cid,
                rootMethodId = mid,
                rootClassId = cid,
                instrIdx = 0,
                dc = owner,
                mn = name,
                params = params,
                retDesc = ret,
                isStaticInvoke = isStatic,
                args = args,
                heap = heap,
                statics = statics,
                cryptoState = crypto,
                emitSinks = true,
                allocSiteId = alloc
            )
            assertTrue("Expected RuntimeModels to handle $owner.$name", res is ModelOutcome.Handled)
            val h = res as ModelOutcome.Handled
            heap = h.heap
            statics = h.statics
            crypto = h.cryptoState
            return h.returnVals.first()
        }

        // 1. JSONObject -> GZIPOutputStream(HttpURLConnection.getOutputStream()) across two paths (status=1 and status=2)
        for (statusCode in listOf(1L, 2L)) {
            val urlId = alloc()
            heap = heap.put(urlId, HeapObj(source.internClassId("Ljava/net/URL;")))
            call("Ljava/net/URL;", "<init>", arrayOf("Ljava/lang/String;"), "V", listOf(SymVal.obj(urlId), SymVal.strConst("https://api.example.org/v1/orders")))
            val conn = call("Ljava/net/URL;", "openConnection", emptyArray(), "Ljava/net/URLConnection;", listOf(SymVal.obj(urlId)))
            call("Ljava/net/HttpURLConnection;", "setRequestMethod", arrayOf("Ljava/lang/String;"), "V", listOf(conn, SymVal.strConst("POST")))
            call("Ljava/net/HttpURLConnection;", "setRequestProperty", arrayOf("Ljava/lang/String;", "Ljava/lang/String;"), "V", listOf(conn, SymVal.strConst("Content-Type"), SymVal.strConst("application/json; charset=utf-8")))
            val jsonId = alloc()
            heap = heap.put(jsonId, HeapObj(source.internClassId("Lorg/json/JSONObject;")))
            call("Lorg/json/JSONObject;", "<init>", emptyArray(), "V", listOf(SymVal.obj(jsonId)))
            call("Lorg/json/JSONObject;", "put", arrayOf("Ljava/lang/String;", "I"), "Lorg/json/JSONObject;", listOf(SymVal.obj(jsonId), SymVal.strConst("status"), SymVal.intConst(statusCode)))
            call("Lorg/json/JSONObject;", "put", arrayOf("Ljava/lang/String;", "Z"), "Lorg/json/JSONObject;", listOf(SymVal.obj(jsonId), SymVal.strConst("notify"), SymVal.intConst(if (statusCode == 1L) 1L else 0L)))
            call("Lorg/json/JSONObject;", "put", arrayOf("Ljava/lang/String;", "Ljava/lang/Object;"), "Lorg/json/JSONObject;", listOf(SymVal.obj(jsonId), SymVal.strConst("orderId"), SymVal.UNKNOWN))
            val jsonStr = call("Lorg/json/JSONObject;", "toString", emptyArray(), "Ljava/lang/String;", listOf(SymVal.obj(jsonId)))
            val jsonBytes = call("Ljava/lang/String;", "getBytes", arrayOf("Ljava/lang/String;"), "[B", listOf(jsonStr, SymVal.strConst("UTF-8")))
            val rawOut = call("Ljava/net/HttpURLConnection;", "getOutputStream", emptyArray(), "Ljava/io/OutputStream;", listOf(conn))
            val gzipId = alloc()
            heap = heap.put(gzipId, HeapObj(source.internClassId("Ljava/util/zip/GZIPOutputStream;")))
            call("Ljava/util/zip/GZIPOutputStream;", "<init>", arrayOf("Ljava/io/OutputStream;"), "V", listOf(SymVal.obj(gzipId), rawOut))
            call("Ljava/util/zip/GZIPOutputStream;", "write", arrayOf("[B"), "V", listOf(SymVal.obj(gzipId), jsonBytes))
            call("Ljava/util/zip/GZIPOutputStream;", "close", emptyArray(), "V", listOf(SymVal.obj(gzipId)))
        }

        // 2. android.util.JsonWriter -> OutputStreamWriter(HttpURLConnection.getOutputStream()) with nested JSON
        val url2Id = alloc()
        heap = heap.put(url2Id, HeapObj(source.internClassId("Ljava/net/URL;")))
        call("Ljava/net/URL;", "<init>", arrayOf("Ljava/lang/String;"), "V", listOf(SymVal.obj(url2Id), SymVal.strConst("https://api.example.org/v1/installations")))
        val conn2 = call("Ljava/net/URL;", "openConnection", emptyArray(), "Ljava/net/URLConnection;", listOf(SymVal.obj(url2Id)))
        call("Ljava/net/HttpURLConnection;", "setRequestMethod", arrayOf("Ljava/lang/String;"), "V", listOf(conn2, SymVal.strConst("POST")))
        val out2 = call("Ljava/net/HttpURLConnection;", "getOutputStream", emptyArray(), "Ljava/io/OutputStream;", listOf(conn2))
        val oswId = alloc()
        heap = heap.put(oswId, HeapObj(source.internClassId("Ljava/io/OutputStreamWriter;")))
        call("Ljava/io/OutputStreamWriter;", "<init>", arrayOf("Ljava/io/OutputStream;"), "V", listOf(SymVal.obj(oswId), out2))
        val jwId = alloc()
        heap = heap.put(jwId, HeapObj(source.internClassId("Landroid/util/JsonWriter;")))
        call("Landroid/util/JsonWriter;", "<init>", arrayOf("Ljava/io/Writer;"), "V", listOf(SymVal.obj(jwId), SymVal.obj(oswId)))
        call("Landroid/util/JsonWriter;", "beginObject", emptyArray(), "Landroid/util/JsonWriter;", listOf(SymVal.obj(jwId)))
        call("Landroid/util/JsonWriter;", "name", arrayOf("Ljava/lang/String;"), "Landroid/util/JsonWriter;", listOf(SymVal.obj(jwId), SymVal.strConst("installation")))
        call("Landroid/util/JsonWriter;", "beginObject", emptyArray(), "Landroid/util/JsonWriter;", listOf(SymVal.obj(jwId)))
        call("Landroid/util/JsonWriter;", "name", arrayOf("Ljava/lang/String;"), "Landroid/util/JsonWriter;", listOf(SymVal.obj(jwId), SymVal.strConst("sdkVersion")))
        call("Landroid/util/JsonWriter;", "value", arrayOf("Ljava/lang/String;"), "Landroid/util/JsonWriter;", listOf(SymVal.obj(jwId), SymVal.strConst("a:20.0.0")))
        call("Landroid/util/JsonWriter;", "endObject", emptyArray(), "Landroid/util/JsonWriter;", listOf(SymVal.obj(jwId)))
        call("Landroid/util/JsonWriter;", "name", arrayOf("Ljava/lang/String;"), "Landroid/util/JsonWriter;", listOf(SymVal.obj(jwId), SymVal.strConst("fid")))
        call("Landroid/util/JsonWriter;", "value", arrayOf("Ljava/lang/String;"), "Landroid/util/JsonWriter;", listOf(SymVal.obj(jwId), SymVal.UNKNOWN))
        call("Landroid/util/JsonWriter;", "endObject", emptyArray(), "Landroid/util/JsonWriter;", listOf(SymVal.obj(jwId)))
        call("Landroid/util/JsonWriter;", "close", emptyArray(), "V", listOf(SymVal.obj(jwId)))

        // 3. SSLSocket HTTP/1.1 POST with application/x-www-form-urlencoded body across two calls
        val sockFactory = call("Ljavax/net/ssl/SSLSocketFactory;", "getDefault", emptyArray(), "Ljavax/net/SocketFactory;", emptyList(), isStatic = true)
        for (bodyPayload in listOf("status=1&action=approve", "status=2&action=reject")) {
            val sslSock = call("Ljavax/net/ssl/SSLSocketFactory;", "createSocket", arrayOf("Ljava/lang/String;", "I"), "Ljava/net/Socket;", listOf(sockFactory, SymVal.strConst("api.example.org"), SymVal.intConst(443L)))
            val sockOut = call("Ljavax/net/ssl/SSLSocket;", "getOutputStream", emptyArray(), "Ljava/io/OutputStream;", listOf(sslSock))
            val wire = "POST /v1/form HTTP/1.1\r\nHost: api.example.org\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n$bodyPayload"
            val bytes = wire.toByteArray(Charsets.UTF_8)
            val bId = alloc()
            var elems = PersistentIntMap.empty<SymVal>()
            for (i in bytes.indices) elems = elems.put(i, SymVal.intConst(bytes[i].toLong()))
            heap = heap.put(bId, HeapObj(source.internClassId("[B"), arrayElems = elems, arrayLength = bytes.size))
            call("Ljava/io/OutputStream;", "write", arrayOf("[B", "I", "I"), "V", listOf(sockOut, SymVal.obj(bId), SymVal.intConst(0L), SymVal.intConst(bytes.size.toLong())))
        }

        val endpoints = dataObs.snapshotApiEndpoints()
        val ordersEp = endpoints.firstOrNull { it.path == "/v1/orders" }
        assertNotNull("Expected /v1/orders endpoint", ordersEp)
        assertEquals("POST", ordersEp!!.httpMethod)
        assertTrue(ordersEp.hasBody)
        assertEquals("application/json", ordersEp.bodyContentType)
        assertTrue(ordersEp.bodyParams.containsAll(listOf("status", "notify", "orderId")))
        assertEquals(listOf("1", "2"), ordersEp.bodyParamExamples["status"])
        assertEquals(listOf("true", "false"), ordersEp.bodyParamExamples["notify"])
        assertNull("Symbolic placeholder should not pollute examples", ordersEp.bodyParamExamples["orderId"])
        assertEquals("integer", ordersEp.bodyParamTypes["status"])
        assertEquals("boolean", ordersEp.bodyParamTypes["notify"])

        val installEp = endpoints.firstOrNull { it.path == "/v1/installations" }
        assertNotNull("Expected /v1/installations endpoint", installEp)
        assertTrue(installEp!!.bodyParams.containsAll(listOf("installation.sdkVersion", "fid")))
        assertEquals(listOf("a:20.0.0"), installEp.bodyParamExamples["installation.sdkVersion"])
        assertEquals("application/json", installEp.bodyContentType)

        val formEp = endpoints.firstOrNull { it.path == "/v1/form" }
        assertNotNull("Expected /v1/form Socket endpoint", formEp)
        assertEquals("POST", formEp!!.httpMethod)
        assertEquals("application/x-www-form-urlencoded", formEp.bodyContentType)
        assertEquals(listOf("1", "2"), formEp.bodyParamExamples["status"])
        assertEquals(listOf("approve", "reject"), formEp.bodyParamExamples["action"])

        // 4. Verify ApiSpecFetcher synthesizes body dropdowns, keeps body params out of query string, and formats typed JSON/form bodies
        val fetcher = ApiSpecFetcher()
        val doc = fetcher.synthesizeFromEndpoints("https://api.example.org", listOf(ordersEp, installEp, formEp))
        assertNotNull(doc)
        val allMethods = doc!!.resources.values.flatMap { it.methods.values }

        val ordersMethod = allMethods.first { it.path == "/v1/orders" }
        assertEquals(listOf("1", "2"), ordersMethod.parameters["status"]?.enumValues)
        assertEquals("body", ordersMethod.parameters["status"]?.location)
        assertEquals("integer", ordersMethod.parameters["status"]?.type)
        val reqSpec = fetcher.buildRequestSpec(
            rootUrl = "https://api.example.org",
            servicePath = "/",
            method = ordersMethod,
            params = mapOf("status" to "2", "notify" to "false", "orderId" to "ord-99"),
            apiKey = null
        )
        assertEquals("https://api.example.org/v1/orders", reqSpec.url)
        val builtJson = fetcher.buildRequestBodyFromParams(
            ordersMethod,
            mapOf("status" to "2", "notify" to "false", "orderId" to "ord-99")
        )
        assertTrue("Expected integer JSON literal for status: $builtJson", "\"status\": 2" in builtJson)
        assertTrue("Expected boolean JSON literal for notify: $builtJson", "\"notify\": false" in builtJson)
        assertTrue("Expected string JSON literal for orderId: $builtJson", "\"orderId\": \"ord-99\"" in builtJson)

        val formMethod = allMethods.first { it.path == "/v1/form" }
        val builtForm = fetcher.buildRequestBodyFromParams(formMethod, mapOf("status" to "2", "action" to "reject"))
        assertEquals("status=2&action=reject", builtForm)

        // 5. Verify duplicate endpoint synthesis merges all values (e.g. status=1 and status=2 from different call sites)
        val epA = ApiEndpoint(
            fullUrl = "https://api.example.org/v1/tasks",
            baseUrl = "https://api.example.org",
            path = "/v1/tasks",
            httpMethod = "POST",
            sourceClass = "Lcom/example/ClientA;",
            sourceType = "HttpURLConnection",
            hasBody = true,
            bodyParams = listOf("status"),
            bodyParamExamples = mapOf("status" to listOf("1")),
            bodyParamTypes = mapOf("status" to "integer"),
            bodyContentType = "application/json",
            bodyExamples = listOf("""{"status":1}""")
        )
        val epB = ApiEndpoint(
            fullUrl = "https://api.example.org/v1/tasks",
            baseUrl = "https://api.example.org",
            path = "/v1/tasks",
            httpMethod = "POST",
            sourceClass = "Lcom/example/ClientB;",
            sourceType = "HttpURLConnection",
            hasBody = true,
            bodyParams = listOf("status"),
            bodyParamExamples = mapOf("status" to listOf("2")),
            bodyParamTypes = mapOf("status" to "integer"),
            bodyContentType = "application/json",
            bodyExamples = listOf("""{"status":2}""")
        )
        val mergedDoc = fetcher.synthesizeFromEndpoints("https://api.example.org", listOf(epA, epB))
        assertNotNull(mergedDoc)
        val taskMethod = mergedDoc!!.resources.values.flatMap { it.methods.values }.first { it.path == "/v1/tasks" }
        assertEquals(listOf("1", "2"), taskMethod.parameters["status"]?.enumValues)
        assertEquals(listOf("""{"status":1}""", """{"status":2}"""), taskMethod.bodyExamples)
        assertEquals("integer", taskMethod.parameters["status"]?.type)
    }

    @Test
    fun `RuntimeModels supports Matcher regions, template String prefix-suffix ops, ClassLoader getResources, Collections list, and generic bootclasspath enums`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val manifest = ManifestAnalysis("com.droidprobe.testapp", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val channels = ChannelStore()
        val models = RuntimeModels(source, resources, channels) {}

        val cid = source.dexClassIds.first()
        val mid = source.classMeta(cid).methodIds.first()
        var nextId = 800
        val alloc = { nextId++ }
        var heap = PersistentIntMap.empty<HeapObj>()
        var statics = PersistentIntMap.empty<SymVal>()
        var crypto = PathCryptoState.EMPTY

        fun call(
            owner: String,
            name: String,
            params: Array<String>,
            ret: String,
            args: List<SymVal>,
            isStatic: Boolean = false
        ): SymVal {
            val res = models.modelBootclasspathSpecific(
                callerMethodId = mid,
                callerClassId = cid,
                rootMethodId = mid,
                rootClassId = cid,
                instrIdx = 0,
                dc = owner,
                mn = name,
                params = params,
                retDesc = ret,
                isStaticInvoke = isStatic,
                args = args,
                heap = heap,
                statics = statics,
                cryptoState = crypto,
                emitSinks = true,
                allocSiteId = alloc
            )
            assertTrue("Expected RuntimeModels to handle $owner.$name", res is ModelOutcome.Handled)
            val h = res as ModelOutcome.Handled
            heap = h.heap
            statics = h.statics
            crypto = h.cryptoState
            return h.returnVals.first()
        }

        // 1. Exact-class non-null check in DomainOps.evalIfZero (Object.toString() != null)
        val strClassId = source.internClassId("Ljava/lang/String;")
        val nonNullExactStr = SymVal(nullness = Nullness.NON_NULL, exactClassId = strClassId)
        assertEquals(false, DomainOps.evalIfZero(CmpCond.EQ, nonNullExactStr))
        assertEquals(true, DomainOps.evalIfZero(CmpCond.NE, nonNullExactStr))

        // 2. Pattern/Matcher lookingAt + region + start/end + group (used by MediaType/header parsers)
        val typeSubPat = call(
            "Ljava/util/regex/Pattern;", "compile",
            arrayOf("Ljava/lang/String;"), "Ljava/util/regex/Pattern;",
            listOf(SymVal.strConst("([a-z]+)/([a-z]+)")), isStatic = true
        )
        val headerStr = SymVal.strConst("multipart/mixed; boundary=abc")
        val m1 = call(
            "Ljava/util/regex/Pattern;", "matcher",
            arrayOf("Ljava/lang/CharSequence;"), "Ljava/util/regex/Matcher;",
            listOf(typeSubPat, headerStr)
        )
        assertEquals(1L, call("Ljava/util/regex/Matcher;", "lookingAt", emptyArray(), "Z", listOf(m1)).intVal)
        assertEquals("multipart", call("Ljava/util/regex/Matcher;", "group", arrayOf("I"), "Ljava/lang/String;", listOf(m1, SymVal.intConst(1L))).strVal)
        assertEquals("mixed", call("Ljava/util/regex/Matcher;", "group", arrayOf("I"), "Ljava/lang/String;", listOf(m1, SymVal.intConst(2L))).strVal)
        val endPos = call("Ljava/util/regex/Matcher;", "end", emptyArray(), "I", listOf(m1)).intVal
        assertEquals(15L, endPos)

        val paramPat = call(
            "Ljava/util/regex/Pattern;", "compile",
            arrayOf("Ljava/lang/String;"), "Ljava/util/regex/Pattern;",
            listOf(SymVal.strConst(";\\s*([a-z]+)=([a-z]+)")), isStatic = true
        )
        val m2 = call(
            "Ljava/util/regex/Pattern;", "matcher",
            arrayOf("Ljava/lang/CharSequence;"), "Ljava/util/regex/Matcher;",
            listOf(paramPat, headerStr)
        )
        call("Ljava/util/regex/Matcher;", "region", arrayOf("I", "I"), "Ljava/util/regex/Matcher;", listOf(m2, SymVal.intConst(15L), SymVal.intConst(29L)))
        assertEquals(1L, call("Ljava/util/regex/Matcher;", "lookingAt", emptyArray(), "Z", listOf(m2)).intVal)
        assertEquals("boundary", call("Ljava/util/regex/Matcher;", "group", arrayOf("I"), "Ljava/lang/String;", listOf(m2, SymVal.intConst(1L))).strVal)
        assertEquals("abc", call("Ljava/util/regex/Matcher;", "group", arrayOf("I"), "Ljava/lang/String;", listOf(m2, SymVal.intConst(2L))).strVal)
        assertEquals(29L, call("Ljava/util/regex/Matcher;", "end", emptyArray(), "I", listOf(m2)).intVal)

        // 3. Sound prefix/suffix template String operations ("https://{*}/api/v1")
        val tmplId = alloc()
        heap = heap.put(
            tmplId,
            HeapObj(
                concreteClassId = strClassId,
                fields = mapOf("\$template" to SymVal.strConst("https://{*}/api/v1"))
            )
        )
        val tmplVal = SymVal.obj(tmplId)
        assertEquals(1L, call("Ljava/lang/String;", "regionMatches", arrayOf("Z", "I", "Ljava/lang/String;", "I", "I"), "Z", listOf(tmplVal, SymVal.intConst(1L), SymVal.intConst(0L), SymVal.strConst("HTTPS:"), SymVal.intConst(0L), SymVal.intConst(6L))).intVal)
        assertEquals(1L, call("Ljava/lang/String;", "startsWith", arrayOf("Ljava/lang/String;"), "Z", listOf(tmplVal, SymVal.strConst("https://"))).intVal)
        assertEquals(1L, call("Ljava/lang/String;", "endsWith", arrayOf("Ljava/lang/String;"), "Z", listOf(tmplVal, SymVal.strConst("/api/v1"))).intVal)
        assertEquals(0L, call("Ljava/lang/String;", "isEmpty", emptyArray(), "Z", listOf(tmplVal)).intVal)
        assertEquals(18L, call("Ljava/lang/String;", "length", emptyArray(), "I", listOf(tmplVal)).intVal)
        assertEquals('/'.code.toLong(), call("Ljava/lang/String;", "charAt", arrayOf("I"), "C", listOf(tmplVal, SymVal.intConst(6L))).intVal)
        assertEquals("https", call("Ljava/lang/String;", "substring", arrayOf("I", "I"), "Ljava/lang/String;", listOf(tmplVal, SymVal.intConst(0L), SymVal.intConst(5L))).strVal)
        assertEquals("/api/v1", call("Ljava/lang/String;", "substring", arrayOf("I"), "Ljava/lang/String;", listOf(tmplVal, SymVal.intConst(11L))).strVal)
        assertEquals(5L, call("Ljava/lang/String;", "indexOf", arrayOf("I"), "I", listOf(tmplVal, SymVal.intConst(':'.code.toLong()))).intVal)

        // 4. ClassLoader.getResources + Collections.list(Enumeration)
        val clId = alloc()
        heap = heap.put(clId, HeapObj(source.internClassId("Ljava/lang/ClassLoader;")))
        val resEnum = call("Ljava/lang/ClassLoader;", "getResources", arrayOf("Ljava/lang/String;"), "Ljava/util/Enumeration;", listOf(SymVal.obj(clId), SymVal.strConst("META-INF/services/nonexistent")))
        assertTrue(resEnum.objId >= 0)
        val drainedList = call("Ljava/util/Collections;", "list", arrayOf("Ljava/util/Enumeration;"), "Ljava/util/ArrayList;", listOf(resEnum), isStatic = true)
        assertTrue(drainedList.objId >= 0)
        assertEquals(0, heap[drainedList.objId]?.listEntries?.size)

        // 5. Generic non-DEX bootclasspath enum support (TimeUnit, DayOfWeek, Class.isEnum/getEnumConstants)
        val dowDesc = "Ljava/time/DayOfWeek;"
        val dowCid = source.internClassId(dowDesc)
        assertEquals(1L, call("Ljava/lang/Class;", "isEnum", emptyArray(), "Z", listOf(SymVal.classConst(dowCid))).intVal)
        val dowConstsArr = call("Ljava/lang/Class;", "getEnumConstants", emptyArray(), "[Ljava/lang/Object;", listOf(SymVal.classConst(dowCid)))
        assertEquals(7, heap[dowConstsArr.objId]?.arrayLength)
        val fri = call(dowDesc, "valueOf", arrayOf("Ljava/lang/String;"), dowDesc, listOf(SymVal.strConst("FRIDAY")), isStatic = true)
        assertEquals("FRIDAY", call(dowDesc, "name", emptyArray(), "Ljava/lang/String;", listOf(fri)).strVal)
        assertEquals(4L, call(dowDesc, "ordinal", emptyArray(), "I", listOf(fri)).intVal)

        // 6. MethodType.methodType & MethodHandles.lookup basic reflection
        val mt = call(
            "Ljava/lang/invoke/MethodType;", "methodType",
            arrayOf("Ljava/lang/Class;", "Ljava/lang/Class;"), "Ljava/lang/invoke/MethodType;",
            listOf(SymVal.classConst(strClassId), SymVal.classConst(source.internClassId("I"))),
            isStatic = true
        )
        assertTrue(mt.objId >= 0)
        assertEquals(strClassId, call("Ljava/lang/invoke/MethodType;", "returnType", emptyArray(), "Ljava/lang/Class;", listOf(mt)).classId)
    }

    @Test
    fun `ApiSpecFetcher parses OpenAPI 3 requestBody schemas and merges concrete DEX paths into remote templates`() {
        val fetcher = ApiSpecFetcher()
        val openApiJson = """
            {
              "openapi": "3.0.3",
              "info": { "title": "Orders API", "version": "1.0" },
              "servers": [{ "url": "https://api.example.org" }],
              "components": {
                "schemas": {
                  "OrderUpdate": {
                    "type": "object",
                    "required": ["priority"],
                    "properties": {
                      "priority": { "type": "integer", "enum": [1, 2, 3], "default": 2 },
                      "meta": {
                        "type": "object",
                        "properties": {
                          "source": { "type": "string", "example": "mobile" }
                        }
                      }
                    }
                  }
                }
              },
              "paths": {
                "/v1/orders/{status}": {
                  "get": {
                    "operationId": "listOrdersByStatus",
                    "parameters": [
                      { "name": "status", "in": "path", "required": true, "schema": { "type": "string" } },
                      { "name": "limit", "in": "query", "schema": { "type": "integer", "default": 20 } }
                    ]
                  },
                  "post": {
                    "operationId": "updateOrderByStatus",
                    "parameters": [
                      { "name": "status", "in": "path", "required": true, "schema": { "type": "string" } }
                    ],
                    "requestBody": {
                      "content": {
                        "application/json": {
                          "schema": { "${"$"}ref": "#/components/schemas/OrderUpdate" }
                        }
                      }
                    }
                  }
                },
                "/v1/orders/summary": {
                  "get": {
                    "operationId": "getOrderSummary"
                  }
                }
              }
            }
        """.trimIndent()

        val remote = fetcher.parseSpecJson(openApiJson, "https://api.example.org")
        assertNotNull(remote)
        val remoteMethods = remote!!.resources.values.flatMap { it.methods.values }
        val remotePost = remoteMethods.first { it.id == "updateOrderByStatus" }
        assertTrue(remotePost.hasBody)
        assertEquals("application/json", remotePost.bodyContentType)
        assertEquals("body", remotePost.parameters["priority"]?.location)
        assertEquals("integer", remotePost.parameters["priority"]?.type)
        assertTrue(remotePost.parameters["priority"]?.required == true)
        assertEquals(listOf("1", "2", "3"), remotePost.parameters["priority"]?.enumValues)
        assertEquals("body", remotePost.parameters["meta.source"]?.location)
        assertEquals(listOf("mobile"), remotePost.parameters["meta.source"]?.enumValues)

        // Synthesize concrete DEX endpoints across multiple code paths and merge into remote spec
        val dexEps = listOf(
            ApiEndpoint(
                fullUrl = "https://api.example.org/v1/orders/open",
                baseUrl = "https://api.example.org",
                path = "/v1/orders/open",
                httpMethod = "GET",
                sourceClass = "Lcom/example/OrderClient;",
                sourceType = "HttpURLConnection",
                queryParams = listOf("limit"),
                queryParamExamples = mapOf("limit" to listOf("50"))
            ),
            ApiEndpoint(
                fullUrl = "https://api.example.org/v1/orders/closed",
                baseUrl = "https://api.example.org",
                path = "/v1/orders/closed",
                httpMethod = "GET",
                sourceClass = "Lcom/example/OrderClient;",
                sourceType = "HttpURLConnection",
                queryParams = listOf("limit"),
                queryParamExamples = mapOf("limit" to listOf("100"))
            ),
            ApiEndpoint(
                fullUrl = "https://api.example.org/v1/orders/summary",
                baseUrl = "https://api.example.org",
                path = "/v1/orders/summary",
                httpMethod = "GET",
                sourceClass = "Lcom/example/OrderClient;",
                sourceType = "HttpURLConnection"
            ),
            ApiEndpoint(
                fullUrl = "https://api.example.org/v1/orders/pending",
                baseUrl = "https://api.example.org",
                path = "/v1/orders/pending",
                httpMethod = "POST",
                sourceClass = "Lcom/example/OrderClient;",
                sourceType = "HttpURLConnection",
                hasBody = true,
                bodyParams = listOf("priority", "note"),
                bodyParamExamples = mapOf("priority" to listOf("4"), "note" to listOf("urgent")),
                bodyParamTypes = mapOf("priority" to "integer", "note" to "string"),
                bodyContentType = "application/json"
            )
        )
        val virtual = fetcher.synthesizeFromEndpoints("https://api.example.org", dexEps)!!
        val merged = fetcher.mergeDocuments(remote, virtual)
        val mergedMethods = merged.resources.values.flatMap { it.methods.values }

        // Exact match /v1/orders/summary must NOT be stolen by /v1/orders/{status}
        val mergedSummary = mergedMethods.first { it.id == "getOrderSummary" }
        assertEquals("both", mergedSummary.source)

        val mergedGet = mergedMethods.first { it.id == "listOrdersByStatus" }
        assertEquals("both", mergedGet.source)
        assertEquals(listOf("open", "closed"), mergedGet.parameters["status"]?.enumValues)
        assertEquals(listOf("50", "100"), mergedGet.parameters["limit"]?.enumValues)

        val mergedPost = mergedMethods.first { it.id == "updateOrderByStatus" }
        assertEquals("both", mergedPost.source)
        assertEquals(listOf("pending"), mergedPost.parameters["status"]?.enumValues)
        assertEquals(listOf("1", "2", "3", "4"), mergedPost.parameters["priority"]?.enumValues)
        assertEquals(listOf("urgent"), mergedPost.parameters["note"]?.enumValues)

        // Matched concrete virtual endpoints must not be duplicated as separate methods
        assertEquals(3, mergedMethods.size)
    }

    @Test
    fun `DexBytecodeSource resolves exact runtime bootclasspath assignability and relative API path signals`() {
        // Exact multi-hop JDK/JCA bootclasspath assignability (no hand-listed table required)
        assertTrue(DexBytecodeSource.isBootClassAssignableTo("Ljavax/net/ssl/X509ExtendedKeyManager;", "Ljavax/net/ssl/KeyManager;"))
        assertTrue(DexBytecodeSource.isBootClassAssignableTo("Ljavax/net/ssl/X509ExtendedKeyManager;", "Ljavax/net/ssl/X509KeyManager;"))
        assertTrue(DexBytecodeSource.isBootClassAssignableTo("Ljavax/net/ssl/SSLSocketFactory;", "Ljavax/net/SocketFactory;"))
        assertTrue(DexBytecodeSource.isBootClassAssignableTo("Ljava/util/concurrent/ConcurrentHashMap;", "Ljava/util/Map;"))
        assertFalse(DexBytecodeSource.isBootClassAssignableTo("Ljava/lang/String;", "Ljava/util/Map;"))

        // Relative API path signal classification for scheduler priority (accepts REST paths, rejects OS/asset files)
        assertTrue(DexBytecodeSource.isRelativeApiPathLiteral("/api/v1/accounts/{id}/mute"))
        assertTrue(DexBytecodeSource.isRelativeApiPathLiteral("/ocs/v2.php/apps/sharing/api/v1/share"))
        assertTrue(DexBytecodeSource.isRelativeApiPathLiteral("/Users/Me"))
        assertTrue(DexBytecodeSource.isRelativeApiPathLiteral("/orders?status=1"))
        assertFalse(DexBytecodeSource.isRelativeApiPathLiteral("/proc/self/fd/"))
        assertFalse(DexBytecodeSource.isRelativeApiPathLiteral("/assets/icon.png"))
        assertFalse(DexBytecodeSource.isRelativeApiPathLiteral("/META-INF/services/foo"))
        assertFalse(DexBytecodeSource.isRelativeApiPathLiteral("/"))
    }

    @Test
    fun `RuntimeModels dispatches static values for DEX enums in Class getEnumConstants and preserves arrayUnknown on symbolic Arrays copyOf`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val manifest = ManifestAnalysis("com.droidprobe.testapp", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val channels = ChannelStore()
        val models = RuntimeModels(source, resources, channels) {}

        val dexEnumCid = source.dexClassIds.firstOrNull { cid ->
            (source.classMeta(cid).accessFlags and 0x4000) != 0 && source.isSubclassOf(cid, "Ljava/lang/Enum;")
        }
        assertNotNull("Expected at least one DEX-defined enum in testapp.apk", dexEnumCid)
        val enumCid = dexEnumCid!!
        val callerCid = source.dexClassIds.first()
        val callerMid = source.classMeta(callerCid).methodIds.first()
        var nextId = 900
        val alloc = { nextId++ }

        val enumRes = models.modelBootclasspathSpecific(
            callerMethodId = callerMid,
            callerClassId = callerCid,
            rootMethodId = callerMid,
            rootClassId = callerCid,
            instrIdx = 0,
            dc = "Ljava/lang/Class;",
            mn = "getEnumConstants",
            params = emptyArray(),
            retDesc = "[Ljava/lang/Object;",
            isStaticInvoke = false,
            args = listOf(SymVal.classConst(enumCid)),
            heap = PersistentIntMap.empty(),
            statics = PersistentIntMap.empty(),
            cryptoState = PathCryptoState.EMPTY,
            emitSinks = false,
            allocSiteId = alloc
        )
        assertTrue("Expected DispatchDex to static values() for DEX enum, got $enumRes", enumRes is ModelOutcome.DispatchDex)
        val dispatch = enumRes as ModelOutcome.DispatchDex
        assertEquals(1, dispatch.targetMethodIds.size)
        val targetMeta = source.methodMeta(dispatch.targetMethodIds[0])
        assertEquals("values", targetMeta.name)
        assertTrue(targetMeta.isStatic)

        // Arrays.copyOf(arr, unknownLen, Object[].class) must preserve arrayUnknown rather than creating an empty array
        val srcArrId = alloc()
        val objArrCid = source.internClassId("[Ljava/lang/Object;")
        val initHeap = PersistentIntMap.empty<HeapObj>().put(
            srcArrId,
            HeapObj(concreteClassId = objArrCid, arrayLength = null, arrayUnknown = null)
        )
        val copyRes = models.modelBootclasspathSpecific(
            callerMethodId = callerMid,
            callerClassId = callerCid,
            rootMethodId = callerMid,
            rootClassId = callerCid,
            instrIdx = 1,
            dc = "Ljava/util/Arrays;",
            mn = "copyOf",
            params = arrayOf("[Ljava/lang/Object;", "I", "Ljava/lang/Class;"),
            retDesc = "[Ljava/lang/Object;",
            isStaticInvoke = true,
            args = listOf(SymVal.obj(srcArrId), SymVal.INT_UNKNOWN, SymVal.classConst(objArrCid)),
            heap = initHeap,
            statics = PersistentIntMap.empty(),
            cryptoState = PathCryptoState.EMPTY,
            emitSinks = false,
            allocSiteId = alloc
        )
        assertTrue(copyRes is ModelOutcome.Handled)
        val h = copyRes as ModelOutcome.Handled
        val outObj = h.heap[h.returnVals.first().objId]
        assertNotNull(outObj)
        assertEquals(null, outObj!!.arrayLength)
        assertNotNull("Symbolic Arrays.copyOf must preserve non-null arrayUnknown", outObj.arrayUnknown)
    }

    @Test
    fun `RuntimeModels resolves Class generic superclass and interfaces and propagates Uri Builder templates and queries`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val manifest = ManifestAnalysis("com.droidprobe.testapp", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val channels = ChannelStore()
        val models = RuntimeModels(source, resources, channels) {}

        val callerCid = source.dexClassIds.first()
        val callerMid = source.classMeta(callerCid).methodIds.first()
        var nextId = 1200
        val alloc = { nextId++ }

        // 1. Class.getGenericSuperclass on Object & primitive must return null
        val objCid = source.internClassId("Ljava/lang/Object;")
        val objSuper = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 0,
            "Ljava/lang/Class;", "getGenericSuperclass", emptyArray(), "Ljava/lang/reflect/Type;",
            false, listOf(SymVal.classConst(objCid)), PersistentIntMap.empty(), PersistentIntMap.empty(),
            PathCryptoState.EMPTY, false, alloc
        ) as ModelOutcome.Handled
        assertTrue("Object.class.getGenericSuperclass() must be null", objSuper.returnVals.first().isDefNull)

        // 2. Find a DEX class whose generic signature has a parameterized superclass (e.g. <...>)
        val paramSuperCid = source.dexClassIds.firstOrNull { cid ->
            val cm = source.classMeta(cid)
            if ((cm.accessFlags and 0x0200) != 0) return@firstOrNull false
            val sig = source.classGenericSignature(cid) ?: return@firstOrNull false
            var p = 0
            if (sig.startsWith("<")) {
                var depth = 0
                while (p < sig.length) {
                    val ch = sig[p++]
                    if (ch == '<') depth++ else if (ch == '>') { depth--; if (depth == 0) break }
                }
            }
            val semi = sig.indexOf(';', p)
            val lt = sig.indexOf('<', p)
            lt in p until semi
        }
        assertNotNull("Expected at least one DEX class with parameterized generic superclass in testapp.apk", paramSuperCid)
        val genSuper = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 1,
            "Ljava/lang/Class;", "getGenericSuperclass", emptyArray(), "Ljava/lang/reflect/Type;",
            false, listOf(SymVal.classConst(paramSuperCid!!)), PersistentIntMap.empty(), PersistentIntMap.empty(),
            PathCryptoState.EMPTY, false, alloc
        ) as ModelOutcome.Handled
        val ptVal = genSuper.returnVals.first()
        assertTrue("Expected ParameterizedType heap object, got $ptVal", ptVal.objId >= 0)
        val ptObj = genSuper.heap[ptVal.objId]
        assertNotNull(ptObj)
        assertEquals("Ljava/lang/reflect/ParameterizedType;", source.classDescriptor(ptObj!!.concreteClassId))
        val argsRes = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 2,
            "Ljava/lang/reflect/ParameterizedType;", "getActualTypeArguments", emptyArray(), "[Ljava/lang/reflect/Type;",
            false, listOf(ptVal), genSuper.heap, PersistentIntMap.empty(),
            PathCryptoState.EMPTY, false, alloc
        ) as ModelOutcome.Handled
        val typeArgsArr = argsRes.heap[argsRes.returnVals.first().objId]
        assertTrue("ParameterizedType must expose >= 1 actual type argument", (typeArgsArr?.arrayLength ?: 0) >= 1)

        // 3. Uri.parse -> buildUpon -> appendPath(symbolic) -> appendQueryParameter(k, v) -> build -> toString
        val parsed = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 3,
            "Landroid/net/Uri;", "parse", arrayOf("Ljava/lang/String;"), "Landroid/net/Uri;",
            true, listOf(SymVal.strConst("https://api.example.com/v1/items")),
            PersistentIntMap.empty(), PersistentIntMap.empty(), PathCryptoState.EMPTY, false, alloc
        ) as ModelOutcome.Handled
        val builder = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 4,
            "Landroid/net/Uri;", "buildUpon", emptyArray(), "Landroid/net/Uri\$Builder;",
            false, listOf(parsed.returnVals.first()),
            parsed.heap, PersistentIntMap.empty(), PathCryptoState.EMPTY, false, alloc
        ) as ModelOutcome.Handled
        val afterPath = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 5,
            "Landroid/net/Uri\$Builder;", "appendPath", arrayOf("Ljava/lang/String;"), "Landroid/net/Uri\$Builder;",
            false, listOf(builder.returnVals.first(), SymVal.UNKNOWN),
            builder.heap, PersistentIntMap.empty(), PathCryptoState.EMPTY, false, alloc
        ) as ModelOutcome.Handled
        val afterQ1 = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 6,
            "Landroid/net/Uri\$Builder;", "appendQueryParameter", arrayOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/net/Uri\$Builder;",
            false, listOf(afterPath.returnVals.first(), SymVal.strConst("limit"), SymVal.strConst("20")),
            afterPath.heap, PersistentIntMap.empty(), PathCryptoState.EMPTY, false, alloc
        ) as ModelOutcome.Handled
        val afterQ2 = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 7,
            "Landroid/net/Uri\$Builder;", "appendQueryParameter", arrayOf("Ljava/lang/String;", "Ljava/lang/String;"), "Landroid/net/Uri\$Builder;",
            false, listOf(afterQ1.returnVals.first(), SymVal.strConst("q"), SymVal.UNKNOWN),
            afterQ1.heap, PersistentIntMap.empty(), PathCryptoState.EMPTY, false, alloc
        ) as ModelOutcome.Handled
        val built = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 8,
            "Landroid/net/Uri\$Builder;", "build", emptyArray(), "Landroid/net/Uri;",
            false, listOf(afterQ2.returnVals.first()),
            afterQ2.heap, PersistentIntMap.empty(), PathCryptoState.EMPTY, false, alloc
        ) as ModelOutcome.Handled
        val asStr = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 9,
            "Landroid/net/Uri;", "toString", emptyArray(), "Ljava/lang/String;",
            false, listOf(built.returnVals.first()),
            built.heap, PersistentIntMap.empty(), PathCryptoState.EMPTY, false, alloc
        ) as ModelOutcome.Handled
        assertEquals(
            "https://api.example.com/v1/items/{*}?limit=20&q={*}",
            DomainOps.stringOrTemplateOf(asStr.returnVals.first(), asStr.heap)
        )
    }

    @Test
    fun `TaintBits hasSecurityTaint excludes crypto byte-origin flags and ChannelStore preserves arrayElems and ownerTag`() {
        assertFalse(TaintBits.hasSecurityTaint(TaintBits.NONE))
        assertFalse(TaintBits.hasSecurityTaint(TaintBits.BYTE_CONSTANT))
        assertFalse(TaintBits.hasSecurityTaint(TaintBits.BYTE_ZERO_INIT))
        assertFalse(TaintBits.hasSecurityTaint(TaintBits.BYTE_PREDICTABLE_SEED))
        assertFalse(TaintBits.hasSecurityTaint(TaintBits.CANONICAL_PATH_CHECKED))
        assertTrue(TaintBits.hasSecurityTaint(TaintBits.INTENT_EXTRA))
        assertTrue(TaintBits.hasSecurityTaint(TaintBits.NETWORK_INPUT))
        assertTrue(TaintBits.hasSecurityTaint(TaintBits.EXTERNAL_STORAGE_DATA))
        assertTrue(TaintBits.hasSecurityTaint(TaintBits.EXTERNAL_STORAGE_PATH))
        assertTrue(TaintBits.hasSecurityTaint(TaintBits.SENSITIVE_CREDENTIAL))

        // Definite inequality between Class literal and non-Class HeapObj or String
        val clsVal = SymVal.classConst(7)
        val objVal = SymVal.obj(42)
        val strVal = SymVal.strConst("java.lang.String")
        assertEquals(false, DomainOps.evalIfCmp(CmpCond.EQ, 0, 1, clsVal, objVal))
        assertEquals(true, DomainOps.evalIfCmp(CmpCond.NE, 0, 1, clsVal, objVal))
        assertEquals(false, DomainOps.evalIfCmp(CmpCond.EQ, 0, 1, clsVal, strVal))
        assertEquals(true, DomainOps.evalIfCmp(CmpCond.NE, 0, 1, clsVal, strVal))

        // ChannelStore preserves concrete arrayElems, listEntry scalar fields, and final-int ownerTag
        val store = ChannelStore()
        var heap = PersistentIntMap.empty<HeapObj>()
        val arrElems = PersistentIntMap.empty<SymVal>()
            .put(0, SymVal.strConst("TLSv1.3"))
            .put(1, SymVal.strConst("TLSv1.2"))
        heap = heap.put(10, HeapObj(concreteClassId = 100, arrayElems = arrElems, arrayLength = 2, flags = ObjFlags.FRESH_LOCAL_NEW))
        val key = ChannelStore.fieldKey(55, -1)
        store.publish(
            key,
            SymVal.obj(10),
            heap,
            ownerTagField = "S",
            ownerTagValue = 3L
        )
        val readBack = store.readFacts(key).single()
        assertEquals("S", readBack.ownerTagField)
        assertEquals(3L, readBack.ownerTagValue)
        assertEquals(2, readBack.arrayLength)
        assertEquals("TLSv1.3", readBack.arrayElems[0]?.value?.strVal)
        assertEquals("TLSv1.2", readBack.arrayElems[1]?.value?.strVal)

        // List entry scalar fields survive ChannelStore round-trip
        heap = heap.put(20, HeapObj(concreteClassId = 200, fields = mapOf("tag" to SymVal.intConst(7L), "name" to SymVal.strConst("alpha"))))
        heap = heap.put(21, HeapObj(concreteClassId = 201, listEntries = listOf(SymVal.obj(20))))
        val listFact = store.flatten(SymVal.obj(21), heap)
        assertEquals(1, listFact.listEntries.size)
        assertEquals(200, listFact.listEntries[0].concreteClassId)
        assertEquals(7L, listFact.listEntries[0].fields["tag"]?.intVal)
        assertEquals("alpha", listFact.listEntries[0].fields["name"]?.strVal)
    }

    @Test
    fun `RuntimeModels computes concrete MessageDigest, ByteArrayInputStream, File, hashCode, Socket timeout, and System clocks`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val manifest = ManifestAnalysis("com.droidprobe.testapp", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val channels = ChannelStore()
        val models = RuntimeModels(source, resources, channels) {}

        val callerCid = source.dexClassIds.first()
        val callerMid = source.classMeta(callerCid).methodIds.first()
        var nextId = 2000
        val alloc = { nextId++ }
        fun call(
            dc: String,
            mn: String,
            params: Array<String>,
            retDesc: String,
            isStatic: Boolean,
            args: List<SymVal>,
            heap: PersistentIntMap<HeapObj> = PersistentIntMap.empty(),
            crypto: PathCryptoState = PathCryptoState.EMPTY
        ): ModelOutcome? = models.modelBootclasspathSpecific(
            callerMid, callerCid, callerMid, callerCid, 0,
            dc, mn, params, retDesc, isStatic, args, heap, PersistentIntMap.empty(), crypto, false, alloc
        )

        // 1. Concrete MessageDigest MD5
        val mdInst = call(
            "Ljava/security/MessageDigest;", "getInstance", arrayOf("Ljava/lang/String;"),
            "Ljava/security/MessageDigest;", true, listOf(SymVal.strConst("MD5"))
        ) as ModelOutcome.Handled
        val mdVal = mdInst.returnVals.single()
        val inBytes = "https://dummy.placeholder/api/v1/notifications/clear".toByteArray(Charsets.UTF_8)
        var byteElems = PersistentIntMap.empty<SymVal>()
        for (i in inBytes.indices) byteElems = byteElems.put(i, SymVal.intConst(inBytes[i].toLong()))
        val inArrId = alloc()
        val heapWithBytes = mdInst.heap.put(
            inArrId,
            HeapObj(source.internClassId("[B"), arrayElems = byteElems, arrayLength = inBytes.size, flags = ObjFlags.FRESH_LOCAL_NEW)
        )
        val mdDigest = call(
            "Ljava/security/MessageDigest;", "digest", arrayOf("[B"),
            "[B", false, listOf(mdVal, SymVal.obj(inArrId)), heapWithBytes, mdInst.cryptoState
        ) as ModelOutcome.Handled
        val outArr = mdDigest.heap[mdDigest.returnVals.single().objId]!!
        assertEquals(16, outArr.arrayLength)
        val hex = (0 until 16).joinToString("") { k -> "%02x".format(outArr.arrayElems[k]!!.intVal!!.toInt() and 0xFF) }
        assertEquals("f4eff1f2c1446200fcea832bfd0b7f06", hex)

        // 2. Concrete ByteArrayInputStream + untainted BYTE_CONSTANT InputStream.read EOF-first ordering
        val baisId = alloc()
        val srcArrId = alloc()
        val baisHeap = PersistentIntMap.empty<HeapObj>()
            .put(baisId, HeapObj(source.internClassId("Ljava/io/ByteArrayInputStream;")))
            .put(
                srcArrId,
                HeapObj(
                    source.internClassId("[B"),
                    arrayElems = PersistentIntMap.empty<SymVal>().put(0, SymVal.intConst(65L)).put(1, SymVal.intConst(66L)),
                    arrayLength = 2,
                    flags = ObjFlags.FRESH_LOCAL_NEW
                )
            )
        val baisInit = call(
            "Ljava/io/ByteArrayInputStream;", "<init>", arrayOf("[B"), "V",
            false, listOf(SymVal.obj(baisId), SymVal.obj(srcArrId)), baisHeap
        ) as ModelOutcome.Handled
        val r1 = call(
            "Ljava/io/ByteArrayInputStream;", "read", emptyArray(), "I",
            false, listOf(SymVal.obj(baisId)), baisInit.heap
        ) as ModelOutcome.Handled
        assertEquals(65L, r1.returnVals.single().intVal)
        val r2 = call(
            "Ljava/io/ByteArrayInputStream;", "read", emptyArray(), "I",
            false, listOf(SymVal.obj(baisId)), r1.heap
        ) as ModelOutcome.Handled
        assertEquals(66L, r2.returnVals.single().intVal)
        val r3 = call(
            "Ljava/io/ByteArrayInputStream;", "read", emptyArray(), "I",
            false, listOf(SymVal.obj(baisId)), r2.heap
        ) as ModelOutcome.Handled
        assertEquals(-1L, r3.returnVals.single().intVal)

        val fisId = alloc()
        val fisHeap = PersistentIntMap.empty<HeapObj>()
            .put(fisId, HeapObj(source.internClassId("Ljava/io/FileInputStream;"), taint = TaintBits.BYTE_CONSTANT))
        val fisRead = call(
            "Ljava/io/InputStream;", "read", emptyArray(), "I",
            false, listOf(SymVal.obj(fisId, TaintBits.BYTE_CONSTANT)), fisHeap
        ) as ModelOutcome.Handled
        assertEquals(-1L, fisRead.returnVals.first().intVal)

        // 3. java.io.File exists/delete/renameTo/listFiles path-sensitive & security-taint ordering
        val f1Id = alloc()
        val f2Id = alloc()
        val fHeap = PersistentIntMap.empty<HeapObj>()
            .put(f1Id, HeapObj(source.internClassId("Ljava/io/File;"), taint = TaintBits.BYTE_CONSTANT))
            .put(f2Id, HeapObj(source.internClassId("Ljava/io/File;")))
        val exInit = call("Ljava/io/File;", "exists", emptyArray(), "Z", false, listOf(SymVal.obj(f1Id, TaintBits.BYTE_CONSTANT)), fHeap) as ModelOutcome.Handled
        assertEquals(listOf(0L, 1L), exInit.returnVals.map { it.intVal })
        val ren = call("Ljava/io/File;", "renameTo", arrayOf("Ljava/io/File;"), "Z", false, listOf(SymVal.obj(f1Id), SymVal.obj(f2Id)), fHeap) as ModelOutcome.Handled
        val exAfterRen = call("Ljava/io/File;", "exists", emptyArray(), "Z", false, listOf(SymVal.obj(f2Id)), ren.heap) as ModelOutcome.Handled
        assertEquals(listOf(1L), exAfterRen.returnVals.map { it.intVal })
        val listUntainted = call("Ljava/io/File;", "listFiles", emptyArray(), "[Ljava/io/File;", false, listOf(SymVal.obj(f1Id, TaintBits.BYTE_CONSTANT)), fHeap) as ModelOutcome.Handled
        assertEquals(0, listUntainted.heap[listUntainted.returnVals.first().objId]?.arrayLength)

        // 4. String.hashCode(), boxed primitive hashCode(), Socket timeout, System clocks
        val sh = call("Ljava/lang/String;", "hashCode", emptyArray(), "I", false, listOf(SymVal.strConst("TLSv1.3"))) as ModelOutcome.Handled
        assertEquals("TLSv1.3".hashCode().toLong(), sh.returnVals.single().intVal)
        val ih = call("Ljava/lang/Integer;", "hashCode", arrayOf("I"), "I", true, listOf(SymVal.intConst(42L))) as ModelOutcome.Handled
        assertEquals(42L, ih.returnVals.single().intVal)
        val bh = call("Ljava/lang/Boolean;", "hashCode", arrayOf("Z"), "I", true, listOf(SymVal.intConst(1L))) as ModelOutcome.Handled
        assertEquals(1231L, bh.returnVals.single().intVal)

        val sockId = alloc()
        val sHeap = PersistentIntMap.empty<HeapObj>().put(sockId, HeapObj(source.internClassId("Ljava/net/Socket;")))
        val setTo = call("Ljava/net/Socket;", "setSoTimeout", arrayOf("I"), "V", false, listOf(SymVal.obj(sockId), SymVal.intConst(30000L)), sHeap) as ModelOutcome.Handled
        val getTo = call("Ljava/net/Socket;", "getSoTimeout", emptyArray(), "I", false, listOf(SymVal.obj(sockId)), setTo.heap) as ModelOutcome.Handled
        assertEquals(30000L, getTo.returnVals.single().intVal)

        val nano = call("Ljava/lang/System;", "nanoTime", emptyArray(), "J", true, emptyList()) as ModelOutcome.Handled
        assertEquals(2, nano.returnVals.size)
        assertEquals(1_000_000_000L, nano.returnVals[0].intVal)
        assertTrue((nano.returnVals[0].taint and TaintBits.BYTE_PREDICTABLE_SEED) != 0L)
        assertEquals(null, nano.returnVals[1].intVal)
        assertTrue((nano.returnVals[1].taint and TaintBits.BYTE_PREDICTABLE_SEED) != 0L)

        // 5. Map.of, List.of, Locale, Class.getPackageName
        val listOf = call(
            "Ljava/util/List;", "of", arrayOf("Ljava/lang/Object;", "Ljava/lang/Object;"),
            "Ljava/util/List;", true, listOf(SymVal.strConst("a"), SymVal.strConst("b"))
        ) as ModelOutcome.Handled
        val idxOf = call(
            "Ljava/util/List;", "indexOf", arrayOf("Ljava/lang/Object;"),
            "I", false, listOf(listOf.returnVals.single(), SymVal.strConst("b")), listOf.heap
        ) as ModelOutcome.Handled
        assertEquals(1L, idxOf.returnVals.single().intVal)

        val loc = call(
            "Ljava/util/Locale;", "forLanguageTag", arrayOf("Ljava/lang/String;"),
            "Ljava/util/Locale;", true, listOf(SymVal.strConst("en-US"))
        ) as ModelOutcome.Handled
        val locLang = call("Ljava/util/Locale;", "getLanguage", emptyArray(), "Ljava/lang/String;", false, listOf(loc.returnVals.single()), loc.heap) as ModelOutcome.Handled
        assertEquals("en", locLang.returnVals.single().strVal)

        val pkgName = call(
            "Ljava/lang/Class;", "getPackageName", emptyArray(), "Ljava/lang/String;",
            false, listOf(SymVal.classConst(source.internClassId("Ljava/util/ArrayList;")))
        ) as ModelOutcome.Handled
        assertEquals("java.util", pkgName.returnVals.single().strVal)
    }

    @Test
    fun `BootJsonModels, BootAndroidModels, Number unboxing, and backed subList work accurately`() {
        val apk = File("src/test/resources/testapp.apk")
        assertTrue(apk.exists())
        val manifest = ManifestAnalysis("com.droidprobe.testapp", emptyList(), emptyList(), emptyList(), emptyList(), emptyList())
        val source = DexBytecodeSource.loadFromApks(listOf(apk.absolutePath))
        val resources = ApkResourceContext.build(listOf(apk.absolutePath), manifest, source)
        val channels = ChannelStore()
        val models = RuntimeModels(source, resources, channels) {}
        val cid = source.dexClassIds.first()
        val mid = source.classMeta(cid).methodIds.first()
        var nextId = 300
        val alloc = { nextId++ }
        fun call(
            owner: String, name: String, params: Array<String>, ret: String,
            isStatic: Boolean, args: List<SymVal>, heap: PersistentIntMap<HeapObj> = PersistentIntMap.empty(),
            statics: PersistentIntMap<SymVal> = PersistentIntMap.empty()
        ): ModelOutcome = models.tryModelInvoke(
            callerMethodId = mid, callerClassId = cid, rootMethodId = mid, rootClassId = cid, instrIdx = 1,
            calleeMethodId = source.internMethodDescriptor(owner, name, params.toList(), ret),
            invokeKind = if (isStatic) com.droidprobe.app.analysis.ir.InvokeKind.STATIC else com.droidprobe.app.analysis.ir.InvokeKind.VIRTUAL,
            args = args, heap = heap, statics = statics,
            cryptoState = PathCryptoState.EMPTY, emitSinks = false, allocSiteId = alloc
        )

        // 1. JSONObject parsing + typed getters
        val jOid = alloc()
        var h = PersistentIntMap.empty<HeapObj>().put(jOid, HeapObj(source.internClassId("Lorg/json/JSONObject;")))
        val jInit = call(
            "Lorg/json/JSONObject;", "<init>", arrayOf("Ljava/lang/String;"), "V",
            false, listOf(SymVal.obj(jOid), SymVal.strConst("""{"k":42,"arr":[1,"two"]}""")), h
        ) as ModelOutcome.Handled
        h = jInit.heap
        val jInt = call("Lorg/json/JSONObject;", "getInt", arrayOf("Ljava/lang/String;"), "I", false, listOf(SymVal.obj(jOid), SymVal.strConst("k")), h) as ModelOutcome.Handled
        assertEquals(42L, jInt.returnVals.single().intVal)
        val jArr = call("Lorg/json/JSONObject;", "getJSONArray", arrayOf("Ljava/lang/String;"), "Lorg/json/JSONArray;", false, listOf(SymVal.obj(jOid), SymVal.strConst("arr")), jInt.heap) as ModelOutcome.Handled
        val jArr1 = call("Lorg/json/JSONArray;", "getString", arrayOf("I"), "Ljava/lang/String;", false, listOf(jArr.returnVals.single(), SymVal.intConst(1L)), jArr.heap) as ModelOutcome.Handled
        assertEquals("two", jArr1.returnVals.single().strVal)

        // 2. Bundle -> Parcel -> Bundle round-trip
        val bOid = alloc()
        h = PersistentIntMap.empty<HeapObj>().put(bOid, HeapObj(source.internClassId("Landroid/os/Bundle;")))
        h = (call("Landroid/os/BaseBundle;", "putString", arrayOf("Ljava/lang/String;", "Ljava/lang/String;"), "V", false, listOf(SymVal.obj(bOid), SymVal.strConst("user"), SymVal.strConst("alice")), h) as ModelOutcome.Handled).heap
        h = (call("Landroid/os/BaseBundle;", "putInt", arrayOf("Ljava/lang/String;", "I"), "V", false, listOf(SymVal.obj(bOid), SymVal.strConst("age"), SymVal.intConst(31L)), h) as ModelOutcome.Handled).heap
        val pObt = call("Landroid/os/Parcel;", "obtain", emptyArray(), "Landroid/os/Parcel;", true, emptyList(), h) as ModelOutcome.Handled
        val pVal = pObt.returnVals.single()
        h = (call("Landroid/os/Parcel;", "writeBundle", arrayOf("Landroid/os/Bundle;"), "V", false, listOf(pVal, SymVal.obj(bOid)), pObt.heap) as ModelOutcome.Handled).heap
        h = (call("Landroid/os/Parcel;", "setDataPosition", arrayOf("I"), "V", false, listOf(pVal, SymVal.intConst(0L)), h) as ModelOutcome.Handled).heap
        val readB = call("Landroid/os/Parcel;", "readBundle", emptyArray(), "Landroid/os/Bundle;", false, listOf(pVal), h) as ModelOutcome.Handled
        val gotUser = call("Landroid/os/BaseBundle;", "getString", arrayOf("Ljava/lang/String;"), "Ljava/lang/String;", false, listOf(readB.returnVals.single(), SymVal.strConst("user")), readB.heap) as ModelOutcome.Handled
        assertEquals("alice", gotUser.returnVals.single().strVal)
        val gotAge = call("Landroid/os/BaseBundle;", "getInt", arrayOf("Ljava/lang/String;"), "I", false, listOf(readB.returnVals.single(), SymVal.strConst("age")), gotUser.heap) as ModelOutcome.Handled
        assertEquals(31L, gotAge.returnVals.single().intVal)

        // 3. SparseArray sorted key order
        val saOid = alloc()
        h = PersistentIntMap.empty<HeapObj>().put(saOid, HeapObj(source.internClassId("Landroid/util/SparseArray;")))
        h = (call("Landroid/util/SparseArray;", "put", arrayOf("I", "Ljava/lang/Object;"), "V", false, listOf(SymVal.obj(saOid), SymVal.intConst(20L), SymVal.strConst("b")), h) as ModelOutcome.Handled).heap
        h = (call("Landroid/util/SparseArray;", "put", arrayOf("I", "Ljava/lang/Object;"), "V", false, listOf(SymVal.obj(saOid), SymVal.intConst(5L), SymVal.strConst("a")), h) as ModelOutcome.Handled).heap
        val k0 = call("Landroid/util/SparseArray;", "keyAt", arrayOf("I"), "I", false, listOf(SymVal.obj(saOid), SymVal.intConst(0L)), h) as ModelOutcome.Handled
        assertEquals(5L, k0.returnVals.single().intVal)
        val v0 = call("Landroid/util/SparseArray;", "valueAt", arrayOf("I"), "Ljava/lang/Object;", false, listOf(SymVal.obj(saOid), SymVal.intConst(0L)), k0.heap) as ModelOutcome.Handled
        assertEquals("a", v0.returnVals.single().strVal)

        // 4. java.lang.Number polymorphic unboxing
        val fBox = call("Ljava/lang/Float;", "valueOf", arrayOf("F"), "Ljava/lang/Float;", true, listOf(SymVal.intConst(java.lang.Float.floatToRawIntBits(7.75f).toLong()))) as ModelOutcome.Handled
        val fUnbox = call("Ljava/lang/Number;", "floatValue", emptyArray(), "F", false, listOf(fBox.returnVals.single()), fBox.heap) as ModelOutcome.Handled
        assertEquals(7.75f, java.lang.Float.intBitsToFloat(fUnbox.returnVals.single().intVal!!.toInt()), 0.0f)
        val dUnbox = call("Ljava/lang/Number;", "doubleValue", emptyArray(), "D", false, listOf(fBox.returnVals.single()), fBox.heap) as ModelOutcome.Handled
        assertEquals(7.75, java.lang.Double.longBitsToDouble(dUnbox.returnVals.single().intVal!!), 0.0)

        // 5. ArrayList backed subList mutation reflects into parent list
        val lOid = alloc()
        h = PersistentIntMap.empty<HeapObj>().put(
            lOid,
            HeapObj(
                concreteClassId = source.internClassId("Ljava/util/ArrayList;"),
                listEntries = listOf(SymVal.strConst("x"), SymVal.strConst("y"), SymVal.strConst("z"))
            )
        )
        val sub = call("Ljava/util/ArrayList;", "subList", arrayOf("I", "I"), "Ljava/util/List;", false, listOf(SymVal.obj(lOid), SymVal.intConst(1L), SymVal.intConst(3L)), h) as ModelOutcome.Handled
        val clr = call("Ljava/util/List;", "clear", emptyArray(), "V", false, listOf(sub.returnVals.single()), sub.heap) as ModelOutcome.Handled
        val pSz = call("Ljava/util/ArrayList;", "size", emptyArray(), "I", false, listOf(SymVal.obj(lOid)), clr.heap) as ModelOutcome.Handled
        assertEquals(1L, pSz.returnVals.single().intVal)
    }
}
