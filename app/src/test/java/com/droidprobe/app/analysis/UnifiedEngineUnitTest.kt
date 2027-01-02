package com.droidprobe.app.analysis

import com.droidprobe.app.analysis.dex.DexAnalyzer
import com.droidprobe.app.analysis.engine.ChannelStore
import com.droidprobe.app.analysis.engine.DomainOps
import com.droidprobe.app.analysis.engine.DoubleRange
import com.droidprobe.app.analysis.engine.HeapObj
import com.droidprobe.app.analysis.engine.Nullness
import com.droidprobe.app.analysis.engine.ObjFlags
import com.droidprobe.app.analysis.engine.PathCryptoState
import com.droidprobe.app.analysis.engine.PathSslSocketSite
import com.droidprobe.app.analysis.engine.PathWebSettingsSite
import com.droidprobe.app.analysis.engine.PersistentIntMap
import com.droidprobe.app.analysis.engine.RegFile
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
        assertEquals("item", fact.listEntries[0].first.strVal)
        assertEquals(77, fact.listEntries[0].second)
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
                withTimeoutOrNull(1_500L) {
                    DexAnalyzer().analyzeStream(listOf(apk.absolutePath), manifest).collect { u ->
                        if (u is DexAnalyzer.DexAnalysisUpdate.Snapshot) defaultSnapshots.add(u)
                    }
                }
            }
            assertTrue("Expected at least one streamed snapshot", defaultSnapshots.isNotEmpty())
            val bgThread = Thread.getAllStackTraces().keys.firstOrNull { it.name == "DroidProbe-Analyzer" }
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
        val builderHeap = PersistentIntMap.empty<HeapObj>()
            .put(1, HeapObj(concreteClassId = source.internClassId("Lokhttp3/Request\$Builder;")))
        val builderRef = SymVal.obj(1)

        // Header & verb added BEFORE .url() must merge cleanly when .url() arrives
        observer.onEvent(
            ObserverEvent.InvokeEvent(
                callerMethodId = callerMid,
                callerClassId = callerCid,
                rootMethodId = callerMid,
                rootClassId = callerCid,
                instrIdx = 1,
                calleeOwner = "Lokhttp3/Request\$Builder;",
                calleeName = "header",
                paramDescriptors = arrayOf("Ljava/lang/String;", "Ljava/lang/String;"),
                returnDescriptor = "Lokhttp3/Request\$Builder;",
                args = listOf(builderRef, SymVal.strConst("Accept"), SymVal.strConst("application/json")),
                heap = builderHeap,
                returnVal = builderRef,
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
                calleeOwner = "Lokhttp3/Request\$Builder;",
                calleeName = "post",
                paramDescriptors = arrayOf("Lokhttp3/RequestBody;"),
                returnDescriptor = "Lokhttp3/Request\$Builder;",
                args = listOf(builderRef, SymVal.NON_NULL_UNKNOWN),
                heap = builderHeap,
                returnVal = builderRef,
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
                instrIdx = 3,
                calleeOwner = "Lokhttp3/Request\$Builder;",
                calleeName = "url",
                paramDescriptors = arrayOf("Ljava/lang/String;"),
                returnDescriptor = "Lokhttp3/Request\$Builder;",
                args = listOf(builderRef, SymVal.strConst("https://api.example.com/v1/items?limit=25&mode=full")),
                heap = builderHeap,
                returnVal = builderRef,
                emitSinks = true,
                cryptoState = PathCryptoState.EMPTY
            )
        )

        val endpoints = observer.snapshotApiEndpoints()
        val okEp = endpoints.firstOrNull { it.baseUrl == "https://api.example.com" && it.path == "/v1/items" }
        assertNotNull("Expected OkHttp endpoint to be extracted", okEp)
        assertEquals("POST", okEp!!.httpMethod)
        assertTrue(okEp.hasBody)
        assertEquals(listOf("25"), okEp.queryParamExamples["limit"])
        assertEquals(listOf("full"), okEp.queryParamExamples["mode"])
        assertEquals(listOf("application/json"), okEp.headerParamExamples["Accept"])

        // Verify ApiSpecFetcher wires query, header, and path examples into DiscoveryParameter.enumValues for UI dropdowns
        val withPathEx = ApiEndpoint(
            fullUrl = "https://api.example.com/v1/users/{id}",
            baseUrl = "https://api.example.com",
            path = "/v1/users/{id}",
            httpMethod = "GET",
            sourceClass = "Lcom/example/Api;",
            sourceType = "Retrofit",
            methodName = "getUser",
            pathParams = listOf("id"),
            queryParams = listOf("fields"),
            headerParams = listOf("X-Client"),
            pathParamExamples = mapOf("id" to listOf("42", "admin")),
            queryParamExamples = mapOf("fields" to listOf("profile")),
            headerParamExamples = mapOf("X-Client" to listOf("android"))
        )
        val doc = ApiSpecFetcher().synthesizeFromEndpoints("https://api.example.com", listOf(okEp, withPathEx))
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
}



