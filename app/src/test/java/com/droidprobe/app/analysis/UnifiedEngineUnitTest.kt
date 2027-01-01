package com.droidprobe.app.analysis

import com.droidprobe.app.analysis.engine.ChannelStore
import com.droidprobe.app.analysis.engine.DomainOps
import com.droidprobe.app.analysis.engine.HeapObj
import com.droidprobe.app.analysis.engine.Nullness
import com.droidprobe.app.analysis.engine.PersistentIntMap
import com.droidprobe.app.analysis.engine.SymVal
import com.droidprobe.app.analysis.engine.TaintBits
import com.droidprobe.app.analysis.ir.ArithOp
import com.droidprobe.app.analysis.ir.CmpCond
import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.analysis.ir.IrCfg
import com.droidprobe.app.analysis.ir.IrInstr
import com.droidprobe.app.analysis.ir.IrOp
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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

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
}
