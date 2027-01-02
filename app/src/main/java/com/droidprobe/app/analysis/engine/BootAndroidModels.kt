package com.droidprobe.app.analysis.engine

import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.analysis.observers.ApkResourceContext

/**
 * Semantic models for Android OS bootclasspath data-structure & IPC classes:
 * - `android.os.Bundle`, `android.os.BaseBundle`, `android.os.PersistableBundle`
 * - `android.os.Parcel`
 * - `android.util.SparseArray`, `SparseIntArray`, `SparseLongArray`, `SparseBooleanArray`, `LongSparseArray`
 * - `android.database.MatrixCursor`, `android.database.MatrixCursor$RowBuilder`, `android.database.AbstractCursor`
 * - `android.util.ArrayMap` (indexed & SimpleArrayMap operations)
 * - `android.util.Size`, `android.util.SizeF`, `android.text.SpannableString`
 */
internal class BootAndroidModels(
    private val source: DexBytecodeSource,
    private val resources: ApkResourceContext,
    private val channels: ChannelStore,
    private val emitOne: (RuntimeModels.CallCtx, SymVal) -> ModelOutcome,
    private val emitMany: (RuntimeModels.CallCtx, List<SymVal>) -> ModelOutcome,
    private val boxPrimitiveObj: (String, SymVal, RuntimeModels.CallCtx) -> SymVal,
    private val resolveComponentClassId: (Int, Int) -> Int,
    private val evalExactEquals: (SymVal, SymVal, PersistentIntMap<HeapObj>, Boolean) -> Boolean?,
    private val evalObjectHashCode: (SymVal?, PersistentIntMap<HeapObj>) -> Int?,
    private val formatObjectToString: (SymVal, PersistentIntMap<HeapObj>) -> String?,
    private val mapKeyOf: (SymVal?, PersistentIntMap<HeapObj>) -> String?,
    private val mapKeyToSymVal: (String) -> SymVal
) {

    fun model(ctx: RuntimeModels.CallCtx): ModelOutcome? = when (ctx.dc) {
        "Landroid/os/Bundle;", "Landroid/os/BaseBundle;", "Landroid/os/PersistableBundle;" -> modelBundle(ctx)
        "Landroid/os/Parcel;" -> modelParcel(ctx)
        "Landroid/util/SparseArray;", "Landroid/util/LongSparseArray;",
        "Landroid/util/SparseIntArray;", "Landroid/util/SparseLongArray;",
        "Landroid/util/SparseBooleanArray;" -> modelSparseArray(ctx)
        "Landroid/database/MatrixCursor;", "Landroid/database/MatrixCursor\$RowBuilder;",
        "Landroid/database/AbstractCursor;" -> modelMatrixCursor(ctx)
        "Landroid/database/Cursor;" -> {
            val recvObj = ctx.args.firstOrNull()?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            if (recvObj != null && recvObj.fields["\$mcCols"] != null) modelMatrixCursor(ctx) else null
        }
        "Landroid/util/ArrayMap;" -> modelArrayMapSpecific(ctx)
        "Landroid/util/Size;", "Landroid/util/SizeF;" -> modelSize(ctx)
        "Landroid/text/SpannableString;", "Landroid/text/SpannableStringBuilder;",
        "Landroid/text/Spannable;", "Landroid/text/Spanned;" -> modelSpannable(ctx)
        "Landroid/os/ParcelFileDescriptor;" -> modelParcelFileDescriptor(ctx)
        else -> null
    }

    // ==================== android.os.Bundle / BaseBundle / PersistableBundle ====================

    private fun modelBundle(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val params = ctx.params
        val retDesc = ctx.retDesc
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val bundleCid = source.internClassId(dc)
        val callerName = source.methodMeta(ctx.callerMethodId).name

        when {
            mn == "<init>" -> {
                ctx.mayThrow = false
                val p0 = params.firstOrNull()
                val a1 = args.getOrNull(1)
                when (p0) {
                    "Landroid/os/Bundle;", "Landroid/os/PersistableBundle;" -> {
                        val srcObj = a1?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                        ctx.updateOrCreateObj(recv.objId, bundleCid) { o ->
                            val nextFields = LinkedHashMap(o.fields)
                            srcObj?.fields?.get("\$bundleClassLoader")?.let { nextFields["\$bundleClassLoader"] = it }
                            o.copy(
                                fields = nextFields,
                                mapEntries = srcObj?.mapEntries ?: emptyMap(),
                                mapUnknown = srcObj?.mapUnknown,
                                taint = o.taint or (srcObj?.taint ?: 0L),
                                sourceTags = o.sourceTags + (srcObj?.sourceTags ?: emptySet()),
                                flags = o.flags or ObjFlags.FRESH_LOCAL_NEW
                            )
                        }
                    }
                    "Ljava/lang/ClassLoader;" -> {
                        ctx.updateOrCreateObj(recv.objId, bundleCid) { o ->
                            val f = if (a1 != null) o.fields + ("\$bundleClassLoader" to a1) else o.fields
                            o.copy(fields = f, flags = o.flags or ObjFlags.FRESH_LOCAL_NEW)
                        }
                    }
                    else -> {
                        ctx.updateOrCreateObj(recv.objId, bundleCid) { o ->
                            o.copy(flags = o.flags or ObjFlags.FRESH_LOCAL_NEW)
                        }
                    }
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "setClassLoader" && args.size >= 2 -> {
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$bundleClassLoader" to args[1])) }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "getClassLoader" -> {
                ctx.mayThrow = false
                val cl = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$bundleClassLoader") }
                return emitOne(ctx, cl ?: SymVal.NULL)
            }
            mn == "clear" -> {
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { it.copy(mapEntries = emptyMap(), mapUnknown = null) }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "size" -> {
                ctx.mayThrow = false
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && isConcreteLocalBundle(obj)) {
                    return emitOne(ctx, SymVal.intConst(obj.mapEntries.size.toLong()))
                }
                return emitOne(ctx, SymVal.NON_NEG_INT)
            }
            mn == "isEmpty" -> {
                ctx.mayThrow = false
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && isConcreteLocalBundle(obj)) {
                    return emitOne(ctx, SymVal.intConst(if (obj.mapEntries.isEmpty()) 1L else 0L))
                }
                return emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            mn == "keySet" -> {
                ctx.mayThrow = false
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val entries = obj?.mapEntries?.keys?.map { SymVal.strConst(it) }.orEmpty()
                val id = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = source.internClassId("Ljava/util/Set;"),
                        listEntries = entries,
                        listUnknown = if (obj == null || !isConcreteLocalBundle(obj)) SymVal.UNKNOWN else null,
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                return emitOne(ctx, SymVal.obj(id))
            }
            mn == "clone" || mn == "deepCopy" -> {
                ctx.mayThrow = false
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] } ?: return emitOne(ctx, recv)
                val cloned = cloneBundleObj(obj, deep = mn == "deepCopy", ctx = ctx)
                return emitOne(ctx, cloned)
            }
            mn == "putAll" && args.size >= 2 -> {
                ctx.mayThrow = false
                val srcObj = args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (srcObj != null) {
                    ctx.updateObj(recv.objId) { o ->
                        o.copy(
                            mapEntries = o.mapEntries + srcObj.mapEntries,
                            mapUnknown = srcObj.mapUnknown ?: o.mapUnknown,
                            taint = o.taint or srcObj.taint,
                            sourceTags = o.sourceTags + srcObj.sourceTags
                        )
                    }
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "remove" && args.size >= 2 -> {
                ctx.mayThrow = false
                val key = if (args[1].isDefNull) NULL_BUNDLE_KEY else DomainOps.stringOf(args[1], ctx.heap)
                if (key != null) {
                    ctx.updateObj(recv.objId) { obj -> obj.copy(mapEntries = obj.mapEntries - key) }
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "containsKey" && args.size >= 2 -> {
                ctx.mayThrow = false
                val key = if (args[1].isDefNull) NULL_BUNDLE_KEY else DomainOps.stringOf(args[1], ctx.heap)
                val recvObj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val isInc = ((recvObj?.flags ?: 0) and ObjFlags.INTENT_INCOMING) != 0
                val isSavedState = ((recvObj?.flags ?: 0) and ObjFlags.SAVED_STATE_BUNDLE) != 0
                val compCid = resolveComponentClassId(ctx.rootClassId, ctx.callerClassId)
                return emitOne(
                    ctx,
                    when {
                        recvObj != null && key != null && key in recvObj.mapEntries -> SymVal.intConst(1L)
                        recvObj != null && !isInc && recvObj.mapUnknown == null &&
                            ((recvObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 ||
                                ((isSavedState || callerName == "onCreate") && key != null &&
                                    channels.readFacts(ChannelStore.savedStateKey(compCid, key)).isEmpty())) ->
                            SymVal.intConst(0L)
                        else -> SymVal.INT_UNKNOWN
                    }
                )
            }
            mn == "hasFileDescriptors" -> {
                ctx.mayThrow = false
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val hasFd = obj != null && bundleHasFileDescriptors(obj, ctx.heap, 0)
                return emitOne(ctx, SymVal.intConst(if (hasFd) 1L else 0L))
            }
            mn == "describeContents" -> {
                ctx.mayThrow = false
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val hasFd = obj != null && bundleHasFileDescriptors(obj, ctx.heap, 0)
                return emitOne(ctx, SymVal.intConst(if (hasFd) 1L else 0L))
            }
            mn == "toString" -> {
                ctx.mayThrow = false
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val desc = if (obj != null) "Bundle[${obj.mapEntries.keys.joinToString(", ")}]" else "Bundle[{}]"
                return emitOne(ctx, SymVal.strConst(desc))
            }
            mn == "writeToParcel" && args.size >= 2 -> {
                ctx.mayThrow = false
                val parcelArg = args[1]
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (parcelArg.objId >= 0 && obj != null) {
                    val snap = cloneBundleObj(obj, deep = true, ctx = ctx)
                    parcelWriteItem(parcelArg.objId, snap, ctx)
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "readFromParcel" && args.size >= 2 -> {
                ctx.mayThrow = false
                val parcelArg = args[1]
                val item = parcelReadItem(parcelArg.objId, ctx)
                val itemObj = item?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                ctx.updateObj(recv.objId) { o ->
                    o.copy(
                        mapEntries = itemObj?.mapEntries ?: emptyMap(),
                        mapUnknown = itemObj?.mapUnknown,
                        taint = o.taint or (itemObj?.taint ?: 0L),
                        sourceTags = o.sourceTags + (itemObj?.sourceTags ?: emptySet()),
                        flags = o.flags or ObjFlags.FRESH_LOCAL_NEW
                    )
                }
                return emitOne(ctx, SymVal.UNKNOWN)
            }
            mn.startsWith("put") && args.size >= 3 -> {
                return modelBundlePut(ctx, recv, mn, params, args, callerName)
            }
            mn.startsWith("get") && args.size >= 2 -> {
                return modelBundleGet(ctx, recv, mn, params, retDesc, args, callerName)
            }
        }
        return null
    }

    private fun isConcreteLocalBundle(obj: HeapObj): Boolean {
        val isInc = (obj.flags and ObjFlags.INTENT_INCOMING) != 0
        return !isInc && obj.mapUnknown == null && (obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0
    }

    private fun cloneBundleObj(obj: HeapObj, deep: Boolean, ctx: RuntimeModels.CallCtx): SymVal {
        val nextMap = if (deep) {
            val m = LinkedHashMap<String, SymVal>(obj.mapEntries.size)
            for ((k, v) in obj.mapEntries) {
                val vo = v.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val vd = vo?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
                m[k] = when {
                    vo != null && (vd == "Landroid/os/Bundle;" || vd == "Landroid/os/PersistableBundle;") ->
                        cloneBundleObj(vo, deep = true, ctx = ctx)
                    vo != null && vd != null && vd.startsWith("[") -> {
                        val copyId = ctx.allocSiteId()
                        ctx.heap = ctx.heap.put(copyId, vo.copy(flags = vo.flags or ObjFlags.FRESH_LOCAL_NEW))
                        SymVal.obj(copyId, vo.taint).copy(sourceTags = vo.sourceTags)
                    }
                    vo != null && (vd == "Ljava/util/ArrayList;" || vd == "Landroid/util/SparseArray;") -> {
                        val copyId = ctx.allocSiteId()
                        ctx.heap = ctx.heap.put(copyId, vo.copy(flags = vo.flags or ObjFlags.FRESH_LOCAL_NEW))
                        SymVal.obj(copyId, vo.taint).copy(sourceTags = vo.sourceTags)
                    }
                    else -> v
                }
            }
            m
        } else {
            LinkedHashMap(obj.mapEntries)
        }
        val id = ctx.allocSiteId()
        ctx.heap = ctx.heap.put(
            id,
            obj.copy(
                mapEntries = nextMap,
                flags = obj.flags or ObjFlags.FRESH_LOCAL_NEW
            )
        )
        return SymVal.obj(id, obj.taint).copy(sourceTags = obj.sourceTags)
    }

    private fun bundleHasFileDescriptors(obj: HeapObj, heap: PersistentIntMap<HeapObj>, depth: Int): Boolean {
        if (depth > 6) return false
        for (v in obj.mapEntries.values) {
            if (symValHasFd(v, heap, depth + 1)) return true
        }
        return false
    }

    private fun symValHasFd(v: SymVal?, heap: PersistentIntMap<HeapObj>, depth: Int): Boolean {
        if (v == null || v.objId < 0 || depth > 6) return false
        val o = heap[v.objId] ?: return false
        val d = if (o.concreteClassId >= 0) source.classDescriptor(o.concreteClassId) else ""
        if (d == "Landroid/os/ParcelFileDescriptor;" || d == "Ljava/io/FileDescriptor;") return true
        if (d == "Landroid/os/Bundle;" || d == "Landroid/os/PersistableBundle;") return bundleHasFileDescriptors(o, heap, depth + 1)
        if (d == "Landroid/util/SparseArray;" || d == "Ljava/util/ArrayList;") {
            for (e in o.listEntries) if (symValHasFd(e, heap, depth + 1)) return true
        }
        if (d.startsWith("[")) {
            val len = o.arrayLength ?: 0
            for (i in 0 until minOf(len, 64)) {
                if (symValHasFd(o.arrayElems[i], heap, depth + 1)) return true
            }
        }
        return false
    }

    private fun modelBundlePut(
        ctx: RuntimeModels.CallCtx,
        recv: SymVal,
        mn: String,
        params: Array<String>,
        args: List<SymVal>,
        callerName: String
    ): ModelOutcome {
        ctx.mayThrow = false
        val key = if (args[1].isDefNull) NULL_BUNDLE_KEY else DomainOps.stringOf(args[1], ctx.heap)
        val rawV = args[2]
        val valDesc = params.getOrNull(1)
        val storedVal = when (valDesc) {
            "Z" -> boxPrimitiveObj("Ljava/lang/Boolean;", rawV.copy(nullness = Nullness.NON_NULL), ctx)
            "B" -> boxPrimitiveObj("Ljava/lang/Byte;", rawV.copy(nullness = Nullness.NON_NULL), ctx)
            "C" -> boxPrimitiveObj("Ljava/lang/Character;", rawV.copy(nullness = Nullness.NON_NULL), ctx)
            "S" -> boxPrimitiveObj("Ljava/lang/Short;", rawV.copy(nullness = Nullness.NON_NULL), ctx)
            "I" -> boxPrimitiveObj("Ljava/lang/Integer;", rawV.copy(nullness = Nullness.NON_NULL), ctx)
            "J" -> boxPrimitiveObj("Ljava/lang/Long;", rawV.copy(nullness = Nullness.NON_NULL), ctx)
            "F" -> boxPrimitiveObj("Ljava/lang/Float;", rawV.copy(nullness = Nullness.NON_NULL), ctx)
            "D" -> boxPrimitiveObj("Ljava/lang/Double;", rawV.copy(nullness = Nullness.NON_NULL), ctx)
            else -> rawV
        }
        val t = DomainOps.combinedTaint(rawV, ctx.heap)
        val tags = DomainOps.combinedSourceTags(rawV, ctx.heap)
        ctx.updateObj(recv.objId) { obj ->
            val m = if (key != null) obj.mapEntries + (key to storedVal) else obj.mapEntries
            obj.copy(
                mapEntries = m,
                mapUnknown = if (key == null) storedVal else obj.mapUnknown,
                taint = obj.taint or t,
                sourceTags = obj.sourceTags + tags
            )
        }
        if (callerName == "onSaveInstanceState" && key != null && key != NULL_BUNDLE_KEY) {
            val stateOwnerCid = resolveComponentClassId(ctx.rootClassId, ctx.callerClassId)
            ctx.published.add(ChannelStore.savedStateKey(stateOwnerCid, key) to rawV)
        }
        return emitOne(ctx, SymVal.UNKNOWN)
    }

    private fun modelBundleGet(
        ctx: RuntimeModels.CallCtx,
        recv: SymVal,
        mn: String,
        params: Array<String>,
        retDesc: String,
        args: List<SymVal>,
        callerName: String
    ): ModelOutcome {
        val key = if (args[1].isDefNull) NULL_BUNDLE_KEY else DomainOps.stringOf(args[1], ctx.heap)
        val recvObj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
        val isInc = ((recvObj?.flags ?: 0) and ObjFlags.INTENT_INCOMING) != 0
        val isSavedState = ((recvObj?.flags ?: 0) and ObjFlags.SAVED_STATE_BUNDLE) != 0
        val localVal = if (recvObj != null) {
            if (key != null) recvObj.mapEntries[key] ?: recvObj.mapUnknown else recvObj.mapUnknown
        } else null

        if (localVal != null && !isInc) {
            ctx.mayThrow = false
            return emitOne(ctx, extractBundleTypedValue(mn, params, retDesc, args, localVal, ctx))
        }
        if (localVal == null && recvObj != null && !isInc &&
            (recvObj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0 &&
            recvObj.mapUnknown == null &&
            (key != null || recvObj.mapEntries.isEmpty())
        ) {
            ctx.mayThrow = false
            return emitOne(ctx, defaultAbsentBundleValue(mn, params, args, retDesc, ctx))
        }

        val baseTaint = if (isInc) TaintBits.INTENT_EXTRA else 0L
        val displayKey = if (key == NULL_BUNDLE_KEY) null else key
        val tag = "Bundle.$mn(${displayKey ?: "*"})"
        val compCid = resolveComponentClassId(ctx.rootClassId, ctx.callerClassId)
        if (displayKey != null) {
            if (isInc) {
                val compName = resources.componentNameByClassId[compCid] ?: DexBytecodeSource.smaliToJava(source.classDescriptor(compCid))
                ctx.readKeys.add(ChannelStore.intentExtraKey(compName, displayKey))
                ctx.readKeys.add(ChannelStore.activityResultKey(compCid, displayKey))
                for (act in resources.receiverActionsByClassId[compCid].orEmpty()) {
                    ctx.readKeys.add(ChannelStore.actionExtraKey(act, displayKey))
                }
            }
            if (isSavedState || callerName == "onCreate" || callerName == "onRestoreInstanceState") {
                ctx.readKeys.add(ChannelStore.savedStateKey(compCid, displayKey))
            }
        }
        if (isInc) {
            ctx.readKeys.add(ChannelStore.activityResultKey(compCid, "*"))
        }
        ctx.readBaseTaint = baseTaint
        ctx.readBaseTag = if (isInc) tag else null
        ctx.readExtraKey = displayKey
        ctx.readOwnerClassId = ctx.callerClassId
        val isParcelGet = (mn == "getParcelable" || mn == "get") && (isInc || TaintBits.hasAttackerInput(baseTaint))
        ctx.readAsIncomingParcelable = isParcelGet

        if (isParcelGet && localVal == null) {
            val id = ctx.allocSiteId()
            val cid = if (retDesc == "Landroid/content/Intent;") source.internClassId(retDesc) else -1
            ctx.heap = ctx.heap.put(id, HeapObj(cid, taint = baseTaint, sourceTags = setOf(tag), flags = ObjFlags.INTENT_INCOMING))
            return emitOne(ctx, SymVal.obj(id, baseTaint, tag).withExtraProvenance(displayKey, ctx.callerClassId))
        }
        if (localVal == null && isSavedState && !isInc && recvObj != null && recvObj.mapUnknown == null) {
            ctx.mayThrow = false
            return emitOne(ctx, defaultAbsentBundleValue(mn, params, args, retDesc, ctx))
        }
        return emitOne(
            ctx,
            if (localVal != null) extractBundleTypedValue(mn, params, retDesc, args, localVal, ctx)
            else if (isInc) SymVal.tainted(baseTaint, tag, extraKey = displayKey, ownerClassId = ctx.callerClassId)
            else SymVal.UNKNOWN
        )
    }

    private fun extractBundleTypedValue(
        mn: String,
        params: Array<String>,
        retDesc: String,
        args: List<SymVal>,
        stored: SymVal,
        ctx: RuntimeModels.CallCtx
    ): SymVal {
        if (mn == "get") return stored
        if (stored.isDefNull) return defaultAbsentBundleValue(mn, params, args, retDesc, ctx)
        val obj = stored.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
        val od = when {
            obj != null && obj.concreteClassId >= 0 -> source.classDescriptor(obj.concreteClassId)
            stored.strVal != null -> "Ljava/lang/String;"
            stored.classId >= 0 -> "Ljava/lang/Class;"
            else -> null
        }

        fun unboxExpected(boxDesc: String, wantBoxed: Boolean): SymVal? {
            if (od == boxDesc && obj != null) {
                if (wantBoxed) return stored
                return obj.fields["\$val"] ?: SymVal.UNKNOWN
            }
            if (od == null && stored.intVal != null) {
                return if (wantBoxed) boxPrimitiveObj(boxDesc, stored.copy(nullness = Nullness.NON_NULL), ctx) else stored
            }
            return null
        }

        val fallback by lazy { defaultAbsentBundleValue(mn, params, args, retDesc, ctx) }
        return when (mn) {
            "getBoolean" -> unboxExpected("Ljava/lang/Boolean;", false) ?: fallback
            "getByte" -> unboxExpected("Ljava/lang/Byte;", retDesc == "Ljava/lang/Byte;") ?: fallback
            "getChar" -> unboxExpected("Ljava/lang/Character;", false) ?: fallback
            "getShort" -> unboxExpected("Ljava/lang/Short;", false) ?: fallback
            "getInt" -> unboxExpected("Ljava/lang/Integer;", false) ?: fallback
            "getLong" -> unboxExpected("Ljava/lang/Long;", false) ?: fallback
            "getFloat" -> unboxExpected("Ljava/lang/Float;", false) ?: fallback
            "getDouble" -> unboxExpected("Ljava/lang/Double;", false) ?: fallback
            "getString" -> if (od == "Ljava/lang/String;" || stored.strVal != null) stored else fallback
            "getCharSequence" -> {
                if (od == null || od == "Ljava/lang/String;" || od == "Ljava/lang/StringBuilder;" ||
                    od == "Ljava/lang/StringBuffer;" || od == "Ljava/lang/CharSequence;" ||
                    od.startsWith("Landroid/text/Spann") ||
                    (obj != null && obj.concreteClassId >= 0 && isAssignableToDesc(obj.concreteClassId, "Ljava/lang/CharSequence;"))
                ) stored else fallback
            }
            "getBundle" -> if (od == "Landroid/os/Bundle;" || od == null) stored else fallback
            "getSize" -> if (od == "Landroid/util/Size;" || od == null) stored else fallback
            "getSizeF" -> if (od == "Landroid/util/SizeF;" || od == null) stored else fallback
            "getBooleanArray" -> if (od == "[Z" || od == null) stored else fallback
            "getByteArray" -> if (od == "[B" || od == null) stored else fallback
            "getCharArray" -> if (od == "[C" || od == null) stored else fallback
            "getShortArray" -> if (od == "[S" || od == null) stored else fallback
            "getIntArray" -> if (od == "[I" || od == null) stored else fallback
            "getLongArray" -> if (od == "[J" || od == null) stored else fallback
            "getFloatArray" -> if (od == "[F" || od == null) stored else fallback
            "getDoubleArray" -> if (od == "[D" || od == null) stored else fallback
            "getStringArray" -> if (od == "[Ljava/lang/String;" || od == null) stored else fallback
            "getCharSequenceArray" -> {
                if (od == "[Ljava/lang/CharSequence;" || od == "[Ljava/lang/String;" || od == null) stored else fallback
            }
            "getParcelableArray" -> {
                if (od == null || od.startsWith("[L")) {
                    val targetClsId = if (params.getOrNull(1) == "Ljava/lang/Class;") args.getOrNull(2)?.classId ?: -1 else -1
                    if (targetClsId >= 0 && od != null && od.startsWith("[L")) {
                        val elemDesc = od.substring(1)
                        val elemCid = source.internClassId(elemDesc)
                        if (elemCid >= 0 && !source.isSubclassOfId(elemCid, targetClsId)) return SymVal.NULL
                    }
                    stored
                } else fallback
            }
            "getIntegerArrayList", "getStringArrayList", "getCharSequenceArrayList", "getParcelableArrayList" -> {
                if (od == null || od == "Ljava/util/ArrayList;" || od == "Ljava/util/List;") {
                    val targetClsId = if (mn == "getParcelableArrayList" && params.getOrNull(1) == "Ljava/lang/Class;") args.getOrNull(2)?.classId ?: -1 else -1
                    if (targetClsId >= 0 && obj != null) {
                        for (e in obj.listEntries) {
                            if (e.isDefNull) continue
                            val eCid = e.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.concreteClassId } ?: -1
                            if (eCid >= 0 && !source.isSubclassOfId(eCid, targetClsId)) return SymVal.NULL
                        }
                    }
                    stored
                } else fallback
            }
            "getSparseParcelableArray" -> {
                if (od == null || od == "Landroid/util/SparseArray;") {
                    val targetClsId = if (params.getOrNull(1) == "Ljava/lang/Class;") args.getOrNull(2)?.classId ?: -1 else -1
                    if (targetClsId >= 0 && obj != null) {
                        for (e in obj.listEntries) {
                            if (e.isDefNull) continue
                            val eCid = e.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.concreteClassId } ?: -1
                            if (eCid >= 0 && !source.isSubclassOfId(eCid, targetClsId)) return SymVal.NULL
                        }
                    }
                    stored
                } else fallback
            }
            "getParcelable" -> {
                val targetClsId = if (params.getOrNull(1) == "Ljava/lang/Class;") args.getOrNull(2)?.classId ?: -1 else -1
                if (targetClsId >= 0 && obj != null && obj.concreteClassId >= 0) {
                    if (!source.isSubclassOfId(obj.concreteClassId, targetClsId)) return SymVal.NULL
                } else if (od != null && od in NON_PARCELABLE_BOOT_DESCS) {
                    return fallback
                }
                stored
            }
            "getSerializable" -> {
                val targetClsId = if (params.getOrNull(1) == "Ljava/lang/Class;") args.getOrNull(2)?.classId ?: -1 else -1
                if (targetClsId >= 0 && obj != null && obj.concreteClassId >= 0) {
                    if (!source.isSubclassOfId(obj.concreteClassId, targetClsId)) return SymVal.NULL
                } else if (od == "Landroid/os/Bundle;" || od == "Landroid/util/SparseArray;") {
                    return fallback
                }
                stored
            }
            else -> stored
        }
    }

    private fun isAssignableToDesc(cid: Int, targetDesc: String): Boolean {
        val targetId = source.internClassId(targetDesc)
        return targetId >= 0 && source.isSubclassOfId(cid, targetId)
    }

    private fun defaultAbsentBundleValue(
        mn: String,
        params: Array<String>,
        args: List<SymVal>,
        retDesc: String,
        ctx: RuntimeModels.CallCtx
    ): SymVal {
        // 2-arg get*(key, defaultValue) where the 2nd param is NOT a Class<T> type filter
        if (args.size >= 3 && params.getOrNull(1) != "Ljava/lang/Class;") {
            val defArg = args[2]
            if (mn == "getByte" && retDesc == "Ljava/lang/Byte;") {
                return boxPrimitiveObj("Ljava/lang/Byte;", defArg.copy(nullness = Nullness.NON_NULL), ctx)
            }
            return defArg
        }
        return when (retDesc) {
            "I", "J", "Z", "S", "B", "C", "F", "D" -> SymVal.intConst(0L)
            "Ljava/lang/Byte;" -> boxPrimitiveObj("Ljava/lang/Byte;", SymVal.intConst(0L), ctx)
            else -> SymVal.NULL
        }
    }

    // ==================== android.os.Parcel ====================

    private fun parcelWriteItem(parcelObjId: Int, item: SymVal, ctx: RuntimeModels.CallCtx) {
        val t = DomainOps.combinedTaint(item, ctx.heap)
        val tags = DomainOps.combinedSourceTags(item, ctx.heap)
        ctx.updateObj(parcelObjId) { obj ->
            val pos = obj.fields["\$parcelPos"]?.intVal?.toInt() ?: obj.listEntries.size
            val nextList = obj.listEntries.toMutableList()
            if (pos in nextList.indices) nextList[pos] = item else nextList.add(item)
            obj.copy(
                listEntries = nextList,
                fields = obj.fields + ("\$parcelPos" to SymVal.intConst((pos + 1).toLong())),
                taint = obj.taint or t,
                sourceTags = obj.sourceTags + tags
            )
        }
    }

    private fun parcelReadItem(parcelObjId: Int, ctx: RuntimeModels.CallCtx): SymVal? {
        if (parcelObjId < 0) return null
        val obj = ctx.heap[parcelObjId] ?: return null
        val pos = obj.fields["\$parcelPos"]?.intVal?.toInt() ?: 0
        if (pos in obj.listEntries.indices) {
            val item = obj.listEntries[pos]
            ctx.updateObj(parcelObjId) { it.copy(fields = it.fields + ("\$parcelPos" to SymVal.intConst((pos + 1).toLong()))) }
            return item
        }
        return null
    }

    private fun modelParcel(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull()
        val parcelCid = source.internClassId("Landroid/os/Parcel;")
        return when {
            mn == "obtain" -> {
                ctx.mayThrow = false
                val id = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(
                    id,
                    HeapObj(
                        concreteClassId = parcelCid,
                        fields = mapOf("\$parcelPos" to SymVal.intConst(0L)),
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                emitOne(ctx, SymVal.obj(id))
            }
            mn == "recycle" -> {
                ctx.mayThrow = false
                if (recv != null && recv.objId >= 0) {
                    ctx.updateObj(recv.objId) { it.copy(listEntries = emptyList(), fields = it.fields + ("\$parcelPos" to SymVal.intConst(0L))) }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "setDataPosition" && args.size >= 2 -> {
                ctx.mayThrow = false
                val p = args[1].intVal ?: 0L
                if (recv != null && recv.objId >= 0) {
                    ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$parcelPos" to SymVal.intConst(p.coerceAtLeast(0L)))) }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "dataPosition" -> {
                ctx.mayThrow = false
                val pos = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$parcelPos")?.intVal } ?: 0L
                emitOne(ctx, SymVal.intConst(pos))
            }
            mn == "dataSize" -> {
                ctx.mayThrow = false
                val sz = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it]?.listEntries?.size?.toLong() } ?: 0L
                emitOne(ctx, SymVal.intConst(sz * 4L))
            }
            mn == "hasFileDescriptors" -> {
                ctx.mayThrow = false
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val hasFd = obj != null && obj.listEntries.any { symValHasFd(it, ctx.heap, 0) }
                emitOne(ctx, SymVal.intConst(if (hasFd) 1L else 0L))
            }
            mn == "marshall" -> {
                ctx.mayThrow = false
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val snapId = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(
                    snapId,
                    HeapObj(
                        concreteClassId = parcelCid,
                        listEntries = obj?.listEntries ?: emptyList(),
                        taint = obj?.taint ?: 0L,
                        sourceTags = obj?.sourceTags ?: emptySet(),
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                val arrId = ctx.allocSiteId()
                val byteLen = (obj?.listEntries?.size ?: 0) * 4
                ctx.heap = ctx.heap.put(
                    arrId,
                    HeapObj(
                        concreteClassId = source.internClassId("[B"),
                        arrayLength = byteLen,
                        fields = mapOf("\$parcelSnap" to SymVal.obj(snapId)),
                        taint = obj?.taint ?: 0L,
                        sourceTags = obj?.sourceTags ?: emptySet(),
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                emitOne(ctx, SymVal.obj(arrId, obj?.taint ?: 0L).copy(sourceTags = obj?.sourceTags ?: emptySet()))
            }
            mn == "unmarshall" && args.size >= 4 -> {
                ctx.mayThrow = false
                val bufObj = args[1].objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val len = args[3].intVal?.toInt()
                val snapObj = if (len == 0) null else bufObj?.fields?.get("\$parcelSnap")?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (recv != null && recv.objId >= 0) {
                    ctx.updateObj(recv.objId) { o ->
                        o.copy(
                            listEntries = snapObj?.listEntries ?: emptyList(),
                            fields = o.fields + ("\$parcelPos" to SymVal.intConst(0L)),
                            taint = o.taint or (snapObj?.taint ?: 0L),
                            sourceTags = o.sourceTags + (snapObj?.sourceTags ?: emptySet())
                        )
                    }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "writeBundle" && args.size >= 2 -> {
                ctx.mayThrow = false
                val bArg = args[1]
                val bObj = bArg.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val item = if (bObj != null) cloneBundleObj(bObj, deep = true, ctx = ctx) else bArg
                if (recv != null && recv.objId >= 0) parcelWriteItem(recv.objId, item, ctx)
                emitOne(ctx, SymVal.UNKNOWN)
            }
            mn == "readBundle" -> {
                ctx.mayThrow = false
                val clArg = args.getOrNull(1)
                val item = if (recv != null && recv.objId >= 0) parcelReadItem(recv.objId, ctx) else null
                val itemObj = item?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (itemObj != null) {
                    val cloned = cloneBundleObj(itemObj, deep = true, ctx = ctx)
                    if (clArg != null && !clArg.isDefNull) {
                        ctx.updateObj(cloned.objId) { it.copy(fields = it.fields + ("\$bundleClassLoader" to clArg)) }
                    }
                    return emitOne(ctx, cloned)
                }
                // Reading from an empty parcel returns an empty Bundle (matching Android Parcel.readBundle)
                val bId = ctx.allocSiteId()
                val f = if (clArg != null && !clArg.isDefNull) mapOf("\$bundleClassLoader" to clArg) else emptyMap()
                ctx.heap = ctx.heap.put(
                    bId,
                    HeapObj(
                        concreteClassId = source.internClassId("Landroid/os/Bundle;"),
                        fields = f,
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                emitOne(ctx, SymVal.obj(bId))
            }
            mn.startsWith("write") && args.size >= 2 -> {
                ctx.mayThrow = false
                if (recv != null && recv.objId >= 0) parcelWriteItem(recv.objId, args[1], ctx)
                emitOne(ctx, SymVal.UNKNOWN)
            }
            mn.startsWith("read") -> {
                ctx.mayThrow = false
                val item = if (recv != null && recv.objId >= 0) parcelReadItem(recv.objId, ctx) else null
                if (item != null) return emitOne(ctx, item)
                val obj = recv?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && (obj.flags and ObjFlags.FRESH_LOCAL_NEW) != 0) {
                    return emitOne(
                        ctx,
                        when (ctx.retDesc) {
                            "I", "J", "Z", "S", "B", "C", "F", "D" -> SymVal.intConst(0L)
                            else -> SymVal.NULL
                        }
                    )
                }
                emitOne(ctx, SymVal(taint = DomainOps.combinedTaint(recv, ctx.heap), sourceTags = DomainOps.combinedSourceTags(recv, ctx.heap)))
            }
            else -> null
        }
    }

    // ==================== android.util.SparseArray & Primitive Sparse*Arrays ====================

    private fun sparseBinarySearch(obj: HeapObj, key: Long): Int {
        val sz = obj.arrayLength ?: 0
        var lo = 0
        var hi = sz - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val mk = obj.arrayElems[mid]?.intVal ?: return -1
            when {
                mk < key -> lo = mid + 1
                mk > key -> hi = mid - 1
                else -> return mid
            }
        }
        return lo.inv()
    }

    private fun sparsePut(recvId: Int, key: Long, value: SymVal, ctx: RuntimeModels.CallCtx) {
        val t = DomainOps.combinedTaint(value, ctx.heap)
        val tags = DomainOps.combinedSourceTags(value, ctx.heap)
        ctx.updateObj(recvId) { obj ->
            val sz = obj.arrayLength ?: 0
            val idx = sparseBinarySearch(obj, key)
            if (idx >= 0) {
                val nextVals = obj.listEntries.toMutableList()
                while (nextVals.size <= idx) nextVals.add(SymVal.NULL)
                nextVals[idx] = value
                obj.copy(listEntries = nextVals, taint = obj.taint or t, sourceTags = obj.sourceTags + tags)
            } else {
                val ins = idx.inv()
                var nextKeys = PersistentIntMap.empty<SymVal>()
                for (i in 0 until ins) obj.arrayElems[i]?.let { nextKeys = nextKeys.put(i, it) }
                nextKeys = nextKeys.put(ins, SymVal.intConst(key))
                for (i in ins until sz) obj.arrayElems[i]?.let { nextKeys = nextKeys.put(i + 1, it) }
                val nextVals = obj.listEntries.toMutableList()
                nextVals.add(ins.coerceIn(0, nextVals.size), value)
                obj.copy(
                    arrayElems = nextKeys,
                    arrayLength = sz + 1,
                    listEntries = nextVals,
                    taint = obj.taint or t,
                    sourceTags = obj.sourceTags + tags
                )
            }
        }
    }

    private fun sparseRemoveAt(recvId: Int, idx: Int, ctx: RuntimeModels.CallCtx) {
        ctx.updateObj(recvId) { obj ->
            val sz = obj.arrayLength ?: 0
            if (idx !in 0 until sz) return@updateObj obj
            var nextKeys = PersistentIntMap.empty<SymVal>()
            for (i in 0 until idx) obj.arrayElems[i]?.let { nextKeys = nextKeys.put(i, it) }
            for (i in idx + 1 until sz) obj.arrayElems[i]?.let { nextKeys = nextKeys.put(i - 1, it) }
            val nextVals = obj.listEntries.toMutableList()
            if (idx in nextVals.indices) nextVals.removeAt(idx)
            obj.copy(arrayElems = nextKeys, arrayLength = sz - 1, listEntries = nextVals)
        }
    }

    private fun modelSparseArray(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val cid = source.internClassId(dc)
        val isPrimitiveVal = dc == "Landroid/util/SparseIntArray;" ||
            dc == "Landroid/util/SparseLongArray;" ||
            dc == "Landroid/util/SparseBooleanArray;"
        val defaultAbsent = if (isPrimitiveVal) SymVal.intConst(0L) else SymVal.NULL

        return when (mn) {
            "<init>" -> {
                ctx.mayThrow = false
                ctx.updateOrCreateObj(recv.objId, cid) {
                    it.copy(arrayElems = PersistentIntMap.empty(), arrayLength = 0, listEntries = emptyList(), flags = it.flags or ObjFlags.FRESH_LOCAL_NEW)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "put", "append", "set" -> {
                val key = args.getOrNull(1)?.intVal
                val v = args.getOrNull(2) ?: SymVal.UNKNOWN
                if (key != null && recv.objId >= 0) {
                    ctx.mayThrow = false
                    sparsePut(recv.objId, key, v, ctx)
                } else if (recv.objId >= 0) {
                    ctx.updateObj(recv.objId) { it.copy(arrayUnknown = v, listUnknown = v) }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "get" -> {
                ctx.mayThrow = false
                val key = args.getOrNull(1)?.intVal
                val defVal = args.getOrNull(2) ?: defaultAbsent
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && key != null && obj.arrayLength != null) {
                    val idx = sparseBinarySearch(obj, key)
                    return emitOne(ctx, if (idx >= 0 && idx in obj.listEntries.indices) obj.listEntries[idx] else defVal)
                }
                emitOne(ctx, obj?.listUnknown ?: defVal)
            }
            "delete", "remove" -> {
                ctx.mayThrow = false
                val key = args.getOrNull(1)?.intVal
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && key != null && obj.arrayLength != null) {
                    val idx = sparseBinarySearch(obj, key)
                    if (idx >= 0) sparseRemoveAt(recv.objId, idx, ctx)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "removeReturnOld" -> {
                ctx.mayThrow = false
                val key = args.getOrNull(1)?.intVal
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && key != null && obj.arrayLength != null) {
                    val idx = sparseBinarySearch(obj, key)
                    if (idx >= 0 && idx in obj.listEntries.indices) {
                        val old = obj.listEntries[idx]
                        sparseRemoveAt(recv.objId, idx, ctx)
                        return emitOne(ctx, old)
                    }
                    return emitOne(ctx, defaultAbsent)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "removeAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && idx != null && obj.arrayLength != null) {
                    if (idx !in 0 until obj.arrayLength) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    sparseRemoveAt(recv.objId, idx, ctx)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "removeAtRange" -> {
                ctx.mayThrow = false
                val start = args.getOrNull(1)?.intVal?.toInt()
                val count = args.getOrNull(2)?.intVal?.toInt()
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && start != null && count != null && obj.arrayLength != null && start >= 0 && count > 0) {
                    val end = minOf(obj.arrayLength, start + count)
                    for (k in end - 1 downTo start) sparseRemoveAt(recv.objId, k, ctx)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "size" -> {
                ctx.mayThrow = false
                val sz = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.arrayLength }
                emitOne(ctx, if (sz != null) SymVal.intConst(sz.toLong()) else SymVal.NON_NEG_INT)
            }
            "keyAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && idx != null && obj.arrayLength != null) {
                    if (idx !in 0 until obj.arrayLength) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, obj.arrayElems[idx] ?: SymVal.INT_UNKNOWN)
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "valueAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && idx != null && obj.arrayLength != null) {
                    if (idx !in 0 until obj.arrayLength) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, obj.listEntries.getOrNull(idx) ?: defaultAbsent)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "setValueAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val v = args.getOrNull(2) ?: SymVal.UNKNOWN
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && idx != null && obj.arrayLength != null) {
                    if (idx !in 0 until obj.arrayLength) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    ctx.updateObj(recv.objId) { o ->
                        val nextVals = o.listEntries.toMutableList()
                        nextVals[idx] = v
                        o.copy(listEntries = nextVals)
                    }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "indexOfKey" -> {
                ctx.mayThrow = false
                val key = args.getOrNull(1)?.intVal
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && key != null && obj.arrayLength != null) {
                    return emitOne(ctx, SymVal.intConst(sparseBinarySearch(obj, key).toLong()))
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "contains" -> {
                ctx.mayThrow = false
                val key = args.getOrNull(1)?.intVal
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && key != null && obj.arrayLength != null) {
                    return emitOne(ctx, SymVal.intConst(if (sparseBinarySearch(obj, key) >= 0) 1L else 0L))
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "indexOfValue" -> {
                ctx.mayThrow = false
                val target = args.getOrNull(1)
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && target != null && obj.arrayLength != null) {
                    for (i in obj.listEntries.indices) {
                        val ev = obj.listEntries[i]
                        val same = if (isPrimitiveVal) {
                            ev.intVal != null && ev.intVal == target.intVal
                        } else {
                            (ev.isDefNull && target.isDefNull) || (ev.objId >= 0 && ev.objId == target.objId) ||
                                (ev.strVal != null && ev.strVal == target.strVal && ev.objId < 0 && target.objId < 0)
                        }
                        if (same) return emitOne(ctx, SymVal.intConst(i.toLong()))
                    }
                    return emitOne(ctx, SymVal.intConst(-1L))
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "indexOfValueByValue" -> {
                ctx.mayThrow = false
                val target = args.getOrNull(1)
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && target != null && obj.arrayLength != null) {
                    for (i in obj.listEntries.indices) {
                        val eq = evalExactEquals(obj.listEntries[i], target, ctx.heap, true)
                        if (eq == true) return emitOne(ctx, SymVal.intConst(i.toLong()))
                    }
                    return emitOne(ctx, SymVal.intConst(-1L))
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "clear" -> {
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { it.copy(arrayElems = PersistentIntMap.empty(), arrayLength = 0, listEntries = emptyList(), listUnknown = null, arrayUnknown = null) }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "clone" -> {
                ctx.mayThrow = false
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] } ?: return emitOne(ctx, recv)
                val id = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(id, obj.copy(flags = obj.flags or ObjFlags.FRESH_LOCAL_NEW))
                emitOne(ctx, SymVal.obj(id, obj.taint).copy(sourceTags = obj.sourceTags))
            }
            "contentEquals" -> {
                ctx.mayThrow = false
                val other = args.getOrNull(1)
                if (other == null || other.isDefNull) return emitOne(ctx, SymVal.intConst(0L))
                val o0 = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val o1 = other.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (o0 != null && o1 != null && o0.arrayLength != null && o1.arrayLength != null) {
                    val sz = o0.arrayLength
                    if (sz != o1.arrayLength) return emitOne(ctx, SymVal.intConst(0L))
                    for (i in 0 until sz) {
                        val k0 = o0.arrayElems[i]?.intVal
                        val k1 = o1.arrayElems[i]?.intVal
                        if (k0 != null && k1 != null && k0 != k1) return emitOne(ctx, SymVal.intConst(0L))
                        val v0 = o0.listEntries.getOrNull(i) ?: SymVal.NULL
                        val v1 = o1.listEntries.getOrNull(i) ?: SymVal.NULL
                        val eq = evalExactEquals(v0, v1, ctx.heap, true)
                        if (eq == false) return emitOne(ctx, SymVal.intConst(0L))
                        if (eq == null) return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                    }
                    return emitOne(ctx, SymVal.intConst(1L))
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "contentHashCode" -> {
                ctx.mayThrow = false
                val o0 = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (o0 != null && o0.arrayLength != null) {
                    var h = 0
                    for (i in 0 until o0.arrayLength) {
                        val k = o0.arrayElems[i]?.intVal?.toInt() ?: return emitOne(ctx, SymVal.INT_UNKNOWN)
                        val v = o0.listEntries.getOrNull(i) ?: SymVal.NULL
                        val vh = if (v.isDefNull) 0 else evalObjectHashCode(v, ctx.heap) ?: return emitOne(ctx, SymVal.INT_UNKNOWN)
                        h = 31 * h + k
                        h = 31 * h + vh
                    }
                    return emitOne(ctx, SymVal.intConst(h.toLong()))
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "toString" -> {
                ctx.mayThrow = false
                val o0 = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (o0 != null && o0.arrayLength != null) {
                    if (o0.arrayLength == 0) return emitOne(ctx, SymVal.strConst("{}"))
                    val sb = StringBuilder("{")
                    for (i in 0 until minOf(o0.arrayLength, 64)) {
                        if (i > 0) sb.append(", ")
                        sb.append(o0.arrayElems[i]?.intVal?.toString() ?: "?")
                        sb.append('=')
                        val v = o0.listEntries.getOrNull(i)
                        sb.append(
                            when {
                                v == null || v.isDefNull -> "null"
                                v.objId == recv.objId -> "(this Map)"
                                else -> formatObjectToString(v, ctx.heap) ?: "?"
                            }
                        )
                    }
                    return emitOne(ctx, SymVal.strConst(sb.append('}').toString()))
                }
                emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
            }
            "equals" -> {
                ctx.mayThrow = false
                val o = args.getOrNull(1)
                val eq = o != null && !o.isDefNull && recv.objId >= 0 && recv.objId == o.objId
                emitOne(ctx, SymVal.intConst(if (eq) 1L else 0L))
            }
            "hashCode" -> {
                ctx.mayThrow = false
                val h = if (recv.objId >= 0) ((recv.objId * 0x45d9f3b) xor 0x10203040).toLong() else null
                emitOne(ctx, if (h != null) SymVal.intConst(h) else SymVal.INT_UNKNOWN)
            }
            else -> null
        }
    }

    // ==================== android.database.MatrixCursor & RowBuilder ====================

    private fun modelMatrixCursor(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null

        if (dc == "Landroid/database/MatrixCursor\$RowBuilder;") {
            return when (mn) {
                "add" -> {
                    val rbObj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] } ?: return emitOne(ctx, recv)
                    val curId = rbObj.fields["\$cursor"]?.objId ?: -1
                    val rowIdx = rbObj.fields["\$mcRowIdx"]?.intVal?.toInt()
                    val numCols = rbObj.fields["\$mcNumCols"]?.intVal?.toInt()
                    val curObj = if (curId >= 0) ctx.heap[curId] else null
                    val added = args.lastOrNull() ?: SymVal.NULL
                    if (curObj != null && rowIdx != null && numCols != null) {
                        val colIdx = if (ctx.params.size == 2 && ctx.params[0] == "Ljava/lang/String;") {
                            val colName = DomainOps.exactStringOf(args[1], ctx.heap)
                            if (colName != null) matrixCursorColumnIndex(curObj, colName, ctx.heap) else -1
                        } else {
                            rbObj.fields["\$mcColIdx"]?.intVal?.toInt() ?: 0
                        }
                        if (colIdx < 0 || colIdx >= numCols) {
                            return ModelOutcome.Throws(source.internClassId("Landroid/database/CursorIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        val flatIdx = rowIdx * numCols + colIdx
                        val t = DomainOps.combinedTaint(added, ctx.heap)
                        val tags = DomainOps.combinedSourceTags(added, ctx.heap)
                        ctx.updateObj(curId) { c ->
                            val cells = c.listEntries.toMutableList()
                            while (cells.size <= flatIdx) cells.add(SymVal.NULL)
                            cells[flatIdx] = added
                            c.copy(listEntries = cells, taint = c.taint or t, sourceTags = c.sourceTags + tags)
                        }
                        if (ctx.params.size == 1) {
                            ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$mcColIdx" to SymVal.intConst((colIdx + 1).toLong()))) }
                        }
                        ctx.mayThrow = false
                        return emitOne(ctx, recv)
                    }
                    ctx.mayThrow = false
                    emitOne(ctx, recv)
                }
                else -> null
            }
        }

        val mcCid = source.internClassId("Landroid/database/MatrixCursor;")
        if (mn == "<init>" && dc == "Landroid/database/MatrixCursor;") {
            val colsArg = args.getOrNull(1)
            val colsObj = colsArg?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
            val numCols = colsObj?.arrayLength
            val colsCopyId = ctx.allocSiteId()
            if (colsObj != null && numCols != null) {
                ctx.heap = ctx.heap.put(colsCopyId, colsObj.copy(flags = colsObj.flags or ObjFlags.FRESH_LOCAL_NEW))
            }
            ctx.mayThrow = false
            ctx.updateOrCreateObj(recv.objId, mcCid) { o ->
                val f = LinkedHashMap(o.fields)
                if (colsObj != null && numCols != null) {
                    f["\$mcCols"] = SymVal.obj(colsCopyId)
                    f["\$mcNumCols"] = SymVal.intConst(numCols.toLong())
                }
                f["\$mcRowCount"] = SymVal.intConst(0L)
                f["\$mcPos"] = SymVal.intConst(-1L)
                f["\$mcClosed"] = SymVal.intConst(0L)
                o.copy(fields = f, listEntries = emptyList(), flags = o.flags or ObjFlags.FRESH_LOCAL_NEW)
            }
            return emitOne(ctx, SymVal.UNKNOWN)
        }

        val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] } ?: return null
        val numCols = obj.fields["\$mcNumCols"]?.intVal?.toInt() ?: return null
        val rowCount = obj.fields["\$mcRowCount"]?.intVal?.toInt() ?: 0
        val pos = obj.fields["\$mcPos"]?.intVal?.toInt() ?: -1

        return when (mn) {
            "newRow" -> {
                ctx.mayThrow = false
                val newRowIdx = rowCount
                ctx.updateObj(recv.objId) { o ->
                    val nextCells = ArrayList<SymVal>(o.listEntries.size + numCols)
                    nextCells.addAll(o.listEntries)
                    repeat(numCols) { nextCells.add(SymVal.NULL) }
                    o.copy(listEntries = nextCells, fields = o.fields + ("\$mcRowCount" to SymVal.intConst((rowCount + 1).toLong())))
                }
                val rbId = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(
                    rbId,
                    HeapObj(
                        concreteClassId = source.internClassId("Landroid/database/MatrixCursor\$RowBuilder;"),
                        fields = mapOf(
                            "\$cursor" to recv,
                            "\$mcRowIdx" to SymVal.intConst(newRowIdx.toLong()),
                            "\$mcColIdx" to SymVal.intConst(0L),
                            "\$mcNumCols" to SymVal.intConst(numCols.toLong())
                        ),
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                emitOne(ctx, SymVal.obj(rbId))
            }
            "addRow" -> {
                val rowArg = args.getOrNull(1)
                if (rowArg == null || rowArg.isDefNull) {
                    return ModelOutcome.Throws(source.internClassId("Ljava/lang/NullPointerException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val rowObj = rowArg.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val elems: List<SymVal>? = when {
                    ctx.params.firstOrNull() == "[Ljava/lang/Object;" && rowObj?.arrayLength != null -> {
                        val len = rowObj.arrayLength
                        if (len != numCols) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        List(len) { i -> rowObj.arrayElems[i] ?: SymVal.NULL }
                    }
                    rowObj != null && rowObj.listUnknown == null -> {
                        if (rowObj.listEntries.size != numCols) {
                            return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                        }
                        rowObj.listEntries
                    }
                    else -> null
                }
                if (elems != null) {
                    val t = DomainOps.combinedTaint(rowArg, ctx.heap)
                    val tags = DomainOps.combinedSourceTags(rowArg, ctx.heap)
                    ctx.mayThrow = false
                    ctx.updateObj(recv.objId) { o ->
                        o.copy(
                            listEntries = o.listEntries + elems,
                            fields = o.fields + ("\$mcRowCount" to SymVal.intConst((rowCount + 1).toLong())),
                            taint = o.taint or t,
                            sourceTags = o.sourceTags + tags
                        )
                    }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "getCount" -> { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(rowCount.toLong())) }
            "getColumnCount" -> { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(numCols.toLong())) }
            "getColumnNames" -> {
                ctx.mayThrow = false
                val colsVal = obj.fields["\$mcCols"] ?: SymVal.NULL
                emitOne(ctx, colsVal)
            }
            "getColumnName" -> {
                val ci = args.getOrNull(1)?.intVal?.toInt()
                val colsObj = obj.fields["\$mcCols"]?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (ci != null && colsObj != null && ci in 0 until numCols) {
                    ctx.mayThrow = false
                    return emitOne(ctx, colsObj.arrayElems[ci] ?: SymVal.NULL)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "getColumnIndex", "getColumnIndexOrThrow" -> {
                val name = args.getOrNull(1)?.let { DomainOps.exactStringOf(it, ctx.heap) }
                if (name != null) {
                    val idx = matrixCursorColumnIndex(obj, name, ctx.heap)
                    if (idx < 0 && mn == "getColumnIndexOrThrow") {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/IllegalArgumentException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(idx.toLong()))
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "getPosition" -> { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(pos.toLong())) }
            "moveToPosition" -> {
                ctx.mayThrow = false
                val target = args.getOrNull(1)?.intVal?.toInt() ?: return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                val newPos = when {
                    target >= rowCount -> rowCount
                    target < 0 -> -1
                    else -> target
                }
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$mcPos" to SymVal.intConst(newPos.toLong()))) }
                emitOne(ctx, SymVal.intConst(if (newPos in 0 until rowCount) 1L else 0L))
            }
            "move" -> {
                ctx.mayThrow = false
                val off = args.getOrNull(1)?.intVal?.toInt() ?: return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                val target = pos + off
                val newPos = when {
                    target >= rowCount -> rowCount
                    target < 0 -> -1
                    else -> target
                }
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$mcPos" to SymVal.intConst(newPos.toLong()))) }
                emitOne(ctx, SymVal.intConst(if (newPos in 0 until rowCount) 1L else 0L))
            }
            "moveToFirst" -> {
                ctx.mayThrow = false
                val newPos = if (rowCount > 0) 0 else -1
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$mcPos" to SymVal.intConst(newPos.toLong()))) }
                emitOne(ctx, SymVal.intConst(if (rowCount > 0) 1L else 0L))
            }
            "moveToLast" -> {
                ctx.mayThrow = false
                val newPos = if (rowCount > 0) rowCount - 1 else -1
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$mcPos" to SymVal.intConst(newPos.toLong()))) }
                emitOne(ctx, SymVal.intConst(if (rowCount > 0) 1L else 0L))
            }
            "moveToNext" -> {
                ctx.mayThrow = false
                val target = pos + 1
                val newPos = if (target >= rowCount) rowCount else target
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$mcPos" to SymVal.intConst(newPos.toLong()))) }
                emitOne(ctx, SymVal.intConst(if (newPos in 0 until rowCount) 1L else 0L))
            }
            "moveToPrevious" -> {
                ctx.mayThrow = false
                val target = pos - 1
                val newPos = if (target < 0) -1 else target
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$mcPos" to SymVal.intConst(newPos.toLong()))) }
                emitOne(ctx, SymVal.intConst(if (newPos in 0 until rowCount) 1L else 0L))
            }
            "isFirst" -> { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(if (pos == 0 && rowCount > 0) 1L else 0L)) }
            "isLast" -> { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(if (pos == rowCount - 1 && rowCount > 0) 1L else 0L)) }
            "isBeforeFirst" -> { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(if (rowCount == 0 || pos == -1) 1L else 0L)) }
            "isAfterLast" -> { ctx.mayThrow = false; emitOne(ctx, SymVal.intConst(if (rowCount == 0 || pos == rowCount) 1L else 0L)) }
            "close" -> {
                ctx.mayThrow = false
                ctx.updateObj(recv.objId) { it.copy(fields = it.fields + ("\$mcClosed" to SymVal.intConst(1L))) }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "isClosed" -> {
                ctx.mayThrow = false
                emitOne(ctx, SymVal.intConst(obj.fields["\$mcClosed"]?.intVal ?: 0L))
            }
            "isNull", "getType", "getString", "getShort", "getInt", "getLong", "getFloat", "getDouble", "getBlob" -> {
                val col = args.getOrNull(1)?.intVal?.toInt() ?: return emitOne(ctx, SymVal.UNKNOWN)
                if (col < 0 || col >= numCols || pos < 0 || pos >= rowCount) {
                    return ModelOutcome.Throws(source.internClassId("Landroid/database/CursorIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                }
                val cell = obj.listEntries.getOrNull(pos * numCols + col) ?: SymVal.NULL
                modelMatrixCursorCellGet(mn, cell, ctx)
            }
            else -> null
        }
    }

    private fun matrixCursorColumnIndex(cursorObj: HeapObj, name: String, heap: PersistentIntMap<HeapObj>): Int {
        val colsObj = cursorObj.fields["\$mcCols"]?.objId?.takeIf { it >= 0 }?.let { heap[it] } ?: return -1
        val n = colsObj.arrayLength ?: return -1
        val dot = name.lastIndexOf('.')
        val stripped = if (dot >= 0) name.substring(dot + 1) else name
        for (i in 0 until n) {
            val cn = colsObj.arrayElems[i]?.let { DomainOps.exactStringOf(it, heap) } ?: continue
            if (cn.equals(stripped, ignoreCase = true) || cn.equals(name, ignoreCase = true)) return i
        }
        return -1
    }

    private fun modelMatrixCursorCellGet(mn: String, cell: SymVal, ctx: RuntimeModels.CallCtx): ModelOutcome {
        if (mn == "isNull") {
            ctx.mayThrow = false
            return emitOne(ctx, SymVal.intConst(if (cell.isDefNull) 1L else 0L))
        }
        if (cell.isDefNull) {
            ctx.mayThrow = false
            return when (mn) {
                "getType" -> emitOne(ctx, SymVal.intConst(0L))
                "getString", "getBlob" -> emitOne(ctx, SymVal.NULL)
                else -> emitOne(ctx, SymVal.intConst(0L))
            }
        }
        val obj = cell.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
        val od = obj?.concreteClassId?.takeIf { it >= 0 }?.let { source.classDescriptor(it) }
        if (mn == "getType") {
            ctx.mayThrow = false
            val t = when (od) {
                "Ljava/lang/Byte;", "Ljava/lang/Short;", "Ljava/lang/Integer;", "Ljava/lang/Long;" -> 1L
                "Ljava/lang/Float;", "Ljava/lang/Double;" -> 2L
                "[B" -> 4L
                else -> 3L
            }
            return emitOne(ctx, SymVal.intConst(t))
        }
        if (mn == "getBlob") {
            ctx.mayThrow = false
            return emitOne(ctx, cell)
        }
        if (mn == "getString") {
            val s = DomainOps.exactStringOf(cell, ctx.heap) ?: formatObjectToString(cell, ctx.heap)
            ctx.mayThrow = false
            return emitOne(ctx, if (s != null) SymVal.strConst(s) else SymVal.NON_NULL_UNKNOWN)
        }
        // Numeric getters: Short, Int, Long, Float, Double
        val bv = obj?.fields?.get("\$val")?.intVal
        if (bv != null && od != null) {
            ctx.mayThrow = false
            val outBits: Long? = when (od) {
                "Ljava/lang/Byte;" -> convertNumber(bv.toInt().toByte().toDouble(), bv.toInt().toByte().toLong(), mn)
                "Ljava/lang/Short;" -> convertNumber(bv.toInt().toShort().toDouble(), bv.toInt().toShort().toLong(), mn)
                "Ljava/lang/Integer;" -> convertNumber(bv.toInt().toDouble(), bv.toInt().toLong(), mn)
                "Ljava/lang/Long;" -> convertNumber(bv.toDouble(), bv, mn)
                "Ljava/lang/Float;" -> {
                    val f = java.lang.Float.intBitsToFloat(bv.toInt())
                    when (mn) {
                        "getShort" -> f.toInt().toShort().toLong()
                        "getInt" -> f.toInt().toLong()
                        "getLong" -> f.toLong()
                        "getFloat" -> java.lang.Float.floatToRawIntBits(f).toLong()
                        "getDouble" -> java.lang.Double.doubleToRawLongBits(f.toDouble())
                        else -> null
                    }
                }
                "Ljava/lang/Double;" -> {
                    val d = java.lang.Double.longBitsToDouble(bv)
                    when (mn) {
                        "getShort" -> d.toInt().toShort().toLong()
                        "getInt" -> d.toInt().toLong()
                        "getLong" -> d.toLong()
                        "getFloat" -> java.lang.Float.floatToRawIntBits(d.toFloat()).toLong()
                        "getDouble" -> java.lang.Double.doubleToRawLongBits(d)
                        else -> null
                    }
                }
                else -> null
            }
            if (outBits != null) return emitOne(ctx, SymVal.intConst(outBits))
        }
        val str = DomainOps.exactStringOf(cell, ctx.heap)
        if (str != null) {
            val parsed: Long? = try {
                when (mn) {
                    "getShort" -> str.toShort().toLong()
                    "getInt" -> str.toInt().toLong()
                    "getLong" -> str.toLong()
                    "getFloat" -> java.lang.Float.floatToRawIntBits(str.toFloat()).toLong()
                    "getDouble" -> java.lang.Double.doubleToRawLongBits(str.toDouble())
                    else -> null
                }
            } catch (_: NumberFormatException) {
                return ModelOutcome.Throws(source.internClassId("Ljava/lang/NumberFormatException;"), ctx.heap, ctx.statics, ctx.crypto)
            }
            if (parsed != null) {
                ctx.mayThrow = false
                return emitOne(ctx, SymVal.intConst(parsed))
            }
        }
        return emitOne(ctx, SymVal.UNKNOWN)
    }

    private fun convertNumber(asDouble: Double, asLong: Long, mn: String): Long? = when (mn) {
        "getShort" -> asLong.toShort().toLong()
        "getInt" -> asLong.toInt().toLong()
        "getLong" -> asLong
        "getFloat" -> java.lang.Float.floatToRawIntBits(asDouble.toFloat()).toLong()
        "getDouble" -> java.lang.Double.doubleToRawLongBits(asDouble)
        else -> null
    }

    // ==================== android.util.ArrayMap (indexed & SimpleArrayMap methods) ====================

    private fun modelArrayMapSpecific(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val amCid = source.internClassId("Landroid/util/ArrayMap;")

        return when (mn) {
            "<init>" -> {
                ctx.mayThrow = false
                val srcObj = if (ctx.params.firstOrNull() == "Landroid/util/ArrayMap;") {
                    args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                } else null
                ctx.updateOrCreateObj(recv.objId, amCid) { o ->
                    o.copy(
                        mapEntries = srcObj?.mapEntries ?: emptyMap(),
                        mapUnknown = srcObj?.mapUnknown,
                        fields = if (srcObj != null) o.fields + srcObj.fields.filterKeys { it.startsWith("\$mk:") } else o.fields,
                        flags = o.flags or ObjFlags.FRESH_LOCAL_NEW
                    )
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "ensureCapacity" -> {
                ctx.mayThrow = false
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "keyAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && idx != null && obj.mapUnknown == null) {
                    val keys = obj.mapEntries.keys.toList()
                    if (idx !in keys.indices) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    val k = keys[idx]
                    val orig = obj.fields["\$mk:$k"] ?: mapKeyToSymVal(k)
                    return emitOne(ctx, orig)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "valueAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && idx != null && obj.mapUnknown == null) {
                    val vals = obj.mapEntries.values.toList()
                    if (idx !in vals.indices) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    ctx.mayThrow = false
                    return emitOne(ctx, vals[idx])
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "setValueAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val newVal = args.getOrNull(2) ?: SymVal.NULL
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && idx != null && obj.mapUnknown == null) {
                    val keys = obj.mapEntries.keys.toList()
                    if (idx !in keys.indices) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val k = keys[idx]
                    val oldVal = obj.mapEntries[k] ?: SymVal.NULL
                    ctx.mayThrow = false
                    ctx.updateObj(recv.objId) { o -> o.copy(mapEntries = o.mapEntries + (k to newVal)) }
                    return emitOne(ctx, oldVal)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "removeAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && idx != null && obj.mapUnknown == null) {
                    val keys = obj.mapEntries.keys.toList()
                    if (idx !in keys.indices) {
                        return ModelOutcome.Throws(source.internClassId("Ljava/lang/ArrayIndexOutOfBoundsException;"), ctx.heap, ctx.statics, ctx.crypto)
                    }
                    val k = keys[idx]
                    val oldVal = obj.mapEntries[k] ?: SymVal.NULL
                    ctx.mayThrow = false
                    ctx.updateObj(recv.objId) { o -> o.copy(mapEntries = o.mapEntries - k, fields = o.fields - "\$mk:$k") }
                    return emitOne(ctx, oldVal)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "indexOfKey" -> {
                val keyArg = args.getOrNull(1)
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && obj.mapUnknown == null) {
                    val k = if (keyArg == null || keyArg.isDefNull) "\$null" else mapKeyOf(keyArg, ctx.heap)
                    if (k != null) {
                        ctx.mayThrow = false
                        val idx = obj.mapEntries.keys.indexOf(k)
                        return emitOne(ctx, SymVal.intConst(if (idx >= 0) idx.toLong() else -1L))
                    }
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "indexOfValue" -> {
                val valArg = args.getOrNull(1) ?: SymVal.NULL
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && obj.mapUnknown == null) {
                    ctx.mayThrow = false
                    val vals = obj.mapEntries.values.toList()
                    for (i in vals.indices) {
                        if (evalExactEquals(vals[i], valArg, ctx.heap, true) == true) {
                            return emitOne(ctx, SymVal.intConst(i.toLong()))
                        }
                    }
                    return emitOne(ctx, SymVal.intConst(-1L))
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "containsAll" -> {
                val colObj = args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && colObj != null && obj.mapUnknown == null && colObj.listUnknown == null) {
                    ctx.mayThrow = false
                    for (e in colObj.listEntries) {
                        val k = if (e.isDefNull) "\$null" else mapKeyOf(e, ctx.heap) ?: return emitOne(ctx, SymVal.BOOL_UNKNOWN)
                        if (k !in obj.mapEntries) return emitOne(ctx, SymVal.intConst(0L))
                    }
                    return emitOne(ctx, SymVal.intConst(1L))
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "removeAll" -> {
                val colObj = args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && colObj != null && obj.mapUnknown == null && colObj.listUnknown == null) {
                    ctx.mayThrow = false
                    val toRemove = HashSet<String>()
                    for (e in colObj.listEntries) {
                        val k = if (e.isDefNull) "\$null" else mapKeyOf(e, ctx.heap) ?: continue
                        if (k in obj.mapEntries) toRemove.add(k)
                    }
                    if (toRemove.isNotEmpty()) {
                        ctx.updateObj(recv.objId) { o -> o.copy(mapEntries = o.mapEntries - toRemove) }
                    }
                    return emitOne(ctx, SymVal.intConst(if (toRemove.isNotEmpty()) 1L else 0L))
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "retainAll" -> {
                val colObj = args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (obj != null && colObj != null && obj.mapUnknown == null && colObj.listUnknown == null) {
                    ctx.mayThrow = false
                    val keep = HashSet<String>()
                    for (e in colObj.listEntries) {
                        val k = if (e.isDefNull) "\$null" else mapKeyOf(e, ctx.heap) ?: continue
                        keep.add(k)
                    }
                    val retained = obj.mapEntries.filterKeys { it in keep }
                    val changed = retained.size != obj.mapEntries.size
                    if (changed) {
                        ctx.updateObj(recv.objId) { o -> o.copy(mapEntries = retained) }
                    }
                    return emitOne(ctx, SymVal.intConst(if (changed) 1L else 0L))
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            else -> null // delegate standard Map methods (put, get, remove, size, equals, keySet, entrySet, etc.) to modelMap
        }
    }

    // ==================== android.util.Size / SizeF & android.text.SpannableString ====================

    private fun modelSize(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val cid = source.internClassId(dc)
        return when (mn) {
            "<init>" -> {
                ctx.mayThrow = false
                val w = args.getOrNull(1) ?: SymVal.intConst(0L)
                val h = args.getOrNull(2) ?: SymVal.intConst(0L)
                ctx.updateOrCreateObj(recv.objId, cid) {
                    it.copy(fields = it.fields + ("\$w" to w) + ("\$h" to h), flags = it.flags or ObjFlags.FRESH_LOCAL_NEW)
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "getWidth" -> {
                ctx.mayThrow = false
                val w = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$w") }
                emitOne(ctx, w ?: SymVal.UNKNOWN)
            }
            "getHeight" -> {
                ctx.mayThrow = false
                val h = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.fields?.get("\$h") }
                emitOne(ctx, h ?: SymVal.UNKNOWN)
            }
            "equals" -> {
                ctx.mayThrow = false
                val o = args.getOrNull(1)
                if (o == null || o.isDefNull) return emitOne(ctx, SymVal.intConst(0L))
                val o0 = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val o1 = o.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                if (o0 != null && o1 != null) {
                    if (o0.concreteClassId != o1.concreteClassId) return emitOne(ctx, SymVal.intConst(0L))
                    val w0 = o0.fields["\$w"]?.intVal
                    val w1 = o1.fields["\$w"]?.intVal
                    val h0 = o0.fields["\$h"]?.intVal
                    val h1 = o1.fields["\$h"]?.intVal
                    if (w0 != null && w1 != null && h0 != null && h1 != null) {
                        return emitOne(ctx, SymVal.intConst(if (w0 == w1 && h0 == h1) 1L else 0L))
                    }
                }
                emitOne(ctx, SymVal.BOOL_UNKNOWN)
            }
            "toString" -> {
                ctx.mayThrow = false
                val o0 = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val w = o0?.fields?.get("\$w")?.intVal
                val h = o0?.fields?.get("\$h")?.intVal
                if (w != null && h != null) {
                    val s = if (dc == "Landroid/util/SizeF;") {
                        "${java.lang.Float.intBitsToFloat(w.toInt())}x${java.lang.Float.intBitsToFloat(h.toInt())}"
                    } else {
                        "${w.toInt()}x${h.toInt()}"
                    }
                    return emitOne(ctx, SymVal.strConst(s))
                }
                emitOne(ctx, SymVal.NON_NULL_UNKNOWN)
            }
            else -> null
        }
    }

    private fun modelSpannable(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val dc = ctx.dc
        val mn = ctx.mn
        val args = ctx.args
        val recv = args.firstOrNull() ?: return null
        val cid = source.internClassId(dc)
        return when (mn) {
            "<init>" -> {
                ctx.mayThrow = false
                val s = args.getOrNull(1)?.let { DomainOps.exactStringOf(it, ctx.heap) } ?: ""
                ctx.updateOrCreateObj(recv.objId, cid) { it.copy(stringContent = s, listEntries = emptyList(), flags = it.flags or ObjFlags.FRESH_LOCAL_NEW) }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "toString" -> {
                ctx.mayThrow = false
                val s = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                emitOne(ctx, if (s != null) SymVal.strConst(s) else SymVal.NON_NULL_UNKNOWN)
            }
            "length" -> {
                ctx.mayThrow = false
                val s = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                emitOne(ctx, if (s != null) SymVal.intConst(s.length.toLong()) else SymVal.NON_NEG_INT)
            }
            "charAt" -> {
                val idx = args.getOrNull(1)?.intVal?.toInt()
                val s = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it]?.stringContent }
                if (s != null && idx != null && idx in s.indices) {
                    ctx.mayThrow = false
                    return emitOne(ctx, SymVal.intConst(s[idx].code.toLong()))
                }
                emitOne(ctx, SymVal.INT_UNKNOWN)
            }
            "setSpan" -> {
                ctx.mayThrow = false
                val span = args.getOrNull(1)
                if (span != null) {
                    ctx.updateObj(recv.objId) { it.copy(listEntries = it.listEntries + span) }
                }
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "getSpans" -> {
                ctx.mayThrow = false
                val obj = recv.objId.takeIf { it >= 0 }?.let { ctx.heap[it] }
                val spans = obj?.listEntries ?: emptyList()
                val arrId = ctx.allocSiteId()
                var elems = PersistentIntMap.empty<SymVal>()
                for (i in spans.indices) elems = elems.put(i, spans[i])
                ctx.heap = ctx.heap.put(
                    arrId,
                    HeapObj(
                        concreteClassId = source.internClassId("[Ljava/lang/Object;"),
                        arrayElems = elems,
                        arrayLength = spans.size,
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                emitOne(ctx, SymVal.obj(arrId))
            }
            else -> null
        }
    }

    private fun modelParcelFileDescriptor(ctx: RuntimeModels.CallCtx): ModelOutcome? {
        val mn = ctx.mn
        return when (mn) {
            "createPipe" -> {
                ctx.mayThrow = false
                val pfdCid = source.internClassId("Landroid/os/ParcelFileDescriptor;")
                val p0 = ctx.allocSiteId()
                val p1 = ctx.allocSiteId()
                ctx.heap = ctx.heap.put(p0, HeapObj(pfdCid, flags = ObjFlags.FRESH_LOCAL_NEW))
                ctx.heap = ctx.heap.put(p1, HeapObj(pfdCid, flags = ObjFlags.FRESH_LOCAL_NEW))
                val arrId = ctx.allocSiteId()
                val elems = PersistentIntMap.empty<SymVal>()
                    .put(0, SymVal.obj(p0))
                    .put(1, SymVal.obj(p1))
                ctx.heap = ctx.heap.put(
                    arrId,
                    HeapObj(
                        concreteClassId = source.internClassId("[Landroid/os/ParcelFileDescriptor;"),
                        arrayElems = elems,
                        arrayLength = 2,
                        flags = ObjFlags.FRESH_LOCAL_NEW
                    )
                )
                emitOne(ctx, SymVal.obj(arrId))
            }
            "close" -> {
                ctx.mayThrow = false
                emitOne(ctx, SymVal.UNKNOWN)
            }
            "describeContents" -> {
                ctx.mayThrow = false
                emitOne(ctx, SymVal.intConst(1L))
            }
            else -> null
        }
    }

    companion object {
        private const val NULL_BUNDLE_KEY = "\u0000NULL_KEY"

        private val NON_PARCELABLE_BOOT_DESCS = setOf(
            "Ljava/lang/String;", "Ljava/lang/Boolean;", "Ljava/lang/Byte;",
            "Ljava/lang/Character;", "Ljava/lang/Short;", "Ljava/lang/Integer;",
            "Ljava/lang/Long;", "Ljava/lang/Float;", "Ljava/lang/Double;"
        )
    }
}
