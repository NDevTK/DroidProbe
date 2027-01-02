package com.droidprobe.app.analysis.observers

import com.droidprobe.app.analysis.engine.DomainOps
import com.droidprobe.app.analysis.engine.HeapObj
import com.droidprobe.app.analysis.engine.ObjFlags
import com.droidprobe.app.analysis.engine.SymVal
import com.droidprobe.app.analysis.engine.TaintBits
import com.droidprobe.app.analysis.ir.CmpCond
import com.droidprobe.app.analysis.ir.DexBytecodeSource
import com.droidprobe.app.data.model.DynamicReceiverInfo
import com.droidprobe.app.data.model.FileProviderInfo
import com.droidprobe.app.data.model.IntentInfo
import com.droidprobe.app.data.model.OrderedBroadcastInfo
import com.droidprobe.app.data.model.OutgoingIntentInfo
import com.droidprobe.app.data.model.WebViewBridgeInfo

/**
 * Thin declarative observer subscribing to unified fair-BFS events to build all IPC surface
 * artifacts: Intent extras (with forward branch-learned `possibleValues` and `defaultValue`),
 * actions/categories/data URIs/MIME types, verified outgoing intents, dynamic receivers,
 * ordered broadcast results, WebView `@JavascriptInterface` bridges, and FileProvider configs.
 */
class IpcSurfaceObserver(
    private val source: DexBytecodeSource,
    private val resources: ApkResourceContext
) : AnalysisObserver {

    private data class ExtraRecordKey(val classId: Int, val extraKey: String)

    private class MutableExtraRecord(
        val extraKey: String,
        var extraType: String?,
        var defaultValue: String?,
        var associatedAction: String?,
        val associatedComponent: String?,
        val sourceClass: String,
        val sourceMethod: String?,
        val possibleValues: LinkedHashSet<String> = LinkedHashSet()
    )

    private class MutableOrderedBroadcast(val sourceClass: String) {
        var setsResultCode = false
        var setsResultData = false
        var setsResultExtras = false
        val resultExtrasKeys = LinkedHashSet<String>()
        var abortsBroadcast = false
    }

    private val extras = LinkedHashMap<ExtraRecordKey, MutableExtraRecord>()
    private val pendingPossibleValues = HashMap<ExtraRecordKey, LinkedHashSet<String>>()
    private val actions = LinkedHashSet<String>()
    private val componentActions = LinkedHashMap<String, LinkedHashSet<String>>()
    private val categories = LinkedHashSet<String>()
    private val dataUris = LinkedHashSet<String>()
    private val dataMimeTypes = LinkedHashMap<String, String>()
    private val outgoingIntents = LinkedHashSet<OutgoingIntentInfo>()
    private val dynamicReceivers = LinkedHashSet<DynamicReceiverInfo>()
    private val orderedBroadcasts = LinkedHashMap<Int, MutableOrderedBroadcast>()
    private val jsInterfaceMethodsByClass = LinkedHashMap<Int, List<String>>()
    private val linkedBridges = LinkedHashSet<WebViewBridgeInfo>()
    private val codeFileProviders = LinkedHashSet<FileProviderInfo>()

    val discoveryCount: Int
        get() = extras.size + actions.size + outgoingIntents.size + dynamicReceivers.size +
            orderedBroadcasts.size + jsInterfaceMethodsByClass.size + linkedBridges.size +
            codeFileProviders.size

    override fun onEvent(event: ObserverEvent) {
        when (event) {
            is ObserverEvent.ClassScannedEvent -> onClassScanned(event.classId)
            is ObserverEvent.InvokeEvent -> onInvoke(event)
            is ObserverEvent.StringCompareEvent -> onStringCompare(event)
            is ObserverEvent.BranchCompareEvent -> onBranchCompare(event)
            is ObserverEvent.SwitchCompareEvent -> onSwitchCompare(event)
            else -> Unit
        }
    }

    private fun onClassScanned(classId: Int) {
        val meta = source.classMeta(classId)
        val exposed = ArrayList<String>()
        for (mid in meta.methodIds) {
            val mm = source.methodMeta(mid)
            if (mm.annotations.any { it.typeDescriptor == "Landroid/webkit/JavascriptInterface;" }) {
                exposed.add(mm.name)
            }
        }
        if (exposed.isNotEmpty()) {
            jsInterfaceMethodsByClass[classId] = exposed.distinct()
        }
    }

    private fun onInvoke(ev: ObserverEvent.InvokeEvent) {
        val dc = ev.calleeOwner
        val mn = ev.calleeName
        val callerDesc = source.classDescriptor(ev.callerClassId)
        val callerMethodName = source.methodMeta(ev.callerMethodId).name
        val callerComp = resolveComponentName(ev.callerClassId)

        // 1. Intent extras, actions, categories, data URIs & MIME types
        if (dc == "Landroid/content/Intent;") {
            when {
                mn in EXTRA_GETTER_TYPES || mn == "hasExtra" || mn == "putExtra" -> {
                    val key = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                    if (!key.isNullOrBlank()) {
                        val type = if (mn == "putExtra") inferPutExtraType(ev.paramDescriptors.getOrNull(1)) else EXTRA_GETTER_TYPES[mn]
                        val defVal = extractDefaultValue(mn, ev.args.getOrNull(2))
                        recordExtra(ev.callerClassId, key, type, defVal, callerComp, callerDesc, callerMethodName)
                    }
                }
                mn == "<init>" -> {
                    if (ev.paramDescriptors.firstOrNull() == "Ljava/lang/String;") {
                        DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)?.let { recordAction(it, callerComp) }
                    }
                    val uriIdx = ev.paramDescriptors.indexOf("Landroid/net/Uri;")
                    if (uriIdx >= 0) {
                        DomainOps.stringOf(ev.args.getOrNull(uriIdx + 1), ev.heap)
                            ?.takeIf { it.isNotBlank() }?.let { dataUris.add(it) }
                    }
                }
                mn == "setAction" -> {
                    DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)?.let { recordAction(it, callerComp) }
                }
                mn == "addCategory" -> {
                    DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                        ?.takeIf { it.isNotBlank() }?.let { categories.add(it) }
                }
                mn == "setData" -> {
                    DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                        ?.takeIf { it.isNotBlank() }?.let { dataUris.add(it) }
                }
                mn == "setType" -> {
                    val mime = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                    if (!mime.isNullOrBlank()) {
                        val key = callerComp ?: DexBytecodeSource.smaliToJava(callerDesc)
                        dataMimeTypes[key] = mime
                    }
                }
                mn == "setDataAndType" -> {
                    val u = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                    val mime = DomainOps.stringOf(ev.args.getOrNull(2), ev.heap)
                    if (!u.isNullOrBlank()) {
                        dataUris.add(u)
                        if (!mime.isNullOrBlank()) dataMimeTypes[u] = mime
                    } else if (!mime.isNullOrBlank()) {
                        dataMimeTypes[callerComp ?: DexBytecodeSource.smaliToJava(callerDesc)] = mime
                    }
                }
            }
            return
        }

        // 2. Bundle extras read from an incoming Intent's Bundle
        if (dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") {
            val recv = ev.args.firstOrNull()
            val isIncoming = recv != null && recv.objId >= 0 &&
                ((ev.heap[recv.objId]?.flags ?: 0) and ObjFlags.INTENT_INCOMING) != 0
            if (isIncoming && mn in BUNDLE_GETTER_TYPES) {
                val key = DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                if (!key.isNullOrBlank()) {
                    val defVal = extractDefaultValue(mn, ev.args.getOrNull(2))
                    recordExtra(ev.callerClassId, key, BUNDLE_GETTER_TYPES[mn], defVal, callerComp, callerDesc, callerMethodName)
                }
            }
            return
        }

        // 3. IntentFilter actions/categories
        if (dc == "Landroid/content/IntentFilter;") {
            if ((mn == "<init>" && ev.paramDescriptors.firstOrNull() == "Ljava/lang/String;") || mn == "addAction") {
                DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)?.let { recordAction(it, callerComp) }
            } else if (mn == "addCategory") {
                DomainOps.stringOf(ev.args.getOrNull(1), ev.heap)
                    ?.takeIf { it.isNotBlank() }?.let { categories.add(it) }
            }
            return
        }

        // 4. Outgoing IPC launches (startActivity*, startService*, sendBroadcast*, bindService)
        if (mn in OUTGOING_LAUNCH_METHODS && isContextLikeOwner(dc)) {
            val intentVal = ev.args.getOrNull(1)
            val intentObj = intentVal?.let { if (it.objId >= 0) ev.heap[it.objId] else null }
            recordOutgoingIntent(ev, callerDesc, callerMethodName, mn, intentVal, intentObj)
            return
        }

        // 5. Dynamic BroadcastReceiver registration
        if (mn == "registerReceiver" && isContextLikeOwner(dc)) {
            recordDynamicReceiver(ev, callerDesc, callerMethodName)
            return
        }

        // 6. Ordered BroadcastReceiver result APIs
        if (dc == "Landroid/content/BroadcastReceiver;" ||
            source.isSubclassOf(ev.callerClassId, "Landroid/content/BroadcastReceiver;")
        ) {
            when (mn) {
                "setResultCode" -> orderedBroadcastFor(ev.callerClassId, callerDesc).setsResultCode = true
                "setResultData" -> orderedBroadcastFor(ev.callerClassId, callerDesc).setsResultData = true
                "setResultExtras" -> {
                    val ob = orderedBroadcastFor(ev.callerClassId, callerDesc)
                    ob.setsResultExtras = true
                    ev.args.getOrNull(1)?.objId?.takeIf { it >= 0 }?.let { bid ->
                        ev.heap[bid]?.mapEntries?.keys?.filter { it != "*" }?.let { ob.resultExtrasKeys.addAll(it) }
                    }
                }
                "setResult" -> {
                    val ob = orderedBroadcastFor(ev.callerClassId, callerDesc)
                    ob.setsResultCode = true
                    ob.setsResultData = true
                    ev.args.getOrNull(3)?.objId?.takeIf { it >= 0 }?.let { bid ->
                        ob.setsResultExtras = true
                        ev.heap[bid]?.mapEntries?.keys?.filter { it != "*" }?.let { ob.resultExtrasKeys.addAll(it) }
                    }
                }
                "abortBroadcast" -> orderedBroadcastFor(ev.callerClassId, callerDesc).abortsBroadcast = true
            }
        }

        // 7. WebView.addJavascriptInterface
        if (dc == "Landroid/webkit/WebView;" && mn == "addJavascriptInterface" && ev.args.size >= 3) {
            val objArg = ev.args[1]
            val jsName = DomainOps.stringOf(ev.args[2], ev.heap)
            val bridgeCid = if (objArg.objId >= 0) ev.heap[objArg.objId]?.concreteClassId ?: -1 else -1
            if (bridgeCid >= 0) {
                val bridgeDesc = source.classDescriptor(bridgeCid)
                val methods = jsInterfaceMethodsByClass[bridgeCid] ?: scanJsInterfaceMethods(bridgeCid)
                if (methods.isNotEmpty() || jsName != null) {
                    linkedBridges.add(
                        WebViewBridgeInfo(
                            jsObjectName = jsName,
                            bridgeClass = bridgeDesc,
                            exposedMethods = methods,
                            hostClass = callerDesc,
                            hostMethod = callerMethodName
                        )
                    )
                }
            }
            return
        }

        // 8. FileProvider.getUriForFile(context, authority, file)
        if ((dc == "Landroidx/core/content/FileProvider;" || dc == "Landroid/support/v4/content/FileProvider;") &&
            mn == "getUriForFile" && ev.args.size >= 3
        ) {
            val auth = DomainOps.stringOf(ev.args[1], ev.heap)
            val fileArg = ev.args[2]
            val fileObj = if (fileArg.objId >= 0) ev.heap[fileArg.objId] else null
            val filePath = fileObj?.stringContent ?: DomainOps.stringOf(fileArg, ev.heap)
            val rootHint = fileObj?.fields?.get("\$root")?.strVal
            if (!auth.isNullOrBlank()) {
                codeFileProviders.add(
                    FileProviderInfo(
                        authority = auth,
                        pathType = rootHint ?: "code-ref",
                        path = filePath ?: "",
                        name = "",
                        filePath = filePath,
                        storageRootHint = rootHint
                    )
                )
            }
        }
    }

    private fun onStringCompare(ev: ObserverEvent.StringCompareEvent) {
        recordPossibleStringValue(ev.lhs, ev.rhs)
        recordPossibleStringValue(ev.rhs, ev.lhs)

        // Learn Intent.getAction() comparisons
        val comp = resolveComponentName(ev.callerClassId)
        if ("Intent.getAction()" in ev.lhs.sourceTags) {
            ev.rhs.strVal?.let { recordAction(it, comp) }
        }
        if ("Intent.getAction()" in ev.rhs.sourceTags) {
            ev.lhs.strVal?.let { recordAction(it, comp) }
        }
    }

    private fun onBranchCompare(ev: ObserverEvent.BranchCompareEvent) {
        if (ev.cond != CmpCond.EQ && ev.cond != CmpCond.NE) return
        recordPossibleIntValue(ev.lhs, ev.rhs)
        recordPossibleIntValue(ev.rhs, ev.lhs)
    }

    private fun onSwitchCompare(ev: ObserverEvent.SwitchCompareEvent) {
        val key = ev.keyVal.extraKeyTag ?: return
        val owner = ev.keyVal.extraOwnerClassId
        if (owner < 0) return
        val recKey = ExtraRecordKey(owner, key)
        val rec = extras[recKey]
        val vals = ev.caseKeys.map { it.toString() }
        if (rec != null) {
            rec.possibleValues.addAll(vals)
        } else {
            pendingPossibleValues.getOrPut(recKey) { LinkedHashSet() }.addAll(vals)
        }
    }

    private fun recordPossibleStringValue(extraSide: SymVal, constSide: SymVal) {
        val key = extraSide.extraKeyTag ?: return
        val owner = extraSide.extraOwnerClassId
        val s = constSide.strVal ?: return
        if (owner < 0) return
        val recKey = ExtraRecordKey(owner, key)
        val rec = extras[recKey]
        if (rec != null) {
            rec.possibleValues.add(s)
        } else {
            pendingPossibleValues.getOrPut(recKey) { LinkedHashSet() }.add(s)
        }
    }

    private fun recordPossibleIntValue(extraSide: SymVal, constSide: SymVal) {
        val key = extraSide.extraKeyTag ?: return
        val owner = extraSide.extraOwnerClassId
        val num = constSide.intVal ?: return
        if (owner < 0) return
        val recKey = ExtraRecordKey(owner, key)
        val rec = extras[recKey]
        // Avoid recording `== 0` nullness checks on String/Object extras as possible value "0"
        if (num == 0L && rec != null && rec.extraType != "int" && rec.extraType != "long" && rec.extraType != "boolean") {
            return
        }
        val formatted = if (rec?.extraType == "boolean") (if (num != 0L) "true" else "false") else num.toString()
        if (rec != null) {
            rec.possibleValues.add(formatted)
        } else if (num != 0L) {
            pendingPossibleValues.getOrPut(recKey) { LinkedHashSet() }.add(formatted)
        }
    }

    private fun recordExtra(
        classId: Int,
        key: String,
        type: String?,
        defaultValue: String?,
        associatedComponent: String?,
        sourceClass: String,
        sourceMethod: String?
    ) {
        val rk = ExtraRecordKey(classId, key)
        val existing = extras[rk]
        if (existing != null) {
            if (existing.extraType == null && type != null) existing.extraType = type
            if (existing.defaultValue == null && defaultValue != null) existing.defaultValue = defaultValue
            return
        }
        val assocAction = resources.exportedByClassId[classId]
            ?.intentFilters?.flatMap { it.actions }?.firstOrNull { !it.startsWith("android.intent.action.MAIN") }
            ?: resources.receiverActionsByClassId[classId]?.firstOrNull()
        val rec = MutableExtraRecord(
            extraKey = key,
            extraType = type,
            defaultValue = defaultValue,
            associatedAction = assocAction,
            associatedComponent = associatedComponent,
            sourceClass = sourceClass,
            sourceMethod = sourceMethod
        )
        pendingPossibleValues.remove(rk)?.let { rec.possibleValues.addAll(it) }
        extras[rk] = rec
    }

    private fun recordAction(action: String, component: String?) {
        if (action.isBlank() || action.length > 200 || action.contains(' ')) return
        actions.add(action)
        if (!component.isNullOrBlank()) {
            componentActions.getOrPut(component) { LinkedHashSet() }.add(action)
        }
    }

    private fun recordOutgoingIntent(
        ev: ObserverEvent.InvokeEvent,
        callerDesc: String,
        callerMethodName: String,
        launchMethod: String,
        intentVal: SymVal?,
        intentObj: HeapObj?
    ) {
        val pkg = intentObj?.fields?.get("\$pkg")?.let { DomainOps.stringOf(it, ev.heap) }
        val compField = intentObj?.fields?.get("\$compClass")
        val comp = when {
            compField != null && compField.classId >= 0 -> DexBytecodeSource.smaliToJava(source.classDescriptor(compField.classId))
            compField != null -> DomainOps.stringOf(compField, ev.heap)
            else -> null
        }
        val effectivePkg = pkg ?: inferPackageForComponent(comp)
        val act = intentObj?.fields?.get("\$action")?.let { DomainOps.stringOf(it, ev.heap) }
        val cats = LinkedHashSet<String>()
        intentObj?.listEntries?.forEach { entry ->
            DomainOps.stringOf(entry, ev.heap)?.takeIf { it.isNotBlank() }?.let { cats.add(it) }
        }
        intentObj?.fields?.get("\$cat")?.let { DomainOps.stringOf(it, ev.heap) }
            ?.takeIf { it.isNotBlank() }?.let { cats.add(it) }
        val mime = intentObj?.fields?.get("\$mime")?.let { DomainOps.stringOf(it, ev.heap) }
        val extraKeys = intentObj?.mapEntries?.keys?.filter { it != "*" }?.sorted().orEmpty()
        val carriesIncoming = TaintBits.hasAttackerInput(DomainOps.combinedTaint(intentVal, ev.heap)) ||
            ((intentObj?.flags ?: 0) and ObjFlags.INTENT_INCOMING) != 0
        val srcComp = resolveComponentName(ev.rootClassId) ?: resolveComponentName(ev.callerClassId)
        val srcExported = resolveExportedComponentName(ev.rootClassId) ?: resolveExportedComponentName(ev.callerClassId)

        if (effectivePkg == null && comp == null && act == null && extraKeys.isEmpty() && !carriesIncoming) return
        outgoingIntents.add(
            OutgoingIntentInfo(
                sourceClass = callerDesc,
                sourceMethod = callerMethodName,
                launchMethod = launchMethod,
                targetPackage = effectivePkg,
                targetComponent = comp,
                action = act,
                categories = cats.sorted(),
                extraKeys = extraKeys,
                mimeType = mime,
                carriesIncomingData = carriesIncoming,
                sourceComponent = srcComp,
                sourceExportedComponent = srcExported
            )
        )
    }

    private fun recordDynamicReceiver(
        ev: ObserverEvent.InvokeEvent,
        callerDesc: String,
        callerMethodName: String
    ) {
        val receiverArg = ev.args.getOrNull(1)
        val filterArg = ev.args.getOrNull(2)
        val recvCid = receiverArg?.objId?.takeIf { it >= 0 }?.let { ev.heap[it]?.concreteClassId }?.takeIf { it >= 0 }
        val recvClass = recvCid?.let { DexBytecodeSource.smaliToJava(source.classDescriptor(it)) }

        val filterActions = LinkedHashSet<String>()
        filterArg?.objId?.takeIf { it >= 0 }?.let { fid ->
            ev.heap[fid]?.listEntries?.forEach { entry ->
                DomainOps.stringOf(entry, ev.heap)?.let { filterActions.add(it) }
            }
        }
        var permission: String? = null
        var isExported: Boolean? = null
        for (k in 3 until ev.args.size) {
            val pDesc = ev.paramDescriptors.getOrNull(if (ev.calleeOwner == "Landroidx/core/content/ContextCompat;") k else k - 1)
            val argVal = ev.args[k]
            if (pDesc == "Ljava/lang/String;") {
                DomainOps.stringOf(argVal, ev.heap)?.let { permission = it }
            } else if (pDesc == "I") {
                val flags = argVal.intVal?.toInt()
                if (flags != null) {
                    if ((flags and 0x2) != 0) isExported = true
                    else if ((flags and 0x4) != 0) isExported = false
                }
            }
        }
        if (filterActions.isNotEmpty() || recvClass != null) {
            dynamicReceivers.add(
                DynamicReceiverInfo(
                    receiverClass = recvClass,
                    actions = filterActions.toList(),
                    permission = permission,
                    isExported = isExported,
                    registeringClass = callerDesc,
                    registeringMethod = callerMethodName,
                    receiverClassId = recvCid
                )
            )
            for (act in filterActions) recordAction(act, recvClass)
        }
    }

    private fun orderedBroadcastFor(classId: Int, desc: String): MutableOrderedBroadcast =
        orderedBroadcasts.getOrPut(classId) { MutableOrderedBroadcast(desc) }

    private fun scanJsInterfaceMethods(classId: Int): List<String> {
        if (!source.isDefinedInDex(classId)) return emptyList()
        val exposed = ArrayList<String>()
        for (mid in source.classMeta(classId).methodIds) {
            val mm = source.methodMeta(mid)
            if (mm.annotations.any { it.typeDescriptor == "Landroid/webkit/JavascriptInterface;" }) {
                exposed.add(mm.name)
            }
        }
        return exposed.distinct().also { if (it.isNotEmpty()) jsInterfaceMethodsByClass[classId] = it }
    }

    private fun resolveComponentName(classId: Int): String? {
        resources.componentNameByClassId[classId]?.let { return it }
        var desc = source.classDescriptor(classId)
        while (desc.contains('$')) {
            desc = desc.substring(0, desc.lastIndexOf('$')) + ";"
            val outerId = source.classIdOf(desc)
            if (outerId >= 0) resources.componentNameByClassId[outerId]?.let { return it }
        }
        return null
    }

    private fun resolveExportedComponentName(classId: Int): String? {
        resources.exportedByClassId[classId]?.let { return it.name }
        var desc = source.classDescriptor(classId)
        while (desc.contains('$')) {
            desc = desc.substring(0, desc.lastIndexOf('$')) + ";"
            val outerId = source.classIdOf(desc)
            if (outerId >= 0) resources.exportedByClassId[outerId]?.let { return it.name }
        }
        return null
    }

    private fun inferPackageForComponent(componentClassName: String?): String? {
        if (componentClassName.isNullOrBlank()) return null
        val cid = source.classIdOf(DexBytecodeSource.javaToSmali(componentClassName))
        if (cid >= 0 && source.isDefinedInDex(cid)) return resources.manifest.packageName
        return null
    }

    private fun extractDefaultValue(methodName: String, arg: SymVal?): String? {
        if (arg == null) return null
        return when (methodName) {
            "getBooleanExtra", "getBoolean" -> arg.intVal?.let { if (it != 0L) "true" else "false" }
            "getIntExtra", "getLongExtra", "getShortExtra", "getByteExtra", "getInt", "getLong" ->
                arg.intVal?.toString()
            "getString" -> arg.strVal
            else -> null
        }
    }

    private fun inferPutExtraType(paramDesc: String?): String? = when (paramDesc) {
        "Ljava/lang/String;" -> "String"
        "I" -> "int"
        "J" -> "long"
        "Z" -> "boolean"
        "F" -> "float"
        "D" -> "double"
        "S" -> "short"
        "B" -> "byte"
        "C" -> "char"
        "Landroid/os/Bundle;" -> "Bundle"
        "Landroid/os/Parcelable;" -> "Parcelable"
        "Ljava/io/Serializable;" -> "Serializable"
        "[Ljava/lang/String;" -> "String[]"
        "[I" -> "int[]"
        "[B" -> "byte[]"
        else -> null
    }

    private fun isContextLikeOwner(dc: String): Boolean {
        if (dc == "Landroid/content/Context;" ||
            dc == "Landroid/content/ContextWrapper;" ||
            dc == "Landroid/app/Activity;" ||
            dc == "Landroid/app/Service;" ||
            dc == "Landroid/app/Application;" ||
            dc == "Landroid/app/Fragment;" ||
            dc == "Landroidx/fragment/app/Fragment;" ||
            dc == "Landroid/support/v4/app/Fragment;" ||
            dc == "Landroidx/core/content/ContextCompat;"
        ) return true
        val cid = source.classIdOf(dc)
        return cid >= 0 && (
            source.isSubclassOf(cid, "Landroid/content/Context;") ||
                source.isSubclassOf(cid, "Landroid/app/Activity;") ||
                source.isSubclassOf(cid, "Landroid/app/Service;") ||
                source.isSubclassOf(cid, "Landroid/app/Application;")
            )
    }

    // ==================== Snapshot Projections ====================

    fun snapshotIntentExtras(): List<IntentInfo> = extras.values.map { r ->
        IntentInfo(
            extraKey = r.extraKey,
            extraType = r.extraType,
            possibleValues = r.possibleValues.toList(),
            defaultValue = r.defaultValue,
            associatedAction = r.associatedAction,
            associatedComponent = r.associatedComponent,
            sourceClass = r.sourceClass,
            sourceMethod = r.sourceMethod
        )
    }

    fun snapshotDiscoveredActions(): Set<String> = actions.toSet()

    fun snapshotDiscoveredComponentActions(): Map<String, List<String>> =
        componentActions.mapValues { it.value.toList() }

    fun snapshotDiscoveredCategories(): Set<String> = categories.toSet()

    fun snapshotDiscoveredDataUris(): Set<String> = dataUris.toSet()

    fun snapshotDiscoveredDataMimeTypes(): Map<String, String> = dataMimeTypes.toMap()

    fun snapshotOutgoingIntents(): List<OutgoingIntentInfo> = outgoingIntents.toList()

    fun snapshotDynamicReceivers(): List<DynamicReceiverInfo> = dynamicReceivers.toList()

    fun snapshotOrderedBroadcasts(): List<OrderedBroadcastInfo> = orderedBroadcasts.values.map { ob ->
        OrderedBroadcastInfo(
            setsResultCode = ob.setsResultCode,
            setsResultData = ob.setsResultData,
            setsResultExtras = ob.setsResultExtras,
            resultExtrasKeys = ob.resultExtrasKeys.toList(),
            abortsbroadcast = ob.abortsBroadcast,
            sourceClass = ob.sourceClass
        )
    }

    fun snapshotWebViewBridges(): List<WebViewBridgeInfo> {
        val out = LinkedHashSet<WebViewBridgeInfo>(linkedBridges)
        val linkedBridgeClasses = linkedBridges.map { it.bridgeClass }.toSet()
        for ((cid, methods) in jsInterfaceMethodsByClass) {
            val desc = source.classDescriptor(cid)
            if (desc !in linkedBridgeClasses) {
                out.add(
                    WebViewBridgeInfo(
                        jsObjectName = null,
                        bridgeClass = desc,
                        exposedMethods = methods,
                        hostClass = desc,
                        hostMethod = null
                    )
                )
            }
        }
        return out.toList()
    }

    fun snapshotFileProviderPaths(): List<FileProviderInfo> {
        if (codeFileProviders.isEmpty()) return resources.xmlFileProviderPaths
        val result = ArrayList<FileProviderInfo>(resources.xmlFileProviderPaths.size + codeFileProviders.size)
        val matchedCode = HashSet<FileProviderInfo>()
        for (xmlFp in resources.xmlFileProviderPaths) {
            val matches = codeFileProviders.filter { cp ->
                cp.authority == xmlFp.authority &&
                    (cp.storageRootHint == null || cp.storageRootHint == xmlFp.pathType)
            }
            if (matches.isEmpty()) {
                result.add(xmlFp)
            } else {
                for (m in matches) {
                    matchedCode.add(m)
                    result.add(
                        xmlFp.copy(
                            filePath = m.filePath ?: xmlFp.filePath,
                            storageRootHint = m.storageRootHint ?: xmlFp.storageRootHint
                        )
                    )
                }
            }
        }
        for (cp in codeFileProviders) {
            if (cp !in matchedCode) result.add(cp)
        }
        return result.distinct()
    }

    companion object {
        private val EXTRA_GETTER_TYPES = mapOf(
            "getStringExtra" to "String",
            "getIntExtra" to "int",
            "getLongExtra" to "long",
            "getBooleanExtra" to "boolean",
            "getFloatExtra" to "float",
            "getDoubleExtra" to "double",
            "getShortExtra" to "short",
            "getByteExtra" to "byte",
            "getCharExtra" to "char",
            "getCharSequenceExtra" to "CharSequence",
            "getParcelableExtra" to "Parcelable",
            "getSerializableExtra" to "Serializable",
            "getBundleExtra" to "Bundle",
            "getStringArrayExtra" to "String[]",
            "getStringArrayListExtra" to "ArrayList<String>",
            "getIntArrayExtra" to "int[]",
            "getIntegerArrayListExtra" to "ArrayList<Integer>",
            "getByteArrayExtra" to "byte[]",
            "getParcelableArrayExtra" to "Parcelable[]",
            "getParcelableArrayListExtra" to "ArrayList<Parcelable>"
        )

        private val BUNDLE_GETTER_TYPES = mapOf(
            "getString" to "String",
            "getInt" to "int",
            "getLong" to "long",
            "getBoolean" to "boolean",
            "getFloat" to "float",
            "getDouble" to "double",
            "getParcelable" to "Parcelable",
            "getSerializable" to "Serializable",
            "getStringArray" to "String[]",
            "getStringArrayList" to "ArrayList<String>",
            "getByteArray" to "byte[]"
        )

        private val OUTGOING_LAUNCH_METHODS = setOf(
            "startActivity", "startActivityForResult", "startActivityAsUser",
            "startService", "startForegroundService",
            "sendBroadcast", "sendOrderedBroadcast", "sendBroadcastAsUser", "sendOrderedBroadcastAsUser",
            "sendStickyBroadcast", "sendStickyOrderedBroadcast", "sendStickyBroadcastAsUser",
            "bindService"
        )
    }
}
