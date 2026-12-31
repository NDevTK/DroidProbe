package com.droidprobe.app.analysis.dex

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.droidprobe.app.data.model.DynamicReceiverInfo
import com.droidprobe.app.data.model.ExportedComponent
import com.droidprobe.app.data.model.ManifestAnalysis
import com.droidprobe.app.data.model.PathPermissionInfo
import com.droidprobe.app.data.model.ProviderComponent

/**
 * Inter-procedural DEX bytecode analyzer for runtime access-control checks and receiver payload
 * handling on exported Android components:
 *
 * - **Exported `ContentProvider`**: Checks each overridden non-stub IPC entry point (`query`,
 *   `insert`, `bulkInsert`, `update`, `delete`, `openFile`, `openAssetFile`, `openTypedAssetFile`,
 *   `call`) against top-level non-normal manifest permissions, `<path-permission>` Android
 *   `PatternMatcher` coverage over registered `UriMatcher` paths, and DEX runtime authorization checks.
 * - **Exported `Service`**: Checks overridden start entry points (`onStartCommand`, `onStart`,
 *   `onHandleIntent`, `onHandleWork`) and traces `onBind()` returned `IBinder` / delegate objects
 *   for runtime caller/permission/signature enforcement.
 * - **Exported `Activity`**: Checks custom-action exported Activities for unguarded `setResult()`
 *   returning populated `Intent` data without caller identity or permission checks.
 * - **Dynamic `BroadcastReceiver`**: Inspects `onReceive(Context, Intent)` using feasible-flow
 *   R8 discriminant isolation to distinguish payload-reading receivers from action-only triggers
 *   and detect runtime caller guards.
 */
class ComponentAccessAnalyzer(
    private val taintEngine: InterproceduralTaintEngine
) {
    private val classIndex: Map<String, DexBackedClassDef> get() = taintEngine.classIndex
    private val classHierarchy: Map<String, String> get() = taintEngine.classHierarchy

    data class ProviderAccessProfile(
        val implementedMethods: Set<String> = emptySet(),
        val unguardedMethods: Set<String> = emptySet(),
        val weakPermissionMethods: Map<String, String> = emptyMap(), // method -> normal-level perm name
        val runtimeEnforcedPermissions: Set<String> = emptySet(),
        val hasCallerIdentityCheck: Boolean = false,
        val uncoveredUriPaths: Set<String> = emptySet()
    )

    data class ServiceAccessProfile(
        val unguardedEntries: Set<String> = emptySet(),
        val hasBindEntry: Boolean = false,
        val isBindGuarded: Boolean = false,
        val hasStartEntry: Boolean = false,
        val isStartGuarded: Boolean = false
    )

    data class DynamicReceiverImpact(
        val readsIncomingPayload: Boolean = false,
        val launchesComponents: Boolean = false,
        val hasRuntimeGuard: Boolean = false
    )

    data class ManifestReceiverAccessProfile(
        val checksIntentAction: Boolean = false,
        val hasRuntimeGuard: Boolean = false,
        val isStub: Boolean = false
    )

    data class ActivityResultProfile(
        val returnsResultData: Boolean = false,
        val hasCallerCheck: Boolean = false,
        val resultCallDetail: String? = null
    )

    private data class RuntimeGuardResult(
        val isGuarded: Boolean,
        val checkedPermissions: Set<String> = emptySet(),
        val hasIdentityCheck: Boolean = false
    )

    private val methodGuardCache = mutableMapOf<String, RuntimeGuardResult>()

    fun analyzeProvider(
        provider: ProviderComponent,
        manifest: ManifestAnalysis,
        providerUriPaths: Set<String> = emptySet()
    ): ProviderAccessProfile? {
        val smali = DexUtils.javaToSmali(provider.name)
        if (smali !in classIndex) return null

        val overridden = findOverriddenMethods(smali, PROVIDER_IPC_METHODS, PROVIDER_STOP_TYPES)
        val implemented = linkedSetOf<String>()
        val unguarded = linkedSetOf<String>()
        val weakPermMethods = linkedMapOf<String, String>()
        val runtimePerms = linkedSetOf<String>()
        val uncoveredPaths = linkedSetOf<String>()
        var hasIdentityCheck = false

        for ((methodName, method) in overridden) {
            if (isStubMethod(method)) continue
            implemented.add(methodName)

            val manifestPerm = manifestPermissionForProviderMethod(provider, methodName)
            if (manifestPerm != null && !isNormalPermission(manifestPerm, manifest)) {
                continue
            }

            if (provider.pathPermissions.isNotEmpty()) {
                val coverage = evaluatePathPermissionCoverage(provider, methodName, manifest, providerUriPaths)
                if (coverage.isFullyCovered) continue
                uncoveredPaths.addAll(coverage.uncoveredPaths)
            }

            val guard = inspectCallGraphForGuard(listOf(method), manifest)
            runtimePerms.addAll(guard.checkedPermissions)
            if (guard.hasIdentityCheck) hasIdentityCheck = true

            if (!guard.isGuarded) {
                unguarded.add(methodName)
                if (manifestPerm != null) {
                    weakPermMethods[methodName] = manifestPerm
                }
            }
        }

        return ProviderAccessProfile(
            implementedMethods = implemented,
            unguardedMethods = unguarded,
            weakPermissionMethods = weakPermMethods,
            runtimeEnforcedPermissions = runtimePerms,
            hasCallerIdentityCheck = hasIdentityCheck,
            uncoveredUriPaths = uncoveredPaths
        )
    }

    fun analyzeService(
        service: ExportedComponent,
        manifest: ManifestAnalysis
    ): ServiceAccessProfile? {
        val smali = DexUtils.javaToSmali(service.name)
        if (smali !in classIndex) return null

        val startOverrides = findOverriddenMethods(smali, SERVICE_START_METHODS, SERVICE_STOP_TYPES)
        val bindOverride = findOverriddenMethods(smali, setOf("onBind"), SERVICE_STOP_TYPES)["onBind"]

        val unguarded = linkedSetOf<String>()
        var hasStart = false
        var allStartGuarded = true
        for ((methodName, method) in startOverrides) {
            if (isStubMethod(method)) continue
            hasStart = true
            // Service.onStartCommand / onHandleIntent run outside a synchronous Binder IPC transaction,
            // so Binder.getCallingPid()/Uid() and *CallingOrSelfPermission() check self, never the caller.
            val guard = inspectCallGraphForGuard(listOf(method), manifest, allowBinderCallingChecks = false)
            if (!guard.isGuarded) {
                allStartGuarded = false
                unguarded.add(methodName)
            }
        }

        var hasBind = false
        var isBindGuarded = false
        if (bindOverride != null && !isStubMethod(bindOverride)) {
            hasBind = true
            val directGuard = inspectCallGraphForGuard(listOf(bindOverride), manifest)
            if (directGuard.isGuarded) {
                isBindGuarded = true
            } else {
                val delegateMethods = collectBinderDelegateEntryMethods(smali, bindOverride)
                if (delegateMethods.isNotEmpty()) {
                    val binderGuard = inspectCallGraphForGuard(delegateMethods, manifest)
                    isBindGuarded = binderGuard.isGuarded
                }
            }
            if (!isBindGuarded) {
                unguarded.add("onBind")
            }
        }

        return ServiceAccessProfile(
            unguardedEntries = unguarded,
            hasBindEntry = hasBind,
            isBindGuarded = isBindGuarded,
            hasStartEntry = hasStart,
            isStartGuarded = hasStart && allStartGuarded
        )
    }

    fun analyzeManifestReceiver(
        receiver: ExportedComponent,
        manifest: ManifestAnalysis
    ): ManifestReceiverAccessProfile? {
        val smali = DexUtils.javaToSmali(receiver.name)
        if (smali !in classIndex) return null
        val onReceive = findOverriddenMethods(smali, setOf("onReceive"), RECEIVER_STOP_TYPES)["onReceive"]
            ?: return null
        if (isStubMethod(onReceive)) {
            return ManifestReceiverAccessProfile(checksIntentAction = false, hasRuntimeGuard = false, isStub = true)
        }

        val guard = inspectCallGraphForGuard(
            roots = listOf(onReceive),
            manifest = manifest,
            maxDepth = 2,
            allowBinderCallingChecks = false
        )

        var checksAction = false
        val visited = mutableSetOf<String>()
        val queue = ArrayDeque<Pair<DexBackedMethod, Int>>()
        queue.add(onReceive to 0)
        visited.add(DexUtils.methodSignatureKey(onReceive.definingClass, onReceive.name, onReceive.parameterTypes))

        var processed = 0
        while (queue.isNotEmpty() && processed < 24 && !checksAction) {
            val (method, depth) = queue.removeFirst()
            processed++
            val ctx = taintEngine.getMethodContext(method) ?: continue
            val instrs = ctx.instructions
            val reachable = ctx.feasibleFlow.reachable
            for ((idx, instr) in instrs.withIndex()) {
                if (!reachable[idx]) continue
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.definingClass == "Landroid/content/Intent;" && ref.name == "getAction") {
                    checksAction = true
                    break
                }
                if (depth < 2 && !isAndroidPlatformClass(ref.definingClass)) {
                    val target = taintEngine.resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                    if (target != null && visited.add(DexUtils.methodSignatureKey(target.definingClass, target.name, target.parameterTypes))) {
                        queue.add(target to depth + 1)
                    }
                }
            }
        }

        return ManifestReceiverAccessProfile(
            checksIntentAction = checksAction,
            hasRuntimeGuard = guard.isGuarded,
            isStub = false
        )
    }

    fun analyzeDynamicReceiver(
        receiver: DynamicReceiverInfo,
        manifest: ManifestAnalysis
    ): DynamicReceiverImpact? {
        val recvSmali = receiver.receiverClass ?: return null
        val onReceive = findOverriddenMethods(recvSmali, setOf("onReceive"), RECEIVER_STOP_TYPES)["onReceive"]
            ?: return null

        // For R8 horizontally-merged BroadcastReceiver classes, isolate only the feasible onReceive
        // instructions belonging to this registration's receiverClassId.
        val scopedIndices = receiver.receiverClassId?.let { classId ->
            resolveMergedOnReceiveBranch(recvSmali, onReceive, classId)
        }

        val guard = inspectCallGraphForGuard(
            roots = listOf(onReceive),
            manifest = manifest,
            maxDepth = 2,
            rootAllowedIndices = scopedIndices,
            allowBinderCallingChecks = false
        )

        var readsPayload = false
        var launchesComponents = false
        val visited = mutableSetOf<String>()
        val queue = ArrayDeque<Pair<DexBackedMethod, Int>>()
        queue.add(onReceive to 0)
        visited.add(DexUtils.methodSignatureKey(onReceive.definingClass, onReceive.name, onReceive.parameterTypes))

        var processed = 0
        while (queue.isNotEmpty() && processed < 24) {
            val (method, depth) = queue.removeFirst()
            processed++
            val ctx = taintEngine.getMethodContext(method) ?: continue
            val instrs = ctx.instructions
            val reachable = ctx.feasibleFlow.reachable
            for ((idx, instr) in instrs.withIndex()) {
                if (!reachable[idx]) continue
                if (depth == 0 && scopedIndices != null && idx !in scopedIndices) continue
                val ref = (instr as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = ref.definingClass
                val mn = ref.name
                if (dc == "Landroid/content/Intent;" && mn in INTENT_PAYLOAD_GETTERS) {
                    readsPayload = true
                } else if ((dc == "Landroid/os/Bundle;" || dc == "Landroid/os/BaseBundle;") &&
                    mn.startsWith("get") && mn != "getClass"
                ) {
                    readsPayload = true
                }
                if (mn in COMPONENT_LAUNCH_METHODS) {
                    launchesComponents = true
                }
                if (depth < 2 && !DexUtils.isFrameworkClass(dc)) {
                    val target = taintEngine.resolveMethod(dc, mn, ref.parameterTypes)
                    if (target != null && visited.add(DexUtils.methodSignatureKey(target.definingClass, target.name, target.parameterTypes))) {
                        queue.add(target to depth + 1)
                    }
                }
            }
        }

        return DynamicReceiverImpact(
            readsIncomingPayload = readsPayload,
            launchesComponents = launchesComponents,
            hasRuntimeGuard = guard.isGuarded
        )
    }

    /**
     * Resolve the feasible instruction indices inside an R8 horizontally-merged
     * `BroadcastReceiver.onReceive` when its immutable discriminant field equals [classId].
     */
    private fun resolveMergedOnReceiveBranch(
        recvSmali: String,
        onReceive: DexBackedMethod,
        classId: Int
    ): Set<Int>? {
        val discInfo = taintEngine.getDiscriminantField(recvSmali, allowAnyTwoWay = true) ?: return null
        val ctx = taintEngine.getMethodContext(onReceive) ?: return null
        if (ctx.instructions.isEmpty()) return null
        val thisReg = DexUtils.parameterWordToReg(onReceive, ctx.implementation)[0] ?: return null
        val flow = taintEngine.computeFeasibleFlow(
            instructions = ctx.instructions,
            cfg = ctx.cfg,
            thisReg = thisReg,
            thisTagFieldOverride = discInfo.fieldKey to classId
        )
        if (!flow.hasPrunedEdges) return null
        return ctx.instructions.indices.filterTo(HashSet()) { flow.reachable[it] }
    }

    /**
     * Inspect an exported Activity (and its inner classes/superclasses up to platform Activity)
     * for non-canceled `setResult(code, intent)` calls returning populated Intent data without
     * verifying the calling package, activity, or permission.
     */
    fun analyzeActivityResult(
        activity: ExportedComponent,
        manifest: ManifestAnalysis
    ): ActivityResultProfile? {
        val targetName = activity.targetActivity ?: activity.name
        val actSmali = DexUtils.javaToSmali(targetName)
        if (actSmali !in classIndex) return null

        val actPrefix = actSmali.removeSuffix(";") + "$"
        val methods = mutableListOf<DexBackedMethod>()
        val seenMethodKeys = mutableSetOf<String>()

        fun addClassMethods(clsSmali: String) {
            val cls = classIndex[clsSmali] ?: return
            for (m in cls.methods) {
                if (m.implementation == null || m.name == "<clinit>") continue
                val key = DexUtils.methodSignatureKey(m.definingClass, m.name, m.parameterTypes)
                if (seenMethodKeys.add(key)) methods.add(m)
            }
        }

        for (clsSmali in hierarchyUpTo(actSmali, ACTIVITY_STOP_TYPES)) {
            addClassMethods(clsSmali)
        }
        for (clsSmali in classIndex.keys) {
            if (clsSmali.startsWith(actPrefix)) {
                addClassMethods(clsSmali)
            }
        }
        if (methods.isEmpty()) return null

        var returnsResultData = false
        var resultCallDetail: String? = null
        var hasActivityCallerCheck = false

        for (m in methods) {
            val ctx = taintEngine.getMethodContext(m) ?: continue
            val instrs = ctx.instructions
            val reachable = ctx.feasibleFlow.reachable
            for ((idx, ins) in instrs.withIndex()) {
                if (!reachable[idx]) continue
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                val dc = ref.definingClass
                val mn = ref.name

                if (mn in ACTIVITY_CALLER_IDENTITY_METHODS &&
                    (dc in ACTIVITY_BASE_TYPES || DexUtils.isSubclassOf(dc, "Landroid/app/Activity;", classHierarchy))
                ) {
                    hasActivityCallerCheck = true
                }

                if (!returnsResultData && mn == "setResult" &&
                    ref.parameterTypes.size == 2 &&
                    ref.parameterTypes[0].toString() == "I" &&
                    ref.parameterTypes[1].toString() == "Landroid/content/Intent;"
                ) {
                    val codeReg = DexUtils.getArgReg(ins, 1)
                    val codeVal = codeReg?.let { ctx.resolveIntAt(idx, it) }
                    if (codeVal == 0) continue // Activity.RESULT_CANCELED
                    val dataReg = DexUtils.getArgReg(ins, 2) ?: continue
                    if (isPopulatedResultIntent(ctx, idx, dataReg, methods)) {
                        returnsResultData = true
                        resultCallDetail = "${DexUtils.shortClassName(m.definingClass)}.${m.name}() calls setResult() with populated Intent data"
                    }
                }
            }
        }

        if (!returnsResultData) {
            return ActivityResultProfile(returnsResultData = false, hasCallerCheck = hasActivityCallerCheck)
        }

        val hasCallerCheck = hasActivityCallerCheck ||
            hasCallerCheckInCallGraph(methods, manifest)

        return ActivityResultProfile(
            returnsResultData = true,
            hasCallerCheck = hasCallerCheck,
            resultCallDetail = resultCallDetail
        )
    }

    private fun hasCallerCheckInCallGraph(
        roots: List<DexBackedMethod>,
        manifest: ManifestAnalysis
    ): Boolean {
        val guard = inspectCallGraphForGuard(roots = roots, manifest = manifest, maxDepth = 2)
        if (guard.isGuarded) return true

        val visited = mutableSetOf<String>()
        val queue = ArrayDeque<Pair<DexBackedMethod, Int>>()
        for (r in roots) {
            val k = DexUtils.methodSignatureKey(r.definingClass, r.name, r.parameterTypes)
            if (visited.add(k)) queue.add(r to 0)
        }
        var processed = 0
        while (queue.isNotEmpty() && processed < 32) {
            val (method, depth) = queue.removeFirst()
            processed++
            val ctx = taintEngine.getMethodContext(method) ?: continue
            val reachable = ctx.feasibleFlow.reachable
            for ((idx, ins) in ctx.instructions.withIndex()) {
                if (!reachable[idx]) continue
                val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (ref.name in ACTIVITY_CALLER_IDENTITY_METHODS) return true
                if (depth < 2 && !isAndroidPlatformClass(ref.definingClass)) {
                    val target = taintEngine.resolveMethod(ref.definingClass, ref.name, ref.parameterTypes)
                    if (target != null && visited.add(DexUtils.methodSignatureKey(target.definingClass, target.name, target.parameterTypes))) {
                        queue.add(target to depth + 1)
                    }
                }
            }
        }
        return false
    }

    private fun isPopulatedResultIntent(
        ctx: MethodContext,
        setResultIdx: Int,
        dataReg: Int,
        activityMethods: List<DexBackedMethod>
    ): Boolean {
        val instrs = ctx.instructions
        val defs = ctx.cfg.findReachingDefs(setResultIdx, dataReg)
        if (defs.isEmpty()) {
            // Parameter passed from another method in the Activity
            return activityMethods.any { it != ctx.method && methodPopulatesIntent(it) }
        }
        for (defIdx in defs) {
            val def = instrs[defIdx]
            val op = def.opcode
            if (def is NarrowLiteralInstruction && def.narrowLiteral == 0 &&
                (op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST)
            ) {
                continue
            }
            when {
                op == Opcode.MOVE_RESULT_OBJECT && defIdx > 0 -> {
                    val prev = instrs[defIdx - 1]
                    val prevRef = (prev as? ReferenceInstruction)?.reference as? MethodReference
                    if (prevRef != null) {
                        if (prevRef.definingClass == "Landroid/content/Intent;" &&
                            prevRef.name in INTENT_PAYLOAD_SETTERS
                        ) {
                            return true
                        }
                        if (!isAndroidPlatformClass(prevRef.definingClass) &&
                            prevRef.returnType == "Landroid/content/Intent;"
                        ) {
                            val helper = taintEngine.resolveMethod(prevRef.definingClass, prevRef.name, prevRef.parameterTypes)
                            if (helper != null && methodPopulatesIntent(helper)) return true
                        }
                    }
                }
                op == Opcode.NEW_INSTANCE && def is OneRegisterInstruction && def is ReferenceInstruction -> {
                    val type = (def.reference as? TypeReference)?.type
                    if (type == "Landroid/content/Intent;" &&
                        intentAllocReceivesPayload(ctx, defIdx, def.registerA, setResultIdx)
                    ) {
                        return true
                    }
                }
                (op == Opcode.IGET_OBJECT || op == Opcode.SGET_OBJECT) && def is ReferenceInstruction -> {
                    val fRef = def.reference as? FieldReference
                    if (fRef?.type == "Landroid/content/Intent;" && activityMethods.any { methodPopulatesIntent(it) }) {
                        return true
                    }
                }
            }
        }
        return false
    }

    private fun intentAllocReceivesPayload(
        ctx: MethodContext,
        allocIdx: Int,
        allocReg: Int,
        setResultIdx: Int
    ): Boolean {
        val instrs = ctx.instructions
        val n = instrs.size
        val succs = ctx.feasibleFlow.feasibleNormalSuccessors
        val aliasesAt = arrayOfNulls<MutableSet<Int>>(n)
        val queue = ArrayDeque<Int>()
        for (s in succs[allocIdx]) {
            if (s in 0 until n) {
                aliasesAt[s] = mutableSetOf(allocReg)
                queue.add(s)
            }
        }
        var visits = 0
        while (queue.isNotEmpty() && visits++ < n * 4) {
            val idx = queue.removeFirst()
            val cur = aliasesAt[idx] ?: continue
            if (cur.isEmpty() || idx == setResultIdx) continue
            val ins = instrs[idx]
            val op = ins.opcode
            val next = HashSet(cur)
            when {
                DexUtils.isMoveObject(op) && ins is com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction -> {
                    if (ins.registerB in cur) next.add(ins.registerA) else next.remove(ins.registerA)
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    if (ref.definingClass == "Landroid/content/Intent;") {
                        val recv = DexUtils.getArgReg(ins, 0)
                        if (recv != null && recv in cur) {
                            if (ref.name in INTENT_PAYLOAD_SETTERS) return true
                            if (ref.name == "<init>" && ref.parameterTypes.size >= 2 &&
                                ref.parameterTypes[1].toString() == "Landroid/net/Uri;"
                            ) {
                                val uriReg = DexUtils.getArgReg(ins, 2)
                                val uriIsZero = uriReg != null && ctx.resolveIntAt(idx, uriReg) == 0
                                if (!uriIsZero) return true
                            }
                        }
                    }
                }
                DexUtils.writesNewValue(op) && ins is OneRegisterInstruction -> {
                    next.remove(ins.registerA)
                    if (op.setsWideRegister()) next.remove(ins.registerA + 1)
                }
            }
            for (s in succs[idx]) {
                if (s !in 0 until n) continue
                val existing = aliasesAt[s]
                if (existing == null) {
                    aliasesAt[s] = HashSet(next)
                    queue.add(s)
                } else if (existing.addAll(next)) {
                    queue.add(s)
                }
            }
        }
        return false
    }

    private fun methodPopulatesIntent(method: DexBackedMethod): Boolean {
        val ctx = taintEngine.getMethodContext(method) ?: return false
        val reachable = ctx.feasibleFlow.reachable
        for ((idx, ins) in ctx.instructions.withIndex()) {
            if (!reachable[idx]) continue
            val ref = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (ref.definingClass == "Landroid/content/Intent;" && ref.name in INTENT_PAYLOAD_SETTERS) {
                return true
            }
        }
        return false
    }

    // ==================== Call-Graph Runtime Guard Analysis ====================

    private fun inspectCallGraphForGuard(
        roots: List<DexBackedMethod>,
        manifest: ManifestAnalysis,
        maxDepth: Int = 4,
        rootAllowedIndices: Set<Int>? = null,
        allowBinderCallingChecks: Boolean = true
    ): RuntimeGuardResult {
        val useCache = roots.size == 1 && rootAllowedIndices == null
        val rootCacheKey = if (useCache) {
            "${DexUtils.methodSignatureKey(roots[0].definingClass, roots[0].name, roots[0].parameterTypes)}|$maxDepth|$allowBinderCallingChecks"
        } else null
        if (rootCacheKey != null) {
            methodGuardCache[rootCacheKey]?.let { return it }
        }

        val rootClasses = roots.map { it.definingClass }.toSet()
        val visited = mutableSetOf<String>()
        val queue = ArrayDeque<Pair<DexBackedMethod, Int>>()
        for (r in roots) {
            val k = DexUtils.methodSignatureKey(r.definingClass, r.name, r.parameterTypes)
            if (visited.add(k)) queue.add(r to 0)
        }

        val checkedPerms = linkedSetOf<String>()
        var hasDirectCallerNonNormalPerm = false
        var hasUidPidNonNormalPerm = false
        var hasCallerIdentitySource = false
        var hasCallerVerificationApi = false

        var processed = 0
        while (queue.isNotEmpty() && processed < MAX_VISITED_METHODS) {
            val (method, depth) = queue.removeFirst()
            processed++
            val ctx = taintEngine.getMethodContext(method) ?: continue
            val instrs = ctx.instructions
            if (instrs.isEmpty()) continue
            val reachable = ctx.feasibleFlow.reachable

            val sameClassCallees = mutableListOf<DexBackedMethod>()
            val externalCallees = mutableListOf<DexBackedMethod>()

            for ((idx, instr) in instrs.withIndex()) {
                if (!reachable[idx]) continue
                if (depth == 0 && rootAllowedIndices != null && idx !in rootAllowedIndices) continue
                if (instr !is ReferenceInstruction) continue
                when (val ref = instr.reference) {
                    is MethodReference -> {
                        val dc = ref.definingClass
                        val mn = ref.name

                        if (allowBinderCallingChecks && isDirectCallerPermissionCheck(dc, mn)) {
                            val permName = extractPermissionArg(idx, instr, ref, ctx)
                            if (permName != null) {
                                checkedPerms.add(permName)
                                if (!isNormalPermission(permName, manifest)) {
                                    hasDirectCallerNonNormalPerm = true
                                }
                            } else {
                                hasDirectCallerNonNormalPerm = true
                            }
                        } else if (isUidPidPermissionCheck(dc, mn)) {
                            val permName = extractPermissionArg(idx, instr, ref, ctx)
                            if (permName != null) {
                                checkedPerms.add(permName)
                                if (!isNormalPermission(permName, manifest)) {
                                    hasUidPidNonNormalPerm = true
                                }
                            } else {
                                hasUidPidNonNormalPerm = true
                            }
                        }

                        if (isCallerIdentitySource(dc, mn, allowBinderCallingChecks)) {
                            hasCallerIdentitySource = true
                        }

                        if (isCallerVerificationApi(dc, mn)) {
                            hasCallerVerificationApi = true
                        }

                        if (depth < maxDepth && !isAndroidPlatformClass(dc)) {
                            val target = taintEngine.resolveMethod(dc, mn, ref.parameterTypes)
                            if (target != null && visited.add(DexUtils.methodSignatureKey(target.definingClass, target.name, target.parameterTypes))) {
                                if (target.definingClass == method.definingClass || target.definingClass in rootClasses) {
                                    sameClassCallees.add(target)
                                } else if (visited.size <= MAX_ENQUEUED_METHODS) {
                                    externalCallees.add(target)
                                }
                            }
                        }
                    }
                    is FieldReference -> {
                        if (ref.definingClass == "Landroid/content/pm/PackageInfo;" &&
                            (ref.name == "signingInfo" || ref.name == "signatures")
                        ) {
                            hasCallerVerificationApi = true
                        }
                    }
                }
            }

            for (t in sameClassCallees) queue.add(t to depth + 1)
            for (t in externalCallees) queue.add(t to depth + 1)
        }

        val hasEffectivePermCheck = hasDirectCallerNonNormalPerm ||
            (hasUidPidNonNormalPerm && hasCallerIdentitySource)
        val hasIdentityGuard = hasCallerIdentitySource && hasCallerVerificationApi
        val result = RuntimeGuardResult(
            isGuarded = hasEffectivePermCheck || hasIdentityGuard,
            checkedPermissions = checkedPerms,
            hasIdentityCheck = hasIdentityGuard
        )
        if (rootCacheKey != null) {
            methodGuardCache[rootCacheKey] = result
        }
        return result
    }

    private fun extractPermissionArg(
        idx: Int,
        instr: Instruction,
        ref: MethodReference,
        ctx: MethodContext
    ): String? {
        val isStatic = instr.opcode == Opcode.INVOKE_STATIC ||
            instr.opcode == Opcode.INVOKE_STATIC_RANGE
        val permParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Ljava/lang/String;" }
        if (permParamIdx < 0) return null
        val word = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, permParamIdx)
        val reg = DexUtils.getArgReg(instr, word) ?: return null
        return ctx.resolvedStrings[idx]?.get(reg) ?: DexUtils.resolveStringOrStaticField(
            ctx.instructions, ctx.cfg, ctx.resolvedStrings, idx, reg, taintEngine::resolveStaticStringField
        )
    }

    /**
     * Trace the concrete `IBinder` / delegate / `Messenger` handler classes returned by
     * `Service.onBind(Intent)` (following field writes in `onCreate`/`<init>` and builder/factory
     * `build()` methods).
     */
    private fun collectBinderDelegateEntryMethods(
        serviceSmali: String,
        onBind: DexBackedMethod
    ): List<DexBackedMethod> {
        val onBindCtx = taintEngine.getMethodContext(onBind) ?: return emptyList()
        val instrs = onBindCtx.instructions
        val reachable = onBindCtx.feasibleFlow.reachable

        val delegateClasses = linkedSetOf<String>()
        val readFields = linkedSetOf<String>() // "Lclass;->fieldName"

        for ((idx, instr) in instrs.withIndex()) {
            if (!reachable[idx]) continue
            if (instr !is ReferenceInstruction) continue
            when (val ref = instr.reference) {
                is TypeReference -> {
                    if (instr.opcode == Opcode.NEW_INSTANCE && !isAndroidPlatformClass(ref.type)) {
                        delegateClasses.add(ref.type)
                    }
                }
                is FieldReference -> {
                    if (instr.opcode == Opcode.IGET_OBJECT || instr.opcode == Opcode.SGET_OBJECT) {
                        readFields.add("${ref.definingClass}->${ref.name}")
                    }
                }
                is MethodReference -> {
                    if (ref.definingClass == "Landroid/os/Messenger;" && ref.name == "<init>") {
                        collectNewInstancesInMethod(onBind, delegateClasses)
                    }
                }
            }
        }

        if (readFields.isNotEmpty()) {
            val factoryMethods = mutableListOf<DexBackedMethod>()
            for (clsSmali in hierarchyUpTo(serviceSmali, SERVICE_STOP_TYPES)) {
                val cls = classIndex[clsSmali] ?: continue
                for (m in cls.methods) {
                    val mCtx = taintEngine.getMethodContext(m) ?: continue
                    val mInstrs = mCtx.instructions
                    val writesTarget = mInstrs.any { ins ->
                        (ins.opcode == Opcode.IPUT_OBJECT || ins.opcode == Opcode.SPUT_OBJECT) &&
                            ins is ReferenceInstruction &&
                            (ins.reference as? FieldReference)?.let { "${it.definingClass}->${it.name}" in readFields } == true
                    }
                    if (!writesTarget) continue

                    val cfg = mCtx.cfg
                    val mReachable = mCtx.feasibleFlow.reachable
                    for ((idx, ins) in mInstrs.withIndex()) {
                        if (!mReachable[idx]) continue
                        if ((ins.opcode == Opcode.IPUT_OBJECT || ins.opcode == Opcode.SPUT_OBJECT) &&
                            ins is OneRegisterInstruction && ins is ReferenceInstruction
                        ) {
                            val fRef = ins.reference as? FieldReference ?: continue
                            if ("${fRef.definingClass}->${fRef.name}" !in readFields) continue
                            for (defIdx in cfg.findReachingDefs(idx, ins.registerA)) {
                                val def = mInstrs[defIdx]
                                when {
                                    def.opcode == Opcode.NEW_INSTANCE && def is ReferenceInstruction -> {
                                        val type = (def.reference as? TypeReference)?.type
                                        if (type != null) {
                                            if (type == "Landroid/os/Messenger;") {
                                                collectNewInstancesInMethod(m, delegateClasses)
                                            } else if (!isAndroidPlatformClass(type)) {
                                                delegateClasses.add(type)
                                            }
                                        }
                                    }
                                    def.opcode == Opcode.MOVE_RESULT_OBJECT && defIdx > 0 -> {
                                        val prevRef = (mInstrs[defIdx - 1] as? ReferenceInstruction)
                                            ?.reference as? MethodReference ?: continue
                                        if (!isAndroidPlatformClass(prevRef.definingClass)) {
                                            taintEngine.resolveMethod(prevRef.definingClass, prevRef.name, prevRef.parameterTypes)
                                                ?.let { factoryMethods.add(it) }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            for (factory in factoryMethods) {
                collectNewInstancesInMethod(factory, delegateClasses)
            }
        }

        val entryMethods = mutableListOf<DexBackedMethod>()
        val seenKeys = mutableSetOf<String>()
        for (clsType in delegateClasses) {
            for (cSmali in hierarchyUpTo(clsType, BINDER_STOP_TYPES)) {
                val cls = classIndex[cSmali] ?: continue
                for (m in cls.methods) {
                    if (m.name == "<init>" || m.name == "<clinit>" || m.implementation == null) continue
                    if (seenKeys.add(DexUtils.methodSignatureKey(m.definingClass, m.name, m.parameterTypes))) {
                        entryMethods.add(m)
                    }
                }
            }
        }
        return entryMethods
    }

    private fun collectNewInstancesInMethod(method: DexBackedMethod, out: MutableSet<String>) {
        val ctx = taintEngine.getMethodContext(method) ?: return
        val reachable = ctx.feasibleFlow.reachable
        for ((idx, ins) in ctx.instructions.withIndex()) {
            if (!reachable[idx]) continue
            if (ins.opcode == Opcode.NEW_INSTANCE && ins is ReferenceInstruction) {
                val type = (ins.reference as? TypeReference)?.type ?: continue
                if (!isAndroidPlatformClass(type)) out.add(type)
            }
        }
    }

    // ==================== Stub Detection & Helpers ====================

    /**
     * Returns true if a component lifecycle / IPC method is an unimplemented stub:
     * - Contains no reachable `RETURN*` instruction (unconditionally throws), OR
     * - Trivially returns constant `0`/`null` with only null-check boilerplate.
     */
    internal fun isStubMethod(method: DexBackedMethod): Boolean {
        val ctx = taintEngine.getMethodContext(method) ?: return true
        val instrs = ctx.instructions
        if (instrs.isEmpty()) return true
        val reachable = ctx.feasibleFlow.reachable

        var hasReturn = false
        var hasNonTrivialWork = false
        for ((idx, ins) in instrs.withIndex()) {
            if (!reachable[idx]) continue
            val op = ins.opcode
            when {
                op == Opcode.RETURN || op == Opcode.RETURN_OBJECT ||
                    op == Opcode.RETURN_WIDE || op == Opcode.RETURN_VOID -> {
                    hasReturn = true
                }
                op == Opcode.NOP || op == Opcode.MOVE || op == Opcode.MOVE_OBJECT ||
                    op == Opcode.MOVE_FROM16 || op == Opcode.MOVE_OBJECT_FROM16 ||
                    op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST ||
                    op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO ||
                    op == Opcode.THROW || op == Opcode.NEW_INSTANCE -> {
                    if (ins is NarrowLiteralInstruction && ins.narrowLiteral != 0) {
                        hasNonTrivialWork = true
                    }
                    if (op == Opcode.NEW_INSTANCE && ins is ReferenceInstruction) {
                        val t = (ins.reference as? TypeReference)?.type
                        if (t != null && t !in STUB_EXCEPTION_TYPES) {
                            hasNonTrivialWork = true
                        }
                    }
                }
                ins is ReferenceInstruction && ins.reference is MethodReference -> {
                    val ref = ins.reference as MethodReference
                    val isBoilerplate =
                        (ref.definingClass == "Ljava/lang/Object;" && ref.name == "getClass") ||
                            (ref.definingClass == "Lkotlin/jvm/internal/Intrinsics;" &&
                                (ref.name.startsWith("check") || ref.name == "throwNpe")) ||
                            (ref.definingClass in STUB_EXCEPTION_TYPES && ref.name == "<init>")
                    if (!isBoilerplate) hasNonTrivialWork = true
                }
                else -> hasNonTrivialWork = true
            }
        }

        if (!hasReturn) return true
        return !hasNonTrivialWork
    }

    private fun manifestPermissionForProviderMethod(
        provider: ProviderComponent,
        methodName: String
    ): String? = when (methodName) {
        "query", "openFile", "openAssetFile", "openTypedAssetFile",
        "queryRoots", "queryDocument", "queryChildDocuments", "openDocument" ->
            provider.permission ?: provider.readPermission
        "insert", "bulkInsert", "update", "delete",
        "createDocument", "deleteDocument", "renameDocument", "removeDocument" ->
            provider.permission ?: provider.writePermission
        "call" ->
            provider.permission ?: provider.writePermission ?: provider.readPermission
        else ->
            provider.permission ?: provider.readPermission ?: provider.writePermission
    }

    private fun isNormalPermission(permission: String, manifest: ManifestAnalysis): Boolean {
        val level = manifest.customPermissionProtectionLevels[permission]
        if (level != null) return level == "normal"
        return permission in KNOWN_NORMAL_PERMISSIONS
    }

    private fun isContextOrPermissionChecker(definingClass: String): Boolean =
        definingClass in PERMISSION_CHECKER_CLASSES ||
            DexUtils.isSubclassOfAny(definingClass, DexUtils.CONTEXT_CLASSES, classHierarchy)

    private fun isDirectCallerPermissionCheck(definingClass: String, methodName: String): Boolean =
        isContextOrPermissionChecker(definingClass) &&
            methodName in DIRECT_CALLER_PERMISSION_METHODS

    private fun isUidPidPermissionCheck(definingClass: String, methodName: String): Boolean =
        (isContextOrPermissionChecker(definingClass) &&
            (methodName == "checkPermission" || methodName == "enforcePermission")) ||
            (definingClass == "Landroid/content/pm/PackageManager;" && methodName == "checkPermission")

    private fun isCallerIdentitySource(
        definingClass: String,
        methodName: String,
        allowBinderCallingChecks: Boolean = true
    ): Boolean {
        if (DexUtils.isSubclassOf(definingClass, "Landroid/content/BroadcastReceiver;", classHierarchy) &&
            (methodName == "getSentFromUid" || methodName == "getSentFromPackage")
        ) {
            return true
        }
        if (!allowBinderCallingChecks) return false
        return (definingClass == "Landroid/os/Binder;" &&
            (methodName == "getCallingUid" || methodName == "getCallingUidOrThrow" || methodName == "getCallingPid")) ||
            (DexUtils.isSubclassOf(definingClass, "Landroid/content/ContentProvider;", classHierarchy) &&
                (methodName == "getCallingPackage" || methodName == "getCallingPackageUnchecked" || methodName == "getCallingAttributionSource")) ||
            (methodName == "getCallingUid" || methodName == "getCallingUidOrThrow")
    }

    private fun isCallerVerificationApi(definingClass: String, methodName: String): Boolean =
        (definingClass == "Landroid/content/pm/PackageManager;" &&
            (methodName == "checkSignatures" || methodName == "getPackagesForUid" ||
                methodName == "getNameForUid" || methodName == "getPackageInfo" ||
                methodName == "hasSigningCertificate")) ||
            (definingClass == "Landroid/content/pm/SigningInfo;") ||
            (definingClass == "Landroid/content/pm/Signature;") ||
            (definingClass == "Lcom/google/android/gms/common/GoogleSignatureVerifier;" &&
                (methodName == "isUidGoogleSigned" || methodName == "isGooglePublicSignedPackage" ||
                    methodName == "isPackageGoogleSigned")) ||
            (definingClass == "Landroid/os/Process;" && methodName == "myUid") ||
            (definingClass == "Landroid/os/UserHandle;" && methodName == "getAppId")

    private fun findOverriddenMethods(
        startSmali: String,
        names: Set<String>,
        stopTypes: Set<String>
    ): Map<String, DexBackedMethod> {
        val found = linkedMapOf<String, DexBackedMethod>()
        for (clsSmali in hierarchyUpTo(startSmali, stopTypes)) {
            val cls = classIndex[clsSmali] ?: continue
            for (m in cls.methods) {
                if (m.name in names && m.name !in found && m.implementation != null) {
                    found[m.name] = m
                }
            }
        }
        return found
    }

    private fun hierarchyUpTo(startSmali: String, stopTypes: Set<String>): List<String> {
        val chain = mutableListOf<String>()
        var cur: String? = startSmali
        val visited = mutableSetOf<String>()
        while (cur != null && cur !in stopTypes && visited.add(cur)) {
            chain.add(cur)
            cur = classHierarchy[cur]
        }
        return chain
    }

    private fun isAndroidPlatformClass(type: String): Boolean =
        type.startsWith("Ljava/") ||
            type.startsWith("Ljavax/") ||
            type.startsWith("Landroid/") ||
            type.startsWith("Lkotlin/") ||
            type.startsWith("Lkotlinx/") ||
            type.startsWith("Ldalvik/")

    companion object {
        private const val MAX_VISITED_METHODS = 64
        private const val MAX_ENQUEUED_METHODS = 512

        data class PathPermissionCoverage(
            val isFullyCovered: Boolean,
            val uncoveredPaths: Set<String> = emptySet()
        )

        /** Canonical impact-map lookup key accounting for R8 horizontally-merged receiver class IDs. */
        fun dynamicReceiverKey(rec: DynamicReceiverInfo): String? =
            rec.receiverClass?.let { cls ->
                if (rec.receiverClassId != null) "$cls#${rec.receiverClassId}" else cls
            }

        /**
         * Extract normalized `UriMatcher` URI paths (leading `'/'`) registered for [provider]
         * from extracted `ContentProviderInfo` records (`matchCode != null`).
         */
        fun extractProviderUriPaths(
            provider: ProviderComponent,
            providerUris: List<com.droidprobe.app.data.model.ContentProviderInfo>,
            classHierarchy: Map<String, String> = emptyMap()
        ): Set<String> {
            val auths = provider.authority?.split(';')?.map { it.trim() }?.filter { it.isNotEmpty() }?.toSet().orEmpty()
            val provSmali = DexUtils.javaToSmali(provider.name)
            val out = linkedSetOf<String>()
            for (info in providerUris) {
                if (info.matchCode == null) continue
                val matchesAuth = info.authority != null && info.authority in auths
                val matchesClass = info.sourceClass == provSmali ||
                    (classHierarchy.isNotEmpty() && DexUtils.isSubclassOf(provSmali, info.sourceClass, classHierarchy))
                if (!matchesAuth && !matchesClass) continue
                val afterScheme = info.uriPattern.removePrefix("content://")
                val rawPath = if ('/' in afterScheme) {
                    "/" + afterScheme.substringAfter('/').substringBefore('?')
                } else {
                    ""
                }
                out.add(rawPath)
            }
            return out
        }

        /**
         * Evaluate whether Android `<path-permission>` entries on [provider] fully guard [methodName]
         * across all registered `UriMatcher` paths [providerUriPaths] using exact Android
         * `PatternMatcher` (`literal`, `prefix`, `glob`/`pattern`, `advanced_glob`, `suffix`) semantics.
         *
         * Per Android's `ContentProvider`, `<path-permission>` guards read methods via `readPermission`
         * and write methods via `writePermission`, and NEVER guards `call()`.
         */
        fun evaluatePathPermissionCoverage(
            provider: ProviderComponent,
            methodName: String,
            manifest: ManifestAnalysis,
            providerUriPaths: Set<String>
        ): PathPermissionCoverage {
            if (provider.pathPermissions.isEmpty()) return PathPermissionCoverage(false)
            val isRead = methodName in PROVIDER_READ_METHODS
            val isWrite = methodName in PROVIDER_WRITE_METHODS
            if (!isRead && !isWrite) return PathPermissionCoverage(false) // call() is never guarded by <path-permission>

            val strongPerms = provider.pathPermissions.filter { pp ->
                val perm = if (isRead) pp.readPermission else pp.writePermission
                perm != null && !isNormalPermissionStatic(perm, manifest)
            }
            if (strongPerms.isEmpty()) {
                return PathPermissionCoverage(false, providerUriPaths)
            }
            if (providerUriPaths.isEmpty()) {
                val coversAll = strongPerms.any { isUniversalPathPermission(it) }
                return PathPermissionCoverage(coversAll)
            }
            val uncovered = linkedSetOf<String>()
            for (uriPath in providerUriPaths) {
                val samples = expandUriMatcherSamples(uriPath)
                if (samples.any { s -> strongPerms.none { pp -> matchesPathPermission(pp, s) } }) {
                    uncovered.add(uriPath)
                }
            }
            return PathPermissionCoverage(isFullyCovered = uncovered.isEmpty(), uncoveredPaths = uncovered)
        }

        private fun isUniversalPathPermission(pp: PathPermissionInfo): Boolean = when (pp.type) {
            "prefix" -> pp.path.isEmpty()
            "glob", "pattern", "advanced_glob" -> pp.path == ".*"
            else -> false
        }

        internal fun expandUriMatcherSamples(uriPath: String): List<String> {
            val norm = if (uriPath.isNotEmpty() && !uriPath.startsWith("/")) "/$uriPath" else uriPath
            if ('#' !in norm && '*' !in norm) return listOf(norm)
            return listOf(
                norm.replace("#", "0").replace("*", "a"),
                norm.replace("#", "12345").replace("*", "xyz_1"),
                norm.replace("#", "0").replace("*", "xyz_1"),
                norm.replace("#", "12345").replace("*", "a")
            ).distinct()
        }

        internal fun matchesPathPermission(pp: PathPermissionInfo, uriPath: String): Boolean = when (pp.type) {
            "literal" -> uriPath == pp.path
            "prefix" -> uriPath.startsWith(pp.path)
            "suffix" -> uriPath.endsWith(pp.path)
            "glob", "pattern" -> matchSimpleGlob(pp.path, uriPath)
            "advanced_glob" -> matchAdvancedGlob(pp.path, uriPath)
            else -> uriPath == pp.path
        }

        /**
         * Exact AOSP `android.os.PatternMatcher.PATTERN_SIMPLE_GLOB` matching:
         * `.` matches any single character, `.*` matches 0+ chars, `c*` matches 0+ occurrences of `c`,
         * and `\` escapes the following character. Runs in O(|pattern| * |text|) time via DP.
         */
        internal fun matchSimpleGlob(pattern: String, text: String): Boolean {
            val chars = CharArray(pattern.length)
            val isDot = BooleanArray(pattern.length)
            val isStar = BooleanArray(pattern.length)
            var tokCount = 0
            var i = 0
            while (i < pattern.length) {
                var c = pattern[i]
                var dot = false
                if (c == '\\') {
                    if (i + 1 < pattern.length) {
                        i++
                        c = pattern[i]
                    }
                } else if (c == '.') {
                    dot = true
                }
                i++
                var star = false
                if (i < pattern.length && pattern[i] == '*') {
                    star = true
                    i++
                }
                chars[tokCount] = c
                isDot[tokCount] = dot
                isStar[tokCount] = star
                tokCount++
            }
            val n = text.length
            var prev = BooleanArray(n + 1)
            prev[0] = true
            for (t in 0 until tokCount) {
                val cur = BooleanArray(n + 1)
                val c = chars[t]
                val dot = isDot[t]
                if (isStar[t]) {
                    cur[0] = prev[0]
                    for (j in 1..n) {
                        val match = dot || text[j - 1] == c
                        cur[j] = prev[j] || (match && cur[j - 1])
                    }
                } else {
                    for (j in 1..n) {
                        val match = dot || text[j - 1] == c
                        cur[j] = match && prev[j - 1]
                    }
                }
                prev = cur
            }
            return prev[n]
        }

        private fun matchAdvancedGlob(pattern: String, text: String): Boolean {
            // Translate Android PATTERN_ADVANCED_GLOB safely to Regex by escaping non-AOSP regex meta chars
            val sb = StringBuilder(pattern.length + 8)
            sb.append('^')
            var inClass = false
            var i = 0
            while (i < pattern.length) {
                val c = pattern[i]
                if (c == '\\' && i + 1 < pattern.length) {
                    sb.append('\\').append(pattern[i + 1])
                    i += 2
                    continue
                }
                if (c == '[' && !inClass) {
                    inClass = true
                    sb.append(c)
                } else if (c == ']' && inClass) {
                    inClass = false
                    sb.append(c)
                } else if (!inClass && c in "^$()|?") {
                    sb.append('\\').append(c)
                } else {
                    sb.append(c)
                }
                i++
            }
            sb.append('$')
            return try {
                Regex(sb.toString()).matches(text)
            } catch (e: IllegalArgumentException) {
                DexDebugLog.log("[ComponentAccess] Invalid pathAdvancedPattern '$pattern': ${e.message}")
                false
            }
        }

        private fun isNormalPermissionStatic(permission: String, manifest: ManifestAnalysis): Boolean {
            val level = manifest.customPermissionProtectionLevels[permission]
            if (level != null) return level == "normal"
            return permission in KNOWN_NORMAL_PERMISSIONS
        }

        private val DIRECT_CALLER_PERMISSION_METHODS = setOf(
            "checkCallingPermission",
            "checkCallingOrSelfPermission",
            "enforceCallingPermission",
            "enforceCallingOrSelfPermission"
        )

        private val PROVIDER_READ_METHODS = setOf(
            "query", "openFile", "openAssetFile", "openTypedAssetFile",
            "queryRoots", "queryDocument", "queryChildDocuments", "openDocument"
        )

        private val PROVIDER_WRITE_METHODS = setOf(
            "insert", "bulkInsert", "update", "delete",
            "createDocument", "deleteDocument", "renameDocument", "removeDocument"
        )

        private val PROVIDER_IPC_METHODS = PROVIDER_READ_METHODS + PROVIDER_WRITE_METHODS + setOf("call")

        private val SERVICE_START_METHODS = setOf(
            "onStartCommand", "onStart", "onHandleIntent", "onHandleWork"
        )

        private val PROVIDER_STOP_TYPES = setOf(
            "Landroid/content/ContentProvider;",
            "Landroid/provider/DocumentsProvider;",
            "Ljava/lang/Object;"
        )

        private val SERVICE_STOP_TYPES = setOf(
            "Landroid/app/Service;",
            "Landroid/app/IntentService;",
            "Landroidx/core/app/JobIntentService;",
            "Ljava/lang/Object;"
        )

        private val RECEIVER_STOP_TYPES = setOf(
            "Landroid/content/BroadcastReceiver;",
            "Ljava/lang/Object;"
        )

        private val ACTIVITY_STOP_TYPES = setOf(
            "Landroid/app/Activity;",
            "Landroidx/appcompat/app/AppCompatActivity;",
            "Landroidx/fragment/app/FragmentActivity;",
            "Landroidx/activity/ComponentActivity;",
            "Landroid/support/v7/app/AppCompatActivity;",
            "Landroid/support/v4/app/FragmentActivity;",
            "Ljava/lang/Object;"
        )

        private val ACTIVITY_BASE_TYPES = setOf(
            "Landroid/app/Activity;",
            "Landroidx/appcompat/app/AppCompatActivity;",
            "Landroidx/fragment/app/FragmentActivity;",
            "Landroidx/activity/ComponentActivity;"
        )

        private val ACTIVITY_CALLER_IDENTITY_METHODS = setOf(
            "getCallingPackage",
            "getCallingActivity",
            "getReferrer",
            "getLaunchedFromUid",
            "getLaunchedFromPackage"
        )

        private val INTENT_PAYLOAD_SETTERS = setOf(
            "putExtra", "putExtras",
            "putCharSequenceArrayListExtra", "putIntegerArrayListExtra",
            "putParcelableArrayListExtra", "putStringArrayListExtra",
            "setData", "setDataAndType", "setDataAndNormalize", "setDataAndTypeAndNormalize",
            "setClipData"
        )

        private val BINDER_STOP_TYPES = setOf(
            "Landroid/os/Binder;",
            "Landroid/os/Handler;",
            "Ljava/lang/Object;"
        )

        private val STUB_EXCEPTION_TYPES = setOf(
            "Ljava/lang/UnsupportedOperationException;",
            "Ljava/lang/SecurityException;"
        )

        private val PERMISSION_CHECKER_CLASSES = setOf(
            "Landroidx/core/content/PermissionChecker;",
            "Landroid/support/v4/content/PermissionChecker;"
        )

        private val INTENT_PAYLOAD_GETTERS = setOf(
            "getExtras", "getData", "getDataString", "getClipData",
            "getStringExtra", "getIntExtra", "getLongExtra", "getBooleanExtra",
            "getFloatExtra", "getDoubleExtra", "getByteExtra", "getShortExtra",
            "getCharExtra", "getCharSequenceExtra", "getBundleExtra",
            "getParcelableExtra", "getParcelableArrayExtra", "getParcelableArrayListExtra",
            "getSerializableExtra", "getStringArrayExtra", "getStringArrayListExtra",
            "getIntArrayExtra", "getIntegerArrayListExtra", "getByteArrayExtra"
        )

        private val COMPONENT_LAUNCH_METHODS = setOf(
            "startActivity", "startActivityForResult", "startActivities",
            "startService", "startForegroundService", "bindService",
            "sendBroadcast", "sendOrderedBroadcast"
        )

        private val KNOWN_NORMAL_PERMISSIONS = setOf(
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.ACCESS_WIFI_STATE",
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.WAKE_LOCK",
            "android.permission.VIBRATE",
            "android.permission.FOREGROUND_SERVICE"
        )
    }
}
