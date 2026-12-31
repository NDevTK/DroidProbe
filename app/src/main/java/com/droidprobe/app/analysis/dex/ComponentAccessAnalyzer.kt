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
import com.droidprobe.app.data.model.ProviderComponent

/**
 * Inter-procedural DEX bytecode analyzer for runtime access-control checks and receiver payload
 * handling on exported Android components:
 *
 * - **Exported `ContentProvider`**: Checks each overridden non-stub IPC entry point (`query`,
 *   `insert`, `bulkInsert`, `update`, `delete`, `openFile`, `openAssetFile`, `openTypedAssetFile`,
 *   `call`) against both non-normal manifest permissions and DEX runtime authorization checks.
 * - **Exported `Service`**: Checks overridden start entry points (`onStartCommand`, `onStart`,
 *   `onHandleIntent`, `onHandleWork`) and traces `onBind()` returned `IBinder` / delegate objects
 *   for runtime caller/permission/signature enforcement.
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
        val hasCallerIdentityCheck: Boolean = false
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

    private data class RuntimeGuardResult(
        val isGuarded: Boolean,
        val checkedPermissions: Set<String> = emptySet(),
        val hasIdentityCheck: Boolean = false
    )

    private val methodGuardCache = mutableMapOf<String, RuntimeGuardResult>()

    fun analyzeProvider(
        provider: ProviderComponent,
        manifest: ManifestAnalysis
    ): ProviderAccessProfile? {
        val smali = DexUtils.javaToSmali(provider.name)
        if (smali !in classIndex) return null

        val overridden = findOverriddenMethods(smali, PROVIDER_IPC_METHODS, PROVIDER_STOP_TYPES)
        val implemented = linkedSetOf<String>()
        val unguarded = linkedSetOf<String>()
        val weakPermMethods = linkedMapOf<String, String>()
        val runtimePerms = linkedSetOf<String>()
        var hasIdentityCheck = false

        for ((methodName, method) in overridden) {
            if (isStubMethod(method)) continue
            implemented.add(methodName)

            val manifestPerm = manifestPermissionForProviderMethod(provider, methodName)
            if (manifestPerm != null && !isNormalPermission(manifestPerm, manifest)) {
                continue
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
            hasCallerIdentityCheck = hasIdentityCheck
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

        /** Canonical impact-map lookup key accounting for R8 horizontally-merged receiver class IDs. */
        fun dynamicReceiverKey(rec: DynamicReceiverInfo): String? =
            rec.receiverClass?.let { cls ->
                if (rec.receiverClassId != null) "$cls#${rec.receiverClassId}" else cls
            }

        private val DIRECT_CALLER_PERMISSION_METHODS = setOf(
            "checkCallingPermission",
            "checkCallingOrSelfPermission",
            "enforceCallingPermission",
            "enforceCallingOrSelfPermission"
        )

        private val PROVIDER_IPC_METHODS = setOf(
            "query", "insert", "bulkInsert", "update", "delete",
            "openFile", "openAssetFile", "openTypedAssetFile", "call",
            "queryRoots", "queryDocument", "queryChildDocuments", "openDocument",
            "createDocument", "deleteDocument", "renameDocument", "removeDocument"
        )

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
