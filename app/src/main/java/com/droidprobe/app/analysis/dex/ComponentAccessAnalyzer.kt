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
 *   `call`) against both non-normal manifest permissions and DEX runtime authorization checks
 *   (`checkCallingPermission`, `enforceCallingPermission`, `Binder.getCallingUid()` /
 *   `getCallingPackage()` + signature/UID verification).
 * - **Exported `Service`**: Checks overridden start entry points (`onStartCommand`, `onStart`,
 *   `onHandleIntent`, `onHandleWork`) and traces `onBind()` returned `IBinder` / delegate objects
 *   (including fields populated via builders/factories in `onCreate`/`<init>`) for runtime
 *   caller/permission/signature enforcement.
 * - **Dynamic `BroadcastReceiver`**: Inspects `onReceive(Context, Intent)` to distinguish
 *   payload-reading receivers (`get*Extra`/`getExtras`/`getData`/`getClipData`) from action-only
 *   UI/media triggers and detects runtime caller guards.
 */
class ComponentAccessAnalyzer(
    private val classIndex: Map<String, DexBackedClassDef>,
    private val classHierarchy: Map<String, String>
) {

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
        val smali = javaToSmali(provider.name)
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
        val smali = javaToSmali(service.name)
        if (smali !in classIndex) return null

        val startOverrides = findOverriddenMethods(smali, SERVICE_START_METHODS, SERVICE_STOP_TYPES)
        val bindOverride = findOverriddenMethods(smali, setOf("onBind"), SERVICE_STOP_TYPES)["onBind"]

        val unguarded = linkedSetOf<String>()
        var hasStart = false
        var allStartGuarded = true
        for ((methodName, method) in startOverrides) {
            if (isStubMethod(method)) continue
            hasStart = true
            val guard = inspectCallGraphForGuard(listOf(method), manifest)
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

    fun analyzeDynamicReceiver(
        receiver: DynamicReceiverInfo,
        manifest: ManifestAnalysis
    ): DynamicReceiverImpact? {
        val recvSmali = receiver.receiverClass ?: return null
        val onReceive = findOverriddenMethods(recvSmali, setOf("onReceive"), RECEIVER_STOP_TYPES)["onReceive"]
            ?: return null

        // For R8 horizontally-merged BroadcastReceiver classes (e.g. $r8$classId / a:I),
        // isolate only the onReceive branch belonging to this registration's receiverClassId.
        val scopedIndices = receiver.receiverClassId?.let { classId ->
            resolveMergedOnReceiveBranch(recvSmali, onReceive, classId)
        }

        val guard = inspectCallGraphForGuard(
            roots = listOf(onReceive),
            manifest = manifest,
            maxDepth = 2,
            rootAllowedIndices = scopedIndices
        )

        var readsPayload = false
        var launchesComponents = false
        val visited = mutableSetOf<String>()
        val queue = ArrayDeque<Pair<DexBackedMethod, Int>>()
        queue.add(onReceive to 0)
        visited.add(methodKey(onReceive))

        var processed = 0
        while (queue.isNotEmpty() && processed < 24) {
            val (method, depth) = queue.removeFirst()
            processed++
            val impl = method.implementation ?: continue
            val instrs = impl.instructions.toList()
            for ((idx, instr) in instrs.withIndex()) {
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
                    val target = resolveMethod(dc, mn, ref.parameterTypes)
                    if (target != null && visited.add(methodKey(target))) {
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
     * Resolve the exclusive instruction indices inside an R8 horizontally-merged
     * `BroadcastReceiver.onReceive` belonging to [classId].
     */
    private fun resolveMergedOnReceiveBranch(
        recvSmali: String,
        onReceive: DexBackedMethod,
        classId: Int
    ): Set<Int>? {
        val impl = onReceive.implementation ?: return null
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty()) return null

        val cls = classIndex[recvSmali] ?: return null
        // Identify I/B/S fields on recvSmali written in <init> (R8 discriminator field)
        val initDiscFields = mutableSetOf<String>()
        for (m in cls.methods) {
            if (m.name != "<init>") continue
            val mImpl = m.implementation ?: continue
            for (ins in mImpl.instructions) {
                if ((ins.opcode == Opcode.IPUT || ins.opcode == Opcode.IPUT_BYTE || ins.opcode == Opcode.IPUT_SHORT) &&
                    ins is ReferenceInstruction
                ) {
                    val fRef = ins.reference as? FieldReference ?: continue
                    if (fRef.definingClass == recvSmali && fRef.type in DISCRIMINATOR_TYPES) {
                        initDiscFields.add(fRef.name)
                    }
                }
            }
        }
        if (initDiscFields.isEmpty()) return null

        val cfg = MethodCFG(instrs, impl.tryBlocks)
        val cfgInts = cfg.computeIntRegisters()
        for ((i, ins) in instrs.withIndex()) {
            if ((ins.opcode == Opcode.IGET || ins.opcode == Opcode.IGET_BYTE || ins.opcode == Opcode.IGET_SHORT) &&
                ins is OneRegisterInstruction && ins is ReferenceInstruction
            ) {
                val fRef = ins.reference as? FieldReference ?: continue
                if (fRef.definingClass == recvSmali && fRef.name in initDiscFields) {
                    val dispatch = DexUtils.resolveIntDispatchBranches(instrs, cfg, i + 1, ins.registerA, cfgInts)
                    val branch = dispatch?.branchFor(classId)
                    if (!branch.isNullOrEmpty()) return branch
                }
            }
        }
        return null
    }

    // ==================== Call-Graph Runtime Guard Analysis ====================

    private fun inspectCallGraphForGuard(
        roots: List<DexBackedMethod>,
        manifest: ManifestAnalysis,
        maxDepth: Int = 4,
        rootAllowedIndices: Set<Int>? = null
    ): RuntimeGuardResult {
        val useCache = roots.size == 1 && rootAllowedIndices == null
        if (useCache) {
            val cacheKey = "${methodKey(roots[0])}|$maxDepth"
            methodGuardCache[cacheKey]?.let { return it }
        }

        val rootClasses = roots.map { it.definingClass }.toSet()
        val visited = mutableSetOf<String>()
        val queue = ArrayDeque<Pair<DexBackedMethod, Int>>()
        for (r in roots) {
            if (visited.add(methodKey(r))) queue.add(r to 0)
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
            val impl = method.implementation ?: continue
            val instrs = impl.instructions.toList()
            if (instrs.isEmpty()) continue

            var cfgStringsLazy: Array<Map<Int, String>?>? = null
            fun getCfgStrings(): Array<Map<Int, String>?> {
                cfgStringsLazy?.let { return it }
                return MethodCFG(instrs, impl.tryBlocks).computeStringRegisters().also { cfgStringsLazy = it }
            }

            val sameClassCallees = mutableListOf<DexBackedMethod>()
            val externalCallees = mutableListOf<DexBackedMethod>()

            for ((idx, instr) in instrs.withIndex()) {
                if (depth == 0 && rootAllowedIndices != null && idx !in rootAllowedIndices) continue
                if (instr !is ReferenceInstruction) continue
                when (val ref = instr.reference) {
                    is MethodReference -> {
                        val dc = ref.definingClass
                        val mn = ref.name

                        // 1a. Unconditional IPC caller permission checks (checkCallingPermission / enforceCallingPermission)
                        if (isDirectCallerPermissionCheck(dc, mn)) {
                            val permName = extractPermissionArg(idx, instr, ref, ::getCfgStrings)
                            if (permName != null) {
                                checkedPerms.add(permName)
                                if (!isNormalPermission(permName, manifest)) {
                                    hasDirectCallerNonNormalPerm = true
                                }
                            } else {
                                hasDirectCallerNonNormalPerm = true
                            }
                        } else if (isUidPidPermissionCheck(dc, mn)) {
                            // 1b. Explicit pid/uid or package permission checks: only guard callers when paired
                            // with a caller-identity source (so checkSelfPermission / myUid checks are excluded)
                            val permName = extractPermissionArg(idx, instr, ref, ::getCfgStrings)
                            if (permName != null) {
                                checkedPerms.add(permName)
                                if (!isNormalPermission(permName, manifest)) {
                                    hasUidPidNonNormalPerm = true
                                }
                            } else {
                                hasUidPidNonNormalPerm = true
                            }
                        }

                        // 2. Caller identity sources
                        if (isCallerIdentitySource(dc, mn)) {
                            hasCallerIdentitySource = true
                        }

                        // 3. Caller identity / certificate / UID verification APIs
                        if (isCallerVerificationApi(dc, mn)) {
                            hasCallerVerificationApi = true
                        }

                        // 4. Collect intra-APK callees (prioritizing same-class helpers over large utility call graphs)
                        if (depth < maxDepth && !isAndroidPlatformClass(dc)) {
                            val target = resolveMethod(dc, mn, ref.parameterTypes)
                            if (target != null && visited.add(methodKey(target))) {
                                if (target.definingClass == method.definingClass || target.definingClass in rootClasses) {
                                    sameClassCallees.add(target)
                                } else if (visited.size <= MAX_ENQUEUED_METHODS) {
                                    externalCallees.add(target)
                                }
                            }
                        }
                    }
                    is FieldReference -> {
                        // PackageInfo.signingInfo / PackageInfo.signatures used for cert verification
                        if (ref.definingClass == "Landroid/content/pm/PackageInfo;" &&
                            (ref.name == "signingInfo" || ref.name == "signatures")
                        ) {
                            hasCallerVerificationApi = true
                        }
                    }
                }
            }

            // Enqueue same-class helpers ahead of external callees so guard helpers in huge methods are never starved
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
        if (useCache) {
            methodGuardCache["${methodKey(roots[0])}|$maxDepth"] = result
        }
        return result
    }

    private fun extractPermissionArg(
        idx: Int,
        instr: Instruction,
        ref: MethodReference,
        getCfgStrings: () -> Array<Map<Int, String>?>
    ): String? {
        val isStatic = instr.opcode == Opcode.INVOKE_STATIC ||
            instr.opcode == Opcode.INVOKE_STATIC_RANGE
        val permParamIdx = ref.parameterTypes.indexOfFirst { it.toString() == "Ljava/lang/String;" }
        if (permParamIdx < 0) return null
        val word = DexUtils.paramIndexToWordPos(ref.parameterTypes, isStatic, permParamIdx)
        val reg = DexUtils.getArgReg(instr, word) ?: return null
        return getCfgStrings()[idx]?.get(reg)
    }

    /**
     * Trace the concrete `IBinder` / delegate / `Messenger` handler classes returned by
     * `Service.onBind(Intent)` (following field writes in `onCreate`/`<init>` and builder/factory
     * `build()` methods such as GMS `CommissioningService$Builder.build()`).
     */
    private fun collectBinderDelegateEntryMethods(
        serviceSmali: String,
        onBind: DexBackedMethod
    ): List<DexBackedMethod> {
        val impl = onBind.implementation ?: return emptyList()
        val instrs = impl.instructions.toList()

        val delegateClasses = linkedSetOf<String>()
        val readFields = linkedSetOf<String>() // "Lclass;->fieldName"

        for (instr in instrs) {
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
                        // Messenger(Handler) constructed directly inside onBind
                        collectNewInstancesInMethod(onBind, delegateClasses)
                    }
                }
            }
        }

        // For each field read in onBind, inspect writes to that field across the Service hierarchy
        if (readFields.isNotEmpty()) {
            val factoryMethods = mutableListOf<DexBackedMethod>()
            for (clsSmali in hierarchyUpTo(serviceSmali, SERVICE_STOP_TYPES)) {
                val cls = classIndex[clsSmali] ?: continue
                for (m in cls.methods) {
                    val mImpl = m.implementation ?: continue
                    val mInstrs = mImpl.instructions.toList()
                    val writesTarget = mInstrs.any { ins ->
                        (ins.opcode == Opcode.IPUT_OBJECT || ins.opcode == Opcode.SPUT_OBJECT) &&
                            ins is ReferenceInstruction &&
                            (ins.reference as? FieldReference)?.let { "${it.definingClass}->${it.name}" in readFields } == true
                    }
                    if (!writesTarget) continue

                    val cfg = MethodCFG(mInstrs, mImpl.tryBlocks)
                    for ((idx, ins) in mInstrs.withIndex()) {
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
                                            resolveMethod(prevRef.definingClass, prevRef.name, prevRef.parameterTypes)
                                                ?.let { factoryMethods.add(it) }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Inspect factory / builder methods (e.g. CommissioningService$Builder.build()) for concrete Binder classes
            for (factory in factoryMethods) {
                collectNewInstancesInMethod(factory, delegateClasses)
            }
        }

        // Collect all non-constructor methods on the resolved binder/delegate classes (and their Binder superclasses)
        val entryMethods = mutableListOf<DexBackedMethod>()
        val seenKeys = mutableSetOf<String>()
        for (clsType in delegateClasses) {
            for (cSmali in hierarchyUpTo(clsType, BINDER_STOP_TYPES)) {
                val cls = classIndex[cSmali] ?: continue
                for (m in cls.methods) {
                    if (m.name == "<init>" || m.name == "<clinit>" || m.implementation == null) continue
                    if (seenKeys.add(methodKey(m))) {
                        entryMethods.add(m)
                    }
                }
            }
        }
        return entryMethods
    }

    private fun collectNewInstancesInMethod(method: DexBackedMethod, out: MutableSet<String>) {
        val impl = method.implementation ?: return
        for (ins in impl.instructions) {
            if (ins.opcode == Opcode.NEW_INSTANCE && ins is ReferenceInstruction) {
                val type = (ins.reference as? TypeReference)?.type ?: continue
                if (!isAndroidPlatformClass(type)) out.add(type)
            }
        }
    }

    // ==================== Stub Detection & Helpers ====================

    /**
     * Returns true if a component lifecycle / IPC method is an unimplemented stub:
     * - Contains no `RETURN*` instruction at all (unconditionally throws `UnsupportedOperationException`
     *   / `SecurityException`), OR
     * - Trivially returns constant `0`/`null` with only null-check boilerplate (`Intrinsics.check*`,
     *   `Object.getClass()`).
     */
    internal fun isStubMethod(method: DexBackedMethod): Boolean {
        val impl = method.implementation ?: return true
        val instrs = impl.instructions.toList()
        if (instrs.isEmpty()) return true

        var hasReturn = false
        var hasNonTrivialWork = false
        for (ins in instrs) {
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
                    // Check below: non-zero int constant or non-exception new-instance counts as work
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

        // Unconditionally throws (no return path at all) -> stub
        if (!hasReturn) return true
        // Trivially returns 0 / null with no real logic -> stub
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
        definingClass in CONTEXT_PERMISSION_CLASSES ||
            definingClass in PERMISSION_CHECKER_CLASSES ||
            isSubclassOf(definingClass, "Landroid/content/Context;")

    private fun isDirectCallerPermissionCheck(definingClass: String, methodName: String): Boolean =
        isContextOrPermissionChecker(definingClass) &&
            methodName in DIRECT_CALLER_PERMISSION_METHODS

    private fun isUidPidPermissionCheck(definingClass: String, methodName: String): Boolean =
        (isContextOrPermissionChecker(definingClass) &&
            (methodName == "checkPermission" || methodName == "enforcePermission")) ||
            (definingClass == "Landroid/content/pm/PackageManager;" && methodName == "checkPermission")

    private fun isCallerIdentitySource(definingClass: String, methodName: String): Boolean =
        (definingClass == "Landroid/os/Binder;" &&
            (methodName == "getCallingUid" || methodName == "getCallingUidOrThrow" || methodName == "getCallingPid")) ||
            ((definingClass == "Landroid/content/ContentProvider;" || isSubclassOf(definingClass, "Landroid/content/ContentProvider;")) &&
                (methodName == "getCallingPackage" || methodName == "getCallingPackageUnchecked" || methodName == "getCallingAttributionSource")) ||
            ((definingClass == "Landroid/content/BroadcastReceiver;" || isSubclassOf(definingClass, "Landroid/content/BroadcastReceiver;")) &&
                (methodName == "getSentFromUid" || methodName == "getSentFromPackage")) ||
            (methodName == "getCallingUid" || methodName == "getCallingUidOrThrow")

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

    private fun resolveMethod(
        definingClass: String,
        name: String,
        paramTypes: List<CharSequence>
    ): DexBackedMethod? {
        var cur: String? = definingClass
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            val cls = classIndex[cur]
            if (cls != null) {
                val match = cls.methods.firstOrNull { m ->
                    m.name == name &&
                        m.parameterTypes.size == paramTypes.size &&
                        m.parameterTypes.zip(paramTypes).all { (a, b) -> a.toString() == b.toString() }
                }
                if (match != null) return match
            }
            cur = classHierarchy[cur]
        }
        return null
    }

    private fun isSubclassOf(className: String, ancestor: String): Boolean {
        var cur: String? = className
        val visited = mutableSetOf<String>()
        while (cur != null && visited.add(cur)) {
            if (cur == ancestor) return true
            cur = classHierarchy[cur]
        }
        return false
    }

    private fun isAndroidPlatformClass(type: String): Boolean =
        type.startsWith("Ljava/") ||
            type.startsWith("Ljavax/") ||
            type.startsWith("Landroid/") ||
            type.startsWith("Lkotlin/") ||
            type.startsWith("Lkotlinx/") ||
            type.startsWith("Ldalvik/")

    private fun methodKey(m: DexBackedMethod): String =
        "${m.definingClass}->${m.name}(${m.parameterTypes.joinToString("")})"

    private fun javaToSmali(javaName: String): String =
        if (javaName.startsWith("L") && javaName.endsWith(";")) javaName
        else "L${javaName.replace('.', '/')};"

    companion object {
        private const val MAX_VISITED_METHODS = 64
        private const val MAX_ENQUEUED_METHODS = 512

        /** Canonical impact-map lookup key accounting for R8 horizontally-merged receiver class IDs. */
        fun dynamicReceiverKey(rec: DynamicReceiverInfo): String? =
            rec.receiverClass?.let { cls ->
                if (rec.receiverClassId != null) "$cls#${rec.receiverClassId}" else cls
            }

        private val DISCRIMINATOR_TYPES = setOf("I", "B", "S")

        private val DIRECT_CALLER_PERMISSION_METHODS = setOf(
            "checkCallingPermission",
            "checkCallingOrSelfPermission",
            "enforceCallingPermission",
            "enforceCallingOrSelfPermission"
        )

        private val CONTEXT_PERMISSION_CLASSES = setOf(
            "Landroid/content/Context;",
            "Landroid/content/ContextWrapper;",
            "Landroid/view/ContextThemeWrapper;",
            "Landroid/app/Activity;",
            "Landroid/app/Service;",
            "Landroid/app/Application;",
            "Landroid/app/IntentService;",
            "Landroidx/appcompat/app/AppCompatActivity;",
            "Landroidx/fragment/app/FragmentActivity;",
            "Landroidx/activity/ComponentActivity;"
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
