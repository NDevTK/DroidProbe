package com.droidprobe.app.analysis.ir

import android.util.Log
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.AnnotationVisibility
import com.android.tools.smali.dexlib2.DexFileFactory
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.dexbacked.DexBackedClassDef
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.dexbacked.DexBackedMethod
import com.android.tools.smali.dexlib2.dexbacked.instruction.DexBackedInstruction
import com.android.tools.smali.dexlib2.iface.Annotation
import com.android.tools.smali.dexlib2.iface.instruction.DualReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodProtoReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.reference.TypeReference
import com.android.tools.smali.dexlib2.iface.value.AnnotationEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ArrayEncodedValue
import com.android.tools.smali.dexlib2.iface.value.BooleanEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ByteEncodedValue
import com.android.tools.smali.dexlib2.iface.value.CharEncodedValue
import com.android.tools.smali.dexlib2.iface.value.DoubleEncodedValue
import com.android.tools.smali.dexlib2.iface.value.EncodedValue
import com.android.tools.smali.dexlib2.iface.value.EnumEncodedValue
import com.android.tools.smali.dexlib2.iface.value.FloatEncodedValue
import com.android.tools.smali.dexlib2.iface.value.IntEncodedValue
import com.android.tools.smali.dexlib2.iface.value.LongEncodedValue
import com.android.tools.smali.dexlib2.iface.value.ShortEncodedValue
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.android.tools.smali.dexlib2.iface.value.TypeEncodedValue
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.File
import java.util.PriorityQueue
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

/**
 * Isolated `dexlib2` loader & dense `Int`-ID interner.
 *
 * This is the **ONLY** class in DroidProbe that imports `com.android.tools.smali.dexlib2.*`.
 * Every class, method, field, signature, and string is interned once into dense 0-based `Int` IDs,
 * and method bodies are decoded lazily into compact normalized [IrMethod] instances backed by a
 * bounded LRU cache so memory stays bounded on large multi-DEX / split APKs.
 */
class DexBytecodeSource private constructor(
    private val dexFiles: List<DexBackedDexFile>
) {
    // Dense intern tables
    private val strings = ArrayList<String>(4096)
    private val stringToId = HashMap<String, Int>(4096)

    private val sigs = ArrayList<String>(4096)
    private val sigToId = HashMap<String, Int>(4096)

    private val classes = ArrayList<IrClassMeta>(2048)
    private val classToId = HashMap<String, Int>(2048)
    private val dexClassIdList = ArrayList<Int>(2048)
    private val backedClasses = ArrayList<DexBackedClassDef?>(2048)
    private val classAnnotationsCache = HashMap<Int, List<IrAnnotation>>(128)
    private val annotationDefaultsCache = HashMap<Int, Map<String, Any?>>(64)
    private val methodThrowsCache = HashMap<Int, Array<String>>(128)
    private val classGenericSigCache = HashMap<Int, String>(128)
    private val methodGenericSigCache = HashMap<Int, String>(128)
    private val fieldGenericSigCache = HashMap<Long, String>(128)

    private val methods = ArrayList<IrMethodMeta>(8192)
    private val methodKeyToId = HashMap<Long, Int>(8192) // (classId << 32) | sigId
    private var methodSigIds = IntArray(8192)
    private val backedMethods = ArrayList<DexBackedMethod?>(8192)

    private val fields = ArrayList<IrFieldMeta>(4096)
    private val fieldKeyToId = HashMap<Long, Int>(4096) // (classId << 32) | nameStringId
    private val resolveFieldCache = HashMap<Int, Int>(4096)

    private val directSubtypes = HashMap<Int, MutableList<Int>>(1024)
    private val resolveMethodCache = HashMap<Long, Int>(4096)
    private val resolveMethodDetailedCache = HashMap<Long, MethodResolution>(4096)
    private val resolveImplsCache = HashMap<Long, IntArray>(1024)
    private val subclassCache = HashMap<Long, Boolean>(4096)
    private val clinitByClass = HashMap<Int, Int>(512)
    private val noArgInitByClass = HashMap<Int, Int>(1024)
    private val methodApproxSizeCache = HashMap<Int, Int>(1024)
    private val methodAlwaysThrowsCache = HashMap<Int, Boolean>(1024)
    private val methodDelegatesSameSigCache = HashMap<Int, Boolean>(1024)
    private val fieldAnnotationsCache = HashMap<Long, List<IrAnnotation>>(128)
    private val proxyFactoryIfacesCache = HashMap<Int, IntArray>(16)
    private val simplestInitCache = HashMap<Int, Int>(1024)
    private val proxyFactoryCallersCache = HashMap<Int, IntArray>(16)
    private val methodsReturningClassCache = HashMap<Int, IntArray>(32)
    private val dexSignalTables = java.util.IdentityHashMap<DexBackedDexFile, DexSignalTables>(8)

    private class DexSignalTables(
        val stringFlags: ByteArray,
        val methodFlags: ByteArray,
        val anyStringSignal: Boolean,
        val anyMethodSignal: Boolean
    )

    /** All DEX-defined class IDs (uniformly includes all bytecode in base + split APKs). */
    val dexClassIds: IntArray

    /** Bounded LRU cache of decoded [IrMethod]s (cache eviction only; re-decodable on demand). */
    private val irMethodCache = object : LinkedHashMap<Int, IrMethod>(512, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, IrMethod>?): Boolean =
            size > MAX_CACHED_IR_METHODS
    }

    init {
        val rawClassDefs = ArrayList<DexBackedClassDef>(2048)

        for (df in dexFiles) {
            for (cls in df.classes) {
                rawClassDefs.add(cls)
                internClassStub(cls.type, isDefinedInDex = true)
            }
        }

        // Pass 1: Build class hierarchy, method/field tables, runtime annotations, static encoded values
        // without decoding any bytecode instructions or parameter metadata yet.
        val seenDexClasses = HashSet<Int>(rawClassDefs.size * 2)
        for (cls in rawClassDefs) {
            val cid = internClassStub(cls.type, isDefinedInDex = true)
            if (!seenDexClasses.add(cid)) continue
            backedClasses[cid] = cls
            dexClassIdList.add(cid)

            val supId = cls.superclass?.let { internClassStub(it, isDefinedInDex = false) } ?: -1
            if (supId >= 0) {
                directSubtypes.getOrPut(supId) { ArrayList(2) }.add(cid)
            }
            val ifaceList = cls.interfaces
            val ifaceIds = if (ifaceList.isEmpty()) {
                EMPTY_INTS
            } else {
                IntArray(ifaceList.size) { idx ->
                    val iid = internClassStub(ifaceList[idx], isDefinedInDex = false)
                    directSubtypes.getOrPut(iid) { ArrayList(2) }.add(cid)
                    iid
                }
            }

            var staticInits: HashMap<Int, Any>? = null
            val clsFieldIds = ArrayList<Int>(4)
            for (f in cls.fields) {
                val isStatic = AccessFlags.STATIC.isSet(f.accessFlags)
                val fid = internField(
                    definingClass = cls.type,
                    name = f.name,
                    typeDesc = f.type,
                    isStatic = isStatic,
                    isFinal = AccessFlags.FINAL.isSet(f.accessFlags),
                    isDeclared = true,
                    accessFlags = f.accessFlags
                )
                clsFieldIds.add(fid)
                if (isStatic) {
                    f.initialValue?.let { decodeSimpleEncodedValue(it) }?.let { v ->
                        val m = staticInits ?: HashMap<Int, Any>(4).also { staticInits = it }
                        m[fid] = v
                    }
                }
            }

            val clsMethodIds = ArrayList<Int>(8)
            for (m in cls.methods) {
                val mid = internDexMethod(cid, m)
                clsMethodIds.add(mid)
                val meta = methods[mid]
                if (meta.hasImplementation) {
                    if (meta.name == "<clinit>") {
                        clinitByClass[cid] = mid
                    } else if (meta.name == "<init>" && meta.paramTypeIds.isEmpty()) {
                        noArgInitByClass[cid] = mid
                    }
                }
            }

            var hasTypeParams = false
            for (ann in cls.annotations) {
                if (ann.type == "Ldalvik/annotation/Signature;") {
                    for (el in ann.elements) {
                        if (el.name == "value") {
                            val arr = (el.value as? ArrayEncodedValue)?.value
                            val first = (arr?.firstOrNull() as? StringEncodedValue)?.value
                            if (first != null && first.startsWith("<")) hasTypeParams = true
                        }
                    }
                }
            }

            classes[cid] = IrClassMeta(
                classId = cid,
                descriptor = classes[cid].descriptor,
                isDefinedInDex = true,
                superClassId = supId,
                interfaceIds = ifaceIds,
                accessFlags = cls.accessFlags,
                methodIds = if (clsMethodIds.isEmpty()) EMPTY_INTS else clsMethodIds.toIntArray(),
                fieldIds = if (clsFieldIds.isEmpty()) EMPTY_INTS else clsFieldIds.toIntArray(),
                staticInitialValues = staticInits ?: emptyMap(),
                hasTypeParameters = hasTypeParams
            )
        }
        dexClassIds = dexClassIdList.toIntArray()
    }

    /** Streams every non-empty raw DEX string pool entry directly from backing DEX sections. */
    fun forEachRawDexString(action: (String) -> Unit) {
        for (df in dexFiles) {
            for (s in df.stringSection) {
                if (s.isNotEmpty()) action(s)
            }
        }
    }

    /** Lazily decodes parameter annotations for [methodId] on demand (e.g. Retrofit endpoints). */
    fun methodParamAnnotations(methodId: Int): Array<List<IrAnnotation>> {
        val m = backedMethods.getOrNull(methodId) ?: return EMPTY_PARAM_ANNOS
        val params = m.parameters
        if (params.isEmpty()) return EMPTY_PARAM_ANNOS
        return Array(params.size) { idx -> convertAnnotations(params[idx].annotations) }
    }

    /** Lazily decodes runtime-visible annotations on class [classId]. */
    fun classAnnotations(classId: Int): List<IrAnnotation> {
        classAnnotationsCache[classId]?.let { return it }
        val cls = backedClasses.getOrNull(classId)
        val result = if (cls == null) emptyList() else convertAnnotations(cls.annotations)
        classAnnotationsCache[classId] = result
        return result
    }

    /** Lazily decodes default member values declared via `dalvik.annotation.AnnotationDefault` on `@interface` [classId]. */
    fun annotationDefaults(classId: Int): Map<String, Any?> {
        annotationDefaultsCache[classId]?.let { return it }
        val cls = backedClasses.getOrNull(classId)
        var out: LinkedHashMap<String, Any?>? = null
        if (cls != null) {
            for (ann in cls.annotations) {
                if (ann.type == "Ldalvik/annotation/AnnotationDefault;") {
                    for (el in ann.elements) {
                        if (el.name == "value") {
                            val sub = el.value as? AnnotationEncodedValue ?: continue
                            val map = LinkedHashMap<String, Any?>(sub.elements.size)
                            for (subEl in sub.elements) {
                                map[subEl.name] = decodeAnnotationValue(subEl.value)
                            }
                            out = map
                        }
                    }
                }
            }
        }
        val result: Map<String, Any?> = out ?: emptyMap()
        annotationDefaultsCache[classId] = result
        return result
    }

    /** Lazily decodes declared checked exceptions from `dalvik.annotation.Throws` on method [methodId]. */
    fun methodThrowsDescriptors(methodId: Int): Array<String> {
        methodThrowsCache[methodId]?.let { return it }
        val m = backedMethods.getOrNull(methodId)
        var out: ArrayList<String>? = null
        if (m != null) {
            for (ann in m.annotations) {
                if (ann.type == "Ldalvik/annotation/Throws;") {
                    for (el in ann.elements) {
                        if (el.name == "value") {
                            val arr = (el.value as? ArrayEncodedValue)?.value ?: continue
                            val list = out ?: ArrayList<String>(arr.size).also { out = it }
                            for (item in arr) {
                                val t = (item as? TypeEncodedValue)?.value ?: continue
                                list.add(strings[internString(t)])
                            }
                        }
                    }
                }
            }
        }
        val result = out?.toTypedArray() ?: EMPTY_STRINGS
        methodThrowsCache[methodId] = result
        return result
    }

    /** Lazily decodes JVMS class generic signature from `dalvik.annotation.Signature` on class [classId]. */
    fun classGenericSignature(classId: Int): String? {
        classGenericSigCache[classId]?.let { return it.ifEmpty { null } }
        val cls = backedClasses.getOrNull(classId)
        val sig = if (cls != null) extractDalvikSignature(cls.annotations) else null
        classGenericSigCache[classId] = sig ?: ""
        return sig
    }

    /** Lazily decodes JVMS generic signature from `dalvik.annotation.Signature` on method [methodId]. */
    fun methodGenericSignature(methodId: Int): String? {
        methodGenericSigCache[methodId]?.let { return it.ifEmpty { null } }
        val m = backedMethods.getOrNull(methodId)
        val sig = if (m != null) extractDalvikSignature(m.annotations) else null
        methodGenericSigCache[methodId] = sig ?: ""
        return sig
    }

    /** Lazily decodes JVMS generic signature from `dalvik.annotation.Signature` on field [fieldName] of [classId]. */
    fun fieldGenericSignature(classId: Int, fieldName: String): String? {
        val key = packKey(classId, internString(fieldName))
        fieldGenericSigCache[key]?.let { return it.ifEmpty { null } }
        val cls = backedClasses.getOrNull(classId)
        var sig: String? = null
        if (cls != null) {
            for (f in cls.fields) {
                if (f.name == fieldName) {
                    sig = extractDalvikSignature(f.annotations)
                    break
                }
            }
        }
        fieldGenericSigCache[key] = sig ?: ""
        return sig
    }

    /** Lazily decodes runtime annotations on field [fieldName] of [classId]. */
    fun fieldAnnotations(classId: Int, fieldName: String): List<IrAnnotation> {
        val key = packKey(classId, internString(fieldName))
        fieldAnnotationsCache[key]?.let { return it }
        val cls = backedClasses.getOrNull(classId)
        var res: List<IrAnnotation> = emptyList()
        if (cls != null) {
            for (f in cls.fields) {
                if (f.name == fieldName) {
                    res = convertAnnotations(f.annotations)
                    break
                }
            }
        }
        fieldAnnotationsCache[key] = res
        return res
    }

    private fun extractDalvikSignature(annotations: Set<com.android.tools.smali.dexlib2.iface.Annotation>): String? {
        for (ann in annotations) {
            if (ann.type == "Ldalvik/annotation/Signature;") {
                for (el in ann.elements) {
                    if (el.name == "value") {
                        val arr = (el.value as? ArrayEncodedValue)?.value ?: continue
                        val sb = StringBuilder(arr.size * 8)
                        for (item in arr) {
                            val s = (item as? StringEncodedValue)?.value ?: continue
                            sb.append(s)
                        }
                        if (sb.isNotEmpty()) return sb.toString()
                    }
                }
            }
        }
        return null
    }

    private fun setMethodSigId(methodId: Int, sigId: Int) {
        if (methodId >= methodSigIds.size) {
            var newSize = methodSigIds.size * 2
            while (newSize <= methodId) newSize *= 2
            methodSigIds = methodSigIds.copyOf(newSize)
        }
        methodSigIds[methodId] = sigId
    }

    // ==================== Interning ====================

    fun internString(value: String): Int =
        stringToId.getOrPut(value) {
            val id = strings.size
            strings.add(value)
            id
        }

    fun stringValue(stringId: Int): String = strings[stringId]

    fun internSignature(name: String, params: List<CharSequence>, retType: String): Int {
        val sb = StringBuilder(name.length + params.size * 12 + retType.length + 2)
        sb.append(name).append('(')
        for (p in params) sb.append(p)
        sb.append(')').append(retType)
        val sig = sb.toString()
        return sigToId.getOrPut(sig) {
            val id = sigs.size
            sigs.add(sig)
            id
        }
    }

    private fun internClassStub(descriptor: String, isDefinedInDex: Boolean): Int {
        val existing = classToId[descriptor]
        if (existing != null) {
            if (isDefinedInDex && !classes[existing].isDefinedInDex) {
                classes[existing] = IrClassMeta(
                    classId = existing,
                    descriptor = classes[existing].descriptor,
                    isDefinedInDex = true,
                    superClassId = -1,
                    interfaceIds = EMPTY_INTS,
                    accessFlags = 0,
                    methodIds = EMPTY_INTS,
                    fieldIds = EMPTY_INTS,
                    staticInitialValues = emptyMap()
                )
            }
            return existing
        }
        val supId = if (!isDefinedInDex) {
            BOOTCLASSPATH_SUPER[descriptor]?.let { internClassStub(it, false) } ?: -1
        } else -1
        val id = classes.size
        classToId[descriptor] = id
        backedClasses.add(null)
        classes.add(
            IrClassMeta(
                classId = id,
                descriptor = descriptor,
                isDefinedInDex = isDefinedInDex,
                superClassId = supId,
                interfaceIds = EMPTY_INTS,
                accessFlags = 0,
                methodIds = EMPTY_INTS,
                fieldIds = EMPTY_INTS,
                staticInitialValues = emptyMap()
            )
        )
        return id
    }

    private fun internDexMethod(classId: Int, m: DexBackedMethod): Int {
        val mName = strings[internString(m.name)]
        val pTypes = m.parameterTypes
        val retType = m.returnType
        val sigId = internSignature(mName, pTypes, retType)
        val packed = packKey(classId, sigId)
        val existing = methodKeyToId[packed]
        val paramIds: IntArray
        val paramDescs: Array<String>
        if (pTypes.isEmpty()) {
            paramIds = EMPTY_INTS
            paramDescs = EMPTY_STRINGS
        } else {
            paramIds = IntArray(pTypes.size)
            paramDescs = Array(pTypes.size) { i ->
                val pid = internClassStub(pTypes[i].toString(), false)
                paramIds[i] = pid
                classes[pid].descriptor
            }
        }
        val retId = internClassStub(retType, false)
        val hasImpl = m.implementation != null
        val annos = convertAnnotations(m.annotations)
        val meta = IrMethodMeta(
            methodId = existing ?: methods.size,
            definingClassId = classId,
            name = mName,
            paramTypeIds = paramIds,
            paramDescriptors = paramDescs,
            returnTypeId = retId,
            returnDescriptor = classes[retId].descriptor,
            signature = sigs[sigId],
            isStatic = AccessFlags.STATIC.isSet(m.accessFlags),
            isPublic = AccessFlags.PUBLIC.isSet(m.accessFlags),
            isAbstract = AccessFlags.ABSTRACT.isSet(m.accessFlags),
            hasImplementation = hasImpl,
            annotations = annos,
            accessFlags = m.accessFlags,
            isDeclared = true
        )
        val id = if (existing != null) {
            methods[existing] = meta
            if (hasImpl || annos.isNotEmpty()) backedMethods[existing] = m
            existing
        } else {
            val newId = methods.size
            methods.add(meta)
            backedMethods.add(if (hasImpl || annos.isNotEmpty()) m else null)
            methodKeyToId[packed] = newId
            setMethodSigId(newId, sigId)
            newId
        }
        return id
    }

    fun internMethodDescriptor(
        ownerDesc: String,
        name: String,
        paramDescsList: List<String>,
        retDesc: String
    ): Int {
        val cid = internClassStub(ownerDesc, false)
        val mName = strings[internString(name)]
        val sigId = internSignature(mName, paramDescsList, retDesc)
        val packed = packKey(cid, sigId)
        methodKeyToId[packed]?.let { return it }

        val id = methods.size
        val paramIds: IntArray
        val paramDescs: Array<String>
        if (paramDescsList.isEmpty()) {
            paramIds = EMPTY_INTS
            paramDescs = EMPTY_STRINGS
        } else {
            paramIds = IntArray(paramDescsList.size)
            paramDescs = Array(paramDescsList.size) { i ->
                val pid = internClassStub(paramDescsList[i], false)
                paramIds[i] = pid
                classes[pid].descriptor
            }
        }
        val retId = internClassStub(retDesc, false)
        methods.add(
            IrMethodMeta(
                methodId = id,
                definingClassId = cid,
                name = mName,
                paramTypeIds = paramIds,
                paramDescriptors = paramDescs,
                returnTypeId = retId,
                returnDescriptor = classes[retId].descriptor,
                signature = sigs[sigId],
                isStatic = false,
                isPublic = true,
                isAbstract = false,
                hasImplementation = false,
                annotations = emptyList(),
                accessFlags = 0,
                isDeclared = false
            )
        )
        backedMethods.add(null)
        methodKeyToId[packed] = id
        setMethodSigId(id, sigId)
        return id
    }

    private fun internMethodRef(ref: MethodReference): Int {
        val cid = internClassStub(ref.definingClass, false)
        val mName = strings[internString(ref.name)]
        val pTypes = ref.parameterTypes
        val retType = ref.returnType
        val sigId = internSignature(mName, pTypes, retType)
        val packed = packKey(cid, sigId)
        methodKeyToId[packed]?.let { return it }

        val id = methods.size
        val paramIds: IntArray
        val paramDescs: Array<String>
        if (pTypes.isEmpty()) {
            paramIds = EMPTY_INTS
            paramDescs = EMPTY_STRINGS
        } else {
            paramIds = IntArray(pTypes.size)
            paramDescs = Array(pTypes.size) { i ->
                val pid = internClassStub(pTypes[i].toString(), false)
                paramIds[i] = pid
                classes[pid].descriptor
            }
        }
        val retId = internClassStub(retType, false)
        methods.add(
            IrMethodMeta(
                methodId = id,
                definingClassId = cid,
                name = mName,
                paramTypeIds = paramIds,
                paramDescriptors = paramDescs,
                returnTypeId = retId,
                returnDescriptor = classes[retId].descriptor,
                signature = sigs[sigId],
                isStatic = false,
                isPublic = true,
                isAbstract = false,
                hasImplementation = false,
                annotations = emptyList(),
                accessFlags = 0,
                isDeclared = false
            )
        )
        backedMethods.add(null)
        methodKeyToId[packed] = id
        setMethodSigId(id, sigId)
        return id
    }

    private fun internField(
        definingClass: String,
        name: String,
        typeDesc: String,
        isStatic: Boolean,
        isFinal: Boolean,
        isDeclared: Boolean = false,
        accessFlags: Int = 0
    ): Int {
        val cid = internClassStub(definingClass, false)
        val nameId = internString(name)
        val internedName = strings[nameId]
        val packed = packKey(cid, nameId)
        val existing = fieldKeyToId[packed]
        if (existing != null) {
            val prev = fields[existing]
            if (!prev.isDeclared && (isDeclared || (!prev.isStatic && isStatic))) {
                fields[existing] = IrFieldMeta(
                    existing, cid, internedName, prev.typeId, prev.typeDescriptor,
                    if (isDeclared) isStatic else (isStatic || prev.isStatic),
                    if (isDeclared) isFinal else (isFinal || prev.isFinal),
                    isDeclared,
                    if (isDeclared) accessFlags else prev.accessFlags
                )
            }
            return existing
        }
        val id = fields.size
        val typeId = internClassStub(typeDesc, false)
        fields.add(IrFieldMeta(id, cid, internedName, typeId, classes[typeId].descriptor, isStatic, isFinal, isDeclared, accessFlags))
        fieldKeyToId[packed] = id
        return id
    }

    private fun internFieldRef(ref: FieldReference, isStatic: Boolean): Int =
        internField(ref.definingClass, ref.name, ref.type, isStatic = isStatic, isFinal = false, isDeclared = false)

    // ==================== Metadata & Hierarchy Queries ====================

    fun classCount(): Int = classes.size
    fun methodCount(): Int = methods.size
    fun fieldCount(): Int = fields.size

    fun classIdOf(descriptor: String): Int = classToId[descriptor] ?: -1
    fun internClassId(descriptor: String): Int = internClassStub(descriptor, isDefinedInDex = false)
    fun classMeta(classId: Int): IrClassMeta = classes[classId]
    fun classDescriptor(classId: Int): String = classes[classId].descriptor
    fun isDefinedInDex(classId: Int): Boolean = classId in classes.indices && classes[classId].isDefinedInDex

    fun methodMeta(methodId: Int): IrMethodMeta = methods[methodId]
    fun methodSigId(methodId: Int): Int = if (methodId in 0 until methods.size) methodSigIds[methodId] else -1
    fun fieldMeta(fieldId: Int): IrFieldMeta = fields[fieldId]
    fun fieldIdOf(classId: Int, fieldName: String): Int {
        val nid = stringToId[fieldName] ?: return -1
        return fieldKeyToId[packKey(classId, nid)] ?: -1
    }

    /**
     * Resolves a field reference to the canonical `fieldId` on the class/interface that actually
     * declares it (JLS §5.4.3.2 / Dalvik field resolution). Ensures subclass references such as
     * `SubActivity.imei` and superclass references `BaseActivity.imei` map to the exact same ID.
     */
    fun resolveField(fieldId: Int): Int {
        if (fieldId !in fields.indices) return fieldId
        if (fields[fieldId].isDeclared) return fieldId
        resolveFieldCache[fieldId]?.let { return it }
        val meta = fields[fieldId]
        val nid = stringToId[meta.name] ?: return fieldId
        val visited = HashSet<Int>(8)
        var cur = meta.definingClassId
        while (cur in classes.indices && visited.add(cur)) {
            val candidate = fieldKeyToId[packKey(cur, nid)]
            if (candidate != null && fields[candidate].isDeclared) {
                resolveFieldCache[fieldId] = candidate
                return candidate
            }
            cur = classes[cur].superClassId
        }
        // Check interfaces if not found on superclass chain
        val queue = PriorityQueue<Pair<Int, Int>>(compareBy<Pair<Int, Int>> { it.first }.thenBy { it.second })
        visited.clear()
        if (meta.definingClassId in classes.indices) {
            visited.add(meta.definingClassId)
            queue.add(0 to meta.definingClassId)
        }
        while (queue.isNotEmpty()) {
            val (d, cid) = queue.poll()!!
            for (iface in classes[cid].interfaceIds) {
                val candidate = fieldKeyToId[packKey(iface, nid)]
                if (candidate != null && fields[candidate].isDeclared) {
                    resolveFieldCache[fieldId] = candidate
                    return candidate
                }
                if (visited.add(iface)) queue.add((d + 1) to iface)
            }
            val sup = classes[cid].superClassId
            if (sup in classes.indices && visited.add(sup)) queue.add((d + 1) to sup)
        }
        resolveFieldCache[fieldId] = fieldId
        return fieldId
    }

    fun getClinitMethodId(classId: Int): Int = clinitByClass[classId] ?: -1
    fun getNoArgInitMethodId(classId: Int): Int = noArgInitByClass[classId] ?: -1

    /**
     * Returns the 0-arg `<init>()` of [classId] if present, otherwise the simplest non-synthetic
     * parameterized `<init>(...)` (preferring non-default-marker constructors with fewest params,
     * then fewest bytecode instructions). Used so classes without a 0-arg constructor still run
     * their field initializers (e.g., `new ConcurrentHashMap()`, `by lazy { ... }`, sentinels).
     */
    fun getSimplestInitMethodId(classId: Int): Int {
        noArgInitByClass[classId]?.let { return it }
        simplestInitCache[classId]?.let { return it }
        if (classId !in classes.indices || !classes[classId].isDefinedInDex) return -1
        var bestMid = -1
        var bestIsSynth = true
        var bestParams = Int.MAX_VALUE
        var bestInstrs = Int.MAX_VALUE
        for (mid in classes[classId].methodIds) {
            val m = methods[mid]
            if (!m.isConstructor || !m.hasImplementation) continue
            val isSynth = (m.accessFlags and 0x1000) != 0 ||
                m.paramDescriptors.any { it == "Lkotlin/jvm/internal/DefaultConstructorMarker;" }
            val pCount = m.paramDescriptors.size
            val instrs = methodApproxInstructionCount(mid)
            val better = when {
                bestMid < 0 -> true
                !isSynth && bestIsSynth -> true
                isSynth && !bestIsSynth -> false
                pCount != bestParams -> pCount < bestParams
                else -> instrs < bestInstrs
            }
            if (better) {
                bestMid = mid
                bestIsSynth = isSynth
                bestParams = pCount
                bestInstrs = instrs
            }
        }
        simplestInitCache[classId] = bestMid
        return bestMid
    }

    fun directSubtypeIds(classId: Int): List<Int> = directSubtypes[classId] ?: emptyList()

    /** Checks whether [classId] is equal to or inherits/implements [ancestorDescriptor] via PriorityQueue BFS. */
    fun isSubclassOf(classId: Int, ancestorDescriptor: String): Boolean {
        if (classId !in classes.indices) return false
        if (classes[classId].descriptor == ancestorDescriptor) return true
        val ancId = classToId[ancestorDescriptor] ?: return false
        return isSubclassOfId(classId, ancId)
    }

    fun isSubclassOfId(classId: Int, ancestorId: Int): Boolean {
        if (classId == ancestorId) return true
        if (classId !in classes.indices || ancestorId !in classes.indices) return false
        val subDesc = classes[classId].descriptor
        val ancDesc = classes[ancestorId].descriptor
        if (ancDesc == "Ljava/lang/Object;") {
            return subDesc.startsWith("L") || subDesc.startsWith("[")
        }
        val cacheKey = packKey(classId, ancestorId)
        subclassCache[cacheKey]?.let { return it }

        val found: Boolean = if (subDesc.startsWith("[")) {
            when {
                ancDesc == "Ljava/lang/Cloneable;" || ancDesc == "Ljava/io/Serializable;" -> true
                ancDesc.startsWith("[") -> {
                    val subComp = subDesc.substring(1)
                    val ancComp = ancDesc.substring(1)
                    if (subComp == ancComp) {
                        true
                    } else if (subComp.length == 1 || ancComp.length == 1) {
                        false
                    } else {
                        val sc = internClassStub(subComp, false)
                        val ac = internClassStub(ancComp, false)
                        isSubclassOfId(sc, ac)
                    }
                }
                else -> false
            }
        } else if (ancDesc.startsWith("[")) {
            false
        } else {
            val visited = HashSet<Int>(8)
            val queue = PriorityQueue<Pair<Int, Int>>(compareBy<Pair<Int, Int>> { it.first }.thenBy { it.second })
            visited.add(classId)
            queue.add(0 to classId)
            var hit = false
            while (queue.isNotEmpty()) {
                val (depth, cur) = queue.poll()!!
                val meta = classes[cur]
                val sup = meta.superClassId
                if (sup == ancestorId) {
                    hit = true
                    break
                }
                if (sup >= 0 && visited.add(sup)) queue.add((depth + 1) to sup)
                for (iface in meta.interfaceIds) {
                    if (iface == ancestorId) {
                        hit = true
                        break
                    }
                    if (visited.add(iface)) queue.add((depth + 1) to iface)
                }
                if (!meta.isDefinedInDex) {
                    if (!classes[ancestorId].isDefinedInDex &&
                        meta.descriptor != "Ljava/lang/Object;" &&
                        isBootClassAssignableTo(meta.descriptor, ancDesc)
                    ) {
                        hit = true
                        break
                    }
                    val bootIfaces = BOOTCLASSPATH_INTERFACES[meta.descriptor]
                    if (bootIfaces != null) {
                        for (biDesc in bootIfaces) {
                            val bi = classToId[biDesc] ?: continue
                            if (bi == ancestorId) {
                                hit = true
                                break
                            }
                            if (visited.add(bi)) queue.add((depth + 1) to bi)
                        }
                    }
                }
                if (hit) break
            }
            hit
        }
        subclassCache[cacheKey] = found
        return found
    }

    /** Collects all ancestor class & interface IDs (depth-ordered via PriorityQueue). */
    fun ancestorIds(classId: Int): IntArray {
        if (classId !in classes.indices) return EMPTY_INTS
        val out = ArrayList<Int>(4)
        val visited = HashSet<Int>(8)
        val queue = PriorityQueue<Pair<Int, Int>>(compareBy<Pair<Int, Int>> { it.first }.thenBy { it.second })
        visited.add(classId)
        queue.add(0 to classId)
        while (queue.isNotEmpty()) {
            val (depth, cur) = queue.poll()!!
            val meta = classes[cur]
            val sup = meta.superClassId
            if (sup >= 0 && visited.add(sup)) {
                out.add(sup)
                queue.add((depth + 1) to sup)
            }
            for (iface in meta.interfaceIds) {
                if (visited.add(iface)) {
                    out.add(iface)
                    queue.add((depth + 1) to iface)
                }
            }
        }
        return out.toIntArray()
    }

    /** Returns true if [classId] extends or implements any external bootclasspath class/interface (other than Object). */
    fun hasExternalAncestorOrInterface(classId: Int): Boolean {
        if (classId !in classes.indices) return true
        val objId = classToId["Ljava/lang/Object;"] ?: -2
        val visited = HashSet<Int>(8)
        val queue = PriorityQueue<Pair<Int, Int>>(compareBy<Pair<Int, Int>> { it.first }.thenBy { it.second })
        visited.add(classId)
        queue.add(0 to classId)
        while (queue.isNotEmpty()) {
            val (depth, cur) = queue.poll()!!
            val meta = classes[cur]
            val sup = meta.superClassId
            if (sup >= 0 && sup != objId) {
                if (!classes[sup].isDefinedInDex) return true
                if (visited.add(sup)) queue.add((depth + 1) to sup)
            }
            for (iface in meta.interfaceIds) {
                if (!classes[iface].isDefinedInDex) return true
                if (visited.add(iface)) queue.add((depth + 1) to iface)
            }
        }
        return false
    }

    /**
     * Resolves a concrete DEX method ID for `(startClassId, sigId)` walking superclasses first,
     * and devirtualizing unique non-Binder-proxy concrete subtype implementations for abstract/interface calls.
     */
    fun hasDexSubtypes(classId: Int): Boolean = directSubtypes[classId]?.isNotEmpty() == true

    sealed interface MethodResolution {
        data class Concrete(val methodId: Int) : MethodResolution
        data object Abstract : MethodResolution
        data object Native : MethodResolution
        data object ConflictingDefaults : MethodResolution
        data object IncompatibleStatic : MethodResolution
        data object NotFound : MethodResolution
    }

    /**
     * Exact JVMS §5.4.3.3 / §5.4.3.4 & ART/Dalvik method resolution with maximally-specific
     * superinterface default-method selection, distinguishing concrete, abstract, native,
     * conflicting default, and static/instance mismatches.
     */
    fun resolveMethodDetailed(
        startClassId: Int,
        sigId: Int,
        isInterfaceStart: Boolean = false,
        wantStatic: Boolean = false
    ): MethodResolution {
        if (startClassId !in classes.indices || sigId !in sigs.indices) return MethodResolution.NotFound
        val cacheKey = (startClassId.toLong() shl 32) or
            (sigId.toLong() and 0x3FFFFFFFL) or
            (if (isInterfaceStart) 1L shl 30 else 0L) or
            (if (wantStatic) 1L shl 31 else 0L)
        resolveMethodDetailedCache[cacheKey]?.let { return it }
        val computed = computeResolveMethodDetailed(startClassId, sigId, isInterfaceStart, wantStatic)
        resolveMethodDetailedCache[cacheKey] = computed
        return computed
    }

    private fun computeResolveMethodDetailed(
        startClassId: Int,
        sigId: Int,
        isInterfaceStart: Boolean,
        wantStatic: Boolean
    ): MethodResolution {
        val superChain = ArrayList<Int>(4)
        var hasNonObjectBootSuper = false
        if (!isInterfaceStart) {
            var cur = startClassId
            val visited = HashSet<Int>(4)
            while (cur >= 0 && visited.add(cur)) {
                superChain.add(cur)
                val cMeta = classes[cur]
                if (!cMeta.isDefinedInDex && cMeta.descriptor != "Ljava/lang/Object;") {
                    hasNonObjectBootSuper = true
                }
                val mid = methodKeyToId[packKey(cur, sigId)]
                if (mid != null && methods[mid].isDeclared) {
                    val mm = methods[mid]
                    if (wantStatic != mm.isStatic) return MethodResolution.IncompatibleStatic
                    if (mm.isNative) return MethodResolution.Native
                    if (mm.isAbstract) return MethodResolution.Abstract
                    if (mm.hasImplementation) return MethodResolution.Concrete(mid)
                }
                cur = cMeta.superClassId
            }
            if (wantStatic) return MethodResolution.NotFound
            if (sigs[sigId] in OBJECT_PUBLIC_METHOD_SIGS) return MethodResolution.NotFound
        } else if (wantStatic) {
            val mid = methodKeyToId[packKey(startClassId, sigId)]
            if (mid != null && methods[mid].isDeclared) {
                val mm = methods[mid]
                if (!mm.isStatic) return MethodResolution.IncompatibleStatic
                if (mm.isNative) return MethodResolution.Native
                if (mm.isAbstract) return MethodResolution.Abstract
                if (mm.hasImplementation) return MethodResolution.Concrete(mid)
            }
            return MethodResolution.NotFound
        }

        // Walk superinterfaces (or start interface itself for interface invoke-super)
        val ifaceQueue = PriorityQueue<Pair<Int, Int>>(compareBy<Pair<Int, Int>> { it.first }.thenBy { it.second })
        val seenIface = HashSet<Int>(8)
        if (isInterfaceStart) {
            seenIface.add(startClassId)
            ifaceQueue.add(0 to startClassId)
        } else {
            for (clsId in superChain) {
                for (ifaceId in classes[clsId].interfaceIds) {
                    if (seenIface.add(ifaceId)) ifaceQueue.add(0 to ifaceId)
                }
            }
        }
        val declaring = ArrayList<Pair<Int, Int>>(4)
        while (ifaceQueue.isNotEmpty()) {
            val (depth, ifaceId) = ifaceQueue.poll()!!
            val mid = methodKeyToId[packKey(ifaceId, sigId)]
            if (mid != null && methods[mid].isDeclared && !methods[mid].isStatic && !methods[mid].isPrivate) {
                declaring.add(ifaceId to mid)
            }
            for (parentIface in classes[ifaceId].interfaceIds) {
                if (seenIface.add(parentIface)) ifaceQueue.add((depth + 1) to parentIface)
            }
        }
        if (declaring.isEmpty()) return MethodResolution.NotFound

        var nonAbstractCount = 0
        var chosenMid = -1
        for (i in declaring.indices) {
            val (ifaceI, midI) = declaring[i]
            var shadowed = false
            for (j in declaring.indices) {
                if (i == j) continue
                val ifaceJ = declaring[j].first
                if (ifaceJ != ifaceI && isSubclassOfId(ifaceJ, ifaceI)) {
                    shadowed = true
                    break
                }
            }
            if (!shadowed) {
                val mm = methods[midI]
                if (!mm.isAbstract) {
                    nonAbstractCount++
                    chosenMid = midI
                }
            }
        }
        return when {
            nonAbstractCount > 1 -> MethodResolution.ConflictingDefaults
            nonAbstractCount == 1 -> {
                val mm = methods[chosenMid]
                when {
                    mm.isNative -> MethodResolution.Native
                    mm.hasImplementation -> MethodResolution.Concrete(chosenMid)
                    else -> if (hasNonObjectBootSuper) MethodResolution.NotFound else MethodResolution.Abstract
                }
            }
            else -> if (hasNonObjectBootSuper) MethodResolution.NotFound else MethodResolution.Abstract
        }
    }

    fun resolveConcreteMethod(startClassId: Int, sigId: Int): Int {
        if (startClassId !in classes.indices || sigId < 0) return -1
        val key = packKey(startClassId, sigId)
        resolveMethodCache[key]?.let { return it }
        val isIface = (classes[startClassId].accessFlags and 0x0200) != 0
        val res = resolveMethodDetailed(startClassId, sigId, isInterfaceStart = isIface, wantStatic = false)
        val found = (res as? MethodResolution.Concrete)?.methodId ?: -1
        resolveMethodCache[key] = found
        return found
    }

    /** Resolves ALL concrete non-Binder-proxy DEX implementations for `(startClassId, sigId)`. */
    fun resolveAllConcreteImplementations(startClassId: Int, sigId: Int): IntArray {
        if (startClassId !in classes.indices || sigId < 0) return EMPTY_INTS
        val key = packKey(startClassId, sigId)
        resolveImplsCache[key]?.let { return it }

        val direct = resolveConcreteMethod(startClassId, sigId)
        if (direct >= 0 && classes[methods[direct].definingClassId].isDefinedInDex) {
            // If startClassId itself (or a superclass) has a concrete implementation, check for concrete overrides too
            val results = ArrayList<Int>(4)
            val seen = HashSet<Int>(8)
            if (seen.add(direct)) results.add(direct)
            val queue = PriorityQueue<Pair<Int, Int>>(compareBy<Pair<Int, Int>> { it.first }.thenBy { it.second })
            val seenSub = HashSet<Int>(8)
            seenSub.add(startClassId)
            directSubtypes[startClassId]?.forEach { if (seenSub.add(it)) queue.add(1 to it) }
            while (queue.isNotEmpty()) {
                val (depth, subId) = queue.poll()!!
                val mid = methodKeyToId[packKey(subId, sigId)]
                if (mid != null && methods[mid].hasImplementation && !isBinderTransactProxy(mid) && seen.add(mid)) {
                    results.add(mid)
                }
                directSubtypes[subId]?.forEach { if (seenSub.add(it)) queue.add((depth + 1) to it) }
            }
            return results.toIntArray().also { resolveImplsCache[key] = it }
        }

        if (!classes[startClassId].isDefinedInDex) {
            return EMPTY_INTS.also { resolveImplsCache[key] = it }
        }

        val matches = ArrayList<Int>(4)
        val seen = HashSet<Int>(8)
        val queue = PriorityQueue<Pair<Int, Int>>(compareBy<Pair<Int, Int>> { it.first }.thenBy { it.second })
        val seenSub = HashSet<Int>(8)
        seenSub.add(startClassId)
        directSubtypes[startClassId]?.forEach { if (seenSub.add(it)) queue.add(1 to it) }
        while (queue.isNotEmpty()) {
            val (depth, subId) = queue.poll()!!
            val mid = methodKeyToId[packKey(subId, sigId)]
            if (mid != null && methods[mid].hasImplementation && !isBinderTransactProxy(mid) && seen.add(mid)) {
                matches.add(mid)
            }
            directSubtypes[subId]?.forEach { if (seenSub.add(it)) queue.add((depth + 1) to it) }
        }
        return (if (matches.isEmpty()) EMPTY_INTS else matches.toIntArray()).also { resolveImplsCache[key] = it }
    }

    /** Looks up a method ID on [classId] (walking superclasses) by name and exact parameter count (for reflection). */
    fun findMethodsByName(classId: Int, name: String): IntArray {
        if (classId !in classes.indices) return EMPTY_INTS
        val out = ArrayList<Int>(2)
        var cur = classId
        val visited = HashSet<Int>(4)
        while (cur >= 0 && visited.add(cur)) {
            val meta = classes[cur]
            for (mid in meta.methodIds) {
                val mm = methods[mid]
                if (mm.name == name && mm.hasImplementation) out.add(mid)
            }
            cur = meta.superClassId
        }
        return if (out.isEmpty()) EMPTY_INTS else out.toIntArray()
    }

    private fun isBinderTransactProxy(methodId: Int): Boolean {
        val m = backedMethods.getOrNull(methodId) ?: return false
        val impl = m.implementation ?: return false
        for (ins in impl.instructions) {
            val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
            if (r.definingClass == "Landroid/os/IBinder;" && r.name == "transact") return true
        }
        return false
    }

    private fun signalTablesFor(df: DexBackedDexFile): DexSignalTables {
        dexSignalTables[df]?.let { return it }
        val strSection = df.stringSection
        val sFlags = ByteArray(strSection.size)
        var anyStr = false
        for (i in 0 until strSection.size) {
            val s = strSection[i]
            val f = when {
                isHttpUrlLiteral(s) -> SIGNAL_HTTP_URL
                isRelativeApiPathLiteral(s) -> SIGNAL_API_PATH
                else -> 0
            }
            if (f != 0) {
                sFlags[i] = f.toByte()
                anyStr = true
            }
        }
        val typeSection = df.typeSection
        // Type tags: 1 = direct boot net, 2 = Proxy, 3 = direct URI/JSON, 4 = android.net.Uri
        val typeTag = ByteArray(typeSection.size)
        var anyTypeHit = false
        for (i in 0 until typeSection.size) {
            val td = typeSection[i]
            val tag = when (td) {
                "Ljava/net/URL;",
                "Ljava/net/URLConnection;",
                "Ljava/net/HttpURLConnection;",
                "Ljavax/net/ssl/HttpsURLConnection;",
                "Ljava/net/Socket;",
                "Ljavax/net/ssl/SSLSocket;" -> 1
                "Ljava/lang/reflect/Proxy;" -> 2
                "Ljava/net/URI;",
                "Landroid/util/JsonWriter;",
                "Landroid/net/Uri\$Builder;" -> 3
                "Landroid/net/Uri;" -> 4
                else -> if (td.startsWith("Lorg/apache/http/") && !isDefinedInDex(classIdOf(td))) 1 else 0
            }
            if (tag != 0) {
                typeTag[i] = tag.toByte()
                anyTypeHit = true
            }
        }
        val methSection = df.methodSection
        val mFlags = ByteArray(methSection.size)
        var anyMeth = false
        if (anyTypeHit) {
            val buf = df.buffer
            for (i in 0 until methSection.size) {
                val off = methSection.getOffset(i)
                val classIdx = buf.readUshort(off)
                if (classIdx !in typeTag.indices) continue
                val tag = typeTag[classIdx].toInt()
                if (tag == 0) continue
                val f = when (tag) {
                    1 -> SIGNAL_BOOT_NET
                    2 -> {
                        val nameIdx = buf.readSmallUint(off + 4)
                        if (nameIdx in 0 until strSection.size && strSection[nameIdx] == "newProxyInstance") SIGNAL_BOOT_NET else 0
                    }
                    3 -> SIGNAL_URI_OR_JSON
                    4 -> {
                        val nameIdx = buf.readSmallUint(off + 4)
                        if (nameIdx in 0 until strSection.size && strSection[nameIdx] == "parse") SIGNAL_URI_OR_JSON else 0
                    }
                    else -> 0
                }
                if (f != 0) {
                    mFlags[i] = f.toByte()
                    anyMeth = true
                }
            }
        }
        return DexSignalTables(sFlags, mFlags, anyStr, anyMeth).also { dexSignalTables[df] = it }
    }

    /**
     * Pure-bytecode scheduling signal applied uniformly to all DEX methods (zero library names
     * or package filters): returns bitmask of [SIGNAL_HTTP_URL] (loads non-XML `http(s)://` literal)
     * and [SIGNAL_BOOT_NET] (directly invokes a true Android OS / JDK bootclasspath network, URI,
     * JSON streaming, or dynamic-proxy API).
     */
    fun bootNetworkSignalFlags(methodId: Int): Int {
        val m = backedMethods.getOrNull(methodId) ?: return 0
        val impl = m.implementation ?: return 0
        val df = impl.dexFile
        val tables = signalTablesFor(df)
        if (!tables.anyStringSignal && !tables.anyMethodSignal) return 0
        val dataBuf = df.dataBuffer
        val sFlags = tables.stringFlags
        val mFlags = tables.methodFlags
        val allMask = SIGNAL_HTTP_URL or SIGNAL_BOOT_NET or SIGNAL_URI_OR_JSON or SIGNAL_API_PATH
        var flags = 0
        for (ins in impl.instructions) {
            val op = ins.opcode
            when (op) {
                Opcode.CONST_STRING -> {
                    if (tables.anyStringSignal && ins is DexBackedInstruction) {
                        val idx = dataBuf.readUshort(ins.instructionStart + 2)
                        if (idx in sFlags.indices) flags = flags or (sFlags[idx].toInt() and 0xFF)
                    }
                }
                Opcode.CONST_STRING_JUMBO -> {
                    if (tables.anyStringSignal && ins is DexBackedInstruction) {
                        val idx = dataBuf.readSmallUint(ins.instructionStart + 2)
                        if (idx in sFlags.indices) flags = flags or (sFlags[idx].toInt() and 0xFF)
                    }
                }
                Opcode.INVOKE_VIRTUAL, Opcode.INVOKE_VIRTUAL_RANGE,
                Opcode.INVOKE_SUPER, Opcode.INVOKE_SUPER_RANGE,
                Opcode.INVOKE_DIRECT, Opcode.INVOKE_DIRECT_RANGE,
                Opcode.INVOKE_STATIC, Opcode.INVOKE_STATIC_RANGE,
                Opcode.INVOKE_INTERFACE, Opcode.INVOKE_INTERFACE_RANGE -> {
                    if (tables.anyMethodSignal && ins is DexBackedInstruction) {
                        val idx = dataBuf.readUshort(ins.instructionStart + 2)
                        if (idx in mFlags.indices) flags = flags or (mFlags[idx].toInt() and 0xFF)
                    }
                }
                else -> Unit
            }
            if (flags == allMask) break
        }
        return flags
    }

    fun hasBootNetworkOrUrlSignal(methodId: Int): Boolean =
        (bootNetworkSignalFlags(methodId) and (SIGNAL_HTTP_URL or SIGNAL_BOOT_NET or SIGNAL_API_PATH)) != 0

    /** Cached bounded instruction count (capped at 129) for fair-BFS polymorphic target priority tie-breaking. */
    fun methodApproxInstructionCount(methodId: Int): Int {
        irMethodCache[methodId]?.let { return it.instructions.size.coerceAtMost(129) }
        methodApproxSizeCache[methodId]?.let { return it }
        val impl = backedMethods.getOrNull(methodId)?.implementation ?: return 129
        var count = 0
        for (ins in impl.instructions) {
            count++
            if (count >= 129) break
        }
        methodApproxSizeCache[methodId] = count
        return count
    }

    /**
     * Pure bytecode check: returns `true` iff [methodId] has an implementation with at least one
     * `throw` instruction and zero `return*` instructions (e.g., `CompletedContinuation.getContext()`
     * or `UnsupportedOperationException` stubs). Used to deprioritize always-throwing targets during
     * polymorphic dispatch without dropping them.
     */
    fun methodAlwaysThrows(methodId: Int): Boolean {
        methodAlwaysThrowsCache[methodId]?.let { return it }
        val impl = backedMethods.getOrNull(methodId)?.implementation ?: return false
        var sawThrow = false
        for (ins in impl.instructions) {
            when (ins.opcode) {
                Opcode.RETURN_VOID, Opcode.RETURN, Opcode.RETURN_WIDE, Opcode.RETURN_OBJECT -> {
                    methodAlwaysThrowsCache[methodId] = false
                    return false
                }
                Opcode.THROW -> sawThrow = true
                else -> Unit
            }
        }
        methodAlwaysThrowsCache[methodId] = sawThrow
        return sawThrow
    }

    /**
     * Pure bytecode check: returns `true` iff [methodId] invokes a virtual/interface method with
     * the exact same signature (`name + params + return`) as itself (e.g., delegating wrappers
     * such as `ContextWrapper`, `DispatchedContinuation`, `SafeContinuation`, `ForwardingSink`).
     * Used strictly for polymorphic target ordering so non-delegating leaf implementations are
     * explored before recursive delegating wrappers without dropping any target.
     */
    fun methodDelegatesSameSig(methodId: Int): Boolean {
        methodDelegatesSameSigCache[methodId]?.let { return it }
        val impl = backedMethods.getOrNull(methodId)?.implementation ?: return false
        val selfMeta = methods[methodId]
        val selfName = selfMeta.name
        val selfRet = selfMeta.returnDescriptor
        val selfParams = selfMeta.paramDescriptors
        var delegates = false
        for (ins in impl.instructions) {
            when (ins.opcode) {
                Opcode.INVOKE_VIRTUAL, Opcode.INVOKE_VIRTUAL_RANGE,
                Opcode.INVOKE_INTERFACE, Opcode.INVOKE_INTERFACE_RANGE -> {
                    val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    if (r.name == selfName && r.returnType == selfRet && r.parameterTypes.size == selfParams.size) {
                        var match = true
                        for (i in selfParams.indices) {
                            if (r.parameterTypes[i].toString() != selfParams[i]) {
                                match = false
                                break
                            }
                        }
                        if (match) {
                            delegates = true
                            break
                        }
                    }
                }
                else -> Unit
            }
        }
        methodDelegatesSameSigCache[methodId] = delegates
        return delegates
    }

    private fun isInvokeOpcode(op: Opcode): Boolean = when (op) {
        Opcode.INVOKE_VIRTUAL, Opcode.INVOKE_VIRTUAL_RANGE,
        Opcode.INVOKE_SUPER, Opcode.INVOKE_SUPER_RANGE,
        Opcode.INVOKE_DIRECT, Opcode.INVOKE_DIRECT_RANGE,
        Opcode.INVOKE_STATIC, Opcode.INVOKE_STATIC_RANGE,
        Opcode.INVOKE_INTERFACE, Opcode.INVOKE_INTERFACE_RANGE -> true
        else -> false
    }

    private fun binarySearchDexSection(section: List<String>, target: String): Boolean {
        if (section.isEmpty()) return false
        for (i in target.indices) {
            if (target[i].code >= 0x80) return true
        }
        var lo = 0
        var hi = section.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val cmp = section[mid].compareTo(target)
            when {
                cmp == 0 -> return true
                cmp < 0 -> lo = mid + 1
                else -> hi = mid - 1
            }
        }
        return false
    }

    private fun collectOwnerHierarchyDescs(classId: Int): Set<String> {
        val out = LinkedHashSet<String>(8)
        out.add(classes[classId].descriptor)
        for (anc in ancestorIds(classId)) {
            val d = classes[anc].descriptor
            if (d != "Ljava/lang/Object;") out.add(d)
        }
        val work = ArrayList<Int>(4)
        work.add(classId)
        val seen = HashSet<Int>(8)
        seen.add(classId)
        while (work.isNotEmpty()) {
            val cur = work.removeAt(work.size - 1)
            for (sub in directSubtypeIds(cur)) {
                if (seen.add(sub)) {
                    out.add(classes[sub].descriptor)
                    work.add(sub)
                }
            }
        }
        return out
    }

    /**
     * Pure DEX callsite discovery for a generic dynamic-proxy factory [factoryMethodId] (a method
     * that invoked `java.lang.reflect.Proxy.newProxyInstance` with a symbolic `Class<?>` parameter):
     * scans DEX bytecode lazily for all DEX-defined interfaces whose `const-class` is referenced in
     * a direct caller (or 1-hop delegating caller) of [factoryMethodId].
     */
    fun findProxyFactoryInterfaces(factoryMethodId: Int): IntArray {
        proxyFactoryIfacesCache[factoryMethodId]?.let { return it }
        if (factoryMethodId !in methods.indices) return EMPTY_INTS
        val fm = methods[factoryMethodId]
        val ownerDesc = classes[fm.definingClassId].descriptor
        val mName = fm.name
        val pCount = fm.paramDescriptors.size

        val targetOwners = collectOwnerHierarchyDescs(fm.definingClassId)
        val dexRelevant = java.util.IdentityHashMap<DexBackedDexFile, Boolean>(dexFiles.size * 2)
        for (df in dexFiles) {
            val ok = binarySearchDexSection(df.stringSection, mName) &&
                targetOwners.any { binarySearchDexSection(df.typeSection, it) }
            dexRelevant[df] = ok
        }

        val directIfaces = LinkedHashSet<Int>()
        val directCallers = LinkedHashSet<Int>()
        val wrapperMethods = ArrayList<IrMethodMeta>()
        for (mid in methods.indices) {
            val bm = backedMethods.getOrNull(mid) ?: continue
            if (dexRelevant[bm.dexFile] == false) continue
            val impl = bm.implementation ?: continue
            var callsFactory = false
            for (ins in impl.instructions) {
                if (!isInvokeOpcode(ins.opcode)) continue
                val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                if (r.name == mName && r.parameterTypes.size == pCount &&
                    (r.definingClass == ownerDesc || r.definingClass in targetOwners)
                ) {
                    callsFactory = true
                    break
                }
            }
            if (!callsFactory) continue
            directCallers.add(mid)
            var foundConstIface = false
            for (ins in impl.instructions) {
                if (ins.opcode == Opcode.CONST_CLASS) {
                    val t = ((ins as? ReferenceInstruction)?.reference as? TypeReference)?.type ?: continue
                    val cid = classIdOf(t)
                    if (cid >= 0 && classes[cid].isDefinedInDex && (classes[cid].accessFlags and 0x0200) != 0) {
                        directIfaces.add(cid)
                        foundConstIface = true
                    }
                }
            }
            val callerMeta = methods[mid]
            if (!foundConstIface && callerMeta.paramDescriptors.any { it == "Ljava/lang/Class;" }) {
                wrapperMethods.add(callerMeta)
            }
        }
        // 1-hop delegating wrappers that forward a Class<?> parameter into factoryMethodId
        if (wrapperMethods.isNotEmpty()) {
            val wrapperTargets = HashMap<String, MutableList<Pair<String, Int>>>()
            val wrapperNames = HashSet<String>(wrapperMethods.size * 2)
            val wrapperOwners = HashSet<String>(wrapperMethods.size * 2)
            for (wm in wrapperMethods) {
                val wd = classes[wm.definingClassId].descriptor
                wrapperNames.add(wm.name)
                wrapperOwners.add(wd)
                wrapperTargets.getOrPut(wm.name) { ArrayList() }.add(wd to wm.paramDescriptors.size)
            }
            val wrapperDexRelevant = java.util.IdentityHashMap<DexBackedDexFile, Boolean>(dexFiles.size * 2)
            for (df in dexFiles) {
                val ok = wrapperNames.any { binarySearchDexSection(df.stringSection, it) } &&
                    wrapperOwners.any { binarySearchDexSection(df.typeSection, it) }
                wrapperDexRelevant[df] = ok
            }
            for (mid in methods.indices) {
                val bm = backedMethods.getOrNull(mid) ?: continue
                if (wrapperDexRelevant[bm.dexFile] == false) continue
                val impl = bm.implementation ?: continue
                var callsWrapper = false
                for (ins in impl.instructions) {
                    if (!isInvokeOpcode(ins.opcode)) continue
                    val r = (ins as? ReferenceInstruction)?.reference as? MethodReference ?: continue
                    val cands = wrapperTargets[r.name] ?: continue
                    if (cands.any { (wd, wp) -> wp == r.parameterTypes.size && r.definingClass == wd }) {
                        callsWrapper = true
                        break
                    }
                }
                if (!callsWrapper) continue
                directCallers.add(mid)
                for (ins in impl.instructions) {
                    if (ins.opcode == Opcode.CONST_CLASS) {
                        val t = ((ins as? ReferenceInstruction)?.reference as? TypeReference)?.type ?: continue
                        val cid = classIdOf(t)
                        if (cid >= 0 && classes[cid].isDefinedInDex && (classes[cid].accessFlags and 0x0200) != 0) {
                            directIfaces.add(cid)
                        }
                    }
                }
            }
        }
        val out = if (directIfaces.isEmpty()) EMPTY_INTS else directIfaces.toIntArray()
        proxyFactoryIfacesCache[factoryMethodId] = out
        proxyFactoryCallersCache[factoryMethodId] = if (directCallers.isEmpty()) EMPTY_INTS else directCallers.toIntArray()
        return out
    }

    /** Returns direct (and 1-hop wrapper) DEX callers of a proxy factory method discovered by [findProxyFactoryInterfaces]. */
    fun findProxyFactoryCallers(factoryMethodId: Int): IntArray {
        proxyFactoryCallersCache[factoryMethodId]?.let { return it }
        findProxyFactoryInterfaces(factoryMethodId)
        return proxyFactoryCallersCache[factoryMethodId] ?: EMPTY_INTS
    }

    /** Pure bytecode scan: returns all concrete DEX methods whose return type is [classId]. */
    fun findMethodsReturningClass(classId: Int): IntArray {
        methodsReturningClassCache[classId]?.let { return it }
        if (classId !in classes.indices || !classes[classId].isDefinedInDex) return EMPTY_INTS
        val targetDesc = classes[classId].descriptor
        val out = ArrayList<Int>()
        for (mid in methods.indices) {
            val m = methods[mid]
            if (m.hasImplementation && !m.isConstructor && !m.isClinit && m.returnDescriptor == targetDesc) {
                out.add(mid)
            }
        }
        val res = if (out.isEmpty()) EMPTY_INTS else out.toIntArray()
        methodsReturningClassCache[classId] = res
        return res
    }

    /** Metadata-only affinity check: true if [classId] declares a field/method signature or shares package/outer-class with [targetClassId]. */
    fun classReferencesType(classId: Int, targetClassId: Int): Boolean {
        if (classId < 0 || targetClassId < 0 || classId !in classes.indices || targetClassId !in classes.indices) return false
        if (classId == targetClassId) return true
        val cls = classes[classId]
        val targetDesc = classes[targetClassId].descriptor
        val clsDesc = cls.descriptor
        val clsPkgEnd = clsDesc.lastIndexOf('/')
        val tgtPkgEnd = targetDesc.lastIndexOf('/')
        if (clsPkgEnd > 0 && clsPkgEnd == tgtPkgEnd && clsDesc.regionMatches(0, targetDesc, 0, clsPkgEnd)) {
            return true
        }
        for (fid in cls.fieldIds) {
            if (fields[fid].typeDescriptor == targetDesc) return true
        }
        for (mid in cls.methodIds) {
            val mm = methods[mid]
            if (mm.returnDescriptor == targetDesc) return true
            for (pd in mm.paramDescriptors) {
                if (pd == targetDesc) return true
            }
        }
        return false
    }

    // ==================== Lazy LRU Bytecode -> IR Decoder ====================

    /** Decodes [methodId] into a normalized [IrMethod], served from a bounded LRU cache. */
    fun decodeMethod(methodId: Int): IrMethod? {
        irMethodCache[methodId]?.let { return it }
        val raw = backedMethods.getOrNull(methodId) ?: return null
        val impl = raw.implementation ?: return null
        val decoded = decodeDexMethod(methodId, raw, impl)
        irMethodCache[methodId] = decoded
        return decoded
    }

    private fun decodeDexMethod(
        methodId: Int,
        method: DexBackedMethod,
        impl: com.android.tools.smali.dexlib2.iface.MethodImplementation
    ): IrMethod {
        val rawInstrs = impl.instructions.toList()
        val n = rawInstrs.size
        val idxToAddr = IntArray(n)
        var addr = 0
        for (i in 0 until n) {
            idxToAddr[i] = addr
            addr += rawInstrs[i].codeUnits
        }
        val maxAddr = addr
        val addrToIdx = IntArray(maxAddr + 1) { -1 }
        for (i in 0 until n) {
            addrToIdx[idxToAddr[i]] = i
        }
        fun addrToIndex(a: Int): Int = if (a in addrToIdx.indices) addrToIdx[a] else -1

        val switchTables = ArrayList<IrSwitchTable>()
        val arrayPayloads = ArrayList<IrArrayPayload>()
        val irInstrs = Array(n) { i ->
            translateInstruction(i, rawInstrs[i], rawInstrs, idxToAddr, ::addrToIndex, switchTables, arrayPayloads)
        }

        val tryBlocks = ArrayList<IrTryBlock>(impl.tryBlocks.size)
        for (tb in impl.tryBlocks) {
            val startIdx = findFirstInstrAtOrAfter(idxToAddr, tb.startCodeAddress)
            val endAddr = tb.startCodeAddress + tb.codeUnitCount
            val endIdx = findFirstInstrAtOrAfter(idxToAddr, endAddr)
            if (startIdx >= n || endIdx <= startIdx) continue
            val handlers = ArrayList<IrCatchHandler>(tb.exceptionHandlers.size)
            for (h in tb.exceptionHandlers) {
                val hIdx = addrToIndex(h.handlerCodeAddress)
                if (hIdx < 0) continue
                val exId = h.exceptionType?.let { internClassStub(it, false) } ?: -1
                handlers.add(IrCatchHandler(exId, hIdx))
            }
            if (handlers.isNotEmpty()) {
                tryBlocks.add(IrTryBlock(startIdx, endIdx, handlers))
            }
        }

        val meta = methods[methodId]
        val totalWords = computeParamWords(meta.paramDescriptors, meta.isStatic)
        val firstParamReg = (impl.registerCount - totalWords).coerceAtLeast(0)
        val paramRegs = IntArray(totalWords) { w -> firstParamReg + w }

        return IrMethod(
            methodId = methodId,
            registerCount = impl.registerCount,
            paramRegs = paramRegs,
            instructions = irInstrs,
            switchTables = switchTables,
            arrayPayloads = arrayPayloads,
            tryBlocks = tryBlocks
        )
    }

    private fun translateInstruction(
        idx: Int,
        ins: Instruction,
        rawInstrs: List<Instruction>,
        idxToAddr: IntArray,
        addrToIndex: (Int) -> Int,
        switchTables: MutableList<IrSwitchTable>,
        arrayPayloads: MutableList<IrArrayPayload>
    ): IrInstr {
        val op = ins.opcode
        val canThrow = op.canThrow()
        return when (op) {
            Opcode.NOP, Opcode.PACKED_SWITCH_PAYLOAD, Opcode.SPARSE_SWITCH_PAYLOAD, Opcode.ARRAY_PAYLOAD ->
                IrInstr(IrOp.NOP)

            Opcode.MOVE, Opcode.MOVE_FROM16, Opcode.MOVE_16 -> {
                val t = ins as TwoRegisterInstruction
                IrInstr(IrOp.MOVE, regA = t.registerA, regB = t.registerB)
            }
            Opcode.MOVE_WIDE, Opcode.MOVE_WIDE_FROM16, Opcode.MOVE_WIDE_16 -> {
                val t = ins as TwoRegisterInstruction
                IrInstr(IrOp.MOVE, regA = t.registerA, regB = t.registerB, isWide = true)
            }
            Opcode.MOVE_OBJECT, Opcode.MOVE_OBJECT_FROM16, Opcode.MOVE_OBJECT_16 -> {
                val t = ins as TwoRegisterInstruction
                IrInstr(IrOp.MOVE, regA = t.registerA, regB = t.registerB, isObject = true)
            }

            Opcode.MOVE_RESULT -> IrInstr(IrOp.MOVE_RESULT, regA = (ins as OneRegisterInstruction).registerA)
            Opcode.MOVE_RESULT_WIDE -> IrInstr(IrOp.MOVE_RESULT, regA = (ins as OneRegisterInstruction).registerA, isWide = true)
            Opcode.MOVE_RESULT_OBJECT -> IrInstr(IrOp.MOVE_RESULT, regA = (ins as OneRegisterInstruction).registerA, isObject = true)
            Opcode.MOVE_EXCEPTION -> IrInstr(IrOp.MOVE_EXCEPTION, regA = (ins as OneRegisterInstruction).registerA, isObject = true)

            Opcode.RETURN_VOID -> IrInstr(IrOp.RETURN_VOID)
            Opcode.RETURN -> IrInstr(IrOp.RETURN, regA = (ins as OneRegisterInstruction).registerA)
            Opcode.RETURN_WIDE -> IrInstr(IrOp.RETURN, regA = (ins as OneRegisterInstruction).registerA, isWide = true)
            Opcode.RETURN_OBJECT -> IrInstr(IrOp.RETURN, regA = (ins as OneRegisterInstruction).registerA, isObject = true)

            Opcode.CONST_4, Opcode.CONST_16, Opcode.CONST, Opcode.CONST_HIGH16 -> {
                val one = ins as OneRegisterInstruction
                val lit = (ins as NarrowLiteralInstruction).narrowLiteral.toLong()
                IrInstr(IrOp.CONST_INT, regA = one.registerA, longLit = lit)
            }
            Opcode.CONST_WIDE_16, Opcode.CONST_WIDE_32, Opcode.CONST_WIDE, Opcode.CONST_WIDE_HIGH16 -> {
                val one = ins as OneRegisterInstruction
                val lit = (ins as WideLiteralInstruction).wideLiteral
                IrInstr(IrOp.CONST_INT, regA = one.registerA, longLit = lit, isWide = true)
            }
            Opcode.CONST_STRING, Opcode.CONST_STRING_JUMBO -> {
                val one = ins as OneRegisterInstruction
                val s = ((ins as ReferenceInstruction).reference as StringReference).string
                IrInstr(IrOp.CONST_STRING, regA = one.registerA, refId = internString(s), isObject = true, canThrow = canThrow)
            }
            Opcode.CONST_CLASS -> {
                val one = ins as OneRegisterInstruction
                val t = ((ins as ReferenceInstruction).reference as TypeReference).type
                IrInstr(IrOp.CONST_CLASS, regA = one.registerA, refId = internClassStub(t, false), isObject = true, canThrow = canThrow)
            }

            Opcode.CHECK_CAST -> {
                val one = ins as OneRegisterInstruction
                val t = ((ins as ReferenceInstruction).reference as TypeReference).type
                IrInstr(IrOp.CHECK_CAST, regA = one.registerA, refId = internClassStub(t, false), isObject = true, canThrow = canThrow)
            }
            Opcode.INSTANCE_OF -> {
                val two = ins as TwoRegisterInstruction
                val t = ((ins as ReferenceInstruction).reference as TypeReference).type
                IrInstr(IrOp.INSTANCE_OF, regA = two.registerA, regB = two.registerB, refId = internClassStub(t, false), canThrow = canThrow)
            }
            Opcode.ARRAY_LENGTH -> {
                val two = ins as TwoRegisterInstruction
                IrInstr(IrOp.ARRAY_LENGTH, regA = two.registerA, regB = two.registerB, canThrow = canThrow)
            }
            Opcode.NEW_INSTANCE -> {
                val one = ins as OneRegisterInstruction
                val t = ((ins as ReferenceInstruction).reference as TypeReference).type
                IrInstr(IrOp.NEW_INSTANCE, regA = one.registerA, refId = internClassStub(t, false), isObject = true, canThrow = canThrow)
            }
            Opcode.NEW_ARRAY -> {
                val two = ins as TwoRegisterInstruction
                val t = ((ins as ReferenceInstruction).reference as TypeReference).type
                IrInstr(IrOp.NEW_ARRAY, regA = two.registerA, regB = two.registerB, refId = internClassStub(t, false), isObject = true, canThrow = canThrow)
            }
            Opcode.FILLED_NEW_ARRAY, Opcode.FILLED_NEW_ARRAY_RANGE -> {
                val t = ((ins as ReferenceInstruction).reference as TypeReference).type
                IrInstr(IrOp.FILLED_NEW_ARRAY, refId = internClassStub(t, false), args = extractArgs(ins), isObject = true, canThrow = canThrow)
            }
            Opcode.FILL_ARRAY_DATA -> {
                val one = ins as OneRegisterInstruction
                val payloadAddr = idxToAddr[idx] + (ins as OffsetInstruction).codeOffset
                val payloadIdx = addrToIndex(payloadAddr)
                val payload = rawInstrs.getOrNull(payloadIdx) as? ArrayPayload
                val elems = payload?.arrayElements?.let { list -> LongArray(list.size) { list[it].toLong() } } ?: EMPTY_LONGS
                val tableIdx = arrayPayloads.size
                arrayPayloads.add(IrArrayPayload(payload?.elementWidth ?: 1, elems))
                IrInstr(IrOp.FILL_ARRAY_DATA, regA = one.registerA, targetIdx = tableIdx, canThrow = canThrow)
            }

            Opcode.MONITOR_ENTER -> IrInstr(IrOp.MONITOR_ENTER, regA = (ins as OneRegisterInstruction).registerA, canThrow = true)
            Opcode.MONITOR_EXIT -> IrInstr(IrOp.MONITOR_EXIT, regA = (ins as OneRegisterInstruction).registerA, canThrow = true)
            Opcode.THROW -> IrInstr(IrOp.THROW, regA = (ins as OneRegisterInstruction).registerA, canThrow = true)

            Opcode.GOTO, Opcode.GOTO_16, Opcode.GOTO_32 -> {
                val dest = addrToIndex(idxToAddr[idx] + (ins as OffsetInstruction).codeOffset)
                IrInstr(IrOp.GOTO, targetIdx = dest)
            }
            Opcode.PACKED_SWITCH, Opcode.SPARSE_SWITCH -> {
                val one = ins as OneRegisterInstruction
                val baseAddr = idxToAddr[idx]
                val payloadIdx = addrToIndex(baseAddr + (ins as OffsetInstruction).codeOffset)
                val payload = rawInstrs.getOrNull(payloadIdx) as? SwitchPayload
                val elems = payload?.switchElements.orEmpty()
                val keys = IntArray(elems.size)
                val targets = IntArray(elems.size)
                for (k in elems.indices) {
                    keys[k] = elems[k].key
                    targets[k] = addrToIndex(baseAddr + elems[k].offset)
                }
                val tblIdx = switchTables.size
                switchTables.add(IrSwitchTable(keys, targets))
                IrInstr(IrOp.SWITCH, regA = one.registerA, targetIdx = tblIdx)
            }

            Opcode.CMP_LONG, Opcode.CMPL_FLOAT, Opcode.CMPG_FLOAT, Opcode.CMPL_DOUBLE, Opcode.CMPG_DOUBLE -> {
                val three = ins as ThreeRegisterInstruction
                val ao = when (op) {
                    Opcode.CMP_LONG -> ArithOp.CMP_LONG
                    Opcode.CMPL_FLOAT -> ArithOp.CMPL_FLOAT
                    Opcode.CMPG_FLOAT -> ArithOp.CMPG_FLOAT
                    Opcode.CMPL_DOUBLE -> ArithOp.CMPL_DOUBLE
                    Opcode.CMPG_DOUBLE -> ArithOp.CMPG_DOUBLE
                    else -> ArithOp.OTHER
                }
                IrInstr(IrOp.CMP, regA = three.registerA, regB = three.registerB, regC = three.registerC, arithOp = ao)
            }

            Opcode.IF_EQ, Opcode.IF_NE, Opcode.IF_LT, Opcode.IF_GE, Opcode.IF_GT, Opcode.IF_LE -> {
                val two = ins as TwoRegisterInstruction
                val dest = addrToIndex(idxToAddr[idx] + (ins as OffsetInstruction).codeOffset)
                val cond = when (op) {
                    Opcode.IF_EQ -> CmpCond.EQ
                    Opcode.IF_NE -> CmpCond.NE
                    Opcode.IF_LT -> CmpCond.LT
                    Opcode.IF_GE -> CmpCond.GE
                    Opcode.IF_GT -> CmpCond.GT
                    else -> CmpCond.LE
                }
                IrInstr(IrOp.IF_CMP, regA = two.registerA, regB = two.registerB, targetIdx = dest, cond = cond)
            }
            Opcode.IF_EQZ, Opcode.IF_NEZ, Opcode.IF_LTZ, Opcode.IF_GEZ, Opcode.IF_GTZ, Opcode.IF_LEZ -> {
                val one = ins as OneRegisterInstruction
                val dest = addrToIndex(idxToAddr[idx] + (ins as OffsetInstruction).codeOffset)
                val cond = when (op) {
                    Opcode.IF_EQZ -> CmpCond.EQ
                    Opcode.IF_NEZ -> CmpCond.NE
                    Opcode.IF_LTZ -> CmpCond.LT
                    Opcode.IF_GEZ -> CmpCond.GE
                    Opcode.IF_GTZ -> CmpCond.GT
                    else -> CmpCond.LE
                }
                IrInstr(IrOp.IF_ZERO, regA = one.registerA, targetIdx = dest, cond = cond)
            }

            Opcode.AGET, Opcode.AGET_WIDE, Opcode.AGET_OBJECT, Opcode.AGET_BOOLEAN,
            Opcode.AGET_BYTE, Opcode.AGET_CHAR, Opcode.AGET_SHORT -> {
                val three = ins as ThreeRegisterInstruction
                IrInstr(
                    IrOp.AGET, regA = three.registerA, regB = three.registerB, regC = three.registerC,
                    isWide = op == Opcode.AGET_WIDE, isObject = op == Opcode.AGET_OBJECT, canThrow = canThrow
                )
            }
            Opcode.APUT, Opcode.APUT_WIDE, Opcode.APUT_OBJECT, Opcode.APUT_BOOLEAN,
            Opcode.APUT_BYTE, Opcode.APUT_CHAR, Opcode.APUT_SHORT -> {
                val three = ins as ThreeRegisterInstruction
                IrInstr(
                    IrOp.APUT, regA = three.registerA, regB = three.registerB, regC = three.registerC,
                    isWide = op == Opcode.APUT_WIDE, isObject = op == Opcode.APUT_OBJECT, canThrow = canThrow
                )
            }

            Opcode.IGET, Opcode.IGET_WIDE, Opcode.IGET_OBJECT, Opcode.IGET_BOOLEAN,
            Opcode.IGET_BYTE, Opcode.IGET_CHAR, Opcode.IGET_SHORT -> {
                val two = ins as TwoRegisterInstruction
                val fRef = (ins as ReferenceInstruction).reference as FieldReference
                IrInstr(
                    IrOp.IGET, regA = two.registerA, regB = two.registerB,
                    refId = internFieldRef(fRef, isStatic = false),
                    isWide = op == Opcode.IGET_WIDE, isObject = op == Opcode.IGET_OBJECT, canThrow = canThrow
                )
            }
            Opcode.IPUT, Opcode.IPUT_WIDE, Opcode.IPUT_OBJECT, Opcode.IPUT_BOOLEAN,
            Opcode.IPUT_BYTE, Opcode.IPUT_CHAR, Opcode.IPUT_SHORT -> {
                val two = ins as TwoRegisterInstruction
                val fRef = (ins as ReferenceInstruction).reference as FieldReference
                IrInstr(
                    IrOp.IPUT, regA = two.registerA, regB = two.registerB,
                    refId = internFieldRef(fRef, isStatic = false),
                    isWide = op == Opcode.IPUT_WIDE, isObject = op == Opcode.IPUT_OBJECT, canThrow = canThrow
                )
            }

            Opcode.SGET, Opcode.SGET_WIDE, Opcode.SGET_OBJECT, Opcode.SGET_BOOLEAN,
            Opcode.SGET_BYTE, Opcode.SGET_CHAR, Opcode.SGET_SHORT -> {
                val one = ins as OneRegisterInstruction
                val fRef = (ins as ReferenceInstruction).reference as FieldReference
                IrInstr(
                    IrOp.SGET, regA = one.registerA,
                    refId = internFieldRef(fRef, isStatic = true),
                    isWide = op == Opcode.SGET_WIDE, isObject = op == Opcode.SGET_OBJECT, canThrow = canThrow
                )
            }
            Opcode.SPUT, Opcode.SPUT_WIDE, Opcode.SPUT_OBJECT, Opcode.SPUT_BOOLEAN,
            Opcode.SPUT_BYTE, Opcode.SPUT_CHAR, Opcode.SPUT_SHORT -> {
                val one = ins as OneRegisterInstruction
                val fRef = (ins as ReferenceInstruction).reference as FieldReference
                IrInstr(
                    IrOp.SPUT, regA = one.registerA,
                    refId = internFieldRef(fRef, isStatic = true),
                    isWide = op == Opcode.SPUT_WIDE, isObject = op == Opcode.SPUT_OBJECT, canThrow = canThrow
                )
            }

            Opcode.INVOKE_VIRTUAL, Opcode.INVOKE_VIRTUAL_RANGE,
            Opcode.INVOKE_SUPER, Opcode.INVOKE_SUPER_RANGE,
            Opcode.INVOKE_DIRECT, Opcode.INVOKE_DIRECT_RANGE,
            Opcode.INVOKE_STATIC, Opcode.INVOKE_STATIC_RANGE,
            Opcode.INVOKE_INTERFACE, Opcode.INVOKE_INTERFACE_RANGE -> {
                val mRef = (ins as ReferenceInstruction).reference as MethodReference
                val kind = when (op) {
                    Opcode.INVOKE_VIRTUAL, Opcode.INVOKE_VIRTUAL_RANGE -> InvokeKind.VIRTUAL
                    Opcode.INVOKE_SUPER, Opcode.INVOKE_SUPER_RANGE -> InvokeKind.SUPER
                    Opcode.INVOKE_DIRECT, Opcode.INVOKE_DIRECT_RANGE -> InvokeKind.DIRECT
                    Opcode.INVOKE_STATIC, Opcode.INVOKE_STATIC_RANGE -> InvokeKind.STATIC
                    else -> InvokeKind.INTERFACE
                }
                IrInstr(
                    IrOp.INVOKE,
                    refId = internMethodRef(mRef),
                    invokeKind = kind,
                    args = extractArgs(ins),
                    canThrow = true
                )
            }

            Opcode.INVOKE_POLYMORPHIC, Opcode.INVOKE_POLYMORPHIC_RANGE -> {
                val dual = ins as DualReferenceInstruction
                val mRef = dual.reference as MethodReference
                val proto = dual.reference2 as MethodProtoReference
                val protoStr = buildString {
                    append('(')
                    for (p in proto.parameterTypes) append(p)
                    append(')')
                    append(proto.returnType)
                }
                IrInstr(
                    IrOp.INVOKE,
                    refId = internMethodRef(mRef),
                    targetIdx = internString(protoStr),
                    invokeKind = InvokeKind.POLYMORPHIC,
                    args = extractArgs(ins),
                    canThrow = true
                )
            }

            Opcode.NEG_INT, Opcode.NOT_INT, Opcode.NEG_LONG, Opcode.NOT_LONG,
            Opcode.NEG_FLOAT, Opcode.NEG_DOUBLE,
            Opcode.INT_TO_LONG, Opcode.INT_TO_FLOAT, Opcode.INT_TO_DOUBLE,
            Opcode.LONG_TO_INT, Opcode.LONG_TO_FLOAT, Opcode.LONG_TO_DOUBLE,
            Opcode.FLOAT_TO_INT, Opcode.FLOAT_TO_LONG, Opcode.FLOAT_TO_DOUBLE,
            Opcode.DOUBLE_TO_INT, Opcode.DOUBLE_TO_LONG, Opcode.DOUBLE_TO_FLOAT,
            Opcode.INT_TO_BYTE, Opcode.INT_TO_CHAR, Opcode.INT_TO_SHORT -> {
                val two = ins as TwoRegisterInstruction
                val ao = when (op) {
                    Opcode.NEG_INT -> ArithOp.NEG_INT
                    Opcode.NOT_INT -> ArithOp.NOT_INT
                    Opcode.NEG_LONG -> ArithOp.NEG_LONG
                    Opcode.NOT_LONG -> ArithOp.NOT_LONG
                    Opcode.NEG_FLOAT -> ArithOp.NEG_FLOAT
                    Opcode.NEG_DOUBLE -> ArithOp.NEG_DOUBLE
                    Opcode.INT_TO_LONG -> ArithOp.INT_TO_LONG
                    Opcode.INT_TO_FLOAT -> ArithOp.INT_TO_FLOAT
                    Opcode.INT_TO_DOUBLE -> ArithOp.INT_TO_DOUBLE
                    Opcode.LONG_TO_INT -> ArithOp.LONG_TO_INT
                    Opcode.LONG_TO_FLOAT -> ArithOp.LONG_TO_FLOAT
                    Opcode.LONG_TO_DOUBLE -> ArithOp.LONG_TO_DOUBLE
                    Opcode.FLOAT_TO_INT -> ArithOp.FLOAT_TO_INT
                    Opcode.FLOAT_TO_LONG -> ArithOp.FLOAT_TO_LONG
                    Opcode.FLOAT_TO_DOUBLE -> ArithOp.FLOAT_TO_DOUBLE
                    Opcode.DOUBLE_TO_INT -> ArithOp.DOUBLE_TO_INT
                    Opcode.DOUBLE_TO_LONG -> ArithOp.DOUBLE_TO_LONG
                    Opcode.DOUBLE_TO_FLOAT -> ArithOp.DOUBLE_TO_FLOAT
                    Opcode.INT_TO_BYTE -> ArithOp.INT_TO_BYTE
                    Opcode.INT_TO_CHAR -> ArithOp.INT_TO_CHAR
                    Opcode.INT_TO_SHORT -> ArithOp.INT_TO_SHORT
                    else -> ArithOp.OTHER
                }
                IrInstr(IrOp.UNARY_OP, regA = two.registerA, regB = two.registerB, arithOp = ao, isWide = op.setsWideRegister())
            }

            Opcode.ADD_INT, Opcode.SUB_INT, Opcode.MUL_INT, Opcode.DIV_INT, Opcode.REM_INT,
            Opcode.AND_INT, Opcode.OR_INT, Opcode.XOR_INT, Opcode.SHL_INT, Opcode.SHR_INT, Opcode.USHR_INT,
            Opcode.ADD_LONG, Opcode.SUB_LONG, Opcode.MUL_LONG, Opcode.DIV_LONG, Opcode.REM_LONG,
            Opcode.AND_LONG, Opcode.OR_LONG, Opcode.XOR_LONG, Opcode.SHL_LONG, Opcode.SHR_LONG, Opcode.USHR_LONG,
            Opcode.ADD_FLOAT, Opcode.SUB_FLOAT, Opcode.MUL_FLOAT, Opcode.DIV_FLOAT, Opcode.REM_FLOAT,
            Opcode.ADD_DOUBLE, Opcode.SUB_DOUBLE, Opcode.MUL_DOUBLE, Opcode.DIV_DOUBLE, Opcode.REM_DOUBLE -> {
                val three = ins as ThreeRegisterInstruction
                IrInstr(
                    IrOp.BINARY_OP,
                    regA = three.registerA,
                    regB = three.registerB,
                    regC = three.registerC,
                    arithOp = mapBinaryArith(op),
                    isWide = op.setsWideRegister(),
                    canThrow = canThrow
                )
            }

            Opcode.ADD_INT_2ADDR, Opcode.SUB_INT_2ADDR, Opcode.MUL_INT_2ADDR, Opcode.DIV_INT_2ADDR, Opcode.REM_INT_2ADDR,
            Opcode.AND_INT_2ADDR, Opcode.OR_INT_2ADDR, Opcode.XOR_INT_2ADDR, Opcode.SHL_INT_2ADDR, Opcode.SHR_INT_2ADDR, Opcode.USHR_INT_2ADDR,
            Opcode.ADD_LONG_2ADDR, Opcode.SUB_LONG_2ADDR, Opcode.MUL_LONG_2ADDR, Opcode.DIV_LONG_2ADDR, Opcode.REM_LONG_2ADDR,
            Opcode.AND_LONG_2ADDR, Opcode.OR_LONG_2ADDR, Opcode.XOR_LONG_2ADDR, Opcode.SHL_LONG_2ADDR, Opcode.SHR_LONG_2ADDR, Opcode.USHR_LONG_2ADDR,
            Opcode.ADD_FLOAT_2ADDR, Opcode.SUB_FLOAT_2ADDR, Opcode.MUL_FLOAT_2ADDR, Opcode.DIV_FLOAT_2ADDR, Opcode.REM_FLOAT_2ADDR,
            Opcode.ADD_DOUBLE_2ADDR, Opcode.SUB_DOUBLE_2ADDR, Opcode.MUL_DOUBLE_2ADDR, Opcode.DIV_DOUBLE_2ADDR, Opcode.REM_DOUBLE_2ADDR -> {
                val two = ins as TwoRegisterInstruction
                IrInstr(
                    IrOp.BINARY_OP,
                    regA = two.registerA,
                    regB = two.registerA,
                    regC = two.registerB,
                    arithOp = mapBinaryArith(op),
                    isWide = op.setsWideRegister(),
                    canThrow = canThrow
                )
            }

            Opcode.ADD_INT_LIT16, Opcode.ADD_INT_LIT8, Opcode.RSUB_INT, Opcode.RSUB_INT_LIT8,
            Opcode.MUL_INT_LIT16, Opcode.MUL_INT_LIT8, Opcode.DIV_INT_LIT16, Opcode.DIV_INT_LIT8,
            Opcode.REM_INT_LIT16, Opcode.REM_INT_LIT8, Opcode.AND_INT_LIT16, Opcode.AND_INT_LIT8,
            Opcode.OR_INT_LIT16, Opcode.OR_INT_LIT8, Opcode.XOR_INT_LIT16, Opcode.XOR_INT_LIT8,
            Opcode.SHL_INT_LIT8, Opcode.SHR_INT_LIT8, Opcode.USHR_INT_LIT8 -> {
                val two = ins as TwoRegisterInstruction
                val lit = (ins as NarrowLiteralInstruction).narrowLiteral.toLong()
                IrInstr(
                    IrOp.BINARY_LIT,
                    regA = two.registerA,
                    regB = two.registerB,
                    longLit = lit,
                    arithOp = mapLitArith(op),
                    canThrow = canThrow
                )
            }

            else -> {
                if (op.setsRegister() && ins is OneRegisterInstruction) {
                    IrInstr(IrOp.OTHER_WRITE, regA = ins.registerA, isWide = op.setsWideRegister(), canThrow = canThrow)
                } else {
                    IrInstr(IrOp.OTHER_NOOP, canThrow = canThrow)
                }
            }
        }
    }

    private fun extractArgs(ins: Instruction): IntArray = when (ins) {
        is FiveRegisterInstruction -> {
            val c = ins.registerCount
            IntArray(c) { k ->
                when (k) {
                    0 -> ins.registerC
                    1 -> ins.registerD
                    2 -> ins.registerE
                    3 -> ins.registerF
                    else -> ins.registerG
                }
            }
        }
        is RegisterRangeInstruction -> {
            val c = ins.registerCount
            val start = ins.startRegister
            IntArray(c) { k -> start + k }
        }
        else -> EMPTY_INTS
    }

    private fun mapBinaryArith(op: Opcode): ArithOp = when (op) {
        Opcode.ADD_INT, Opcode.ADD_INT_2ADDR -> ArithOp.ADD_INT
        Opcode.SUB_INT, Opcode.SUB_INT_2ADDR -> ArithOp.SUB_INT
        Opcode.MUL_INT, Opcode.MUL_INT_2ADDR -> ArithOp.MUL_INT
        Opcode.DIV_INT, Opcode.DIV_INT_2ADDR -> ArithOp.DIV_INT
        Opcode.REM_INT, Opcode.REM_INT_2ADDR -> ArithOp.REM_INT
        Opcode.AND_INT, Opcode.AND_INT_2ADDR -> ArithOp.AND_INT
        Opcode.OR_INT, Opcode.OR_INT_2ADDR -> ArithOp.OR_INT
        Opcode.XOR_INT, Opcode.XOR_INT_2ADDR -> ArithOp.XOR_INT
        Opcode.SHL_INT, Opcode.SHL_INT_2ADDR -> ArithOp.SHL_INT
        Opcode.SHR_INT, Opcode.SHR_INT_2ADDR -> ArithOp.SHR_INT
        Opcode.USHR_INT, Opcode.USHR_INT_2ADDR -> ArithOp.USHR_INT
        Opcode.ADD_LONG, Opcode.ADD_LONG_2ADDR -> ArithOp.ADD_LONG
        Opcode.SUB_LONG, Opcode.SUB_LONG_2ADDR -> ArithOp.SUB_LONG
        Opcode.MUL_LONG, Opcode.MUL_LONG_2ADDR -> ArithOp.MUL_LONG
        Opcode.DIV_LONG, Opcode.DIV_LONG_2ADDR -> ArithOp.DIV_LONG
        Opcode.REM_LONG, Opcode.REM_LONG_2ADDR -> ArithOp.REM_LONG
        Opcode.AND_LONG, Opcode.AND_LONG_2ADDR -> ArithOp.AND_LONG
        Opcode.OR_LONG, Opcode.OR_LONG_2ADDR -> ArithOp.OR_LONG
        Opcode.XOR_LONG, Opcode.XOR_LONG_2ADDR -> ArithOp.XOR_LONG
        Opcode.SHL_LONG, Opcode.SHL_LONG_2ADDR -> ArithOp.SHL_LONG
        Opcode.SHR_LONG, Opcode.SHR_LONG_2ADDR -> ArithOp.SHR_LONG
        Opcode.USHR_LONG, Opcode.USHR_LONG_2ADDR -> ArithOp.USHR_LONG
        Opcode.ADD_FLOAT, Opcode.ADD_FLOAT_2ADDR -> ArithOp.ADD_FLOAT
        Opcode.SUB_FLOAT, Opcode.SUB_FLOAT_2ADDR -> ArithOp.SUB_FLOAT
        Opcode.MUL_FLOAT, Opcode.MUL_FLOAT_2ADDR -> ArithOp.MUL_FLOAT
        Opcode.DIV_FLOAT, Opcode.DIV_FLOAT_2ADDR -> ArithOp.DIV_FLOAT
        Opcode.REM_FLOAT, Opcode.REM_FLOAT_2ADDR -> ArithOp.REM_FLOAT
        Opcode.ADD_DOUBLE, Opcode.ADD_DOUBLE_2ADDR -> ArithOp.ADD_DOUBLE
        Opcode.SUB_DOUBLE, Opcode.SUB_DOUBLE_2ADDR -> ArithOp.SUB_DOUBLE
        Opcode.MUL_DOUBLE, Opcode.MUL_DOUBLE_2ADDR -> ArithOp.MUL_DOUBLE
        Opcode.DIV_DOUBLE, Opcode.DIV_DOUBLE_2ADDR -> ArithOp.DIV_DOUBLE
        Opcode.REM_DOUBLE, Opcode.REM_DOUBLE_2ADDR -> ArithOp.REM_DOUBLE
        else -> ArithOp.OTHER
    }

    private fun mapLitArith(op: Opcode): ArithOp = when (op) {
        Opcode.ADD_INT_LIT16, Opcode.ADD_INT_LIT8 -> ArithOp.ADD_INT
        Opcode.RSUB_INT, Opcode.RSUB_INT_LIT8 -> ArithOp.RSUB_INT
        Opcode.MUL_INT_LIT16, Opcode.MUL_INT_LIT8 -> ArithOp.MUL_INT
        Opcode.DIV_INT_LIT16, Opcode.DIV_INT_LIT8 -> ArithOp.DIV_INT
        Opcode.REM_INT_LIT16, Opcode.REM_INT_LIT8 -> ArithOp.REM_INT
        Opcode.AND_INT_LIT16, Opcode.AND_INT_LIT8 -> ArithOp.AND_INT
        Opcode.OR_INT_LIT16, Opcode.OR_INT_LIT8 -> ArithOp.OR_INT
        Opcode.XOR_INT_LIT16, Opcode.XOR_INT_LIT8 -> ArithOp.XOR_INT
        Opcode.SHL_INT_LIT8 -> ArithOp.SHL_INT
        Opcode.SHR_INT_LIT8 -> ArithOp.SHR_INT
        Opcode.USHR_INT_LIT8 -> ArithOp.USHR_INT
        else -> ArithOp.OTHER
    }

    private fun convertAnnotations(raw: Set<Annotation>): List<IrAnnotation> {
        if (raw.isEmpty()) return emptyList()
        var out: ArrayList<IrAnnotation>? = null
        for (anno in raw) {
            if (anno.visibility != AnnotationVisibility.RUNTIME) continue
            val type = anno.type
            if (isCompilerMetadataAnnotation(type)) continue
            val map = LinkedHashMap<String, Any?>(anno.elements.size)
            for (el in anno.elements) {
                map[el.name] = decodeAnnotationValue(el.value)
            }
            if (out == null) out = ArrayList(2)
            out.add(IrAnnotation(strings[internString(type)], map))
        }
        return out ?: emptyList()
    }

    private fun isCompilerMetadataAnnotation(type: String): Boolean =
        type.startsWith("Ldalvik/annotation/") ||
            type == "Lkotlin/Metadata;" ||
            type == "Lkotlin/coroutines/jvm/internal/DebugMetadata;" ||
            type == "Lkotlin/jvm/internal/SourceDebugExtension;" ||
            type == "Ljava/lang/Override;" ||
            type == "Ljava/lang/SuppressWarnings;"

    private fun decodeAnnotationValue(v: EncodedValue): Any? = when (v) {
        is StringEncodedValue -> v.value
        is IntEncodedValue -> v.value.toLong()
        is LongEncodedValue -> v.value
        is ShortEncodedValue -> v.value.toLong()
        is ByteEncodedValue -> v.value.toLong()
        is CharEncodedValue -> v.value.code.toLong()
        is BooleanEncodedValue -> v.value
        is FloatEncodedValue -> v.value
        is DoubleEncodedValue -> v.value
        is TypeEncodedValue -> IrTypeRef(strings[internString(v.value)])
        is EnumEncodedValue -> IrEnumRef(
            strings[internString(v.value.definingClass)],
            strings[internString(v.value.name)]
        )
        is AnnotationEncodedValue -> {
            val map = LinkedHashMap<String, Any?>(v.elements.size)
            for (el in v.elements) {
                map[el.name] = decodeAnnotationValue(el.value)
            }
            IrAnnotation(strings[internString(v.type)], map)
        }
        is ArrayEncodedValue -> v.value.mapNotNull { decodeAnnotationValue(it) }
        else -> null
    }

    private fun decodeSimpleEncodedValue(v: EncodedValue): Any? = when (v) {
        is StringEncodedValue -> v.value
        is IntEncodedValue -> v.value.toLong()
        is LongEncodedValue -> v.value
        is ShortEncodedValue -> v.value.toLong()
        is ByteEncodedValue -> v.value.toLong()
        is CharEncodedValue -> v.value.code.toLong()
        is BooleanEncodedValue -> if (v.value) 1L else 0L
        is FloatEncodedValue -> java.lang.Float.floatToRawIntBits(v.value).toLong()
        is DoubleEncodedValue -> java.lang.Double.doubleToRawLongBits(v.value)
        else -> null
    }

    private fun computeParamWords(paramDescriptors: Array<String>, isStatic: Boolean): Int {
        var words = if (isStatic) 0 else 1
        for (p in paramDescriptors) {
            val ch = p.firstOrNull()
            words += if (ch == 'J' || ch == 'D') 2 else 1
        }
        return words
    }

    private fun findFirstInstrAtOrAfter(idxToAddr: IntArray, targetAddr: Int): Int {
        var lo = 0
        var hi = idxToAddr.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (idxToAddr[mid] < targetAddr) lo = mid + 1 else hi = mid
        }
        return lo
    }

    fun clearIrCache() {
        irMethodCache.clear()
    }

    companion object {
        private const val TAG = "DexBytecodeSource"
        private const val MAX_CACHED_IR_METHODS = 4096
        private val EMPTY_INTS = IntArray(0)
        private val EMPTY_LONGS = LongArray(0)
        private val EMPTY_STRINGS = emptyArray<String>()
        private val EMPTY_PARAM_ANNOS = emptyArray<List<IrAnnotation>>()

        private fun packKey(a: Int, b: Int): Long =
            (a.toLong() shl 32) or (b.toLong() and 0xFFFFFFFFL)

        fun javaToSmali(javaClassName: String): String =
            if (javaClassName.startsWith("L") && javaClassName.endsWith(";")) {
                javaClassName
            } else {
                "L${javaClassName.replace('.', '/')};"
            }

        fun smaliToJava(smali: String): String =
            smali.removePrefix("L").removeSuffix(";").replace('/', '.')

        fun shortClassName(smali: String): String =
            smali.removePrefix("L").removeSuffix(";").substringAfterLast('/')

        /**
         * Loads all DEX entries across base and split APKs (or standalone `.dex`/`.zip` archives),
         * including embedded DEX/JAR/APK payloads bundled in `assets/` or `res/raw/` for dynamic
         * class loading (`DexClassLoader`).
         */
        fun loadFromApks(apkPaths: List<String>): DexBytecodeSource {
            val loaded = ArrayList<DexBackedDexFile>()
            for (path in apkPaths) {
                val file = File(path)
                if (!file.exists() || !file.canRead()) continue
                try {
                    val container = DexFileFactory.loadDexContainer(file, null)
                    for (entryName in container.dexEntryNames) {
                        try {
                            val entry = container.getEntry(entryName) ?: continue
                            loaded.add(entry.dexFile)
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed to load DEX entry $entryName from $path", e)
                        }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to load DEX container from $path", e)
                }
                if (path.endsWith(".apk", ignoreCase = true) || path.endsWith(".zip", ignoreCase = true)) {
                    loadEmbeddedAssetDexes(file, loaded)
                }
            }
            return DexBytecodeSource(loaded)
        }

        private fun loadEmbeddedAssetDexes(apkFile: File, out: MutableList<DexBackedDexFile>) {
            try {
                ZipFile(apkFile).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        val name = entry.name
                        if (!name.startsWith("assets/") && !name.startsWith("res/raw/")) continue
                        val lower = name.lowercase()
                        val isRawDex = lower.endsWith(".dex")
                        val isJarOrApk = lower.endsWith(".jar") || lower.endsWith(".apk") || lower.endsWith(".zip")
                        if (!isRawDex && !isJarOrApk) continue
                        if (entry.size > 16L * 1024L * 1024L) continue
                        try {
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            if (isRawDex && isDexMagic(bytes)) {
                                out.add(DexBackedDexFile.fromInputStream(null, BufferedInputStream(ByteArrayInputStream(bytes))))
                            } else if (isJarOrApk && bytes.size >= 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte()) {
                                ZipInputStream(ByteArrayInputStream(bytes)).use { zis ->
                                    var inner = zis.nextEntry
                                    while (inner != null) {
                                        if (!inner.isDirectory && inner.name.endsWith(".dex", ignoreCase = true)) {
                                            val dexBytes = zis.readBytes()
                                            if (isDexMagic(dexBytes)) {
                                                out.add(DexBackedDexFile.fromInputStream(null, BufferedInputStream(ByteArrayInputStream(dexBytes))))
                                            }
                                        }
                                        inner = zis.nextEntry
                                    }
                                }
                            }
                        } catch (e: Exception) {
                            Log.w(TAG, "Skipping non-DEX embedded asset $name in ${apkFile.name}", e)
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed scanning embedded asset DEX files in ${apkFile.name}", e)
            }
        }

        private fun isDexMagic(bytes: ByteArray): Boolean =
            bytes.size >= 8 &&
                bytes[0] == 'd'.code.toByte() &&
                bytes[1] == 'e'.code.toByte() &&
                bytes[2] == 'x'.code.toByte() &&
                bytes[3] == '\n'.code.toByte()

        /** True Android OS / JDK bootclasspath inheritance edges absent from DEX bytecode. */
        private val BOOTCLASSPATH_SUPER: Map<String, String> = mapOf(
            "Landroid/content/ContextWrapper;" to "Landroid/content/Context;",
            "Landroid/content/MutableContextWrapper;" to "Landroid/content/ContextWrapper;",
            "Landroid/view/ContextThemeWrapper;" to "Landroid/content/ContextWrapper;",
            "Landroid/app/Application;" to "Landroid/content/ContextWrapper;",
            "Landroid/app/Service;" to "Landroid/content/ContextWrapper;",
            "Landroid/app/Activity;" to "Landroid/view/ContextThemeWrapper;",
            "Landroid/app/backup/BackupAgent;" to "Landroid/content/ContextWrapper;",
            "Landroid/app/IntentService;" to "Landroid/app/Service;",
            "Landroid/app/job/JobService;" to "Landroid/app/Service;",
            "Landroid/accessibilityservice/AccessibilityService;" to "Landroid/app/Service;",
            "Landroid/net/VpnService;" to "Landroid/app/Service;",
            "Landroid/inputmethodservice/InputMethodService;" to "Landroid/app/Service;",
            "Landroid/service/notification/NotificationListenerService;" to "Landroid/app/Service;",
            "Landroid/service/quicksettings/TileService;" to "Landroid/app/Service;",
            "Landroid/service/dreams/DreamService;" to "Landroid/app/Service;",
            "Landroid/service/wallpaper/WallpaperService;" to "Landroid/app/Service;",
            "Landroid/nfc/cardemulation/HostApduService;" to "Landroid/app/Service;",
            "Landroid/service/media/MediaBrowserService;" to "Landroid/app/Service;",
            "Landroid/app/ListActivity;" to "Landroid/app/Activity;",
            "Landroid/app/ExpandableListActivity;" to "Landroid/app/Activity;",
            "Landroid/app/ActivityGroup;" to "Landroid/app/Activity;",
            "Landroid/app/TabActivity;" to "Landroid/app/ActivityGroup;",
            "Landroid/app/NativeActivity;" to "Landroid/app/Activity;",
            "Landroid/app/AliasActivity;" to "Landroid/app/Activity;",
            "Landroid/accounts/AccountAuthenticatorActivity;" to "Landroid/app/Activity;",
            "Landroid/preference/PreferenceActivity;" to "Landroid/app/ListActivity;",
            "Landroid/app/DialogFragment;" to "Landroid/app/Fragment;",
            "Landroid/app/ListFragment;" to "Landroid/app/Fragment;",
            "Landroid/preference/PreferenceFragment;" to "Landroid/app/Fragment;",
            "Landroid/app/AlertDialog;" to "Landroid/app/Dialog;",
            "Landroid/app/ProgressDialog;" to "Landroid/app/AlertDialog;",
            "Landroid/os/Bundle;" to "Landroid/os/BaseBundle;",
            "Landroid/os/PersistableBundle;" to "Landroid/os/BaseBundle;",
            "Landroid/view/ViewGroup;" to "Landroid/view/View;",
            "Landroid/widget/AbsoluteLayout;" to "Landroid/view/ViewGroup;",
            "Landroid/webkit/WebView;" to "Landroid/widget/AbsoluteLayout;",
            "Landroid/widget/FrameLayout;" to "Landroid/view/ViewGroup;",
            "Landroid/widget/LinearLayout;" to "Landroid/view/ViewGroup;",
            "Landroid/widget/RelativeLayout;" to "Landroid/view/ViewGroup;",
            "Landroid/widget/ScrollView;" to "Landroid/widget/FrameLayout;",
            "Landroid/widget/HorizontalScrollView;" to "Landroid/widget/FrameLayout;",
            "Landroid/widget/AdapterView;" to "Landroid/view/ViewGroup;",
            "Landroid/widget/AbsListView;" to "Landroid/widget/AdapterView;",
            "Landroid/widget/ListView;" to "Landroid/widget/AbsListView;",
            "Landroid/widget/GridView;" to "Landroid/widget/AbsListView;",
            "Landroid/widget/TextView;" to "Landroid/view/View;",
            "Landroid/widget/Button;" to "Landroid/widget/TextView;",
            "Landroid/widget/EditText;" to "Landroid/widget/TextView;",
            "Landroid/widget/CompoundButton;" to "Landroid/widget/Button;",
            "Landroid/widget/CheckBox;" to "Landroid/widget/CompoundButton;",
            "Landroid/widget/RadioButton;" to "Landroid/widget/CompoundButton;",
            "Landroid/widget/Switch;" to "Landroid/widget/CompoundButton;",
            "Landroid/widget/ToggleButton;" to "Landroid/widget/CompoundButton;",
            "Landroid/widget/ImageView;" to "Landroid/view/View;",
            "Landroid/widget/ImageButton;" to "Landroid/widget/ImageView;",
            "Landroid/widget/ProgressBar;" to "Landroid/view/View;",
            "Landroid/widget/SeekBar;" to "Landroid/widget/AbsSeekBar;",
            "Landroid/widget/AbsSeekBar;" to "Landroid/widget/ProgressBar;",
            "Landroid/view/SurfaceView;" to "Landroid/view/View;",
            "Landroid/view/TextureView;" to "Landroid/view/View;",
            "Landroid/database/AbstractWindowedCursor;" to "Landroid/database/AbstractCursor;",
            "Landroid/database/sqlite/SQLiteCursor;" to "Landroid/database/AbstractWindowedCursor;",
            "Landroid/database/MatrixCursor;" to "Landroid/database/AbstractCursor;",
            "Landroid/content/AsyncTaskLoader;" to "Landroid/content/Loader;",
            "Landroid/content/CursorLoader;" to "Landroid/content/AsyncTaskLoader;",
            "Landroid/graphics/drawable/BitmapDrawable;" to "Landroid/graphics/drawable/Drawable;",
            "Landroid/graphics/drawable/ColorDrawable;" to "Landroid/graphics/drawable/Drawable;",
            "Landroid/graphics/drawable/ShapeDrawable;" to "Landroid/graphics/drawable/Drawable;",
            "Landroid/graphics/drawable/StateListDrawable;" to "Landroid/graphics/drawable/Drawable;",
            "Landroid/graphics/drawable/VectorDrawable;" to "Landroid/graphics/drawable/Drawable;",
            "Landroid/graphics/drawable/LayerDrawable;" to "Landroid/graphics/drawable/Drawable;",
            "Ljavax/net/ssl/X509ExtendedTrustManager;" to "Ljavax/net/ssl/X509TrustManager;",
            "Ljavax/net/ssl/X509TrustManager;" to "Ljavax/net/ssl/TrustManager;",
            "Ljava/security/cert/X509Certificate;" to "Ljava/security/cert/Certificate;",
            "Ljava/sql/Date;" to "Ljava/util/Date;",
            "Ljava/sql/Timestamp;" to "Ljava/util/Date;",
            "Ljava/sql/Time;" to "Ljava/util/Date;",
            "Ljava/text/SimpleDateFormat;" to "Ljava/text/DateFormat;",
            "Ljava/text/DateFormat;" to "Ljava/text/Format;",
            "Ljava/security/SecureRandom;" to "Ljava/util/Random;",
            "Ljavax/crypto/SecretKey;" to "Ljava/security/Key;",
            "Ljavax/crypto/spec/SecretKeySpec;" to "Ljavax/crypto/SecretKey;",
            "Ljava/lang/String;" to "Ljava/lang/CharSequence;",
            "Ljava/lang/StringBuilder;" to "Ljava/lang/CharSequence;",
            "Ljava/lang/StringBuffer;" to "Ljava/lang/CharSequence;",
            "Ljava/lang/Byte;" to "Ljava/lang/Number;",
            "Ljava/lang/Short;" to "Ljava/lang/Number;",
            "Ljava/lang/Integer;" to "Ljava/lang/Number;",
            "Ljava/lang/Long;" to "Ljava/lang/Number;",
            "Ljava/lang/Float;" to "Ljava/lang/Number;",
            "Ljava/lang/Double;" to "Ljava/lang/Number;",
            "Ljava/lang/Exception;" to "Ljava/lang/Throwable;",
            "Ljava/lang/Error;" to "Ljava/lang/Throwable;",
            "Ljava/lang/LinkageError;" to "Ljava/lang/Error;",
            "Ljava/lang/IncompatibleClassChangeError;" to "Ljava/lang/LinkageError;",
            "Ljava/lang/AbstractMethodError;" to "Ljava/lang/IncompatibleClassChangeError;",
            "Ljava/lang/IllegalAccessError;" to "Ljava/lang/IncompatibleClassChangeError;",
            "Ljava/lang/InstantiationError;" to "Ljava/lang/IncompatibleClassChangeError;",
            "Ljava/lang/NoSuchFieldError;" to "Ljava/lang/IncompatibleClassChangeError;",
            "Ljava/lang/NoSuchMethodError;" to "Ljava/lang/IncompatibleClassChangeError;",
            "Ljava/lang/NoClassDefFoundError;" to "Ljava/lang/LinkageError;",
            "Ljava/lang/ExceptionInInitializerError;" to "Ljava/lang/LinkageError;",
            "Ljava/lang/UnsatisfiedLinkError;" to "Ljava/lang/LinkageError;",
            "Ljava/lang/AssertionError;" to "Ljava/lang/Error;",
            "Ljava/lang/VirtualMachineError;" to "Ljava/lang/Error;",
            "Ljava/lang/OutOfMemoryError;" to "Ljava/lang/VirtualMachineError;",
            "Ljava/lang/StackOverflowError;" to "Ljava/lang/VirtualMachineError;",
            "Ljava/lang/RuntimeException;" to "Ljava/lang/Exception;",
            "Ljava/lang/NullPointerException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/ArithmeticException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/ArrayStoreException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/ClassCastException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/NegativeArraySizeException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/IndexOutOfBoundsException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/ArrayIndexOutOfBoundsException;" to "Ljava/lang/IndexOutOfBoundsException;",
            "Ljava/lang/StringIndexOutOfBoundsException;" to "Ljava/lang/IndexOutOfBoundsException;",
            "Ljava/lang/IllegalArgumentException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/NumberFormatException;" to "Ljava/lang/IllegalArgumentException;",
            "Ljava/lang/IllegalStateException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/IllegalMonitorStateException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/SecurityException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/UnsupportedOperationException;" to "Ljava/lang/RuntimeException;",
            "Ljava/lang/ReflectiveOperationException;" to "Ljava/lang/Exception;",
            "Ljava/lang/ClassNotFoundException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/lang/NoSuchMethodException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/lang/NoSuchFieldException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/lang/InstantiationException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/lang/IllegalAccessException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/lang/reflect/InvocationTargetException;" to "Ljava/lang/ReflectiveOperationException;",
            "Ljava/io/IOException;" to "Ljava/lang/Exception;",
            "Ljava/io/InterruptedIOException;" to "Ljava/io/IOException;",
            "Ljava/net/SocketException;" to "Ljava/io/IOException;",
            "Ljava/net/SocketTimeoutException;" to "Ljava/io/InterruptedIOException;",
            "Ljava/net/UnknownHostException;" to "Ljava/io/IOException;",
            "Ljava/net/MalformedURLException;" to "Ljava/io/IOException;",
            "Ljava/net/ProtocolException;" to "Ljava/io/IOException;",
            "Ljavax/net/ssl/SSLException;" to "Ljava/io/IOException;",
            "Ljavax/net/ssl/SSLHandshakeException;" to "Ljavax/net/ssl/SSLException;",
            "Ljavax/net/ssl/SSLPeerUnverifiedException;" to "Ljavax/net/ssl/SSLException;",
            "Ljava/net/InetSocketAddress;" to "Ljava/net/SocketAddress;",
            "Ljavax/net/ssl/SSLSocket;" to "Ljava/net/Socket;",
            "Ljavax/net/ssl/SSLSocketFactory;" to "Ljavax/net/SocketFactory;",
            "Ljavax/net/ssl/HttpsURLConnection;" to "Ljava/net/HttpURLConnection;",
            "Ljava/net/HttpURLConnection;" to "Ljava/net/URLConnection;",
            "Ljava/io/FilterInputStream;" to "Ljava/io/InputStream;",
            "Ljava/io/BufferedInputStream;" to "Ljava/io/FilterInputStream;",
            "Ljava/io/ByteArrayInputStream;" to "Ljava/io/InputStream;",
            "Ljava/io/FileInputStream;" to "Ljava/io/InputStream;",
            "Ljava/io/FilterOutputStream;" to "Ljava/io/OutputStream;",
            "Ljava/io/BufferedOutputStream;" to "Ljava/io/FilterOutputStream;",
            "Ljava/io/ByteArrayOutputStream;" to "Ljava/io/OutputStream;",
            "Ljava/io/FileOutputStream;" to "Ljava/io/OutputStream;",
            "Ljava/io/PrintStream;" to "Ljava/io/FilterOutputStream;",
            "Ljava/util/ArrayList;" to "Ljava/util/AbstractList;",
            "Ljava/util/LinkedList;" to "Ljava/util/AbstractList;",
            "Ljava/util/Vector;" to "Ljava/util/AbstractList;",
            "Ljava/util/Stack;" to "Ljava/util/Vector;",
            "Ljava/util/AbstractList;" to "Ljava/util/AbstractCollection;",
            "Ljava/util/AbstractSet;" to "Ljava/util/AbstractCollection;",
            "Ljava/util/HashSet;" to "Ljava/util/AbstractSet;",
            "Ljava/util/LinkedHashSet;" to "Ljava/util/HashSet;",
            "Ljava/util/TreeSet;" to "Ljava/util/AbstractSet;",
            "Ljava/util/ArrayDeque;" to "Ljava/util/AbstractCollection;",
            "Ljava/util/HashMap;" to "Ljava/util/AbstractMap;",
            "Ljava/util/LinkedHashMap;" to "Ljava/util/HashMap;",
            "Ljava/util/TreeMap;" to "Ljava/util/AbstractMap;",
            "Ljava/util/concurrent/ConcurrentHashMap;" to "Ljava/util/AbstractMap;",
            "Ljava/util/AbstractQueue;" to "Ljava/util/AbstractCollection;",
            "Ljava/util/PriorityQueue;" to "Ljava/util/AbstractQueue;",
            "Ljava/util/concurrent/PriorityBlockingQueue;" to "Ljava/util/AbstractQueue;",
            "Ljava/util/concurrent/ArrayBlockingQueue;" to "Ljava/util/AbstractQueue;",
            "Ljava/util/concurrent/LinkedBlockingQueue;" to "Ljava/util/AbstractQueue;",
            "Ljava/lang/VirtualMachineError;" to "Ljava/lang/Error;",
            "Ljava/lang/OutOfMemoryError;" to "Ljava/lang/VirtualMachineError;",
            "Ljava/lang/StackOverflowError;" to "Ljava/lang/VirtualMachineError;",
            "Ljava/lang/reflect/ParameterizedType;" to "Ljava/lang/reflect/Type;",
            "Ljava/lang/reflect/GenericArrayType;" to "Ljava/lang/reflect/Type;",
            "Ljava/lang/reflect/TypeVariable;" to "Ljava/lang/reflect/Type;",
            "Ljava/lang/reflect/WildcardType;" to "Ljava/lang/reflect/Type;",
            "Ljava/lang/Class;" to "Ljava/lang/reflect/Type;"
        )

        private val OBJECT_PUBLIC_METHOD_SIGS: Set<String> = setOf(
            "toString()Ljava/lang/String;",
            "equals(Ljava/lang/Object;)Z",
            "hashCode()I",
            "getClass()Ljava/lang/Class;",
            "notify()V",
            "notifyAll()V",
            "wait()V",
            "wait(J)V",
            "wait(JI)V"
        )

        private val BOOTCLASSPATH_INTERFACES: Map<String, Array<String>> = mapOf(
            "Landroid/content/ComponentCallbacks2;" to arrayOf("Landroid/content/ComponentCallbacks;"),
            "Landroid/app/Activity;" to arrayOf("Landroid/view/LayoutInflater\$Factory2;", "Landroid/view/Window\$Callback;", "Landroid/view/KeyEvent\$Callback;", "Landroid/content/ComponentCallbacks2;"),
            "Landroid/app/Application;" to arrayOf("Landroid/content/ComponentCallbacks2;"),
            "Landroid/app/Service;" to arrayOf("Landroid/content/ComponentCallbacks2;"),
            "Landroid/content/ContentProvider;" to arrayOf("Landroid/content/ComponentCallbacks2;"),
            "Landroid/view/View;" to arrayOf("Landroid/graphics/drawable/Drawable\$Callback;", "Landroid/view/KeyEvent\$Callback;"),
            "Landroid/view/ViewGroup;" to arrayOf("Landroid/view/ViewParent;", "Landroid/view/ViewManager;"),
            "Landroid/content/Intent;" to arrayOf("Landroid/os/Parcelable;", "Ljava/lang/Cloneable;"),
            "Landroid/os/Bundle;" to arrayOf("Landroid/os/Parcelable;", "Ljava/lang/Cloneable;"),
            "Landroid/os/PersistableBundle;" to arrayOf("Landroid/os/Parcelable;", "Ljava/lang/Cloneable;"),
            "Landroid/net/Uri;" to arrayOf("Landroid/os/Parcelable;", "Ljava/lang/Comparable;"),
            "Landroid/content/ComponentName;" to arrayOf("Landroid/os/Parcelable;", "Ljava/lang/Cloneable;", "Ljava/lang/Comparable;"),
            "Landroid/graphics/Bitmap;" to arrayOf("Landroid/os/Parcelable;"),
            "Landroid/content/pm/PackageInfo;" to arrayOf("Landroid/os/Parcelable;"),
            "Landroid/os/ParcelFileDescriptor;" to arrayOf("Landroid/os/Parcelable;", "Ljava/io/Closeable;"),
            "Landroid/os/Binder;" to arrayOf("Landroid/os/IBinder;"),
            "Landroid/database/Cursor;" to arrayOf("Ljava/io/Closeable;"),
            "Landroid/database/AbstractCursor;" to arrayOf("Landroid/database/Cursor;"),
            "Landroid/database/CursorWrapper;" to arrayOf("Landroid/database/Cursor;"),
            "Landroid/text/Spanned;" to arrayOf("Ljava/lang/CharSequence;"),
            "Landroid/text/Spannable;" to arrayOf("Landroid/text/Spanned;"),
            "Landroid/text/Editable;" to arrayOf("Ljava/lang/CharSequence;", "Ljava/lang/Appendable;", "Landroid/text/Spannable;"),
            "Landroid/text/SpannableString;" to arrayOf("Landroid/text/Spannable;"),
            "Landroid/text/SpannableStringBuilder;" to arrayOf("Landroid/text/Editable;"),
            "Landroid/text/SpannedString;" to arrayOf("Landroid/text/Spanned;"),
            "Ljava/lang/String;" to arrayOf("Ljava/io/Serializable;", "Ljava/lang/Comparable;", "Ljava/lang/CharSequence;"),
            "Ljava/lang/Number;" to arrayOf("Ljava/io/Serializable;"),
            "Ljava/lang/Integer;" to arrayOf("Ljava/lang/Comparable;"),
            "Ljava/lang/Long;" to arrayOf("Ljava/lang/Comparable;"),
            "Ljava/lang/Float;" to arrayOf("Ljava/lang/Comparable;"),
            "Ljava/lang/Double;" to arrayOf("Ljava/lang/Comparable;"),
            "Ljava/lang/Byte;" to arrayOf("Ljava/lang/Comparable;"),
            "Ljava/lang/Short;" to arrayOf("Ljava/lang/Comparable;"),
            "Ljava/lang/Boolean;" to arrayOf("Ljava/io/Serializable;", "Ljava/lang/Comparable;"),
            "Ljava/lang/Character;" to arrayOf("Ljava/io/Serializable;", "Ljava/lang/Comparable;"),
            "Ljava/lang/Throwable;" to arrayOf("Ljava/io/Serializable;"),
            "Ljava/util/AbstractList;" to arrayOf("Ljava/util/List;"),
            "Ljava/util/AbstractSet;" to arrayOf("Ljava/util/Set;"),
            "Ljava/util/AbstractCollection;" to arrayOf("Ljava/util/Collection;"),
            "Ljava/util/ArrayDeque;" to arrayOf("Ljava/util/Deque;"),
            "Ljava/util/LinkedList;" to arrayOf("Ljava/util/Deque;"),
            "Ljava/util/List;" to arrayOf("Ljava/util/Collection;"),
            "Ljava/util/Set;" to arrayOf("Ljava/util/Collection;"),
            "Ljava/util/SortedSet;" to arrayOf("Ljava/util/Set;"),
            "Ljava/util/NavigableSet;" to arrayOf("Ljava/util/SortedSet;"),
            "Ljava/util/Queue;" to arrayOf("Ljava/util/Collection;"),
            "Ljava/util/Deque;" to arrayOf("Ljava/util/Queue;"),
            "Ljava/util/Collection;" to arrayOf("Ljava/lang/Iterable;"),
            "Ljava/util/ListIterator;" to arrayOf("Ljava/util/Iterator;"),
            "Ljava/util/AbstractMap;" to arrayOf("Ljava/util/Map;"),
            "Ljava/util/SortedMap;" to arrayOf("Ljava/util/Map;"),
            "Ljava/util/NavigableMap;" to arrayOf("Ljava/util/SortedMap;"),
            "Ljava/util/concurrent/ConcurrentMap;" to arrayOf("Ljava/util/Map;"),
            "Ljava/util/concurrent/ConcurrentHashMap;" to arrayOf("Ljava/util/concurrent/ConcurrentMap;"),
            "Ljava/util/concurrent/CopyOnWriteArrayList;" to arrayOf("Ljava/util/List;", "Ljava/util/RandomAccess;"),
            "Ljava/util/concurrent/CopyOnWriteArraySet;" to arrayOf("Ljava/util/Set;"),
            "Ljava/io/Closeable;" to arrayOf("Ljava/lang/AutoCloseable;"),
            "Ljava/io/InputStream;" to arrayOf("Ljava/io/Closeable;"),
            "Ljava/io/OutputStream;" to arrayOf("Ljava/io/Closeable;", "Ljava/io/Flushable;"),
            "Ljava/io/Reader;" to arrayOf("Ljava/io/Closeable;", "Ljava/lang/Readable;"),
            "Ljava/io/Writer;" to arrayOf("Ljava/io/Closeable;", "Ljava/io/Flushable;", "Ljava/lang/Appendable;"),
            "Ljava/net/Socket;" to arrayOf("Ljava/io/Closeable;"),
            "Ljava/util/concurrent/locks/ReentrantLock;" to arrayOf("Ljava/util/concurrent/locks/Lock;", "Ljava/io/Serializable;"),
            "Ljava/util/concurrent/locks/ReentrantReadWriteLock;" to arrayOf("Ljava/util/concurrent/locks/ReadWriteLock;", "Ljava/io/Serializable;"),
            "Ljava/util/concurrent/ExecutorService;" to arrayOf("Ljava/util/concurrent/Executor;"),
            "Ljava/util/concurrent/ScheduledExecutorService;" to arrayOf("Ljava/util/concurrent/ExecutorService;"),
            "Ljava/util/concurrent/ThreadPoolExecutor;" to arrayOf("Ljava/util/concurrent/ExecutorService;")
        )

        const val SIGNAL_HTTP_URL = 1
        const val SIGNAL_BOOT_NET = 2
        const val SIGNAL_URI_OR_JSON = 4
        const val SIGNAL_API_PATH = 8

        private val LOCAL_FS_OR_ASSET_PREFIXES = arrayOf(
            "/proc/", "/sys/", "/dev/", "/system/", "/data/", "/etc/", "/storage/", "/sdcard/",
            "/mnt/", "/vendor/", "/product/", "/apex/", "/tmp/", "/var/", "/usr/", "/bin/", "/lib/",
            "/cache/", "/files/", "/databases/", "/shared_prefs/", "/META-INF/", "/res/", "/assets/",
            "/android_asset/", "/android_res/", "/oem/", "/odm/"
        )

        private val NON_API_FILE_SUFFIXES = arrayOf(
            ".dex", ".jar", ".so", ".apk", ".xml", ".png", ".jpg", ".jpeg", ".webp", ".svg",
            ".ttf", ".otf", ".woff", ".woff2", ".class", ".properties", ".db", ".sqlite",
            ".log", ".tmp", ".bak", ".pem", ".crt", ".cer", ".key", ".jks", ".bks", ".glsl"
        )

        val BOOT_NETWORK_TYPE_DESCS: Set<String> = setOf(
            "Ljava/net/URL;",
            "Ljava/net/URI;",
            "Ljava/net/URLConnection;",
            "Ljava/net/HttpURLConnection;",
            "Ljavax/net/ssl/HttpsURLConnection;",
            "Ljava/net/Socket;",
            "Ljavax/net/ssl/SSLSocket;",
            "Landroid/util/JsonWriter;"
        )

        fun isHttpUrlLiteral(s: String): Boolean {
            if (s.length < 11) return false
            if (!s.startsWith("https://") && !s.startsWith("http://")) return false
            if (s.startsWith("http://schemas.android.com/") ||
                s.startsWith("http://www.w3.org/") ||
                s.startsWith("http://xml.org/") ||
                s.startsWith("http://ns.adobe.com/")
            ) return false
            val afterScheme = s.substringAfter("://")
            val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
            val host = authority.substringAfterLast('@').substringBefore(':')
            return host.isNotEmpty() && ('.' in host || host == "localhost") && host.none { it.isWhitespace() }
        }

        /**
         * Pure RFC 3986 relative API-path literal heuristic used exclusively for scheduler priority
         * (never emits endpoints directly; all endpoints are discovered by bytecode execution).
         */
        fun isRelativeApiPathLiteral(s: String): Boolean {
            val n = s.length
            if (n < 5 || n > 120 || s[0] != '/' || s[1] == '/') return false
            for (p in LOCAL_FS_OR_ASSET_PREFIXES) {
                if (s.startsWith(p)) return false
            }
            var qIdx = -1
            var openBrace = -1
            var hasTemplateParam = false
            var hasQueryEq = false
            var segCount = 0
            var segStart = -1
            var firstSegStart = -1
            for (i in 0 until n) {
                val c = s[i]
                val ok = (c in 'a'..'z') || (c in 'A'..'Z') || (c in '0'..'9') ||
                    c == '/' || c == '_' || c == '-' || c == '.' || c == '~' ||
                    c == '{' || c == '}' || c == '?' || c == '=' || c == '&' ||
                    c == ':' || c == '%' || c == '+'
                if (!ok) return false
                if (qIdx < 0) {
                    if (c == '?') {
                        qIdx = i
                    } else if (c == '/') {
                        segStart = -1
                    } else {
                        if (segStart < 0) {
                            if (c == '.') return false
                            segStart = i
                            if (firstSegStart < 0) firstSegStart = i
                            segCount++
                        }
                        if (c == '{' && openBrace < 0) {
                            openBrace = i
                        } else if (c == '}' && openBrace >= 0) {
                            hasTemplateParam = true
                        }
                    }
                } else if (c == '=') {
                    hasQueryEq = true
                }
            }
            if (segCount == 0 || firstSegStart < 0) return false
            val f0 = s[firstSegStart]
            if (f0 !in 'a'..'z' && f0 !in 'A'..'Z') return false
            val pathEnd = if (qIdx >= 0) qIdx else n
            for (suf in NON_API_FILE_SUFFIXES) {
                val sl = suf.length
                if (pathEnd >= sl && s.regionMatches(pathEnd - sl, suf, 0, sl, ignoreCase = true)) {
                    return false
                }
            }
            return hasTemplateParam || hasQueryEq || segCount >= 2
        }

        private val bootClassNotFoundSentinel = Any()
        private val bootClassCache = java.util.concurrent.ConcurrentHashMap<String, Any>()

        private fun loadBootClass(desc: String): Class<*>? {
            if (!desc.startsWith("L") || !desc.endsWith(";")) return null
            val cached = bootClassCache[desc]
            if (cached != null) return if (cached === bootClassNotFoundSentinel) null else cached as Class<*>
            val javaName = desc.substring(1, desc.length - 1).replace('/', '.')
            val cls: Class<*>? = try {
                Class.forName(javaName, false, DexBytecodeSource::class.java.classLoader)
            } catch (_: ClassNotFoundException) {
                null
            } catch (_: LinkageError) {
                null
            }
            bootClassCache[desc] = cls ?: bootClassNotFoundSentinel
            return cls
        }

        /**
         * Exact subtyping check between two non-DEX bootclasspath descriptors using the active
         * JVM/Android runtime class hierarchy (covers all JDK/Android classes like
         * `X509ExtendedKeyManager -> X509KeyManager -> KeyManager`, `SSLSocketFactory -> SocketFactory`,
         * `java.util.logging.*`, `java.nio.*`, `java.security.*`, etc.).
         */
        fun isBootClassAssignableTo(subDesc: String, ancDesc: String): Boolean {
            if (subDesc == ancDesc) return true
            if (subDesc == "Ljava/lang/Object;") return false
            if (ancDesc == "Ljava/lang/Object;") return subDesc.startsWith("L") || subDesc.startsWith("[")
            val subCls = loadBootClass(subDesc) ?: return false
            val ancCls = loadBootClass(ancDesc) ?: return false
            return ancCls.isAssignableFrom(subCls)
        }
    }
}
