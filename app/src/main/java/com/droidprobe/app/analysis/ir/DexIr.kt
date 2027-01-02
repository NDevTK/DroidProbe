package com.droidprobe.app.analysis.ir

/**
 * Normalized, dense-`Int`-indexed Dalvik intermediate representation (IR).
 *
 * Completely decoupled from `dexlib2`: all classes, methods, fields, and strings are referenced
 * by dense 0-based `Int` IDs interned once per analysis session by [DexBytecodeSource], and all
 * branch targets, switch tables, array payloads, and invoke argument register lists are resolved
 * at decode time.
 */

/** Normalized IR opcode collapsing Dalvik width/addressing variants into clean semantic ops. */
enum class IrOp {
    NOP,
    MOVE,
    MOVE_RESULT,
    MOVE_EXCEPTION,
    RETURN_VOID,
    RETURN,
    CONST_INT,
    CONST_STRING,
    CONST_CLASS,
    CHECK_CAST,
    INSTANCE_OF,
    ARRAY_LENGTH,
    NEW_INSTANCE,
    NEW_ARRAY,
    FILLED_NEW_ARRAY,
    FILL_ARRAY_DATA,
    MONITOR_ENTER,
    MONITOR_EXIT,
    THROW,
    GOTO,
    SWITCH,
    CMP,
    IF_CMP,
    IF_ZERO,
    AGET,
    APUT,
    IGET,
    IPUT,
    SGET,
    SPUT,
    INVOKE,
    UNARY_OP,
    BINARY_OP,
    BINARY_LIT,
    OTHER_WRITE,
    OTHER_NOOP
}

enum class CmpCond { EQ, NE, LT, GE, GT, LE }

enum class InvokeKind { VIRTUAL, SUPER, DIRECT, STATIC, INTERFACE, POLYMORPHIC }

enum class ArithOp {
    NEG_INT, NOT_INT, NEG_LONG, NOT_LONG,
    NEG_FLOAT, NEG_DOUBLE,
    INT_TO_LONG, INT_TO_FLOAT, INT_TO_DOUBLE,
    LONG_TO_INT, LONG_TO_FLOAT, LONG_TO_DOUBLE,
    FLOAT_TO_INT, FLOAT_TO_LONG, FLOAT_TO_DOUBLE,
    DOUBLE_TO_INT, DOUBLE_TO_LONG, DOUBLE_TO_FLOAT,
    INT_TO_BYTE, INT_TO_CHAR, INT_TO_SHORT,
    ADD_INT, SUB_INT, MUL_INT, DIV_INT, REM_INT,
    AND_INT, OR_INT, XOR_INT, SHL_INT, SHR_INT, USHR_INT, RSUB_INT,
    ADD_LONG, SUB_LONG, MUL_LONG, DIV_LONG, REM_LONG,
    AND_LONG, OR_LONG, XOR_LONG, SHL_LONG, SHR_LONG, USHR_LONG,
    ADD_FLOAT, SUB_FLOAT, MUL_FLOAT, DIV_FLOAT, REM_FLOAT,
    ADD_DOUBLE, SUB_DOUBLE, MUL_DOUBLE, DIV_DOUBLE, REM_DOUBLE,
    CMP_LONG, CMPL_FLOAT, CMPG_FLOAT, CMPL_DOUBLE, CMPG_DOUBLE, OTHER
}

/**
 * Compact normalized instruction inside an [IrMethod].
 *
 * Meaning of fields by [op]:
 * - `MOVE`: `regA = dest`, `regB = src`, `isWide`, `isObject`
 * - `MOVE_RESULT` / `MOVE_EXCEPTION` / `RETURN`: `regA`, `isWide`, `isObject`
 * - `CONST_INT`: `regA`, `longLit`, `isWide`
 * - `CONST_STRING`: `regA`, `refId = StringId`
 * - `CONST_CLASS` / `NEW_INSTANCE`: `regA`, `refId = ClassId`
 * - `CHECK_CAST`: `regA`, `refId = ClassId`
 * - `INSTANCE_OF` / `NEW_ARRAY`: `regA = dest`, `regB = src/size`, `refId = ClassId`
 * - `ARRAY_LENGTH`: `regA = dest`, `regB = array`
 * - `FILLED_NEW_ARRAY`: `refId = ClassId`, `args = elementRegs`
 * - `FILL_ARRAY_DATA`: `regA = array`, `targetIdx = payloadIndex`
 * - `GOTO`: `targetIdx = destInstrIdx`
 * - `SWITCH`: `regA = keyReg`, `targetIdx = switchTableIndex`
 * - `IF_CMP`: `cond`, `regA`, `regB`, `targetIdx = branchTargetIdx`
 * - `IF_ZERO`: `cond`, `regA`, `targetIdx = branchTargetIdx`
 * - `AGET` / `APUT`: `regA = val`, `regB = array`, `regC = index`, `isWide`, `isObject`
 * - `IGET` / `IPUT`: `regA = val`, `regB = obj`, `refId = FieldId`, `isWide`, `isObject`
 * - `SGET` / `SPUT`: `regA = val`, `refId = FieldId`, `isWide`, `isObject`
 * - `INVOKE`: `invokeKind`, `refId = MethodId`, `args = argWordRegs`
 * - `UNARY_OP`: `arithOp`, `regA = dest`, `regB = src`, `isWide`
 * - `BINARY_OP` / `CMP`: `arithOp`, `regA = dest`, `regB = lhs`, `regC = rhs`, `isWide`
 * - `BINARY_LIT`: `arithOp`, `regA = dest`, `regB = lhs`, `longLit = literal`
 */
class IrInstr(
    val op: IrOp,
    val regA: Int = -1,
    val regB: Int = -1,
    val regC: Int = -1,
    val refId: Int = -1,
    val targetIdx: Int = -1,
    val longLit: Long = 0L,
    val cond: CmpCond? = null,
    val invokeKind: InvokeKind? = null,
    val arithOp: ArithOp? = null,
    val args: IntArray? = null,
    val isWide: Boolean = false,
    val isObject: Boolean = false,
    val canThrow: Boolean = false
)

class IrSwitchTable(
    val keys: IntArray,
    val targets: IntArray
)

class IrArrayPayload(
    val elementWidth: Int,
    val elements: LongArray
)

class IrCatchHandler(
    val exceptionClassId: Int, // -1 for catch-all
    val handlerIdx: Int
)

class IrTryBlock(
    val startIdx: Int,
    val endIdxExclusive: Int,
    val handlers: List<IrCatchHandler>
)

/**
 * Decoded method body in normalized IR form, with lazily built [cfg].
 */
class IrMethod(
    val methodId: Int,
    val registerCount: Int,
    val paramRegs: IntArray, // parameter word -> register index (includes `this` at word 0 for instance methods)
    val instructions: Array<IrInstr>,
    val switchTables: List<IrSwitchTable>,
    val arrayPayloads: List<IrArrayPayload>,
    val tryBlocks: List<IrTryBlock>
) {
    val cfg: IrCfg by lazy(LazyThreadSafetyMode.NONE) {
        IrCfg(instructions, switchTables, tryBlocks)
    }

    val isLeafMethod: Boolean by lazy(LazyThreadSafetyMode.NONE) {
        instructions.none { it.op == IrOp.INVOKE }
    }

    /** Returns the destination register of an immediately following `MOVE_RESULT*` instruction, or -1. */
    fun moveResultRegAfter(invokeIdx: Int): Int {
        val next = invokeIdx + 1
        if (next >= instructions.size) return -1
        val nextIns = instructions[next]
        return if (nextIns.op == IrOp.MOVE_RESULT) nextIns.regA else -1
    }
}

/** Interned annotation representation decoupled from dexlib2. */
data class IrAnnotation(
    val typeDescriptor: String,
    val elements: Map<String, Any?>
)

data class IrTypeRef(val descriptor: String)

data class IrEnumRef(val ownerDescriptor: String, val fieldName: String)

/** Interned metadata for a DEX-defined or external class descriptor. */
class IrClassMeta(
    val classId: Int,
    val descriptor: String,
    val isDefinedInDex: Boolean,
    val superClassId: Int, // -1 if java/lang/Object or external
    val interfaceIds: IntArray,
    val accessFlags: Int,
    val methodIds: IntArray,
    val fieldIds: IntArray,
    val staticInitialValues: Map<Int, Any>, // FieldId -> String | Long | Boolean
    val hasTypeParameters: Boolean = false
)

/** Interned metadata for a method reference (defined in DEX or external bootclasspath). */
class IrMethodMeta(
    val methodId: Int,
    val definingClassId: Int,
    val name: String,
    val paramTypeIds: IntArray,
    val paramDescriptors: Array<String>,
    val returnTypeId: Int,
    val returnDescriptor: String,
    val signature: String, // e.g. "foo(Ljava/lang/String;I)V"
    val isStatic: Boolean,
    val isPublic: Boolean,
    val isAbstract: Boolean,
    val hasImplementation: Boolean,
    val annotations: List<IrAnnotation>,
    val accessFlags: Int = 0,
    val isDeclared: Boolean = false
) {
    val isConstructor: Boolean get() = name == "<init>"
    val isClinit: Boolean get() = name == "<clinit>"
    val isNative: Boolean get() = (accessFlags and 0x0100) != 0
    val isSynchronized: Boolean get() = (accessFlags and 0x20020) != 0
    val isPrivate: Boolean get() = (accessFlags and 0x0002) != 0
}

/** Interned metadata for a field reference (defined in DEX or external). */
class IrFieldMeta(
    val fieldId: Int,
    val definingClassId: Int,
    val name: String,
    val typeId: Int,
    val typeDescriptor: String,
    val isStatic: Boolean,
    val isFinal: Boolean,
    val isDeclared: Boolean = false,
    val accessFlags: Int = 0
)
