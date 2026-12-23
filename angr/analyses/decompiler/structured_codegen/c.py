# pylint:disable=missing-class-docstring,too-many-boolean-expressions,unused-argument,no-self-use,protected-access
from __future__ import annotations

import bisect
import decimal
import fractions
import hashlib
import logging
import math
import re
import struct
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from typing import TYPE_CHECKING, Any

from archinfo import Endness

from angr.ailment import BinaryOpKind, Block, Expr, Stmt, Tmp, UnaryOpKind
from angr.ailment.block_walker import AILBlockViewer, _dispatch_key
from angr.ailment.constant import UNDETERMINED_SIZE
from angr.ailment.expression import BinaryOp, StackBaseOffset
from angr.ailment.statement import IncompleteSwitchCaseHeadStatement
from angr.ailment.utils import is_lsb_extract
from angr.analyses.analysis import Analysis, register_analysis
from angr.analyses.decompiler.notes.deobfuscated_strings import DeobfuscatedStringsNote
from angr.analyses.decompiler.peephole_optimizations.cas_intrinsics import cas_intrinsic_name
from angr.analyses.decompiler.region_identifier import MultiNode
from angr.analyses.decompiler.sequence_walker import SequenceWalker
from angr.analyses.decompiler.stl_field_accessors import stl_accessor_name
from angr.analyses.decompiler.structurer_nodes import (
    BreakNode,
    CascadingConditionNode,
    CodeNode,
    ConditionalBreakNode,
    ConditionNode,
    ContinueNode,
    IncompleteSwitchCaseNode,
    LoopNode,
    SequenceNode,
    SwitchCaseNode,
)
from angr.analyses.decompiler.utils import structured_node_is_simple_return
from angr.analyses.decompiler.variable_map import VariableMap
from angr.errors import UnsupportedNodeTypeError
from angr.knowledge_plugins.cfg.memory_data import MemoryData, MemoryDataSort
from angr.knowledge_plugins.functions import Function
from angr.knowledge_plugins.xrefs import XRefType
from angr.serializable import Serializable
from angr.sim_type import (
    SimCppClass,
    SimStruct,
    SimType,
    SimTypeArray,
    SimTypeBitfield,
    SimTypeBool,
    SimTypeBottom,
    SimTypeChar,
    SimTypeDouble,
    SimTypeEnum,
    SimTypeFixedSizeArray,
    SimTypeFloat,
    SimTypeFloat128,
    SimTypeFunction,
    SimTypeInt,
    SimTypeInt128,
    SimTypeInt256,
    SimTypeInt512,
    SimTypeLength,
    SimTypeLongDouble,
    SimTypeLongLong,
    SimTypeM128,
    SimTypeNum,
    SimTypePointer,
    SimTypeReg,
    SimTypeShort,
    SimTypeWideChar,
    SimUnion,
    TypeRef,
)
from angr.sim_variable import (
    SimComboRegisterVariable,
    SimMemoryVariable,
    SimRegisterVariable,
    SimStackVariable,
    SimTemporaryVariable,
    SimVariable,
)
from angr.utils.bits import u2s
from angr.utils.constants import should_use_hex
from angr.utils.library import get_cpp_function_name
from angr.utils.loader import is_in_readonly_section, is_in_readonly_segment
from angr.utils.strings import decode_utf16_string
from angr.utils.types import unpack_pointer_and_array, unpack_typeref

from .base import (
    BaseStructuredCodeGenerator,
    BinaryOpNode,
    CConstantType,
    ClosingObjectNode,
    ConstantNode,
    ExpressionNode,
    FunctionCallNode,
    FunctionNode,
    IdentType,
    IndexedVariableNode,
    InstructionMapping,
    LabelNode,
    PositionMapping,
    PositionMappingElement,
    StructFieldNode,
    UnaryOpNode,
    VariableFieldNode,
    VariableNode,
    register_display_name,
    variable_display_name,
    vector_convert_name,
)
from .sse_intrinsics import (
    BITWISE_SUFFIX,
    SSE_BITWISE_OPS,
    VECTOR_BITS,
    LaneKind,
    SSEVectorTyping,
    concat_constant,
    is_vector_op,
    lane_of,
    match_shuffle_epi32,
    vector_op_intrinsic,
    vector_op_kind,
)
from .utils import first_stmt_addr

if TYPE_CHECKING:
    import archinfo

    import angr
    from angr.knowledge_plugins.variables.variable_manager import VariableManagerInternal


l = logging.getLogger(name=__name__)


type RenderResult = tuple[str, PositionMapping, PositionMapping, InstructionMapping, dict[Any, set[Any]]]


INDENT_DELTA = 4

_ORDER_CMP_OPS = frozenset({BinaryOpKind.CmpLT, BinaryOpKind.CmpLE, BinaryOpKind.CmpGT, BinaryOpKind.CmpGE})
# the operators of a CBinaryOp, which are strings; a floating-point compare has its own name
_TRUTH_OPS = frozenset(
    {
        "CmpLT",
        "CmpLE",
        "CmpGT",
        "CmpGE",
        "CmpEQ",
        "CmpNE",
        "CmpLTF",
        "CmpLEF",
        "CmpGTF",
        "CmpGEF",
        "CmpEQF",
        "CmpNEF",
        "LogicalAnd",
        "LogicalOr",
    }
)
_INT_TYPES = (SimTypeInt, SimTypeChar, SimTypeNum)
_FP_TYPES_BY_BITS: dict[int, type[SimTypeFloat]] = {
    32: SimTypeFloat,
    64: SimTypeDouble,
    80: SimTypeLongDouble,
    128: SimTypeFloat128,
}


def _reinterpretation_cancels(var_type: SimType | None, wanted: SimType | None, bits: int) -> bool:
    """A full-width int<->float reinterpretation of a variable whose declared type the consumer already wants."""
    if var_type is None or wanted is None:
        return False
    var_type = unpack_typeref(var_type)
    wanted = unpack_typeref(wanted)
    if var_type.size != bits or wanted.size != bits:
        return False
    if isinstance(var_type, (SimTypeFloat, SimTypeDouble)):
        return isinstance(wanted, (SimTypeFloat, SimTypeDouble))
    if isinstance(var_type, _INT_TYPES):
        return isinstance(wanted, _INT_TYPES)
    return False


_CAST_TYPES_BY_BITS: dict[int, type[SimTypeInt | SimTypeChar]] = {
    8: SimTypeChar,
    16: SimTypeShort,
    32: SimTypeInt,
    64: SimTypeLongLong,
    128: SimTypeInt128,
    256: SimTypeInt256,
    512: SimTypeInt512,
}


def _is_m128_reinterpretation(vec_ty: SimType | None, other_ty: SimType | None) -> bool:
    """Whether *vec_ty* is an SSE vector type and *other_ty* the 128-bit integer (or vector) it stands for."""
    if not isinstance(vec_ty, SimTypeM128) or other_ty is None:
        return False
    other_ty = unpack_typeref(other_ty)
    return isinstance(other_ty, (SimTypeM128, SimTypeNum, SimTypeInt)) and other_ty.size == VECTOR_BITS


def qualifies_for_simple_cast(ty1, ty2):
    # converting ty1 to ty2 - can this happen precisely?
    # used to decide whether to add explicit typecasts instead of doing *(int*)&v1
    if not isinstance(ty1, (SimTypeInt, SimTypeChar, SimTypeNum, SimTypePointer)) or not isinstance(
        ty2, (SimTypeInt, SimTypeChar, SimTypeNum, SimTypePointer)
    ):
        return False
    # a SimTypeNum without a size cannot be cast precisely (its size property asserts); the register-sized types
    # take theirs from the architecture
    if (isinstance(ty1, SimTypeNum) and ty1._size is None) or (isinstance(ty2, SimTypeNum) and ty2._size is None):
        return False
    return ty1.size == ty2.size


def qualifies_for_width_cast(ty):
    # converting ty to a different width - can a scalar cast do it?
    # floats are excluded because a float cast converts the value, not the representation
    return isinstance(ty, (SimTypeInt, SimTypeChar, SimTypeNum, SimTypePointer, SimTypeBottom))


def int_width_and_signedness(ty: SimType | None) -> tuple[int, bool] | None:
    """The (bits, signed) of an integer-like C type, or None when the type is not an integer or has no size."""
    if isinstance(ty, TypeRef):
        ty = ty.type
    if not isinstance(ty, (SimTypeInt, SimTypeChar, SimTypeNum)):
        return None
    if isinstance(ty, SimTypeNum) and ty._size is None:
        return None
    if isinstance(ty, SimTypeInt) and ty._arch is None:
        return None
    size = ty.size
    assert size is not None
    return size, ty.signed


def int_operand_signedness(expr: CExpression, printed_type=None) -> bool | None:
    """
    The signedness of an integer expression as C reads it. Constants are neutral (None): an int literal does not make
    (int)a - 1 unsigned, even though the common type the codegen computes for it is.

    :param printed_type: A function that maps an expression to the type that C gives the printed expression.
    """
    if isinstance(expr, CConstant):
        return None
    if isinstance(expr, CBinaryOp) and expr.op in {"Add", "Sub", "Mul", "Div", "Mod", "And", "Or", "Xor", "Shl"}:
        lhs = int_operand_signedness(expr.lhs, printed_type)
        rhs = int_operand_signedness(expr.rhs, printed_type)
        if lhs is None:
            return rhs
        if rhs is None:
            return lhs
        return lhs and rhs
    ws = compare_width_and_signedness(unpack_typeref(expr.type))
    if ws is not None and printed_type is not None:
        pws = compare_width_and_signedness(unpack_typeref(printed_type(expr)))
        if pws is not None and pws[0] == ws[0]:
            return pws[1]
    return None if ws is None else ws[1]


def compare_width_and_signedness(ty: SimType | None) -> tuple[int, bool] | None:
    """Get the width and the signedness of an integer type. A pointer is an unsigned integer."""
    if isinstance(ty, TypeRef):
        ty = ty.type
    if isinstance(ty, SimTypePointer):
        return None if ty._arch is None else (ty.size, False)
    return int_width_and_signedness(ty)


# the low bits of the result only depend on the low bits of the operands, or of the lhs for Shl
_LOW_BITS_OPS = {"Add", "Sub", "Mul", "AddF", "SubF", "MulF", "And", "Or", "Xor", "Shl"}


def is_promoted_arithmetic(expr: CExpression) -> bool:
    """
    Check whether an expression is an arithmetic or bitwise operation, which C computes as an int.
    """
    if isinstance(expr, CBinaryOp):
        return expr.op not in _TRUTH_OPS
    return isinstance(expr, CUnaryOp) and expr.op in {"Neg", "NegF", "BitwiseNeg"}


def is_wrapping_arithmetic(expr: CExpression) -> bool:
    """
    Check whether an expression is promoted arithmetic that carries or borrows past the narrow width.
    """
    if isinstance(expr, CBinaryOp):
        if id(expr) in getattr(expr.codegen, "address_arithmetic", ()):
            # address arithmetic is computed at the width of the address
            return False
        return expr.op in {"Add", "Sub", "Mul", "AddF", "SubF", "MulF", "Shl"}
    return isinstance(expr, CUnaryOp) and expr.op in {"Neg", "NegF", "BitwiseNeg"}


def is_sign_fixing_cast(cast: CTypeCast, printed_type=None) -> bool:
    """A same-width integer cast whose operand C reads with the other signedness, e.g. (long long)x for unsigned x."""
    s = compare_width_and_signedness(cast.src_type)
    d = int_width_and_signedness(cast.dst_type)
    if s is None or d is None or s[0] != d[0]:
        return False
    sign = int_operand_signedness(cast.expr, printed_type)
    return sign is not None and sign != d[1]


def qualifies_for_implicit_cast(ty1, ty2):
    # converting ty1 to ty2 - can this happen without a cast?
    # used to decide whether to omit typecasts from output during promotion
    if isinstance(ty1, (SimTypeInt, SimTypeChar, SimTypeNum)) and isinstance(
        ty2, (SimTypeInt, SimTypeChar, SimTypeNum)
    ):
        return ty1.size <= ty2.size if ty1.size is not None and ty2.size is not None else False

    # FP widening promotions are implicit in C (float->double, float->long double, double->long double)
    if isinstance(ty1, SimTypeFloat) and isinstance(ty2, SimTypeFloat):
        return ty1.size is not None and ty2.size is not None and ty1.size <= ty2.size

    return False


def c_return_type(returnty: SimType) -> SimType:
    """
    Convert a return type to a C-compatible type.
    - Arrays are converted to pointers to their element type.
    """
    if not isinstance(returnty, SimTypeArray):
        return returnty
    elem_type = returnty.elem_type
    while isinstance(elem_type, SimTypeArray):
        elem_type = elem_type.elem_type
    return SimTypePointer(elem_type).with_arch(returnty._arch)


def extract_terms(expr: CExpression) -> tuple[int, list[tuple[int, CExpression]]]:
    # handle unnecessary type casts
    if isinstance(expr, CTypeCast):
        d = int_width_and_signedness(unpack_typeref(expr.dst_type))
        if d is not None and d[0] < expr.codegen.project.arch.bits and is_sign_fixing_cast(expr):
            # the address arithmetic extends the term with the cast's signedness
            return 0, [(1, expr)]
        inner = expr.expr
        if d is not None and isinstance(inner, CTypeCast) and expr.type is not None:
            i = int_width_and_signedness(unpack_typeref(inner.dst_type))
            if i is not None and i[0] < d[0] and i[0] < expr.codegen.project.arch.bits and is_sign_fixing_cast(inner):
                # `(long long)(int)x` with an unsigned x widens x as the inner cast says
                return 0, [(1, inner)]
        if d is not None and is_wrapping_arithmetic(inner) and inner.type is not None:
            i = int_width_and_signedness(unpack_typeref(inner.type))
            if i is not None and i[0] < min(d[0], 32):
                # The machine wraps a widened 8-bit or 16-bit sum, difference or product at its width, but C computes
                # the operation as an int. We keep the operation as one term and cast the term to its width.
                return 0, [(1, CKeptCast(None, inner.type, inner, codegen=expr.codegen))]
        expr = MakeTypecastsImplicit.collapse(expr.dst_type, expr.expr)
    if (
        isinstance(expr, CTypeCast)
        and isinstance(expr.dst_type, SimTypeInt)
        and isinstance(expr.src_type, SimTypeInt)
        and expr.dst_type.size == expr.src_type.size
        and expr.dst_type.signed != expr.src_type.signed
    ):
        # (unsigned int)(a + 60)  ==>  a + 60, assuming a + 60 is an int
        expr = expr.expr

    if isinstance(expr, CConstant) and isinstance(expr.value, int):
        return expr.value, []
    # elif isinstance(expr, CUnaryOp) and expr.op == 'Minus'
    if isinstance(expr, CBinaryOp) and expr.op == "Add":
        c1, t1 = extract_terms(expr.lhs)
        c2, t2 = extract_terms(expr.rhs)
        return c1 + c2, t1 + t2
    if isinstance(expr, CBinaryOp) and expr.op == "Sub":
        c1, t1 = extract_terms(expr.lhs)
        c2, t2 = extract_terms(expr.rhs)
        return c1 - c2, t1 + [(-c, t) for c, t in t2]
    if isinstance(expr, CBinaryOp) and expr.op == "Mul":
        if isinstance(expr.lhs, CConstant) and isinstance(expr.lhs.value, int):
            c, t = extract_terms(expr.rhs)
            return c * expr.lhs.value, [(c1 * expr.lhs.value, t1) for c1, t1 in t]
        if isinstance(expr.rhs, CConstant) and isinstance(expr.rhs.value, int):
            c, t = extract_terms(expr.lhs)
            return c * expr.rhs.value, [(c1 * expr.rhs.value, t1) for c1, t1 in t]
        return 0, [(1, expr)]
    if isinstance(expr, CBinaryOp) and expr.op == "Shl":
        if isinstance(expr.rhs, CConstant) and isinstance(expr.rhs.value, int):
            c, t = extract_terms(expr.lhs)
            return c << expr.rhs.value, [(c1 << expr.rhs.value, t1) for c1, t1 in t]
        return 0, [(1, expr)]
    return 0, [(1, expr)]


def is_machine_word_size_type(type_: SimType, arch: archinfo.Arch) -> bool:
    return isinstance(type_, SimTypeReg) and type_.size == arch.bits


def guess_value_type(value: int, project: angr.Project) -> SimType | None:
    if project.kb.functions.contains_addr(value):
        # might be a function pointer
        return SimTypePointer(SimTypeBottom(label="void")).with_arch(project.arch)
    if value > 4096:
        sec = project.loader.find_section_containing(value)
        if sec is not None and sec.is_readable:
            return SimTypePointer(SimTypeBottom(label="void")).with_arch(project.arch)
        seg = project.loader.find_segment_containing(value)
        if seg is not None and seg.is_readable:
            return SimTypePointer(SimTypeBottom(label="void")).with_arch(project.arch)
    return None


class _DataAccessViewer(AILBlockViewer):
    """
    Collect constant addresses that the code dereferences, plus constants passed as pointer-typed call arguments.
    """

    def __init__(self, variable_map: VariableMap):
        super().__init__()
        self.addrs: set[int] = set()
        self._variable_map = variable_map

    def _handle_Store(self, stmt_idx: int, stmt: Stmt.Store, block: Block | None):
        if isinstance(stmt.addr, Expr.Const) and isinstance(stmt.addr.value, int):
            self.addrs.add(stmt.addr.value)
        super()._handle_Store(stmt_idx, stmt, block)

    def _handle_Load(self, expr_idx: int, expr: Expr.Load, stmt_idx: int, stmt, block):
        if isinstance(expr.addr, Expr.Const) and isinstance(expr.addr.value, int):
            self.addrs.add(expr.addr.value)
        super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx: int, expr: Expr.Call, stmt_idx: int, stmt, block):
        if expr.args:
            # we only use callsite prototypes, because reading `Function.prototype` changes the generated code
            proto = self._variable_map.prototype(expr)
            if proto is not None:
                for arg, arg_ty in zip(expr.args, proto.args):
                    if (
                        isinstance(arg, Expr.Const)
                        and isinstance(arg.value, int)
                        and isinstance(unpack_typeref(arg_ty), SimTypePointer)
                    ):
                        self.addrs.add(arg.value)
        super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)


class _DataAccessCollector(SequenceWalker):
    """
    Run `_DataAccessViewer` on every block and node-level expression of a structured sequence.
    """

    def __init__(self, variable_map: VariableMap):
        self.viewer = _DataAccessViewer(variable_map)
        super().__init__(handlers={Block: self._handle_Block}, update_seqnode_in_place=False)

    def _handle(self, node, **kwargs):
        if isinstance(node, Expr.Expression):
            self.viewer.walk_expression(node)
            return None
        if isinstance(node, Stmt.Statement):
            self.viewer.walk_statement(node)
            return None
        return super()._handle(node, **kwargs)

    def _handle_Block(self, block: Block, **kwargs):
        self.viewer.walk(block)

    def _handle_CascadingCondition(self, node, **kwargs):
        for condition, _ in node.condition_and_nodes:
            self.viewer.walk_expression(condition)
        return super()._handle_CascadingCondition(node, **kwargs)

    def _handle_ConditionalBreak(self, node, **kwargs):
        self.viewer.walk_expression(node.condition)
        return super()._handle_ConditionalBreak(node, **kwargs)


def type_equals(t0: SimType, t1: SimType) -> bool:
    # special logic for C++ classes
    if isinstance(t0, SimCppClass) and isinstance(t1, SimCppClass):  # noqa: SIM102
        # TODO: Use the information (class names, etc.) in types_stl
        if {t1.name, t0.name} == {
            "std::string",
            "class std::basic_string<char, struct std::char_traits<char>, class std::allocator<char>>",
        }:
            return True
    return t0 == t1


def _decode_x87_extended(value: int) -> str:
    """Decode an 80-bit x87 extended-precision bit pattern into a C long double literal."""
    significand = value & ((1 << 64) - 1)
    exp_sign = (value >> 64) & 0xFFFF
    exponent = exp_sign & 0x7FFF
    sign = "-" if exp_sign >> 15 else ""
    if exponent == 0x7FFF:
        return f"{sign}HUGE_VALL" if significand & ((1 << 63) - 1) == 0 else "NAN"
    if significand == 0:
        return f"{sign}0.0L"
    # denormals use the minimum exponent; the explicit integer bit sits at bit 63
    exp2 = max(exponent, 1) - 16383 - 63
    try:
        fval = math.ldexp(significand, exp2)
    except OverflowError:
        fval = 0.0
    if fval != 0.0:
        return f"{sign}{fval}L"
    # outside the double range: 21 significant digits round-trip an x87 long double
    with decimal.localcontext(decimal.Context(prec=21)):
        dval = decimal.Decimal(significand) * decimal.Decimal(2) ** exp2
    return f"{sign}{dval:e}L"


def _decode_binary128(value: int) -> str:
    """Decode an IEEE754 binary128 bit pattern into a C long double literal."""
    fraction = value & ((1 << 112) - 1)
    exponent = (value >> 112) & 0x7FFF
    sign = "-" if value >> 127 & 1 else ""
    if exponent == 0x7FFF:
        return f"{sign}HUGE_VALL" if fraction == 0 else "NAN"
    if exponent == 0 and fraction == 0:
        return f"{sign}0.0L"
    significand = fraction | (1 << 112) if exponent else fraction
    exp2 = max(exponent, 1) - 16383 - 112
    exact = fractions.Fraction(significand) * fractions.Fraction(2) ** exp2
    try:
        fval = float(exact)
    except OverflowError:
        fval = math.inf
    if math.isfinite(fval) and fractions.Fraction(fval) == exact:
        return f"{sign}{fval!r}L"
    # 36 significant digits round-trip a binary128 value; one correctly rounded operation on exact integers
    with decimal.localcontext(decimal.Context(prec=36)):
        dval = decimal.Decimal(exact.numerator) / decimal.Decimal(exact.denominator)
    return f"{sign}{dval:e}L"


def _safe_type_size(ty) -> int:
    sz = getattr(ty, "size", -1)
    return sz if isinstance(sz, int) else -1


_SIGNED_TYPES = SimTypeNum, SimTypeInt, SimTypeChar, SimTypeWideChar, SimTypeBool

# Levels of struct nesting that a layout key considers.
TYPE_LAYOUT_KEY_DEPTH = 4


class _LayoutKeyMemo:
    """
    Scratch space shared by the layout keys computed for one sort: keys and field offsets already computed, plus
    strong references to the types they were computed for so that their ids cannot be reused while in use.
    """

    __slots__ = ("keys", "offsets", "types")

    def __init__(self):
        self.keys: dict[tuple[int, int], str] = {}
        self.offsets: dict[int, dict[str, int]] = {}
        self.types: list[SimType] = []


def type_layout_key(ty, memo: _LayoutKeyMemo | None = None) -> str:
    """
    A structural sort key for a type, derived purely from its memory layout (sizes, field offsets, and the
    layouts of field/element/pointee types) and not from any user-renamable struct or field name. This lets
    the code generator order type definitions stably without their order changing when the user renames a struct
    or a field.

    The key covers the type down to TYPE_LAYOUT_KEY_DEPTH levels of struct nesting. The key summarizes the member of
    each struct level in a hash.
    """
    if memo is None:
        memo = _LayoutKeyMemo()
    return _type_layout_key(ty, TYPE_LAYOUT_KEY_DEPTH, memo)


def _type_layout_key(ty, depth: int, memo: _LayoutKeyMemo) -> str:
    ty = unpack_typeref(ty)
    if isinstance(ty, SimStruct):
        if depth <= 0:
            return "@"
        cache_key = (id(ty), depth)
        cached = memo.keys.get(cache_key)
        if cached is not None:
            return cached
        memo.types.append(ty)
        offsets = memo.offsets.get(id(ty))
        if offsets is None:
            offsets = ty.offsets
            memo.offsets[id(ty)] = offsets
        fields = sorted(
            f"{offsets.get(fname, -1)}:{_type_layout_key(fty, depth - 1, memo)}" for fname, fty in ty.fields.items()
        )
        digest = hashlib.blake2b(";".join(fields).encode(), digest_size=8).hexdigest()
        key = f"S[{_safe_type_size(ty)};{int(ty.packed)};{len(fields)};{digest}]"
        memo.keys[cache_key] = key
        return key
    if isinstance(ty, SimTypePointer):
        return f"P({_type_layout_key(ty.pts_to, depth, memo)})"
    if isinstance(ty, (SimTypeArray, SimTypeFixedSizeArray)):
        return f"A{ty.length}({_type_layout_key(ty.elem_type, depth, memo)})"
    signed = ty.signed if isinstance(ty, _SIGNED_TYPES) else None
    return f"T:{type(ty).__name__}:{_safe_type_size(ty)}:{signed}"


def cextern_sort_key(cextern) -> tuple:
    """
    A stable sort key for extern variables, based on the variable's address. Unlike the variable name, the
    address does not change when the user renames the variable, so the ordering of extern definitions stays put
    across renames.
    """
    addr = getattr(cextern.variable, "addr", None)
    if isinstance(addr, int):
        return (0, addr)
    return (1, str(addr) if addr is not None else "")


def _iter_struct_union_member_types(ty):
    """
    Yield the member types of a struct or a union, flattening nested unions.
    """
    members = ty.members if isinstance(ty, SimUnion) else ty.fields
    for member in members.values():
        member = unpack_typeref(member)
        if isinstance(member, SimUnion):
            yield from _iter_struct_union_member_types(member)
        else:
            yield member


def _is_anonymous_struct_or_union(ty) -> bool:
    """
    Returns True if ``ty`` is an anonymous struct or union.
    """
    if isinstance(ty, SimStruct):
        return bool(ty.anonymous) or ty.name == "<anon>"
    return isinstance(ty, SimUnion) and ty.name == "<anon>"


def _anonymous_struct_union_to_c_repr_chunks(ty, name, name_type, indent_str: str, indent_delta: int, memo: set[int]):
    """
    Render an anonymous struct or union inline, as ``struct { ... } name``.
    """
    yield indent_str, None
    yield ("union {\n" if isinstance(ty, SimUnion) else "struct {\n"), None

    new_indent_str = (" " * indent_delta) + indent_str
    memo.add(id(ty))
    members = ty.members if isinstance(ty, SimUnion) else ty.fields
    for k, v in members.items():
        yield from type_to_c_repr_chunks(
            v,
            name=k,
            name_type=CStructFieldNameDef(k),
            full=False,
            indent_str=new_indent_str,
            indent_delta=indent_delta,
            memo=memo,
        )
        yield ";\n", None
    memo.discard(id(ty))

    yield indent_str, None
    yield "} ", None
    yield name, name_type


def type_to_c_repr_chunks(
    ty: SimType,
    name=None,
    name_type=None,
    full=False,
    indent_str="",
    indent_delta: int = INDENT_DELTA,
    memo: set[int] | None = None,
):
    """
    Helper generator function to turn a SimType into generated tuples of (C-string, AST node).

    :param indent_delta:    Number of space characters used to indent each struct field one level deeper.
    :param memo:            IDs of the aggregates currently being rendered further up the stack, so that a
                            self-referential type is elided instead of recursed into. An aggregate is added
                            before its members are rendered and removed once they are done.
    """
    if memo is None:
        memo = set()

    if not full and name is not None and _is_anonymous_struct_or_union(ty):
        if id(ty) in memo:
            # A recovered type can contain itself. An anonymous aggregate has no name to refer back to,
            # so the cycle is elided rather than named.
            yield indent_str, None
            yield ("union { /* recursive */ } " if isinstance(ty, SimUnion) else "struct { /* recursive */ } "), None
            yield name, name_type
            return
        # anonymous structs and unions must be output inline
        yield from _anonymous_struct_union_to_c_repr_chunks(
            ty, name, name_type, indent_str=indent_str, indent_delta=indent_delta, memo=memo
        )
    elif isinstance(ty, SimStruct):
        if full:
            # struct def preamble
            yield indent_str, None
            if isinstance(ty, SimCppClass):
                # A class name reaches codegen spelled either way: angr's C++ parser keeps the
                # elaborated form on the class branch of _cpp_decl_to_type, while the STL
                # definitions keep the plain one. SimCppClass.__repr__ already accounts for
                # that; emitting the class-key unconditionally beside the name did not, so an
                # elaborated name came out as "class class Ns::Type".
                type_name = ty.name.removeprefix("class ")
                yield "class ", None
            else:
                type_name = ty.name
                yield "typedef struct ", None
            yield type_name, ty
            yield " {\n", None

            # each of the fields
            # fields should be indented
            new_indent_str = (" " * indent_delta) + indent_str
            memo.add(id(ty))
            for k, v in ty.fields.items():
                yield from type_to_c_repr_chunks(
                    v,
                    name=k,
                    name_type=CStructFieldNameDef(k),
                    full=False,
                    indent_str=new_indent_str,
                    indent_delta=indent_delta,
                    memo=memo,
                )
                yield ";\n", None
            memo.discard(id(ty))

            # struct def postamble
            yield "} ", None
            yield type_name, ty
            yield ";\n\n", None

        else:
            assert name
            assert name_type
            yield indent_str, None
            yield ty.name, ty
            yield " ", None
            if name:
                yield name, name_type
    elif isinstance(ty, SimType):
        assert name
        assert name_type
        raw_type_str = ty.c_repr(name=name)
        assert name in raw_type_str

        type_pre, type_post = raw_type_str.rsplit(name, 1)

        if type_pre.endswith(" "):
            type_pre_spaces = " " * (len(type_pre) - len(type_pre.rstrip(" ")))
            type_pre = type_pre.rstrip(" ")
        else:
            type_pre_spaces = ""

        yield indent_str, None
        yield type_pre, ty
        if type_pre_spaces:
            yield type_pre_spaces, None
        yield name, name_type
        yield type_post, CArrayTypeLength(type_post)
    # This case was used when generating externs, apparently there can be cases where the name is not known
    elif ty is None:
        assert name
        assert name_type
        yield "<missing-type> ", None
        yield name, name_type
    else:
        assert False


def _recursively_collect_referenced_structs(ty, out: dict[int, SimStruct], _seen: set[int] | None = None) -> None:
    """
    Walk ``ty`` transitively and record every ``SimStruct`` reachable from it into ``out`` (keyed
    by object id). Used by the C backend to determine which structs are actually referenced by
    rendered declarations/expressions, so that unreferenced typedefs can be dropped.
    """
    if _seen is None:
        _seen = set()
    ty = unpack_typeref(ty)
    if ty is None or id(ty) in _seen:
        return
    _seen.add(id(ty))
    if isinstance(ty, SimStruct):
        out[id(ty)] = ty
        for ftype in ty.fields.values():
            _recursively_collect_referenced_structs(ftype, out, _seen=_seen)
    elif isinstance(ty, SimUnion):
        for mtype in ty.members.values():
            _recursively_collect_referenced_structs(mtype, out, _seen=_seen)
    elif isinstance(ty, SimTypePointer):
        _recursively_collect_referenced_structs(ty.pts_to, out, _seen=_seen)
    elif isinstance(ty, (SimTypeArray, SimTypeFixedSizeArray)):
        _recursively_collect_referenced_structs(ty.elem_type, out, _seen=_seen)
    elif isinstance(ty, SimTypeFunction):
        for arg in ty.args or ():
            _recursively_collect_referenced_structs(arg, out, _seen=_seen)
        _recursively_collect_referenced_structs(ty.returnty, out, _seen=_seen)


#
#   C Representation Classes
#


class CConstruct:
    """
    Represents a program construct in C.
    Acts as the base class for all other representation constructions.
    """

    __slots__ = ("codegen", "ident", "idx", "tags")

    def __init__(self, codegen: CStructuredCodeGenerator, tags=None):
        # a CConstruct cannot exist without its owning codegen: ``idx`` (the per-codegen unique node identity) and
        # ``ident`` (a per-class-name display label; NOT unique) are both allocated from it
        assert codegen is not None
        self.tags = tags or {}
        self.codegen: CStructuredCodeGenerator = codegen
        self.ident: str = codegen.next_ident(self.__class__.__name__)
        self.idx: int = codegen.next_node_idx()

    def c_repr(self, initial_pos=0, indent=0, pos_to_node=None, pos_to_addr=None, addr_to_pos=None):
        """
        Creates the C representation of the code and displays it by
        constructing a large string. This function is called by each program function that needs to be decompiled.
        The map_pos_to_node and map_pos_to_addr act as position maps for the location of each variable and statement to
        be tracked for later GUI operations. The map_pos_to_addr also contains expressions that are nested inside of
        statements.
        """

        pending_stmt_comments = dict(self.codegen.stmt_comments)
        pending_expr_comments = dict(self.codegen.expr_comments)

        def mapper(chunks):
            # start all positions at beginning of document
            pos = initial_pos

            last_insn_addr = None

            # track all variables so we can tell if this is a declaration or not
            used_vars = set()

            # get each string and object representation of the chunks
            for s, obj in chunks:
                # filter out anything that is not a statement or expression object
                if isinstance(obj, (CStatement, CExpression)):
                    # only add statements/expressions that can be address tracked into map_pos_to_addr
                    if hasattr(obj, "tags") and obj.tags is not None and "ins_addr" in obj.tags:
                        if isinstance(obj, CVariable) and obj not in used_vars:
                            used_vars.add(obj)
                        else:
                            last_insn_addr = obj.tags["ins_addr"]

                            # all valid statements and expressions should be added to map_pos_to_addr and
                            # tracked for instruction mapping from disassembly
                            if pos_to_addr is not None:
                                pos_to_addr.add_mapping(pos, len(s), obj)
                            if addr_to_pos is not None:
                                addr_to_pos.add_mapping(obj.tags["ins_addr"], pos)

                    # add all variables, constants, and function calls to map_pos_to_node for highlighting
                    # add ops to pos_to_node but NOT ast_to_pos
                    if (
                        isinstance(
                            obj,
                            (
                                CVariable,
                                CConstant,
                                CStructField,
                                CIndexedVariable,
                                CVariableField,
                                CBinaryOp,
                                CUnaryOp,
                                CAssignment,
                                CFunctionCall,
                                CLabel,
                            ),
                        )
                        and pos_to_node is not None
                    ):
                        pos_to_node.add_mapping(pos, len(s), obj)

                # add (), {}, [], and [20] to mapping for highlighting as well as the full functions name
                elif isinstance(obj, (CClosingObject, CFunction, CArrayTypeLength, CStructFieldNameDef)):
                    if s is None:
                        continue

                    if pos_to_node is not None:
                        pos_to_node.add_mapping(pos, len(s), obj)

                elif isinstance(obj, SimType) and pos_to_node is not None:
                    if isinstance(obj, TypeRef):
                        pos_to_node.add_mapping(pos, len(s), obj.type)
                    else:
                        pos_to_node.add_mapping(pos, len(s), obj)

                if s.endswith("\n"):
                    text = pending_stmt_comments.pop(last_insn_addr, None) if isinstance(last_insn_addr, int) else None
                    if text is not None:
                        todo = "  // " + text
                        pos += len(s) - 1
                        yield s[:-1]
                        pos += len(todo)
                        yield todo
                        s = "\n"

                pos += len(s)
                yield s

                if isinstance(obj, CExpression):
                    text = pending_expr_comments.pop(last_insn_addr, None) if isinstance(last_insn_addr, int) else None
                    if text is not None:
                        todo = " /*" + text + "*/ "
                        pos += len(todo)
                        yield todo

            if pending_expr_comments or pending_stmt_comments:
                yield "// Orphaned comments\n"
                for text in pending_stmt_comments.values():
                    yield "// " + text + "\n"
                for text in pending_expr_comments.values():
                    yield "/* " + text + "*/\n"

        # A special note about this line:
        # Polymorphism allows that the c_repr_chunks() call will be called
        # by the CFunction class, which will then call each statement within it and construct
        # the chunks that get printed in qccode_edit in angr-management.
        return "".join(mapper(self.c_repr_chunks(indent)))

    def c_repr_chunks(self, indent=0, asexpr=False):
        raise NotImplementedError

    @staticmethod
    def indent_str(indent=0):
        return " " * indent


class CFunction(CConstruct, FunctionNode):  # pylint:disable=abstract-method
    """
    Represents a function in C.
    """

    __slots__ = (
        "addr",
        "arg_list",
        "demangled_name",
        "functy",
        "name",
        "omit_header",
        "show_demangled_name",
        "statements",
        "unified_local_vars",
        "variable_manager",
        "variables_in_use",
    )

    def __init__(
        self,
        addr: int,
        name: str,
        functy: SimTypeFunction,
        arg_list: list[CVariable],
        statements: CStatements,
        variables_in_use,
        variable_manager,
        demangled_name=None,
        show_demangled_name=True,
        omit_header=False,
        **kwargs,
    ):
        super().__init__(**kwargs)

        self.addr = addr
        self.name = name
        self.functy = functy
        self.arg_list = arg_list
        self.statements = statements
        self.variables_in_use = variables_in_use
        self.variable_manager: VariableManagerInternal = variable_manager
        self.demangled_name = demangled_name
        self.unified_local_vars: dict[SimVariable, list[tuple[CVariable, SimType]]] = {}
        self.show_demangled_name = show_demangled_name
        self.omit_header = omit_header

        self.refresh()

    def refresh(self):
        self.unified_local_vars = self.get_unified_local_vars()

    def get_unified_local_vars(self) -> dict[SimVariable, list[tuple[CVariable, SimType]]]:
        unified_to_var_and_types: dict[SimVariable, list[tuple[CVariable, SimType]]] = defaultdict(list)

        arg_set: set[SimVariable] = set()
        for arg in self.arg_list:
            # TODO: Handle CIndexedVariable
            if isinstance(arg, CVariable):
                if arg.unified_variable is not None:
                    arg_set.add(arg.unified_variable)
                else:
                    arg_set.add(arg.variable)

        # output each variable and its type
        for var, cvar in self.variables_in_use.items():
            if isinstance(var, SimMemoryVariable) and not isinstance(var, SimStackVariable):
                # Skip all global variables
                continue

            if var in arg_set or cvar.unified_variable in arg_set:
                continue

            unified_var = self.variable_manager.unified_variable(var)
            if unified_var is not None:
                key = unified_var
                var_type = self.variable_manager.get_variable_type(var)  # FIXME
            else:
                key = var
                var_type = self.variable_manager.get_variable_type(var)

            if var_type is None:
                var_type = SimTypeBottom().with_arch(self.codegen.project.arch)
            elif _is_m128_reinterpretation(cvar.variable_type, var_type):
                # codegen retyped the 128-bit integer by the vector ops that use it
                var_type = cvar.variable_type

            entry = (cvar, var_type)
            if entry not in unified_to_var_and_types[key]:  # keeps the set's de-duplication
                unified_to_var_and_types[key].append(entry)

        return unified_to_var_and_types

    def variable_list_repr_chunks(self, indent=0):
        indent_str = self.indent_str(indent)

        for variable in self.sort_local_vars(self.unified_local_vars):
            cvar_and_vartypes = self.unified_local_vars[variable]

            yield indent_str, None

            # pick the first cvariable
            # picking any cvariable is enough since highlighting works on the unified variable
            try:
                cvariable = next(iter(cvar_and_vartypes))[0]
            except StopIteration:
                # this should never happen, but pylint complains
                continue

            name = variable_display_name(variable)

            # sort by the following:
            #   * if it's a a non-basic type
            #   * the number of occurrences
            #   * the repr of the type itself
            # TODO: The type selection should actually happen during variable unification
            vartypes = self.sorted_local_types(variable)

            declared = self.codegen._widest_scalar_type(variable)
            if declared is not None:
                # for devirtualized VM code, we declare the variable with a type of the widest SSA variables
                widest = next((ty for ty in vartypes if ty.size == declared.size), declared)
                vartypes = [widest] + [ty for ty in vartypes if ty is not widest]

            vla_dim = self.codegen._array_length_cexprs.get(variable)

            for i, var_type in enumerate(vartypes):
                if i == 0:
                    if vla_dim is not None and isinstance(var_type, SimTypeArray) and var_type.length is None:
                        # variable-length array: render ``elem_type name[dim]`` with the runtime dimension
                        yield from type_to_c_repr_chunks(var_type.elem_type, name=name, name_type=cvariable)
                        yield "[", None
                        yield from vla_dim.c_repr_chunks()
                        yield "]", None
                    else:
                        yield from type_to_c_repr_chunks(var_type, name=name, name_type=cvariable)
                    yield ";  // ", None
                    if vla_dim is not None:
                        # the buffer lives at a synthesized register slot; show its origin instead
                        yield "alloca", None
                    else:
                        yield variable.loc_repr(self.codegen.project.arch), None
                # multiple types
                else:
                    if i == 1:
                        yield ", Other Possible Types: ", None
                    else:
                        yield ", ", None
                    if isinstance(var_type, SimType):
                        yield var_type.c_repr(), var_type
                    else:
                        yield str(var_type), var_type
            yield "\n", None

        if self.unified_local_vars:
            yield "\n", None

    def sorted_local_types(self, variable) -> list:
        """
        Get the types of a unified local variable. The variable is declared with the first type.
        """
        vartypes = [x[1] for x in self.unified_local_vars[variable]]
        count = Counter(vartypes)
        basic = (SimTypeChar, SimTypeInt, SimTypeFloat)
        # the declaration must hold every occurrence, so we put narrower integer types last
        widest = max((x.size or 0 for x in count if isinstance(x, (SimTypeChar, SimTypeInt, SimTypeNum))), default=0)

        def narrower(x) -> bool:
            return isinstance(x, (SimTypeChar, SimTypeInt, SimTypeNum)) and (x.size or 0) < widest

        return sorted(count.copy(), key=lambda x, ct=count: (isinstance(x, basic), narrower(x), ct[x], repr(x)))

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.omit_header:
            yield from self.headerless_c_repr_chunks(indent=indent)
        else:
            yield from self.full_c_repr_chunks(indent=indent, asexpr=asexpr)

    def headerless_c_repr_chunks(self, indent=0):
        yield from self.statements.c_repr_chunks(indent=indent)
        yield "\n", None

    def _collect_referenced_struct_types(self) -> dict[int, SimStruct]:
        """
        Collect every ``SimStruct`` that is referenced by the rendered output of this function. This inclues:
        - the function prototype (argument/return types)
        - the types of all in-use variables
        - extern declarations
        We use the result to filter out struct typedefs that is not referenced.
        """
        referenced: dict[int, SimStruct] = {}

        # Function signature
        if self.functy is not None:
            for arg_type in self.functy.args or ():
                _recursively_collect_referenced_structs(arg_type, referenced)
            _recursively_collect_referenced_structs(self.functy.returnty, referenced)

        # Declared variables (locals, args, globals) that are actually used in the body. This
        # covers variable declarations and, transitively, the struct types dereferenced by field
        # accesses on those variables.
        for var in self.variables_in_use:
            _recursively_collect_referenced_structs(self.variable_manager.get_variable_type(var), referenced)
        for cvar_and_types in self.unified_local_vars.values():
            for _cvar, vartype in cvar_and_types:
                _recursively_collect_referenced_structs(vartype, referenced)

        # Extern declarations
        if self.codegen.show_externs and self.codegen.cexterns:
            for v in self.codegen.cexterns:
                if v.variable in self.variables_in_use and v.type is not None:
                    _recursively_collect_referenced_structs(v.type, referenced)

        # Remaining types:
        # - Type casts
        # - Typed constants (e.g. the NULL stored in a pointer-to-struct field)
        if self.statements is not None:
            collector = ExpressionTypeCollector()
            collector.handle(self.statements)
            for ty in collector.types:
                _recursively_collect_referenced_structs(ty, referenced)

        return referenced

    def full_c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent)

        referenced_structs = self._collect_referenced_struct_types()
        referenced_struct_names = {s.name for s in referenced_structs.values() if s.name}

        name_to_structtypes = {}
        if self.codegen.show_local_types:
            local_types = [unpack_typeref(ty) for ty in self.variable_manager.types.iter_own()]
            # First, discover all (possibly nested) struct types. This must run to completion before emitting,
            # so that emission can be reordered without disturbing discovery.
            for ty in local_types:
                if isinstance(ty, SimStruct):
                    name_to_structtypes[ty.name] = ty
                    for field in _iter_struct_union_member_types(ty):
                        if isinstance(field, SimTypePointer):
                            if isinstance(field.pts_to, (SimTypeArray, SimTypeFixedSizeArray)):
                                field = field.pts_to.elem_type
                            else:
                                field = field.pts_to
                        if isinstance(field, SimStruct) and field not in local_types:
                            if field.name and not field.fields and field.name in name_to_structtypes:
                                # we use SimStruct types with empty fields to refer to already defined struct types
                                # for example, see how struct _IO_marker is defined in sim_type.py
                                continue
                            if field.name:
                                name_to_structtypes[field.name] = field
                            local_types.append(field)

            # Emit in a stable order. variable_manager.types iterates in the (run-dependent) order variables were
            # typed, so emitting in iteration order makes the output non-deterministic. Sort by the type's
            # structural layout so the ordering is deterministic AND does not change when the user renames a
            # struct or a field. Structurally identical structs (e.g. isomorphic recursive types) are broken by
            # the translator's name-independent definition order, also rename-proof; the name is only a final
            # fallback for types with no such order (e.g. library structs not produced by type inference).
            layout_key_memo = _LayoutKeyMemo()  # shared so that types referenced by several locals are keyed once

            def _local_type_sort_key(ty) -> tuple:
                order = ty._def_order if isinstance(ty, SimStruct) else None
                tiebreak = (
                    (0, order) if order is not None else (1, ty.name if isinstance(ty, SimStruct) and ty.name else "")
                )
                return (type_layout_key(ty, layout_key_memo), tiebreak)

            emitted_struct_names: set[str] = set()
            for ty in sorted(local_types, key=_local_type_sort_key):
                # drop unreferenced structs and anonymous ones
                if (
                    not isinstance(ty, SimStruct)
                    or _is_anonymous_struct_or_union(ty)
                    or ty.name not in referenced_struct_names
                ):
                    continue
                if ty.name in emitted_struct_names:
                    # multiple definitions share a name, which is probably because:
                    # - we incorrectly inferred types of fields of a struct with a library definition;
                    # - multiple types exist under the same name (from different libraries).
                    # we will fix them when encountering these cases.
                    l.warning(
                        "Multiple definitions of struct %s in function %s. Only the first one is emitted.",
                        ty.name,
                        self.name,
                    )
                    continue
                emitted_struct_names.add(ty.name)
                yield from type_to_c_repr_chunks(
                    ty, full=True, indent_str=indent_str, indent_delta=self.codegen.indent_delta
                )

        if self.codegen.show_externs and self.codegen.cexterns:
            # Emit struct definitions for types used by externs
            extern_types = []
            defined_struct_names = (
                set(name_to_structtypes.keys())  # type: ignore[possibly-undefined]
                if self.codegen.show_local_types
                else set()
            )
            # iterate externs in a stable, rename-independent order (by variable address) so the emission order of the
            # discovered struct types are deterministic
            for v in sorted(self.codegen.cexterns, key=cextern_sort_key):
                if v.variable not in self.variables_in_use or v.type is None:
                    continue
                ty = unpack_typeref(v.type)
                # Unwrap all pointer/array
                while isinstance(ty, (SimTypePointer, SimTypeArray, SimTypeFixedSizeArray)):
                    ty = unpack_typeref(ty.pts_to) if isinstance(ty, SimTypePointer) else unpack_typeref(ty.elem_type)
                if isinstance(ty, SimStruct) and ty not in extern_types:
                    extern_types.append(ty)

            # Discover all nested structs
            # we rely on the behavior that if you extend a list while it is iterating you will see those values
            for ty in extern_types:  # pylint:disable=modified-iterating-list
                for field in ty.fields.values():
                    field = unpack_typeref(field)
                    while isinstance(field, (SimTypePointer, SimTypeArray, SimTypeFixedSizeArray)):
                        if isinstance(field, SimTypePointer):
                            field = unpack_typeref(field.pts_to)
                        else:
                            field = unpack_typeref(field.elem_type)
                    if isinstance(field, SimStruct) and field not in extern_types:
                        if field.name and not field.fields and field.name in defined_struct_names:
                            continue
                        extern_types.append(field)  # pylint:disable=modified-iterating-list

            # Emit in reverse order: nested structs first
            for ty in reversed(extern_types):
                if ty.name in defined_struct_names:
                    continue
                defined_struct_names.add(ty.name)
                yield from type_to_c_repr_chunks(
                    ty, full=True, indent_str=indent_str, indent_delta=self.codegen.indent_delta
                )

            # Emit extern declarations (ordered by variable address so renames do not reshuffle them)
            for v in sorted(self.codegen.cexterns, key=cextern_sort_key):
                if v.variable not in self.variables_in_use:
                    continue
                varname = v.c_repr() if v.type is None else v.variable.name
                yield "extern ", None
                if v.type is None:
                    yield "<unknown-type>", None
                else:
                    decl_type = v.type
                    inner = unpack_typeref(decl_type)
                    if (
                        isinstance(decl_type, TypeRef)
                        and isinstance(inner, SimStruct)
                        and inner.name
                        and decl_type.name != inner.name
                    ):
                        # The type of a global struct is registered under an alias, but the struct is defined under
                        # its own name, so we declare the variable with the name that is defined.
                        decl_type = TypeRef(inner.name, inner)
                    yield from type_to_c_repr_chunks(decl_type, name=varname, name_type=v, full=False)
                yield ";\n", None
            yield "\n", None

        yield indent_str, None

        # header comments (if they exist)
        assert self.codegen.cfunc is not None and self.codegen.cfunc.addr is not None
        header_comments = self.codegen.kb.comments.get(self.codegen.cfunc.addr, [])
        if header_comments:
            header_cmt = self._line_wrap_comment("".join(header_comments))
            yield header_cmt, None

        if self.codegen._func.is_plt:
            yield "// attributes: PLT stub\n", None

        # return type
        assert self.functy.returnty is not None
        yield c_return_type(self.functy.returnty).c_repr(name="").strip(" "), self.functy.returnty
        yield " ", None
        # function name
        if self.demangled_name and self.show_demangled_name:
            normalized_name = get_cpp_function_name(self.demangled_name)
        else:
            normalized_name = self.name
        yield normalized_name, self
        # argument list
        paren = CClosingObject("(")
        brace = CClosingObject("{")
        yield "(", paren
        if not self.functy.args and not self.functy.variadic and self.codegen.cstyle_void_param:
            yield "void", None
        for i, (arg_type, cvariable) in enumerate(zip(self.functy.args, self.arg_list)):
            if i:
                yield ", ", None

            variable = cvariable.unified_variable or cvariable.variable
            yield from type_to_c_repr_chunks(arg_type, name=variable.name, name_type=cvariable, full=False)
        if self.functy.variadic:
            yield ", ..." if self.functy.args else "...", None

        yield ")", paren
        # function body
        if self.codegen.braces_on_own_lines:
            yield "\n", None
            yield indent_str, None
        else:
            yield " ", None
        yield "{", brace
        yield "\n", None
        yield from self.variable_list_repr_chunks(indent=indent + self.codegen.indent_delta)
        yield from self.statements.c_repr_chunks(indent=indent + self.codegen.indent_delta)
        yield indent_str, None
        yield "}", brace
        yield "\n", None

    @staticmethod
    def _line_wrap_comment(comment: str, width=80) -> str:
        lines = comment.splitlines()
        wrapped_cmt = ""

        for line in lines:
            if len(line) < width:
                wrapped_cmt += line + "\n"
                continue

            for i, c in enumerate(line):
                if i % width == 0 and i != 0:
                    wrapped_cmt += "\n"
                wrapped_cmt += c

            wrapped_cmt += "\n"

        return "".join([f"// {line}\n" for line in wrapped_cmt.splitlines()])

    @staticmethod
    def sort_local_vars(local_vars: Iterable[SimVariable]) -> list[SimVariable]:
        # Order:
        # - SimRegisterVariable, ordered based on their identifiers
        # - SimStackVariables, ordered based on their stack offsets
        # - SimMemoryVariable (but not stack variables)  - we should not have global variables anyway
        reg_vars, stack_vars, mem_vars = [], [], []
        for var in local_vars:
            match var:
                case SimRegisterVariable() | SimComboRegisterVariable():
                    reg_vars.append(var)
                case SimStackVariable():
                    stack_vars.append(var)
                case SimMemoryVariable():
                    mem_vars.append(var)
                case _:
                    pass

        reg_vars = sorted(reg_vars, key=lambda v: v.ident)
        stack_vars = sorted(stack_vars, key=lambda v: (v.offset, v.ident))
        mem_vars = sorted(mem_vars, key=lambda v: (v.addr if isinstance(v.addr, int) else -1, v.ident))
        return reg_vars + stack_vars + mem_vars


class CStatement(CConstruct):  # pylint:disable=abstract-method
    """
    Represents a statement in C.
    """

    def __init__(self, tags=None, *, codegen: CStructuredCodeGenerator):
        super().__init__(codegen=codegen, tags=tags)


class CExpression(CConstruct, ExpressionNode):
    """
    Base class for C expressions.
    """

    __slots__ = ("_type", "collapsed")

    def __init__(self, collapsed=False, tags=None, *, codegen: CStructuredCodeGenerator):
        super().__init__(codegen=codegen, tags=tags)
        self._type = None
        self.collapsed = collapsed

    @property
    def type(self) -> SimType | None:
        raise NotImplementedError(f"Class {type(self)} does not implement type().")

    def set_type(self, v):
        self._type = v

    @staticmethod
    def _try_c_repr_chunks(expr):
        if hasattr(expr, "c_repr_chunks"):
            yield from expr.c_repr_chunks()
        else:
            yield str(expr), expr


class CStatements(CStatement):
    """
    Represents a sequence of statements in C.
    """

    __slots__ = (
        "addr",
        "statements",
    )

    def __init__(self, statements: Sequence[CStatement], addr=None, **kwargs):
        super().__init__(**kwargs)

        self.statements = list(statements)
        # a list built by codegen passes (not from a structurer node) takes its first statement's address
        self.addr = addr if addr is not None else first_stmt_addr(statements)

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent)
        if self.codegen.display_block_addrs:
            yield indent_str, None
            yield f"/* Block {hex(self.addr) if self.addr is not None else 'unknown'} */", None
            yield "\n", None
        for stmt in self.statements:
            yield from stmt.c_repr_chunks(indent=indent, asexpr=asexpr)
            if asexpr:
                yield ", ", None


class CAILBlock(CStatement):
    """
    Represents a block of AIL statements.
    """

    __slots__ = ("block",)

    def __init__(self, block: Block, **kwargs):
        super().__init__(**kwargs)

        self.block = block

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)
        r = str(self.block)
        for stmt in r.split("\n"):
            yield indent_str, None
            yield stmt, None
            yield "\n", None


class CLoop(CStatement):  # pylint:disable=abstract-method
    """
    Represents a loop in C.
    """

    __slots__ = ()


class CWhileLoop(CLoop):
    """
    Represents a while loop in C.
    """

    __slots__ = (
        "body",
        "condition",
    )

    def __init__(self, condition: CExpression | None, body: CStatements | None, **kwargs):
        super().__init__(**kwargs)

        self.condition = condition
        self.body = body

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)

        yield indent_str, None
        yield "while ", None
        paren = CClosingObject("(")
        brace = CClosingObject("{")
        yield "(", paren
        if self.condition is None:
            yield "true", self
        else:
            yield from self.condition.c_repr_chunks()
        yield ")", paren
        if self.codegen.braces_on_own_lines:
            yield "\n", None
            yield indent_str, None
        else:
            yield " ", None
        if self.body is None:
            yield ";", None
            yield "\n", None
        else:
            yield "{", brace
            yield "\n", None
            yield from self.body.c_repr_chunks(indent=indent + self.codegen.indent_delta)
            yield indent_str, None
            yield "}", brace
            yield "\n", None


class CDoWhileLoop(CLoop):
    """
    Represents a do-while loop in C.
    """

    __slots__ = (
        "body",
        "condition",
    )

    def __init__(self, condition: CExpression | None, body: CStatements | None, **kwargs):
        super().__init__(**kwargs)

        self.condition = condition
        self.body = body

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)
        brace = CClosingObject("{")
        paren = CClosingObject("(")

        yield indent_str, None
        yield "do", self
        if self.codegen.braces_on_own_lines:
            yield "\n", None
            yield indent_str, None
        else:
            yield " ", None
        if self.body is not None:
            yield "{", brace
            yield "\n", None
            yield from self.body.c_repr_chunks(indent=indent + self.codegen.indent_delta)
            yield indent_str, None
            yield "}", brace
        else:
            yield "{", brace
            yield " ", None
            yield "}", brace
        yield " ", None
        yield "while ", self
        yield "(", paren
        if self.condition is None:
            yield "true", self
        else:
            yield from self.condition.c_repr_chunks()
        yield ")", paren
        yield ";\n", self


class CForLoop(CStatement):
    """
    Represents a for-loop in C.
    """

    __slots__ = (
        "body",
        "condition",
        "initializer",
        "iterator",
    )

    def __init__(self, initializer, condition: CExpression | None, iterator, body: CStatements | None, **kwargs):
        super().__init__(**kwargs)

        self.initializer = initializer
        self.condition = condition
        self.iterator = iterator
        self.body = body

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)
        brace = CClosingObject("{")
        paren = CClosingObject("(")

        yield indent_str, None
        yield "for ", self
        yield "(", paren
        if self.initializer is not None:
            yield from self.initializer.c_repr_chunks(indent=0, asexpr=True)
        yield "; ", None
        if self.condition is not None:
            yield from self.condition.c_repr_chunks(indent=0)
        yield "; ", None
        if self.iterator is not None:
            yield from self.iterator.c_repr_chunks(indent=0, asexpr=True)
        yield ")", paren

        if self.body is not None:
            if self.codegen.braces_on_own_lines:
                yield "\n", None
                yield indent_str, None
            else:
                yield " ", None

            yield "{", brace
            yield "\n", None
            yield from self.body.c_repr_chunks(indent=indent + self.codegen.indent_delta)
            yield indent_str, None
            yield "}", brace
        else:
            yield ";", None
        yield "\n", None


class CIfElse(CStatement):
    """
    Represents an if-else construct in C.
    """

    __slots__ = (
        "condition_and_nodes",
        "cstyle_ifs",
        "else_node",
        "simplify_else_scope",
    )

    def __init__(
        self,
        condition_and_nodes: list[tuple[CExpression, CStatement | None]],
        else_node: CStatements | None = None,
        simplify_else_scope=False,
        cstyle_ifs=True,
        **kwargs,
    ):
        super().__init__(**kwargs)

        self.condition_and_nodes = condition_and_nodes
        self.else_node = else_node
        self.simplify_else_scope = simplify_else_scope
        self.cstyle_ifs = cstyle_ifs

        if not self.condition_and_nodes:
            raise ValueError("You must specify at least one condition")

    @staticmethod
    def _is_single_stmt_node(node):
        return (isinstance(node, CStatements) and len(node.statements) == 1) or isinstance(
            node, (CBreak, CContinue, CReturn, CGoto)
        )

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)
        paren = CClosingObject("(")
        brace = CClosingObject("{")

        first_node = True
        first_node_is_single_stmt_if = False
        for condition, node in self.condition_and_nodes:
            # omit braces in the event that you want c-style if-statements that have only a single statement
            # and have no else scope or an else with also a single statement
            omit_braces = (
                self.cstyle_ifs
                and first_node
                and len(self.condition_and_nodes) == 1
                # no else-if tree can exist
                and self._is_single_stmt_node(node)
                # no else, else is also single-stmt, or else will not exist after pass
                and (self.else_node is None or self._is_single_stmt_node(self.else_node) or self.simplify_else_scope)
            )

            if first_node:
                first_node = False
                first_node_is_single_stmt_if = omit_braces
                yield indent_str, None
            else:
                if self.codegen.braces_on_own_lines:
                    yield "\n", None
                    yield indent_str, None
                else:
                    yield " ", None
                yield "else ", self

            yield "if ", self
            yield "(", paren
            yield from condition.c_repr_chunks()
            yield ")", paren
            if omit_braces:
                yield "\n", None
            else:
                if self.codegen.braces_on_own_lines:
                    yield "\n", None
                    yield indent_str, None
                else:
                    yield " ", None

                yield "{", brace
                yield "\n", None

            if node is not None:
                yield from node.c_repr_chunks(indent=self.codegen.indent_delta + indent)

            if not omit_braces:
                yield indent_str, None
                yield "}", brace

        single_stmt_else = first_node_is_single_stmt_if and len(self.condition_and_nodes) == 1
        if self.else_node is not None:
            brace = CClosingObject("{")
            if self.simplify_else_scope:
                if not single_stmt_else:
                    yield "\n", None
                yield from self.else_node.c_repr_chunks(indent=indent)
            else:
                if single_stmt_else:
                    yield indent_str, None
                elif self.codegen.braces_on_own_lines:
                    yield "\n", None
                    yield indent_str, None
                else:
                    yield " ", None

                yield "else", self
                if self.codegen.braces_on_own_lines or single_stmt_else:
                    yield "\n", None
                    yield indent_str, None
                else:
                    yield " ", None

                if single_stmt_else:
                    yield from self.else_node.c_repr_chunks(indent=self.codegen.indent_delta)
                else:
                    yield "{", brace
                    yield "\n", None
                    yield from self.else_node.c_repr_chunks(indent=indent + self.codegen.indent_delta)
                    yield indent_str, None
                    yield "}", brace

        if not first_node_is_single_stmt_if and not self.simplify_else_scope:
            yield "\n", None


class CIfBreak(CStatement):
    """
    Represents an if-break statement in C.
    """

    __slots__ = (
        "condition",
        "cstyle_ifs",
    )

    def __init__(self, condition: CExpression, cstyle_ifs=True, **kwargs):
        super().__init__(**kwargs)

        self.condition = condition
        self.cstyle_ifs = cstyle_ifs

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)
        paren = CClosingObject("(")
        brace = CClosingObject("{")

        yield indent_str, None
        yield "if ", self
        yield "(", paren
        yield from self.condition.c_repr_chunks()
        yield ")", paren
        if self.codegen.braces_on_own_lines or self.cstyle_ifs:
            yield "\n", None
            yield indent_str, None
        else:
            yield " ", None
        if self.cstyle_ifs:
            yield self.indent_str(indent=self.codegen.indent_delta), self
            yield "break;\n", self
        else:
            yield "{", brace
            yield "\n", None
            yield self.indent_str(indent=indent + self.codegen.indent_delta), self
            yield "break;\n", self
            yield indent_str, None
            yield "}", brace
        if not self.cstyle_ifs:
            yield "\n", None


class CBreak(CStatement):
    """
    Represents a break statement in C.
    """

    __slots__ = ()

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)

        yield indent_str, None
        yield "break;\n", self


class CContinue(CStatement):
    """
    Represents a continue statement in C.
    """

    __slots__ = ()

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)

        yield indent_str, None
        yield "continue;\n", self


class CSwitchCase(CStatement):
    """
    Represents a switch-case statement in C.
    """

    __slots__ = ("cases", "default", "switch", "switch_bits")

    def __init__(self, switch: CExpression, cases, default, switch_bits: int | None = None, **kwargs):
        super().__init__(**kwargs)

        self.switch = switch
        # the width the labels were recovered at
        self.switch_bits = switch_bits
        self.cases: list[tuple[int | tuple[int], CStatements]] = cases
        self.default = default

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)
        paren = CClosingObject("(")
        brace = CClosingObject("{")

        yield indent_str, None
        yield "switch ", self
        yield "(", paren
        yield from self.switch.c_repr_chunks()
        yield ")", paren
        if self.codegen.braces_on_own_lines:
            yield "\n", None
            yield indent_str, None
        else:
            yield " ", None
        yield "{", brace
        yield "\n", None

        # cases
        for id_or_ids, case in self.cases:
            yield indent_str, None
            if isinstance(id_or_ids, int):
                yield f"case {id_or_ids}", self
                yield ":\n", None
            else:
                for i, case_id in enumerate(id_or_ids):
                    yield f"case {case_id}", self
                    yield ":", None
                    if i != len(id_or_ids) - 1:
                        yield " ", None
                yield "\n", None
            yield from case.c_repr_chunks(indent=indent + self.codegen.indent_delta)

        if self.default is not None:
            yield indent_str, None
            yield "default:\n", self
            yield from self.default.c_repr_chunks(indent=indent + self.codegen.indent_delta)

        yield indent_str, None
        yield "}", brace
        yield "\n", None


class CIncompleteSwitchCase(CStatement):
    """
    Represents an incomplete switch-case construct; this only appear in the decompilation output when switch-case
    structuring fails (for whatever reason).
    """

    __slots__ = ("cases", "head")

    def __init__(self, head, cases, **kwargs):
        super().__init__(**kwargs)

        self.head = head
        self.cases: list[tuple[int, CStatements]] = cases

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)
        paren = CClosingObject("(")
        brace = CClosingObject("{")

        yield from self.head.c_repr_chunks(indent=indent)
        yield "\n", None
        yield indent_str, None
        yield "switch ", self
        yield "(", paren
        yield "/* incomplete */", None
        yield ")", paren
        if self.codegen.braces_on_own_lines:
            yield "\n", None
            yield indent_str, None
        else:
            yield " ", None
        yield "{", brace
        yield "\n", None

        # cases
        for case_addr, case in self.cases:
            yield indent_str, None
            yield f"case {case_addr:#x}", self
            yield ":\n", None
            yield from case.c_repr_chunks(indent=indent + self.codegen.indent_delta)

        yield indent_str, None
        yield "}", brace
        yield "\n", None


class CAssignment(CStatement):
    """
    a = b
    """

    __slots__ = ("lhs", "rhs")

    def __init__(self, lhs, rhs: CExpression, **kwargs):
        super().__init__(**kwargs)

        self.lhs = lhs
        self.rhs = rhs

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)

        yield indent_str, None
        yield from CExpression._try_c_repr_chunks(self.lhs)

        compound_assignment_ops = {
            "Add": "+",
            "Sub": "-",
            "Mul": "*",
            "Div": "/",
            "AddF": "+",
            "SubF": "-",
            "MulF": "*",
            "DivF": "/",
            "And": "&",
            "Xor": "^",
            "Or": "|",
            "Shr": ">>",
            "Shl": "<<",
            "Sar": ">>",
        }
        commutative_ops = {"Add", "Mul", "AddF", "MulF", "And", "Xor", "Or"}

        compound_expr_rhs = None
        if (
            self.codegen.use_compound_assignments
            and isinstance(self.lhs, CVariable)
            and isinstance(self.rhs, CBinaryOp)
            and self.rhs.op in compound_assignment_ops
            and self.lhs.unified_variable is not None
        ):
            if isinstance(self.rhs.lhs, CVariable) and self.lhs.unified_variable == self.rhs.lhs.unified_variable:
                compound_expr_rhs = self.rhs.rhs
            elif (
                self.rhs.op in commutative_ops
                and isinstance(self.rhs.rhs, CVariable)
                and self.lhs.unified_variable == self.rhs.rhs.unified_variable
            ):
                compound_expr_rhs = self.rhs.lhs

        if compound_expr_rhs is not None:
            # a = a + x  =>  a += x
            # a = x + a  =>  a += x
            yield f" {compound_assignment_ops[self.rhs.op]}= ", self
            yield from self.rhs.operand_chunks(compound_expr_rhs)
        else:
            yield " = ", self
            yield from CExpression._try_c_repr_chunks(self.rhs)
        if not asexpr:
            yield ";\n", self


class CExpressionStatement(CStatement):
    """
    Wraps a CExpression so it can be used as a standalone statement.

    expr;
    """

    __slots__ = ("expr", "returning")

    def __init__(self, expr: CExpression, returning: bool = True, **kwargs):
        super().__init__(**kwargs)
        self.expr = expr
        self.returning = returning

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)

        yield indent_str, None
        yield from self.expr.c_repr_chunks(indent=0)
        if not asexpr:
            yield ";", None
            if not self.returning:
                yield " /* do not return */", None
            yield "\n", None


class CFunctionCall(CExpression, FunctionCallNode):
    """
    func(arg0, arg1)

    :ivar Function callee_func:  The function getting called.
    """

    __slots__ = (
        "args",
        "callee_func",
        "callee_target",
        "callsite_prototype",
        "show_demangled_name",
        "show_disambiguated_name",
    )

    def __init__(
        self,
        callee_target,
        callee_func,
        args,
        show_demangled_name=True,
        show_disambiguated_name: bool = True,
        tags=None,
        *,
        codegen,
        callsite_prototype: SimTypeFunction | None = None,
        **kwargs,
    ):
        super().__init__(tags=tags, codegen=codegen, **kwargs)

        self.callee_target = callee_target
        self.callee_func: Function | None = callee_func
        # declared prototype of a call with no callee function (e.g. a known-pattern call)
        self.callsite_prototype = callsite_prototype
        self.args = args if args is not None else []
        self.show_demangled_name = show_demangled_name
        self.show_disambiguated_name = show_disambiguated_name

    @property
    def prettify_thiscall(self) -> bool:
        if self.codegen is None:
            return False
        return self.codegen.prettify_thiscall

    @property
    def prototype(self) -> SimTypeFunction | None:  # TODO there should be a prototype for each callsite!
        if self.callee_func is not None and self.callee_func.prototype is not None:
            return self.callee_func.prototype
        if self.callsite_prototype is not None:
            return self.callsite_prototype
        returnty = SimTypeInt(signed=False)
        return SimTypeFunction([arg.type for arg in self.args], returnty).with_arch(self.codegen.project.arch)

    @property
    def prototype_returnty(self) -> SimType:
        """
        Returns returnty and avoids creating the SimTypeFunction instance if the function prototype is not available.
        Instead of self.prototype.returnty, you should use self.prototype_returnty for better performance.
        """
        if self.callee_func is not None and self.callee_func.prototype is not None:
            returnty = self.prototype.returnty  # type: ignore
            # SimTypeFunction documents a None return type as void
            return returnty if returnty is not None else SimTypeBottom(label="void")
        if self.callsite_prototype is not None and self.callsite_prototype.returnty is not None:
            return self.callsite_prototype.returnty
        return SimTypeInt(signed=False).with_arch(self.codegen.project.arch)

    @property
    def type(self):
        return self.prototype_returnty

    def _is_target_ambiguous(self, func_name: str) -> bool:
        """
        Check for call target name ambiguity.
        """
        caller, callee = self.codegen._func, self.callee_func

        assert self.codegen._variables_in_use is not None

        for var in self.codegen._variables_in_use.values():
            if func_name == var.name:
                return True

        # FIXME: Handle name mangle
        if callee is not None:
            func_addrs = self.codegen.kb.functions.get_addrs_by_name(callee.name)
            for func_addr in func_addrs:
                if func_addr != callee.addr:
                    func = self.codegen.kb.functions.get_by_addr(func_addr, meta_only=True)
                    if caller.binary is not callee.binary or func.binary is callee.binary:
                        return True

        return False

    @staticmethod
    def _is_func_likely_method(func_name: str, rust: bool) -> bool:
        if "::" not in func_name:
            return False
        chunks = func_name.split("::")
        if rust and re.match(r"[A-Z][a-zA-Z0-9_]*", chunks[-2]) is None:
            # let's say that rust structs are always UpperCamelCase
            return False
        return re.match(r"[a-zA-Z_][a-zA-Z0-9_]*", chunks[-1]) is not None

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.callee_func is not None:
            if self.callee_func.demangled_name and self.show_demangled_name:
                func_name = get_cpp_function_name(self.callee_func.demangled_name)
            else:
                func_name = self.callee_func.name
            if (
                self.prettify_thiscall
                and self.args
                and self._is_func_likely_method(func_name, self.callee_func.is_rust_function())
            ):
                func_name = self.callee_func.short_name
                yield from self._c_repr_chunks_thiscall(func_name)
                return
            if self.show_disambiguated_name and self._is_target_ambiguous(func_name):
                func_name = self.callee_func.get_unambiguous_name(display_name=func_name)

            yield func_name, self
        elif isinstance(self.callee_target, str):
            yield self.callee_target, self
        elif isinstance(self.callee_target, CDirtyExpression):
            # The call target is an opaque intrinsic/syscall placeholder (e.g. __debugbreak,
            # syscall). Render just its name; the parentheses + args are emitted below. This
            # also guarantees the internal "[D] ..." marker never reaches the output.
            name = self.callee_target.intrinsic_name()
            yield (name if name is not None else "/* unsupported call */"), self
        else:
            chunks = list(CExpression._try_c_repr_chunks(self.callee_target))
            if isinstance(self.callee_target, (CUnaryOp, CBinaryOp)):
                yield "(", None
            yield from chunks
            if isinstance(self.callee_target, (CUnaryOp, CBinaryOp)):
                yield ")", None

        paren = CClosingObject("(")
        yield "(", paren

        for i, arg in enumerate(self.args):
            if i:
                yield ", ", None
            yield from CExpression._try_c_repr_chunks(arg)

        yield ")", paren

    def _c_repr_chunks_thiscall(self, func_name: str):
        # The first argument is the `this` pointer
        assert self.args
        this_ref = self.args[0]
        if isinstance(this_ref, CUnaryOp) and this_ref.op == "Reference":
            yield from CExpression._try_c_repr_chunks(this_ref.operand)
        else:
            yield from CExpression._try_c_repr_chunks(this_ref)

        if func_name != "<ctor>":
            yield ".", None
            yield func_name, self

        # the remaining arguments
        paren = CClosingObject("(")
        yield "(", paren

        for i, arg in enumerate(self.args):
            if i == 0:
                continue
            if i > 1:
                yield ", ", None
            yield from CExpression._try_c_repr_chunks(arg)

        yield ")", paren


class CReturn(CStatement):
    __slots__ = ("retval",)

    def __init__(self, retval: CExpression | None, **kwargs):
        super().__init__(**kwargs)

        self.retval = retval

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)

        if not self.retval:
            yield indent_str, None
            yield "return;\n", self
        else:
            yield indent_str, None
            yield "return ", self
            yield from self.retval.c_repr_chunks()
            yield ";\n", self


class CGoto(CStatement):
    __slots__ = (
        "target",
        "target_idx",
    )

    def __init__(self, target: CExpression | int, target_idx: int, **kwargs):
        super().__init__(**kwargs)

        if isinstance(target, CConstant) and isinstance(target.value, int):
            # unpack target
            target = target.value

        self.target: int | CExpression = target
        self.target_idx = target_idx

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)
        lbl = None
        if self.codegen is not None and isinstance(self.target, int):
            lbl = self.codegen.map_addr_to_label.get((self.target, self.target_idx))

        yield indent_str, None
        if self.codegen.comment_gotos:
            yield "/* ", None
        yield "goto ", self
        if lbl is None:
            if isinstance(self.target, int):
                yield f"LABEL_{self.target:#x}", None
            else:
                yield "*((void *)(", None
                yield from self.target.c_repr_chunks()
                yield "))", None
        else:
            yield lbl.name, lbl
        yield ";", self
        if self.codegen.comment_gotos:
            yield " */", None
        yield "\n", None


class CUnsupportedStatement(CStatement):
    """
    A wrapper for unsupported AIL statement.
    """

    __slots__ = ("stmt",)

    def __init__(self, stmt, **kwargs):
        super().__init__(**kwargs)

        self.stmt = stmt

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)

        yield indent_str, None
        yield str(self.stmt), None
        yield "\n", None


class CDirtyStatement(CExpression):
    __slots__ = ("dirty",)

    def __init__(self, dirty: CDirtyExpression, **kwargs):
        super().__init__(**kwargs)
        self.dirty = dirty

    @property
    def type(self):
        return SimTypeInt().with_arch(self.codegen.project.arch)

    def c_repr_chunks(self, indent=0, asexpr=False):
        indent_str = self.indent_str(indent=indent)

        yield indent_str, None
        yield from self.dirty.c_repr_chunks()
        if not asexpr:
            yield ";", None
            yield "\n", None


class CLabel(CStatement, LabelNode):
    """
    Represents a label in C code.
    """

    __slots__ = ("name",)

    def __init__(self, name: str, **kwargs):
        super().__init__(**kwargs)
        self.name = name

    def c_repr_chunks(self, indent=0, asexpr=False):
        yield self.name, self
        yield ":", None
        yield "\n", None


class CStructField(CExpression, StructFieldNode):
    __slots__ = (
        "field",
        "offset",
        "struct_type",
    )

    def __init__(self, struct_type: SimStruct, offset: int, field: str, **kwargs):
        super().__init__(**kwargs)

        self.struct_type = struct_type
        self.offset = offset
        self.field = field

    @property
    def type(self):
        return self.struct_type.fields[self.field]

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.collapsed:
            yield "...", self
            return
        yield str(self.field), self


class CFakeVariable(CExpression):
    """
    An uninterpreted name to display in the decompilation output. Pretty much always represents an error?
    """

    __slots__ = ("name",)

    def __init__(self, name: str, ty: SimType, **kwargs):
        super().__init__(**kwargs)
        self.name = name
        self._type = ty.with_arch(self.codegen.project.arch)

    @property
    def type(self):
        return self._type

    def c_repr_chunks(self, indent=0, asexpr=False):
        yield self.name, self


class CVariable(CExpression, VariableNode):
    """
    CVariable represents access to a variable with the specified type (`variable_type`).

    `variable` must be a SimVariable.
    """

    __slots__ = (
        "unified_variable",
        "variable",
        "variable_type",
        "vvar_id",
    )

    def __init__(self, variable: SimVariable, unified_variable=None, variable_type=None, vvar_id=None, **kwargs):
        super().__init__(**kwargs)

        self.variable: SimVariable = variable
        self.unified_variable: SimVariable | None = unified_variable
        self.variable_type: SimType | None = (
            variable_type.with_arch(self.codegen.project.arch) if variable_type is not None else None
        )
        self.vvar_id = vvar_id

    @property
    def type(self):
        return self.variable_type

    @property
    def name(self):
        return variable_display_name(self.variable if self.unified_variable is None else self.unified_variable)

    def c_repr_chunks(self, indent=0, asexpr=False):
        yield self.name, self
        if self.codegen.display_vvar_ids:
            yield f"<vvar_{self.vvar_id}>", self


class CIndexedVariable(CExpression, IndexedVariableNode):
    """
    Represent a variable (an array) that is indexed.
    """

    def __init__(self, variable: CExpression, index: CExpression, variable_type=None, **kwargs):
        super().__init__(**kwargs)
        self.variable = variable
        self.index: CExpression = index
        self._type = variable_type

        if self._type is None and self.variable.type is not None:
            u = unpack_typeref(self.variable.type)
            if isinstance(u, SimTypePointer):
                # special case: (&array)[x]
                u = u.pts_to.elem_type if isinstance(u.pts_to, (SimTypeArray, SimTypeFixedSizeArray)) else u.pts_to
                u = unpack_typeref(u)
            elif isinstance(u, (SimTypeArray, SimTypeFixedSizeArray)):
                u = u.elem_type
                u = unpack_typeref(u)
            else:
                u = None  # this should REALLY be an assert false
            self._type = u

    @property
    def type(self):
        return self._type

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.collapsed:
            yield "...", self
            return

        bracket = CClosingObject("[")
        if not isinstance(self.variable, (CVariable, CVariableField)):
            yield "(", None
        yield from self.variable.c_repr_chunks()
        if not isinstance(self.variable, (CVariable, CVariableField)):
            yield ")", None
        yield "[", bracket
        yield from CExpression._try_c_repr_chunks(self.index)
        yield "]", bracket


class CVariableField(CExpression, VariableFieldNode):
    """
    Represent a field of a variable.
    """

    # When this field read is a recognized accessor of a C++ STL container whose type was recovered by type
    # inference (e.g. "m_data" of a std::string), the fully qualified accessor name to display it under, e.g.
    # "std::string::c_str". Set by CStructuredCodeGenerator._access_constant_offset, and only for reads: writing to
    # (or taking the address of) the field must keep rendering as a field. Declared at class level so that instances
    # built without __init__ (deserialization) always have the attribute. See
    # angr.analyses.decompiler.stl_field_accessors.
    stl_accessor: str | None = None

    def __init__(self, variable: CExpression, field: CStructField, var_is_ptr: bool = False, **kwargs):
        super().__init__(**kwargs)
        self.variable = variable
        self.field = field
        self.var_is_ptr = var_is_ptr

    @property
    def type(self):
        return self.field.type

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.collapsed:
            yield "...", self
            return
        if self.stl_accessor is not None and self.codegen.stl_accessor_calls:
            yield from self._c_repr_chunks_accessor()
            return
        yield from self.variable.c_repr_chunks()
        if self.var_is_ptr:
            yield "->", self
        else:
            yield ".", self
        yield from self.field.c_repr_chunks()

    def _c_repr_chunks_accessor(self):
        """Render the field read as ``std::string::c_str(s)`` rather than ``s->m_data``."""
        yield self.stl_accessor, self
        paren = CClosingObject("(")
        yield "(", paren
        if not self.var_is_ptr:
            # ``self.variable`` is the container object itself; the accessor takes a pointer to it
            yield "&", self
        yield from CExpression._try_c_repr_chunks(self.variable)
        yield ")", paren


class CUnaryOp(CExpression, UnaryOpNode):
    """
    Unary operations.
    """

    __slots__ = (
        "op",
        "operand",
    )

    def __init__(self, op: str | UnaryOpKind, operand: CExpression, **kwargs):
        super().__init__(**kwargs)

        self.op = str(op)
        self.operand = operand

        op = self.op
        if op in {"IsNaN", "IsInf", "IsFinite", "IsNormal", "SignBit"}:
            # the classification macros return int whatever the operand type
            self._type = SimTypeInt().with_arch(self.codegen.project.arch)
        elif operand.type is not None:
            var_type = unpack_typeref(operand.type)
            if op == "Reference":
                self._type = SimTypePointer(var_type).with_arch(self.codegen.project.arch)
            elif op == "Dereference":
                if isinstance(var_type, SimTypePointer):
                    self._type = unpack_typeref(var_type.pts_to)
                elif isinstance(var_type, (SimTypeArray, SimTypeFixedSizeArray)):
                    self._type = unpack_typeref(var_type.elem_type)

    @property
    def type(self):
        if self._type is None and self.operand is not None and hasattr(self.operand, "type"):
            self._type = self.operand.type
        return self._type

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.collapsed:
            yield "...", self
            return

        OP_MAP = {
            "Not": self._c_repr_chunks_not,
            "Neg": self._c_repr_chunks_neg,
            "NegF": self._c_repr_chunks_neg,
            "BitwiseNeg": self._c_repr_chunks_bitwiseneg,
            "Reference": self._c_repr_chunks_reference,
            "Dereference": self._c_repr_chunks_dereference,
            "Clz": self._c_repr_chunks_clz,
            "ClzNat": self._c_repr_chunks_clz,  # libVEX 3.27+ name for the zero-defined scalar Clz
            "Abs": self._c_repr_chunks_libm,
            "AbsF": self._c_repr_chunks_libm,
            "Sqrt": self._c_repr_chunks_libm,
            "Sin": self._c_repr_chunks_libm,
            "Cos": self._c_repr_chunks_libm,
            "Tan": self._c_repr_chunks_libm,
            "Exp2": self._c_repr_chunks_libm,
            "Log2": self._c_repr_chunks_libm,
            "IsNaN": self._c_repr_chunks_fp_class,
            "IsInf": self._c_repr_chunks_fp_class,
            "IsFinite": self._c_repr_chunks_fp_class,
            "IsNormal": self._c_repr_chunks_fp_class,
            "SignBit": self._c_repr_chunks_fp_class,
            "Rint": self._c_repr_chunks_libm,
            "RoundEven": self._c_repr_chunks_libm,
            "RoundAway": self._c_repr_chunks_libm,
            "Floor": self._c_repr_chunks_libm,
            "Ceil": self._c_repr_chunks_libm,
            "Trunc": self._c_repr_chunks_libm,
        }

        handler = OP_MAP.get(self.op)
        if handler is not None:
            yield from handler()
        else:
            yield from self._c_repr_chunks_opfirst(self.op)

    # libm function per AIL op; the "f" variant is picked for float-typed operands
    _LIBM_FUNCS = {
        "Abs": "fabs",
        "AbsF": "fabs",
        "Sqrt": "sqrt",
        "Sin": "sin",
        "Cos": "cos",
        "Tan": "tan",
        "Exp2": "exp2",
        "Log2": "log2",
        # AIL `Round(rm, x)`, picked by the rounding mode in CStructuredCodeGenerator._round_unop
        "Rint": "rint",
        "RoundEven": "roundeven",
        "RoundAway": "round",
        "Floor": "floor",
        "Ceil": "ceil",
        "Trunc": "trunc",
    }

    def _is_single_precision(self) -> bool:
        ty = self.type
        return isinstance(ty, SimTypeFloat) and not isinstance(ty, (SimTypeDouble, SimTypeLongDouble, SimTypeFloat128))

    def _c_repr_chunks_libm(self):
        fn = self._LIBM_FUNCS[self.op]
        if isinstance(self.type, (SimTypeLongDouble, SimTypeFloat128)):
            fn += "l"
        elif self._is_single_precision():
            fn += "f"
        yield from self._c_repr_chunks_opfirst(fn)

    def _c_repr_chunks_opfirst(self, fn: str):
        paren = CClosingObject("(")
        yield fn, self
        yield "(", paren
        yield from CExpression._try_c_repr_chunks(self.operand)
        yield ")", paren

    #
    # Handlers
    #

    def _c_repr_chunks_prefix(self, sign: str):
        yield sign, self
        if prefix_unary_operand_needs_parens(self.operand, self.op):
            paren = CClosingObject("(")
            yield "(", paren
            yield from CExpression._try_c_repr_chunks(self.operand)
            yield ")", paren
        else:
            yield from CExpression._try_c_repr_chunks(self.operand)

    def _c_repr_chunks_not(self):
        yield from self._c_repr_chunks_prefix("!")

    def _c_repr_chunks_bitwiseneg(self):
        yield from self._c_repr_chunks_prefix("~")

    def _c_repr_chunks_neg(self):
        yield from self._c_repr_chunks_prefix("-")

    def _c_repr_chunks_reference(self):
        # C array-to-pointer decay: an array-typed lvalue already decays to a pointer to its first
        # element, so "&array" is redundant.
        operand_type = self.operand.type if self.operand is not None else None
        if operand_type is not None and isinstance(unpack_typeref(operand_type), SimTypeArray):
            yield from CExpression._try_c_repr_chunks(self.operand)
            return
        yield "&", self
        yield from CExpression._try_c_repr_chunks(self.operand)

    def _c_repr_chunks_dereference(self):
        yield from self._c_repr_chunks_prefix("*")

    def _c_repr_chunks_clz(self):
        paren = CClosingObject("(")
        yield "Clz", self
        yield "(", paren
        yield from CExpression._try_c_repr_chunks(self.operand)
        yield ")", paren

    _FP_CLASS_FUNCS = {
        "IsNaN": "isnan",
        "IsInf": "isinf",
        "IsFinite": "isfinite",
        "IsNormal": "isnormal",
        "SignBit": "signbit",
    }

    def _c_repr_chunks_fp_class(self):
        paren = CClosingObject("(")
        yield self._FP_CLASS_FUNCS[self.op], self
        yield "(", paren
        yield from CExpression._try_c_repr_chunks(self.operand)
        yield ")", paren


_NON_ASSOCIATIVE_OPS = frozenset(
    {
        "Sub",
        "Div",
        "Mod",
        "Shl",
        "Shr",
        "Sar",
        "CmpEQ",
        "CmpNE",
        "CmpLE",
        "CmpLT",
        "CmpGT",
        "CmpGE",
        "SubF",
        "DivF",
        "CmpEQF",
        "CmpNEF",
        "CmpLEF",
        "CmpLTF",
        "CmpGTF",
        "CmpGEF",
    }
)


class CBinaryOp(CExpression, BinaryOpNode):
    """
    Binary operations.
    """

    __slots__ = ("_cstyle_null_cmp", "common_type", "lhs", "op", "rhs", "signed")

    def __init__(
        self, op: str | BinaryOpKind, lhs: CExpression, rhs: CExpression, signed: bool | None = None, **kwargs
    ):
        super().__init__(**kwargs)

        self.op = str(op)
        self.lhs = lhs
        self.rhs = rhs
        # signedness of an integer ordering compare; None when unknown
        self.signed = signed
        self._cstyle_null_cmp = self.codegen.cstyle_null_cmp

        self.common_type = self.compute_common_type(self.op, self.lhs.type, self.rhs.type)
        if self.op.startswith("Cmp") and not self.op.endswith("V"):
            # a lane-wise compare (CmpEQV, ...) yields a vector mask
            self._type = SimTypeChar().with_arch(self.codegen.project.arch)
        elif self.op == "Scale":
            # ldexp(x, n): the integer exponent does not take part in the result type
            self._type = self.lhs.type
        elif self.op == "Concat" and self._concat_type() is not None:
            self._type = self._concat_type()
        else:
            self._type = self.common_type

    def _concat_type(self) -> SimType | None:
        # `hi:lo` is as wide as both halves together
        hi = int_width_and_signedness(unpack_typeref(self.lhs.type)) if self.lhs.type is not None else None
        lo = int_width_and_signedness(unpack_typeref(self.rhs.type)) if self.rhs.type is not None else None
        if hi is None or lo is None or hi[0] + lo[0] not in {16, 32, 64}:
            return None
        return self.codegen.default_simtype_from_bits(hi[0] + lo[0], signed=False).with_arch(self.codegen.project.arch)

    @staticmethod
    def compute_common_type(op: str, lhs_ty: SimType, rhs_ty: SimType) -> SimType:
        # C spec https://www.open-std.org/jtc1/sc22/wg14/www/docs/n2596.pdf 6.3.1.8 Usual arithmetic conversions
        rhs_ptr = isinstance(rhs_ty, SimTypePointer)
        lhs_ptr = isinstance(lhs_ty, SimTypePointer)
        rhs_cls = isinstance(unpack_typeref(rhs_ty), SimCppClass)
        lhs_cls = isinstance(unpack_typeref(lhs_ty), SimCppClass)

        if lhs_cls:
            return lhs_ty
        if rhs_cls:
            return rhs_ty

        if op in ("Add", "Sub"):
            if lhs_ptr and rhs_ptr:
                return SimTypeLength().with_arch(rhs_ty._arch)
            if lhs_ptr:
                return lhs_ty
            if rhs_ptr:
                return rhs_ty

        if lhs_ptr or rhs_ptr:
            # uh oh!
            return SimTypeLength().with_arch(rhs_ty._arch)

        # a floating-point operand makes the result floating point (the wider one if both are); the integer rules
        # below would treat a float as a signed integer and could return the integer type
        lhs_fp = isinstance(unpack_typeref(lhs_ty), SimTypeFloat)
        rhs_fp = isinstance(unpack_typeref(rhs_ty), SimTypeFloat)
        if lhs_fp and (not rhs_fp or lhs_ty.size >= rhs_ty.size):  # type: ignore[operator]
            return lhs_ty
        if rhs_fp:
            return rhs_ty

        if lhs_ty == rhs_ty:
            return lhs_ty

        lhs_signed = getattr(lhs_ty, "signed", None)
        rhs_signed = getattr(rhs_ty, "signed", None)
        # uhhhhhhhhhh idk
        if lhs_signed is None:
            return lhs_ty
        if rhs_signed is None:
            return rhs_ty

        if lhs_signed == rhs_signed:
            if lhs_ty.size > rhs_ty.size:  # type: ignore[operator]
                return lhs_ty
            return rhs_ty

        if lhs_signed:
            signed_ty = lhs_ty
            unsigned_ty = rhs_ty
        else:
            signed_ty = rhs_ty
            unsigned_ty = lhs_ty

        if unsigned_ty.size >= signed_ty.size:  # type: ignore[operator]
            return unsigned_ty
        if signed_ty.size > unsigned_ty.size:  # type: ignore[operator]
            return signed_ty
        # uh oh!!
        return signed_ty

    @property
    def type(self):
        return self._type

    @property
    def op_precedence(self):
        precedence_list = [
            # lowest precedence
            ["LogicalOr"],
            ["LogicalXor"],
            ["LogicalAnd"],
            ["Or"],
            ["Xor"],
            ["And"],
            ["CmpEQ", "CmpNE", "CmpEQF", "CmpNEF"],
            ["CmpLE", "CmpLT", "CmpGT", "CmpGE", "CmpLEF", "CmpLTF", "CmpGTF", "CmpGEF"],
            ["Shl", "Shr", "Sar"],
            ["Add", "Sub", "AddF", "SubF"],
            ["Mul", "Mull", "Div", "Mod", "MulF", "DivF"],
            ["SBorrow", "SCarry", "Carry"],
            # highest precedence
        ]
        for i, sublist in enumerate(precedence_list):
            if self.op in sublist:
                return i
        return len(precedence_list)

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.collapsed:
            yield "...", self
            return

        OP_MAP = {
            "Add": self._c_repr_chunks_add,
            "Sub": self._c_repr_chunks_sub,
            "Mul": self._c_repr_chunks_mul,
            "Mull": self._c_repr_chunks_mull,
            "Div": self._c_repr_chunks_div,
            "Mod": self._c_repr_chunks_mod,
            "And": self._c_repr_chunks_and,
            "Xor": self._c_repr_chunks_xor,
            "Or": self._c_repr_chunks_or,
            "Shr": self._c_repr_chunks_shr,
            "Shl": self._c_repr_chunks_shl,
            "Sar": self._c_repr_chunks_sar,
            "LogicalAnd": self._c_repr_chunks_logicaland,
            "LogicalOr": self._c_repr_chunks_logicalor,
            "LogicalXor": self._c_repr_chunks_logicalxor,
            "CmpLE": self._c_repr_chunks_cmple,
            "CmpLEs": self._c_repr_chunks_cmple,
            "CmpLT": self._c_repr_chunks_cmplt,
            "CmpLTs": self._c_repr_chunks_cmplt,
            "CmpGT": self._c_repr_chunks_cmpgt,
            "CmpGTs": self._c_repr_chunks_cmpgt,
            "CmpGE": self._c_repr_chunks_cmpge,
            "CmpGEs": self._c_repr_chunks_cmpge,
            "CmpEQ": self._c_repr_chunks_cmpeq,
            "CmpNE": self._c_repr_chunks_cmpne,
            "AddF": self._c_repr_chunks_add,
            "SubF": self._c_repr_chunks_sub,
            "MulF": self._c_repr_chunks_mul,
            "DivF": self._c_repr_chunks_div,
            "CmpLEF": self._c_repr_chunks_cmple,
            "CmpLTF": self._c_repr_chunks_cmplt,
            "CmpGTF": self._c_repr_chunks_cmpgt,
            "CmpGEF": self._c_repr_chunks_cmpge,
            "CmpEQF": self._c_repr_chunks_cmpeq,
            "CmpNEF": self._c_repr_chunks_cmpne,
            "Concat": self._c_repr_chunks_concat,
            "Rol": self._c_repr_chunks_rol,
            "Ror": self._c_repr_chunks_ror,
            "MaxF": self._c_repr_chunks_maxf,
            "MinF": self._c_repr_chunks_minf,
            "Atan2": self._c_repr_chunks_libm,
            "PRem": self._c_repr_chunks_libm,
            "PRem1": self._c_repr_chunks_libm,
            "Scale": self._c_repr_chunks_libm,
            "CmpUN": self._c_repr_chunks_cmpun,
        }

        handler = OP_MAP.get(self.op)
        if handler is not None:
            yield from handler()
        else:
            yield from self._c_repr_chunks_opfirst(self.op)

    def _has_const_null_rhs(self) -> bool:
        # a comparison against 0.0 is spelled out; `!x` reads as an integer or pointer test
        return isinstance(self.rhs, CConstant) and self.rhs.value == 0 and not isinstance(self.rhs.value, float)

    #
    # Handlers
    #

    def _c_repr_chunks(self, op):
        # lhs
        if isinstance(self.lhs, CBinaryOp) and self.op_precedence > self.lhs.op_precedence:
            paren = CClosingObject("(")
            yield "(", paren
            yield from self._try_c_repr_chunks(self.lhs)
            yield ")", paren
        else:
            yield from self.operand_chunks(self.lhs)

        # operator
        yield op, self

        # rhs
        # a same-precedence rhs needs parentheses when the operator is not associative: a - (b - c), a < (b < c)
        # `a * (b / c)` is not `a * b / c` either
        tight = self.op in _NON_ASSOCIATIVE_OPS or (
            self.op in {"Mul", "Mull", "MulF"}
            and isinstance(self.rhs, CBinaryOp)
            and self.rhs.op in {"Div", "Mod", "DivF"}
        )
        if isinstance(self.rhs, CBinaryOp) and self.op_precedence > self.rhs.op_precedence - (1 if tight else 0):
            paren = CClosingObject("(")
            yield "(", paren
            yield from self._try_c_repr_chunks(self.rhs)
            yield ")", paren
        else:
            yield from self.operand_chunks(self.rhs)

    def operand_chunks(self, operand):
        """
        Render a direct operand. We print a constant operand of a bitwise operation in hexadecimal, except in
        `-(cond) & N`, which selects the number N.
        """
        if self.op in {"And", "Or", "Xor"} and isinstance(operand, CConstant):
            other = self.rhs if operand is self.lhs else self.lhs
            while isinstance(other, CTypeCast):
                other = other.expr
            if not (self.op == "And" and isinstance(other, CUnaryOp) and other.op in {"Neg", "NegF"}):
                yield from operand.c_repr_chunks(bitwise=True)
                return
        yield from self._try_c_repr_chunks(operand)

    def _c_repr_chunks_opfirst(self, op):
        yield op, self
        paren = CClosingObject("(")
        yield "(", paren
        yield from self._try_c_repr_chunks(self.lhs)
        yield ", ", None
        yield from self._try_c_repr_chunks(self.rhs)
        yield ")", paren

    def _c_repr_chunks_add(self):
        yield from self._c_repr_chunks(" + ")

    def _c_repr_chunks_sub(self):
        yield from self._c_repr_chunks(" - ")

    def _c_repr_chunks_mul(self):
        yield from self._c_repr_chunks(" * ")

    def _c_repr_chunks_mull(self):
        yield from self._c_repr_chunks(" * ")

    def _c_repr_chunks_div(self):
        yield from self._c_repr_chunks(" / ")

    def _c_repr_chunks_divmod(self):
        yield from self._c_repr_chunks(" /m ")

    def _c_repr_chunks_mod(self):
        yield from self._c_repr_chunks(" % ")

    def _c_repr_chunks_and(self):
        yield from self._c_repr_chunks(" & ")

    def _c_repr_chunks_xor(self):
        yield from self._c_repr_chunks(" ^ ")

    def _c_repr_chunks_or(self):
        yield from self._c_repr_chunks(" | ")

    def _c_repr_chunks_shr(self):
        yield from self._c_repr_chunks_right_shift(signed=False)

    def _c_repr_chunks_shl(self):
        yield from self._c_repr_chunks(" << ")

    def _c_repr_chunks_sar(self):
        yield from self._c_repr_chunks_right_shift(signed=True)

    def _c_repr_chunks_right_shift(self, signed: bool):
        # C's >> uses the left operand's signedness. Cast at render time so same-width cast collapsing cannot
        # erase the distinction between AIL's logical Shr and arithmetic Sar.
        lhs_ty = unpack_typeref(self.lhs.type)
        if (
            isinstance(lhs_ty, (SimTypeInt, SimTypeChar, SimTypeNum))
            and getattr(lhs_ty, "signed", None) is (not signed)
            and lhs_ty.size is not None
        ):
            cast_ty = self.codegen.default_simtype_from_bits(lhs_ty.size, signed=signed)
            paren = CClosingObject("(")
            yield "(", paren
            yield f"{cast_ty.c_repr(name=None)}", cast_ty
            yield ")", paren
            yield "(", paren
            yield from self._try_c_repr_chunks(self.lhs)
            yield ")", paren
            yield " >> ", self
            if isinstance(self.rhs, CBinaryOp) and self.op_precedence > self.rhs.op_precedence:
                paren2 = CClosingObject("(")
                yield "(", paren2
                yield from self._try_c_repr_chunks(self.rhs)
                yield ")", paren2
            else:
                yield from self._try_c_repr_chunks(self.rhs)
            return
        yield from self._c_repr_chunks(" >> ")

    def _c_repr_chunks_logicaland(self):
        yield from self._c_repr_chunks(" && ")

    def _c_repr_chunks_logicalor(self):
        yield from self._c_repr_chunks(" || ")

    def _c_repr_chunks_logicalxor(self):
        yield from self._c_repr_chunks(" ^ ")

    def _c_repr_chunks_cmple(self):
        yield from self._c_repr_chunks(" <= ")

    def _c_repr_chunks_cmplt(self):
        yield from self._c_repr_chunks(" < ")

    def _c_repr_chunks_cmpgt(self):
        yield from self._c_repr_chunks(" > ")

    def _c_repr_chunks_cmpge(self):
        yield from self._c_repr_chunks(" >= ")

    def _c_repr_chunks_cmpeq(self):
        if self._cstyle_null_cmp and self._has_const_null_rhs():
            yield from CUnaryOp("Not", self.lhs, codegen=self.codegen).c_repr_chunks()
        else:
            yield from self._c_repr_chunks(" == ")

    def _c_repr_chunks_cmpne(self):
        if self._cstyle_null_cmp and self._has_const_null_rhs():
            yield from self._try_c_repr_chunks(self.lhs)
        else:
            yield from self._c_repr_chunks(" != ")

    def _c_repr_chunks_concat(self):
        yield from self._c_repr_chunks_opfirst("CONCAT")

    def _c_repr_chunks_rol(self):
        yield "__ROL__", self
        paren = CClosingObject("(")
        yield "(", paren
        yield from self._try_c_repr_chunks(self.lhs)
        yield ", ", None
        yield from self._try_c_repr_chunks(self.rhs)
        yield ")", paren

    def _c_repr_chunks_ror(self):
        yield "__ROR__", self
        paren = CClosingObject("(")
        yield "(", paren
        yield from self._try_c_repr_chunks(self.lhs)
        yield ", ", None
        yield from self._try_c_repr_chunks(self.rhs)
        yield ")", paren

    def _c_repr_chunks_maxf(self):
        fn = "fmaxf" if isinstance(self.type, SimTypeFloat) and not isinstance(self.type, SimTypeDouble) else "fmax"
        yield from self._c_repr_chunks_opfirst(fn)

    def _c_repr_chunks_minf(self):
        fn = "fminf" if isinstance(self.type, SimTypeFloat) and not isinstance(self.type, SimTypeDouble) else "fmin"
        yield from self._c_repr_chunks_opfirst(fn)

    # libm function per AIL op (x87 fpatan / fprem / fprem1 / fscale)
    _LIBM_FUNCS = {
        "Atan2": "atan2",
        "PRem": "fmod",
        "PRem1": "remainder",
        "Scale": "ldexp",
    }

    def _c_repr_chunks_libm(self):
        fn = self._LIBM_FUNCS[self.op]
        if isinstance(self.type, (SimTypeLongDouble, SimTypeFloat128)):
            fn += "l"
        elif isinstance(self.type, SimTypeFloat) and not isinstance(self.type, SimTypeDouble):
            fn += "f"
        yield from self._c_repr_chunks_opfirst(fn)

    def _c_repr_chunks_cmpun(self):
        # a constant operand (inlined after the peepholes ran) can never be NaN
        for const, other in ((self.lhs, self.rhs), (self.rhs, self.lhs)):
            if isinstance(const, CConstant) and not (isinstance(const.value, float) and math.isnan(const.value)):
                paren = CClosingObject("(")
                yield "isnan", self
                yield "(", paren
                yield from self._try_c_repr_chunks(other)
                yield ")", paren
                return
        yield from self._c_repr_chunks_opfirst("isunordered")


class CTypeCast(CExpression):
    __slots__ = (
        "dst_type",
        "expr",
        "src_type",
    )

    def __init__(self, src_type: SimType | None, dst_type: SimType, expr: CExpression, **kwargs):
        super().__init__(**kwargs)

        src_type = src_type or expr.type
        assert src_type is not None
        self.src_type = src_type.with_arch(self.codegen.project.arch)
        self.dst_type = dst_type.with_arch(self.codegen.project.arch)
        self.expr = expr

    @property
    def type(self):
        if self._type is None:
            return self.dst_type
        return self._type

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.collapsed:
            yield "...", self
            return
        paren = CClosingObject("(")
        if self.codegen.show_casts:
            yield "(", paren
            yield f"{self.dst_type.c_repr(name=None)}", self.dst_type
            yield ")", paren

        if isinstance(self.expr, CBinaryOp):
            wrapping_paren = True
            yield "(", paren
        else:
            wrapping_paren = False
        yield from CExpression._try_c_repr_chunks(self.expr)
        if wrapping_paren:
            yield ")", paren


class CKeptCast(CTypeCast):
    """
    A cast that decides how its operand is computed or read, e.g. the width of a product or the signedness of a shift.
    MakeTypecastsImplicit keeps this cast.
    """

    __slots__ = ()


def c_literal_bits(const: CExpression) -> int | None:
    """
    Get the width that C gives an integer literal as printed. The width is 32 if the literal fits in an int, or in an
    unsigned int for a hexadecimal literal, and 64 otherwise.
    """
    if not isinstance(const, CConstant) or not isinstance(const.value, int):
        return None
    if isinstance(unpack_typeref(const.type), (SimTypeFloat, SimTypePointer)):
        return None
    text = "".join(chunk for chunk, _ in const.c_repr_chunks()).lstrip("-").strip().lower()
    if text.startswith("("):
        # this is the minimum value of long long
        return 64
    try:
        value = int(text, 16 if text.startswith("0x") else 10)
    except ValueError:
        return 32
    return 32 if value < 1 << (32 if text.startswith("0x") else 31) else 64


def prefix_unary_operand_needs_parens(operand: CExpression, op: str) -> bool:
    """
    Whether the operand of the prefix unary operator op must be parenthesized.

    Skip operand parentheses after * in the following cases:
    - **p
    - *p->q
    - *a[i]
    - *(char *)p
    - !!x

    -(-x) and ~(~x) keep their parentheses.
    Everything else (binops or an expression class with no known precedence) keeps parentheses.
    """
    if isinstance(operand, CUnaryOp) and operand.op == op and op in {"Neg", "NegF", "BitwiseNeg"}:
        return True
    if op in {"Neg", "NegF"} and isinstance(operand, CConstant):
        return True
    return not isinstance(
        operand,
        (
            CConstant,
            CVariable,
            CFakeVariable,
            CRegister,
            CStructField,
            CIndexedVariable,
            CVariableField,
            CFunctionCall,
            CUnaryOp,
            CTypeCast,
            CReinterpret,
            CVEXCCallExpression,
            CVectorConvert,
            CDirtyExpression,
            CITE,
            CMultiStatementExpression,
        ),
    )


def is_addressable_lvalue(cexpr: CExpression) -> bool:
    """
    Whether the expression names memory: a stack or global variable, an array element, a dereference, or a field of
    one of those. Register variables and register-held parameters are not.
    """
    if isinstance(cexpr, CUnaryOp):
        return cexpr.op == "Dereference"
    if isinstance(cexpr, CIndexedVariable):
        return True
    if isinstance(cexpr, CVariableField):
        return cexpr.var_is_ptr or is_addressable_lvalue(cexpr.variable)
    if isinstance(cexpr, CVariable):
        return isinstance(cexpr.variable, SimMemoryVariable)
    return False


class CReinterpret(CExpression):
    """
    A bit-pattern view of an expression as another type of the same width: ``*(T *)&x`` for a memory-backed
    lvalue, ``__double_as_longlong(x)`` (the CUDA intrinsic names) for register variables and other values.
    """

    __slots__ = (
        "dst_type",
        "expr",
        "src_type",
    )

    INTRINSICS: dict[tuple[str, int | None, str, int | None], str] = {
        ("I", 32, "F", 32): "__int_as_float",
        ("F", 32, "I", 32): "__float_as_int",
        ("I", 64, "F", 64): "__longlong_as_double",
        ("F", 64, "I", 64): "__double_as_longlong",
    }

    def __init__(self, src_type: SimType, dst_type: SimType, expr: CExpression, **kwargs):
        super().__init__(**kwargs)

        self.src_type = src_type.with_arch(self.codegen.project.arch)
        self.dst_type = dst_type.with_arch(self.codegen.project.arch)
        self.expr = expr

    @property
    def type(self):
        return self.dst_type

    @staticmethod
    def _type_key(ty: SimType) -> tuple[str, int | None]:
        return ("F" if isinstance(ty, SimTypeFloat) else "I"), ty.size

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.collapsed:
            yield "...", self
            return
        if isinstance(self.expr, (CFunctionCall, CTypeCast)):
            # an explicitly typed operand that already has the target type (e.g. an outlined call returning double)
            operand_type = self.expr.type
            if operand_type is not None and self._type_key(unpack_typeref(operand_type)) == self._type_key(
                self.dst_type
            ):
                yield from CExpression._try_c_repr_chunks(self.expr)
                return
        paren = CClosingObject("(")
        name = self.INTRINSICS.get(self._type_key(self.src_type) + self._type_key(self.dst_type))
        if is_addressable_lvalue(self.expr) or (
            # no helper for this width (e.g. long double): a named variable still has an address in C
            name is None and isinstance(self.expr, (CVariable, CVariableField))
        ):
            ptr_type = SimTypePointer(self.dst_type).with_arch(self.codegen.project.arch)
            yield "*", self
            yield "(", paren
            yield f"{ptr_type.c_repr(name=None)}", ptr_type
            yield ")", paren
            yield "&", self
            yield from CExpression._try_c_repr_chunks(self.expr)
            return

        if name is None:
            yield "(", paren
            yield f"{self.dst_type.c_repr(name=None)}", self.dst_type
            yield ")", paren
            yield from CExpression._try_c_repr_chunks(self.expr)
            return
        yield name, self
        yield "(", paren
        yield from CExpression._try_c_repr_chunks(self.expr)
        yield ")", paren


def _float32_repr(v: float) -> str:
    """The shortest decimal literal that round-trips through a 32-bit float (0.72 rather than 0.7200000286102295)."""
    if not math.isfinite(v):
        return repr(v)
    if v == int(v) and abs(v) < 1e15:
        return f"{int(v)}.0"
    for precision in range(1, 10):
        s = f"{v:.{precision}g}"
        try:
            packed = struct.pack("f", float(s))
        except OverflowError:
            continue  # the rounded literal overshoots FLT_MAX
        if struct.unpack("f", packed)[0] == v:
            break
    else:
        s = repr(v)
    if "." not in s and "e" not in s and "n" not in s:
        s += ".0"
    return s


class CConstant(CExpression, ConstantNode):
    __slots__ = (
        "reference_values",
        "value",
    )

    def __init__(
        self,
        value: float | str,
        type_: SimType,
        reference_values: dict[SimType, str | bytes | int | float | Function | MemoryData] | None = None,
        **kwargs,
    ):
        super().__init__(**kwargs)

        self.value: int | float | str = value
        self._type = type_.with_arch(self.codegen.project.arch)
        self.reference_values = reference_values

        display_hint = self.tags.get("display_hint", None)
        if display_hint is not None and display_hint == "double":
            self.fmt_double = True

    @property
    def _ident(self) -> IdentType:
        ins_addr = (self.tags or {}).get("ins_addr", -1)
        ty_enum = CConstantType.INT
        if isinstance(self.value, float):
            ty_enum = CConstantType.FLOAT
        elif isinstance(self.value, str):
            ty_enum = CConstantType.STRING
        return ins_addr, ty_enum.value, str(self.value)

    @property
    def fmt(self):
        return self.codegen.const_formats.get(self._ident, {})

    @property
    def _fmt_setter(self):
        result = self.codegen.const_formats.get(self._ident, None)
        if result is None:
            result = {}
            self.codegen.const_formats[self._ident] = result

        return result

    @property
    def fmt_hex(self):
        return self._use_hex()

    def _use_hex(self, bitwise: bool = False) -> bool:
        result = self.fmt.get("hex", None)
        if result is None:
            result = False
            if isinstance(self.value, int):
                bits = self._type.size if self._type is not None else None
                result = should_use_hex(self.value, bits, bitwise=bitwise)
        return result

    @fmt_hex.setter
    def fmt_hex(self, v):
        self._fmt_setter["hex"] = v

    @property
    def fmt_neg(self):
        return self.fmt.get("neg", False)

    @fmt_neg.setter
    def fmt_neg(self, v):
        self._fmt_setter["neg"] = v

    @property
    def fmt_char(self):
        return self.fmt.get("char", False)

    @fmt_char.setter
    def fmt_char(self, v: bool):
        self._fmt_setter["char"] = v

    @property
    def fmt_float(self):
        result = self.fmt.get("float", None)
        if result is None:
            # an integer bit pattern assigned to a float-typed variable is a float literal
            result = (
                isinstance(self.value, int)
                and isinstance(self._type, SimTypeFloat)
                and not isinstance(self._type, SimTypeDouble)
            )
        return result

    @fmt_float.setter
    def fmt_float(self, v: bool):
        self._fmt_setter["float"] = v

    @property
    def fmt_double(self):
        result = self.fmt.get("double", None)
        if result is None:
            result = isinstance(self.value, int) and isinstance(self._type, SimTypeDouble)
        return result

    @fmt_double.setter
    def fmt_double(self, v: bool):
        self._fmt_setter["double"] = v

    @property
    def type(self):
        return self._type

    @staticmethod
    def str_to_c_str(_str, prefix: str = "", maxlen: int | None = None) -> str:
        repr_str = repr(_str)
        base_str = repr_str[1:-1]

        if maxlen is not None and len(base_str) > maxlen:
            base_str = base_str[:maxlen] + "..."

        # check if there's double quotes in the body
        if repr_str[0] == "'" and '"' in base_str:
            base_str = base_str.replace('"', '\\"')
        return f'{prefix}"{base_str}"'

    def c_repr_chunks(self, indent=0, asexpr=False, bitwise=False):
        """
        :param bitwise: The constant is a direct operand of a bitwise And, Or, or Xor.
        """

        def _default_output(v) -> str | None:
            if isinstance(v, MemoryData) and v.sort == MemoryDataSort.String and v.content is not None:
                return CConstant.str_to_c_str(v.content.decode("utf-8"), maxlen=self.codegen.max_str_len)
            if isinstance(v, Function):
                return get_cpp_function_name(v.demangled_name)
            if isinstance(v, str):
                return CConstant.str_to_c_str(v, maxlen=self.codegen.max_str_len)
            if isinstance(v, bytes):
                return CConstant.str_to_c_str(v.replace(b"\x00", b"").decode("utf-8"), maxlen=self.codegen.max_str_len)
            return None

        if self.collapsed:
            yield "...", self
            return

        # Check for enum type - resolve integer to enum member name
        if isinstance(self._type, SimTypeEnum) and isinstance(self.value, int):
            member_name = self._type.resolve(self.value)
            if member_name is not None:
                yield member_name, self
                return

        # Check for bitfield type - render as combined flag names
        if isinstance(self._type, SimTypeBitfield) and isinstance(self.value, int):
            rendered = self._type.render(self.value)
            yield rendered, self
            return

        if self.reference_values is not None:
            if self._type is not None and self._type in self.reference_values:
                if isinstance(self._type, SimTypeInt):
                    refval = self.reference_values[self._type]
                    if isinstance(refval, int):
                        yield self.fmt_int(refval, bitwise=bitwise), self
                        return
                    yield hex(self.reference_values[self._type]), self
                    return

                if isinstance(self._type, SimTypePointer) and isinstance(self._type.pts_to, SimTypeChar):
                    refval = self.reference_values[self._type]
                    if isinstance(refval, MemoryData):
                        v = refval.content.decode("utf-8") if refval.content else f"<unknown@{refval.addr:#x}>"
                    elif isinstance(refval, bytes):
                        v = refval.decode("latin1")
                    else:
                        # it must be a string
                        v = refval
                        assert isinstance(v, str)
                    yield CConstant.str_to_c_str(v, maxlen=self.codegen.max_str_len), self
                    return

                if isinstance(self._type, SimTypePointer) and isinstance(self._type.pts_to, SimTypeWideChar):
                    refval = self.reference_values[self._type]
                    if isinstance(refval, MemoryData):
                        v = decode_utf16_string(refval.content) if refval.content else f"<unknown@{refval.addr:#x}>"
                    elif isinstance(refval, bytes):
                        v = decode_utf16_string(refval) if refval else "<unknown_bytes>"
                    else:
                        assert False, f"Unexpected reference value type {type(refval)} for wide char pointer"
                    yield CConstant.str_to_c_str(v, prefix="L", maxlen=self.codegen.max_str_len), self
                    return

                refval = self.reference_values[self._type]
                if isinstance(refval, int):
                    yield self.fmt_int(refval, bitwise=bitwise), self
                    return
                o = _default_output(self.reference_values[self.type])
                if o is not None:
                    yield o, self
                    return

            # default priority: string references -> variables -> other reference values
            for v in self.reference_values.values():  # pylint:disable=unused-variable
                o = _default_output(v)
                if o is not None:
                    yield o, self
                    return

        if isinstance(self.value, int) and self.value == 0 and isinstance(self.type, SimTypePointer):
            # print NULL instead
            yield "NULL", self

        elif isinstance(self._type, SimTypePointer) and isinstance(self.value, int):
            # Print pointers in hex
            yield hex(self.value), self

        elif isinstance(self.value, bool):
            # C doesn't have true or false, but whatever...
            yield "true" if self.value else "false", self

        elif isinstance(self.value, int) and isinstance(self._type, SimTypeFloat128):
            yield _decode_binary128(self.value), self

        elif isinstance(self.value, int):
            str_value = self.fmt_int(self.value, bitwise=bitwise)
            yield str_value, self
        else:
            s = str(self.value)
            if isinstance(self._type, (SimTypeLongDouble, SimTypeFloat128)):
                s += "L"
            elif isinstance(self._type, SimTypeFloat) and not isinstance(self._type, SimTypeDouble):
                s += "f"
            yield s, self

    def fmt_int(self, value: int, bitwise: bool = False) -> str:
        """
        Format an integer using the format setup of the current node.

        :param value:   The integer value to format.
        :param bitwise: The constant is a direct operand of a bitwise And, Or, or Xor.
        :return:        The formatted string.
        """

        if self.fmt_float and 0 < value <= 0xFFFF_FFFF:
            return _float32_repr(struct.unpack("f", struct.pack("I", value))[0])

        if self.fmt_char:
            if value < 0:
                assert self._type.size is not None
                value += 2**self._type.size
            value &= 0xFF
            return repr(chr(value)) if value < 0x80 else f"'\\x{value:x}'"

        if self.fmt_double and 0 < value <= 0xFFFF_FFFF_FFFF_FFFF:
            return str(struct.unpack("d", struct.pack("Q", value))[0])
        if self.fmt_double and 0 < value <= 0xFFFF_FFFF_FFFF_FFFF_FFFF:
            return _decode_x87_extended(value)

        if self.fmt_neg:
            if value > 0:
                assert self._type.size is not None
                value -= 2**self._type.size
            elif value < 0:
                assert self._type.size is not None
                value += 2**self._type.size

        if value == -(1 << 63):
            # C has no literal for this value. 0x8000000000000000 is unsigned.
            return "(-0x7fffffffffffffff - 1)"
        if self._use_hex(bitwise):
            if value < 0 and 1 << 31 <= -value < 1 << 32:
                # the hexadecimal magnitude is an unsigned int in C, so we print the value in decimal
                return str(value)
            return hex(value)

        bits = self._type.size if self._type is not None else None
        if (
            bits is not None
            and bits <= 32
            and 1 << 31 <= value < 1 << 32
            and self.fmt.get("hex", None) is None
            and int_width_and_signedness(unpack_typeref(self._type)) is not None
        ):
            # C makes the decimal literal a 64-bit literal, so we print the value in hexadecimal
            return hex(value)
        return str(value)


class CRegister(CExpression):
    __slots__ = ("reg",)

    def __init__(self, reg: str, **kwargs):
        super().__init__(**kwargs)

        self.reg = reg

    @property
    def type(self):
        # FIXME
        return SimTypeInt().with_arch(self.codegen.project.arch)

    def c_repr_chunks(self, indent=0, asexpr=False):
        yield self.reg, None


class CITE(CExpression):
    __slots__ = (
        "cond",
        "iffalse",
        "iftrue",
    )

    def __init__(self, cond: CExpression, iftrue: CExpression, iffalse: CExpression, **kwargs):
        super().__init__(**kwargs)
        self.cond = cond
        self.iftrue = iftrue
        self.iffalse = iffalse

    @property
    def type(self):
        return self.iftrue.type

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.collapsed:
            yield "...", self
            return
        paren = CClosingObject("(")
        yield "(", paren
        yield from self._c_repr_chunks_chain()
        yield ")", paren

    def _c_repr_chunks_chain(self):
        yield from self.cond.c_repr_chunks()
        yield " ? ", self
        yield from self.iftrue.c_repr_chunks()
        yield " : ", self
        if isinstance(self.iffalse, CITE) and not self.iffalse.collapsed:
            # ?: is right-associative: a ? x : b ? y : z
            yield from self.iffalse._c_repr_chunks_chain()
        else:
            yield from self.iffalse.c_repr_chunks()


class CMultiStatementExpression(CExpression):
    """
    (stmt0, stmt1, stmt2, expr)
    """

    __slots__ = (
        "expr",
        "stmts",
    )

    def __init__(self, stmts: CStatements, expr: CExpression, **kwargs):
        super().__init__(**kwargs)
        self.stmts = stmts
        self.expr = expr

    @property
    def type(self):
        return self.expr.type

    def c_repr_chunks(self, indent=0, asexpr=False):
        paren = CClosingObject("(")
        yield "(", paren
        yield from self.stmts.c_repr_chunks(indent=0, asexpr=True)
        yield from self.expr.c_repr_chunks()
        yield ")", paren


class CVEXCCallExpression(CExpression):
    """
    ccall_name(arg0, arg1, ...)
    """

    __slots__ = (
        "callee",
        "operands",
    )

    def __init__(self, callee: str, operands: list[CExpression], **kwargs):
        super().__init__(**kwargs)
        self.callee = callee
        self.operands = operands

    @property
    def type(self):
        return SimTypeInt().with_arch(self.codegen.project.arch)

    def c_repr_chunks(self, indent=0, asexpr=False):
        paren = CClosingObject("(")
        yield f"{self.callee}", self
        yield "(", paren
        for idx, operand in enumerate(self.operands):
            if idx != 0:
                yield ", ", None
            yield from operand.c_repr_chunks()
        yield ")", paren


class CVectorConvert(CExpression):
    """
    A lane-wise conversion (an AIL Convert with vector_count), rendered as an intrinsic-style call because C has no
    vector cast syntax.
    """

    __slots__ = ("expr", "operand")

    def __init__(self, expr: Expr.Convert, operand: CExpression, **kwargs):
        super().__init__(**kwargs)
        self.expr = expr
        self.operand = operand

    @property
    def type(self):
        return self.codegen.default_simtype_from_bits(self.expr.to_bits, self.expr.is_signed)

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.collapsed:
            yield "...", self
            return
        yield vector_convert_name(self.expr), self
        paren = CClosingObject("(")
        yield "(", paren
        yield from CExpression._try_c_repr_chunks(self.operand)
        yield ")", paren


class CDirtyExpression(CExpression):
    """
    Ideally all dirty expressions should be handled and converted to proper conversions during conversion from VEX to
    AIL. Eventually this class should not be used at all.
    """

    __slots__ = ("dirty", "operands")

    _IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

    def __init__(self, dirty, operands: list[CExpression] | None = None, **kwargs):
        super().__init__(**kwargs)
        self.dirty = dirty
        self.operands = operands if operands is not None else []

    @property
    def type(self):
        # an opaque value of the expression's width
        if isinstance(self.dirty, Expr.Expression) and self.dirty.bits:
            return self.codegen.default_simtype_from_bits(self.dirty.bits, signed=False)
        return SimTypeInt().with_arch(self.codegen.project.arch)

    def intrinsic_name(self) -> str | None:
        """Return the dirty callee if it is a clean C identifier, else None."""
        if not isinstance(self.dirty, Expr.DirtyExpression):
            return None
        callee = self.dirty.callee
        if self._IDENT_RE.fullmatch(callee):
            return callee
        return None

    def c_repr_chunks(self, indent=0, asexpr=False):
        if self.collapsed:
            yield "...", self
            return
        # Never leak the internal "[D] ..." diagnostic repr into emitted C. Render a pseudo-intrinsic call
        # (__dirty_<callee>, or the callee itself when it is already an intrinsic name) with C operands when the
        # callee is a valid C identifier, otherwise a safe placeholder comment.
        name = self.intrinsic_name()
        if name is None:
            yield "/* unsupported instruction */", None
            return
        if not name.startswith("__"):
            name = f"__dirty_{name}"
        yield name, self
        paren = CClosingObject("(")
        yield "(", paren
        for i, operand in enumerate(self.operands):
            if i:
                yield ", ", None
            yield from CExpression._try_c_repr_chunks(operand)
        yield ")", paren


class CClosingObject(ClosingObjectNode):
    """
    A class to represent all objects that can be closed by it's correspodning character.
    Examples: (), {}, []
    """

    __slots__ = ("opening_symbol",)

    def __init__(self, opening_symbol):
        self.opening_symbol = opening_symbol


class CArrayTypeLength:
    """
    A class to represent the type information of fixed-size array lengths.
    Examples: In "char foo[20]", this would be the "[20]".
    """

    __slots__ = ("text",)

    def __init__(self, text):
        self.text = text


class CStructFieldNameDef:
    """A class to represent the name of a defined field in a struct.
    Needed because it's not a CVariable or a CStructField (because
    CStructField is the access of a CStructField).
    Example: In "struct foo { int bar; }, this would be "bar".
    """

    __slots__ = ("name",)

    def __init__(self, name):
        self.name = name


class CStructuredCodeGenerator(BaseStructuredCodeGenerator, Analysis, Serializable):
    def __init__(
        self,
        func: Function,
        sequence,
        indent=0,
        cfg=None,
        func_args: list[SimVariable] | None = None,
        binop_depth_cutoff: int = 16,
        show_casts=True,
        braces_on_own_lines=True,
        use_compound_assignments=True,
        show_local_types=True,
        comment_gotos=False,
        cstyle_null_cmp=True,
        flavor=None,
        stmt_comments=None,
        expr_comments=None,
        show_externs=True,
        externs=None,
        const_formats=None,
        show_demangled_name=True,
        show_disambiguated_name=True,
        ail_graph=None,
        simplify_else_scope=True,
        cstyle_ifs=True,
        omit_func_header=False,
        display_block_addrs=False,
        display_vvar_ids=False,
        min_data_addr: int = 0x400_000,
        notes=None,
        display_notes: bool = True,
        max_str_len: int | None = None,
        prettify_thiscall: bool = False,
        cstyle_void_param: bool = True,
        indent_size: int = 4,
        variable_map: VariableMap | None = None,
        stl_accessor_calls: bool = False,
        func_prototype: SimTypeFunction | None = None,
    ):
        super().__init__(
            flavor=flavor,
            notes=notes,
            stmt_comments=stmt_comments,
            expr_comments=expr_comments,
            const_formats=const_formats,
        )

        self._handlers = {
            CodeNode: self._handle_Code,
            SequenceNode: self._handle_Sequence,
            LoopNode: self._handle_Loop,
            ConditionNode: self._handle_Condition,
            CascadingConditionNode: self._handle_CascadingCondition,
            ConditionalBreakNode: self._handle_ConditionalBreak,
            MultiNode: self._handle_MultiNode,
            Block: self._handle_AILBlock,
            BreakNode: self._handle_Break,
            SwitchCaseNode: self._handle_SwitchCase,
            IncompleteSwitchCaseNode: self._handle_IncompleteSwitchCase,
            ContinueNode: self._handle_Continue,
            # AIL statements
            Stmt.Store: self._handle_Stmt_Store,
            Stmt.Assignment: self._handle_Stmt_Assignment,
            Stmt.WeakAssignment: self._handle_Stmt_Assignment,
            Stmt.SideEffectStatement: self._handle_Stmt_SideEffectStatement,
            Stmt.Jump: self._handle_Stmt_Jump,
            Stmt.ConditionalJump: self._handle_Stmt_ConditionalJump,
            IncompleteSwitchCaseHeadStatement: self._handle_Stmt_IncompleteSwitchCaseHead,
            Stmt.Return: self._handle_Stmt_Return,
            Stmt.Label: self._handle_Stmt_Label,
            Stmt.DirtyStatement: self._handle_Stmt_Dirty,
            Stmt.CAS: self._handle_Stmt_CAS,
            # AIL expressions
            Expr.Register: self._handle_Expr_Register,
            Expr.IRegister: self._handle_Expr_IRegister,
            Expr.Load: self._handle_Expr_Load,
            Expr.Tmp: self._handle_Expr_Tmp,
            Expr.Const: self._handle_Expr_Const,
            Expr.UnaryOp: self._handle_Expr_UnaryOp,
            Expr.BinaryOp: self._handle_Expr_BinaryOp,
            Expr.Convert: self._handle_Expr_Convert,
            Expr.Extract: self._handle_Expr_Extract,
            Expr.Insert: self._handle_Expr_Insert,
            Expr.StackBaseOffset: self._handle_Expr_StackBaseOffset,
            Expr.VEXCCallExpression: self._handle_Expr_VEXCCallExpression,
            Expr.DirtyExpression: self._handle_Expr_Dirty,
            Expr.ITE: self._handle_Expr_ITE,
            Expr.Call: self._handle_Expr_Call,
            Expr.Reinterpret: self._handle_Reinterpret,
            Expr.MultiStatementExpression: self._handle_MultiStatementExpression,
            Expr.VirtualVariable: self._handle_VirtualVariable,
        }

        self._func = func
        # the prototype that the function was decompiled against.
        # KB may hold a different prototype.
        self._func_prototype = func_prototype
        self._func_args = func_args
        self._cfg = cfg
        self._sequence = sequence
        self._variable_map: VariableMap = variable_map if variable_map is not None else VariableMap()
        self.binop_depth_cutoff = binop_depth_cutoff

        self._variables_in_use: dict | None = None
        self._accessed_data_addrs: list[int] | None = None
        self._inlined_strings: set[SimMemoryVariable] = set()
        self._function_pointers: set[SimMemoryVariable] = set()
        # (AIL node, is_expr, lvalue) -> C node; a node read and written converts differently
        self.ailexpr2cnode: dict[tuple[Expr.Expression, bool, bool], CExpression] | None = None
        # sums and products of address terms by id
        self.address_arithmetic: dict[int, CExpression] = {}
        # casts by id that decide how an index is computed or an element is read
        self.kept_casts: dict[int, CExpression] = {}
        # the width at which the code reads a variable occurrence, by id
        self.occurrence_bits: dict[int, tuple[CExpression, int]] = {}
        self.cnode2ailexpr: dict[CExpression, Expr.Expression] | None = None
        self._indent = indent
        self.show_casts = show_casts
        self.comment_gotos = comment_gotos
        self.braces_on_own_lines = braces_on_own_lines
        self.use_compound_assignments = use_compound_assignments
        self.show_local_types = show_local_types
        self.cstyle_null_cmp = cstyle_null_cmp
        self.externs = externs or set()
        self.show_externs = show_externs
        self.show_demangled_name = show_demangled_name
        self.show_disambiguated_name = show_disambiguated_name
        self.ail_graph = ail_graph
        self._errno_vvars: frozenset[int] | None = None
        self.simplify_else_scope = simplify_else_scope
        self.cstyle_ifs = cstyle_ifs
        self.omit_func_header = omit_func_header
        self.display_block_addrs = display_block_addrs
        self.display_vvar_ids = display_vvar_ids
        self.min_data_addr = min_data_addr
        self.text = None
        self.map_pos_to_node = None
        self.map_pos_to_addr = None
        self.map_addr_to_pos = None
        self.map_ast_to_pos: dict[SimVariable, set[PositionMappingElement]] | None = None
        self.map_addr_to_label: dict[tuple[int, int | None], CLabel] = {}
        self.cfunc: CFunction | None = None
        self.cexterns: set[CVariable] | None = None
        self._array_length_cexprs: dict[SimVariable, CExpression] = {}
        self._sse_typing: SSEVectorTyping | None = None
        self._register_carried_variables: set[SimVariable] | None = None
        self._widest_scalar_types: dict[SimVariable, SimType] | None = None
        self.display_notes = display_notes
        self.max_str_len = max_str_len
        self.prettify_thiscall = prettify_thiscall
        self.cstyle_void_param = cstyle_void_param
        self.stl_accessor_calls = stl_accessor_calls
        # Number of space characters per indentation level in the emitted pseudocode.
        self.indent_delta = indent_size

        self._analyze()

    def reapply_options(self, options):
        for option, value in options:
            if option.param == "braces_on_own_lines":
                self.braces_on_own_lines = value
            elif option.param == "show_casts":
                self.show_casts = value
            elif option.param == "comment_gotos":
                self.comment_gotos = value
            elif option.param == "use_compound_assignments":
                self.use_compound_assignments = value
            elif option.param == "show_local_types":
                self.show_local_types = value
            elif option.param == "show_externs":
                self.show_externs = value
            elif option.param == "show_demangled_name":
                self.show_demangled_name = value
            elif option.param == "cstyle_null_cmp":
                self.cstyle_null_cmp = value
            elif option.param == "simplify_else_scope":
                self.simplify_else_scope = value
            elif option.param == "cstyle_ifs":
                self.cstyle_ifs = value
            elif option.param == "cstyle_void_param":
                self.cstyle_void_param = value
            elif option.param == "stl_accessor_calls":
                self.stl_accessor_calls = value
            elif option.param == "indent_size":
                self.indent_delta = value

    def _analyze(self):
        self._variables_in_use = {}
        self.address_arithmetic = {}
        self.kept_casts = {}
        self.occurrence_bits = {}

        # memo
        self.ailexpr2cnode = {}

        arg_list = [self._variable(arg, None) for arg in self._func_args] if self._func_args else []

        self.reset_ident_counters()
        self._sse_typing = self._collect_sse_vector_kinds()
        self._register_carried_variables = None
        self._widest_scalar_types = None
        obj = self._handle(self._sequence)

        # render the runtime dimension of every variable-length array (e.g. ``blk[e->bs]``) through the
        # regular expression handler, so the field name/type match the rest of the output
        self._array_length_cexprs = {
            var: self._handle(dim_expr)
            for var, dim_expr in self.kb.dec_variables[self._func.addr].array_length_exprs.items()
        }

        self.cnode2ailexpr = {v: k[0] for k, v in self.ailexpr2cnode.items()}

        self.cfunc = CFunction(
            self._func.addr,
            self._func.name,
            self._func_prototype if self._func_prototype is not None else self._func.prototype,
            arg_list,
            obj,
            self._variables_in_use,
            self.kb.dec_variables[self._func.addr],
            demangled_name=self._func.demangled_name,
            show_demangled_name=self.show_demangled_name,
            codegen=self,
            omit_header=self.omit_func_header,
        )
        self.cfunc = FieldReferenceCleanup().handle(self.cfunc)
        self.cfunc = PointerArithmeticFixer().handle(self.cfunc)
        self.cfunc = MakeTypecastsImplicit().handle(self.cfunc)

        # TODO store extern fallback size somewhere lol
        self.cexterns = {
            self._variable(v, 1, mark_used=False)
            for v in self.externs
            if v not in self._inlined_strings and v not in self._function_pointers
        }

        self.regenerate_text()

    def cleanup(self):
        """
        Remove existing rendering results.
        """
        self.map_pos_to_node = None
        self.map_pos_to_addr = None
        self.map_addr_to_pos = None
        self.map_ast_to_pos = None
        self.text = None

    def regenerate_text(self) -> None:
        """
        Re-render text and re-generate all sorts of mapping information.
        """
        if self.cfunc is None:
            return
        # recompute the unified local variables and their types from the (possibly updated or freshly deserialized)
        # variable manager, so re-rendering reflects the current variable types
        self.cfunc.refresh()
        self.cleanup()
        (
            self.text,
            self.map_pos_to_node,
            self.map_pos_to_addr,
            self.map_addr_to_pos,
            self.map_ast_to_pos,
        ) = self.render_text(self.cfunc)

    def render_text(self, cfunc: CFunction) -> RenderResult:
        pos_to_node = PositionMapping()
        pos_to_addr = PositionMapping()
        addr_to_pos = InstructionMapping()
        ast_to_pos = defaultdict(set)

        text = cfunc.c_repr(
            initial_pos=0,
            indent=self._indent,
            pos_to_node=pos_to_node,
            pos_to_addr=pos_to_addr,
            addr_to_pos=addr_to_pos,
        )

        if self.display_notes:
            notes = self.render_notes()
            pos_to_node, pos_to_addr, addr_to_pos = self.adjust_mapping_positions(
                len(notes), pos_to_node, pos_to_addr, addr_to_pos
            )
            text = notes + text

        for elem, node in pos_to_node.items():
            if isinstance(node.obj, CConstant):
                ast_to_pos[node.obj.value].add(elem)
            elif isinstance(node.obj, CVariable):
                if node.obj.unified_variable is not None:
                    ast_to_pos[node.obj.unified_variable].add(elem)
                else:
                    ast_to_pos[node.obj.variable].add(elem)
            elif isinstance(node.obj, SimType):
                ast_to_pos[node.obj].add(elem)
            elif isinstance(node.obj, CFunctionCall):
                if node.obj.callee_func is not None:
                    ast_to_pos[node.obj.callee_func].add(elem)
                else:
                    ast_to_pos[node.obj.callee_target].add(elem)
            elif isinstance(node.obj, CStructField):
                key = (node.obj.struct_type, node.obj.offset)
                ast_to_pos[key].add(elem)
            else:
                ast_to_pos[node.obj].add(elem)

        return text, pos_to_node, pos_to_addr, addr_to_pos, ast_to_pos

    def render_notes(self) -> str:
        """
        Render decompilation notes.

        :return: A string containing all notes.
        """
        if not self.notes:
            return ""

        lines = []
        for note in self.notes.values():
            note_lines = str(note).split("\n")
            lines += [f"// {line}" for line in note_lines]
        return "\n".join(lines) + "\n\n"

    #
    # SSE vectors
    #

    def _collect_sse_vector_kinds(self) -> SSEVectorTyping | None:
        if self._sequence is None:
            return None
        blocks: list[Block] = []
        SequenceWalker(handlers={Block: lambda node, **kw: blocks.append(node)}).walk(self._sequence)
        vmi = self.kb.dec_variables[self._func.addr]

        def variable_key(expr) -> SimVariable | None:
            var = self._variable_map.variable(expr)
            if var is None:
                return None
            return vmi.unified_variable(var) or var

        def eligible(var: SimVariable) -> bool:
            ty = unpack_typeref(vmi.get_variable_type(var))
            return isinstance(ty, (SimTypeNum, SimTypeInt)) and ty.size == VECTOR_BITS

        typing = SSEVectorTyping(variable_key, eligible)
        typing.collect(blocks)
        return typing

    def _sse_vector_kind(self, expr) -> LaneKind | None:
        return self._sse_typing.kind(expr) if self._sse_typing is not None else None

    def _sse_variable_kind(self, variable: SimVariable) -> LaneKind | None:
        if self._sse_typing is None:
            return None
        unified = self.kb.dec_variables[self._func.addr].unified_variable(variable)
        return self._sse_typing.kinds.get(unified or variable)

    def _m128_type(self, kind: LaneKind) -> SimTypeM128:
        return SimTypeM128(kind).with_arch(self.project.arch)  # type: ignore[return-value]

    def _sse_call(self, name: str, args: list[CExpression], ret_ty: SimType, tags=None) -> CFunctionCall:
        arg_types = [a.type if a.type is not None else SimTypeBottom() for a in args]
        proto = SimTypeFunction(arg_types, ret_ty).with_arch(self.project.arch)
        assert isinstance(proto, SimTypeFunction)
        return CFunctionCall(name, None, args, tags=tags, codegen=self, callsite_prototype=proto)

    def _sse_const(self, value: int, kind: LaneKind, lane: int | None, tags=None) -> CExpression:
        """A 128-bit vector constant as _mm_set*: set1 when every lane is equal."""
        if value == 0:
            return self._sse_call(f"_mm_setzero_{BITWISE_SUFFIX[kind]}", [], self._m128_type(kind), tags)

        def split(n: int) -> list[int]:  # low to high
            return [(value >> (i * n)) & ((1 << n) - 1) for i in range(VECTOR_BITS // n)]

        if lane not in (8, 16, 32, 64):
            lane = 32 if len(set(split(32))) == 1 else 64
        lanes = split(lane)
        sfx = "epi64x" if lane == 64 else f"epi{lane}"
        if len(set(lanes)) == 1:
            name, values = f"_mm_set1_{sfx}", lanes[:1]
        else:
            name, values = f"_mm_set_{sfx}", lanes[::-1]

        def lane_const(v: int) -> CConstant:
            sv = u2s(v, lane)
            if -0x10000 <= sv < 0:  # small negative lanes (e.g. a psubq by -8) read best as signed
                return CConstant(sv, self.default_simtype_from_bits(lane, signed=True), tags=tags, codegen=self)
            return CConstant(v, self.default_simtype_from_bits(lane, signed=False), tags=tags, codegen=self)

        args: list[CExpression] = [lane_const(v) for v in values]
        call: CExpression = self._sse_call(name, args, self._m128_type("int"), tags)
        if kind != "int":
            call = self._sse_call(f"_mm_castsi128_{BITWISE_SUFFIX[kind]}", [call], self._m128_type(kind), tags)
        return call

    def _sse_operand(self, expr, kind: LaneKind, lane: int | None = None) -> CExpression:
        """A 128-bit operand used as a vector of *kind*."""
        if isinstance(expr, Expr.Const) and isinstance(expr.value, int) and expr.bits == VECTOR_BITS:
            return self._sse_const(expr.value, kind, lane, expr.tags)
        if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Concat and expr.bits == VECTOR_BITS:
            value = concat_constant(expr)
            if value is not None:
                return self._sse_const(value, kind, lane, expr.tags)
        if (
            isinstance(expr, BinaryOp)
            and expr.op in {BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.Xor}
            and expr.bits == VECTOR_BITS
        ):
            return self._sse_bitwise(expr, kind)
        return self._handle(expr)

    def _sse_bitwise(self, expr: BinaryOp, kind: LaneKind) -> CExpression:
        lhs, rhs = expr.operands
        op = SSE_BITWISE_OPS[expr.op]
        if expr.op == BinaryOpKind.And:
            if isinstance(lhs, Expr.UnaryOp) and lhs.op == UnaryOpKind.Not:
                op, lhs = "andnot", lhs.operand
            elif isinstance(rhs, Expr.UnaryOp) and rhs.op == UnaryOpKind.Not:
                op, lhs, rhs = "andnot", rhs.operand, lhs
        args = [self._sse_operand(lhs, kind), self._sse_operand(rhs, kind)]
        return self._sse_call(f"_mm_{op}_{BITWISE_SUFFIX[kind]}", args, self._m128_type(kind), expr.tags)

    def _handle_sse_binop(self, expr: BinaryOp) -> CExpression | None:
        """Render a 128-bit vector BinaryOp as an Intel intrinsic, or None."""
        if is_vector_op(expr):
            kind = vector_op_kind(expr)
            info = vector_op_intrinsic(expr)
            assert expr.vector_size is not None
            # no exact intrinsic: keep the AIL op name, e.g. CmpGTV(a, b) for an unsigned compare
            name, swap, lane = info if info is not None else (expr.op.name, False, expr.vector_size)
            operands = expr.operands[::-1] if swap else expr.operands
            args = [
                self._sse_operand(op, kind, lane) if op.bits == VECTOR_BITS else self._handle(op) for op in operands
            ]
            return self._sse_call(name, args, self._m128_type(kind), expr.tags)

        if expr.bits != VECTOR_BITS or self._sse_typing is None:
            return None

        if expr.op in {BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.Xor}:
            kind = self._sse_vector_kind(expr)
            return self._sse_bitwise(expr, kind) if kind is not None else None

        if (
            expr.op in {BinaryOpKind.Shl, BinaryOpKind.Shr}
            and isinstance(expr.operands[1], Expr.Const)
            and isinstance(expr.operands[1].value, int)
            and expr.operands[1].value % 8 == 0
            and 0 < expr.operands[1].value < VECTOR_BITS
            and self._sse_vector_kind(expr.operands[0]) == "int"
        ):
            # whole-register byte shift (pslldq / psrldq)
            name = "_mm_slli_si128" if expr.op == BinaryOpKind.Shl else "_mm_srli_si128"
            nbytes = CConstant(expr.operands[1].value // 8, SimTypeInt(), tags=expr.tags, codegen=self)
            return self._sse_call(name, [self._handle(expr.operands[0]), nbytes], self._m128_type("int"), expr.tags)

        if expr.op == BinaryOpKind.Concat:
            shuffle = match_shuffle_epi32(expr)
            if shuffle is None:
                return None
            base, imm = shuffle
            kind = self._sse_vector_kind(base)
            if kind not in ("int", "float"):
                return None
            cimm = CConstant(imm, SimTypeInt(), tags=expr.tags, codegen=self)
            cimm.fmt_hex = True
            cbase = self._handle(base)
            if kind == "int":
                return self._sse_call("_mm_shuffle_epi32", [cbase, cimm], self._m128_type(kind), expr.tags)
            return self._sse_call("_mm_shuffle_ps", [cbase, cbase, cimm], self._m128_type(kind), expr.tags)

        return None

    def _sse_lane_call(self, base, off: int, bits: int, tags, narrow: bool = True) -> CExpression:
        """Read the *bits*-wide lane at bit offset *off* (a multiple of *bits*) of an integer vector."""
        cbase = self._handle(base)
        if off == 0 and bits >= 32:
            name, args = f"_mm_cvtsi128_si{bits}", [cbase]
        else:
            name, args = (
                f"_mm_extract_epi{bits}",
                [cbase, CConstant(off // bits, SimTypeInt(), tags=tags, codegen=self)],
            )
        call: CExpression = self._sse_call(
            name, args, self.default_simtype_from_bits(64 if bits == 64 else 32, signed=True), tags
        )
        if bits < 32 and narrow:
            call = CTypeCast(None, self.default_simtype_from_bits(bits, signed=False), call, codegen=self)
        return call

    def _handle_sse_lane_read(self, expr: Expr.Convert) -> CExpression | None:
        """A truncation of an integer vector: the lane extract / movd intrinsic."""
        if (
            self._sse_typing is None
            or expr.vector_count is not None
            or not (expr.from_type == expr.to_type == Expr.ConvertType.TYPE_INT)
            or expr.from_bits != VECTOR_BITS
        ):
            return None
        to_bits = expr.to_bits
        if to_bits == 1:
            # a bit test: read the widest lane holding the bit
            lane = lane_of(expr.operand, VECTOR_BITS, any_offset=True)
            if lane is None or self._sse_vector_kind(lane[0]) != "int":
                return None
            base, off = lane
            bits = next(b for b in (32, 16, 8, 1) if off % b == 0)
            if bits == 1:
                return None
            one = CConstant(1, SimTypeInt(), tags=expr.tags, codegen=self)
            lane_read = self._sse_lane_call(base, off, bits, expr.tags, narrow=False)
            return CBinaryOp("And", lane_read, one, tags=expr.tags, codegen=self)
        if to_bits not in (8, 16, 32, 64):
            return None
        lane = lane_of(expr, to_bits)
        if lane is not None and self._sse_vector_kind(lane[0]) == "int":
            return self._sse_lane_call(lane[0], lane[1], to_bits, expr.tags)
        if self._sse_vector_kind(expr.operand) == "int":
            name = "_mm_cvtsi128_si64" if to_bits == 64 else "_mm_cvtsi128_si32"
            call: CExpression = self._sse_call(
                name,
                [self._handle(expr.operand)],
                self.default_simtype_from_bits(64 if to_bits == 64 else 32, signed=True),
                expr.tags,
            )
            if to_bits < 32:
                call = CTypeCast(None, self.default_simtype_from_bits(to_bits, signed=False), call, codegen=self)
            return call
        return None

    @staticmethod
    def _is_lvalue(expr: CExpression) -> bool:
        if isinstance(expr, (CVariable, CVariableField, CIndexedVariable, CRegister, CFakeVariable)):
            return True
        return isinstance(expr, CUnaryOp) and expr.op == "Dereference"

    def _handle_sse_extract(self, expr: Expr.Extract) -> CExpression | None:
        """A lane-aligned Extract of an integer vector."""
        if (
            self._sse_typing is None
            or expr.base.bits != VECTOR_BITS
            or expr.bits not in (8, 16, 32, 64)
            or not isinstance(expr.offset, Expr.Const)
            or not isinstance(expr.offset.value, int)
            or (expr.offset.value * 8) % expr.bits
            or self._sse_vector_kind(expr.base) != "int"
        ):
            return None
        return self._sse_lane_call(expr.base, expr.offset.value * 8, expr.bits, expr.tags)

    def _get_variable_type(self, var, is_global=False):
        if is_global:
            return self.kb.dec_variables.get_global_manager(self.flavor).get_variable_type(var)
        return self.kb.dec_variables[self._func.addr].get_variable_type(var)

    def _get_derefed_type(self, ty: SimType) -> SimType | None:
        if ty is None:
            return None
        ty = unpack_typeref(ty)
        if isinstance(ty, SimTypePointer):
            return unpack_typeref(ty.pts_to).with_arch(self.project.arch)
        if isinstance(ty, SimTypeArray):
            return unpack_typeref(ty.elem_type).with_arch(self.project.arch)
        return ty

    def reload_variable_types(self) -> None:
        if self._variables_in_use is not None:
            for var in self._variables_in_use.values():
                if isinstance(var, CVariable):
                    new_type = self._get_variable_type(
                        var.variable,
                        is_global=isinstance(var.variable, SimMemoryVariable)
                        and not isinstance(var.variable, SimStackVariable),
                    )
                    if not _is_m128_reinterpretation(var.variable_type, new_type):
                        var.variable_type = new_type

        if self.cexterns is not None:
            for var in self.cexterns:
                if isinstance(var, CVariable):
                    var.variable_type = self._get_variable_type(var.variable, is_global=True)

        if self.cfunc is not None:
            for cvar in self.cfunc.arg_list:
                vartype = self._get_variable_type(
                    cvar.variable,
                    is_global=isinstance(cvar.variable, SimMemoryVariable)
                    and not isinstance(cvar.variable, SimStackVariable),
                )
                if vartype is not None:
                    cvar.variable_type = vartype.with_arch(self.project.arch)

    #
    # Util methods
    #

    def default_simtype_from_bits(self, n: int, signed: bool = True) -> SimType:
        _mapping = {
            64: SimTypeLongLong,
            32: SimTypeInt,
            16: SimTypeShort,
            8: SimTypeChar,
        }
        if n in _mapping:
            return _mapping[n](signed=signed).with_arch(self.project.arch)
        return SimTypeNum(n, signed=signed).with_arch(self.project.arch)

    def _bit_pattern_constant_for_dst(self, csrc: CExpression, dst_type: SimType | None) -> CExpression:
        """
        A constant written to a location of the same width but the other FP/integer class is a bit pattern (e.g., mov
        dword [x], 0; mov dword [x+4], 0x3ff00000 into a double). Retype the constant to the destination type so it
        renders as an FP literal or as the integer bits, instead of being value-converted by a cast.
        """
        dst_type = unpack_typeref(dst_type)
        if not isinstance(csrc, CConstant) or csrc.type is None or dst_type is None or csrc.type.size != dst_type.size:
            return csrc
        if (
            type(csrc.value) is int
            and not csrc.reference_values
            and isinstance(dst_type, SimTypeFloat)
            and not isinstance(dst_type, SimTypeLongDouble)
            and dst_type.size in {32, 64}
        ):
            # a nonzero pattern with a zero exponent (a denormal) is far more likely an address or a small integer
            exp_mask = 0x7F80_0000 if dst_type.size == 32 else 0x7FF0_0000_0000_0000
            if csrc.value == 0 or csrc.value & exp_mask:
                return CConstant(csrc.value, dst_type, tags=csrc.tags, codegen=self)
        if (
            isinstance(csrc.value, float)
            and isinstance(dst_type, (SimTypeInt, SimTypeNum))
            and dst_type.size in {32, 64}
        ):
            fmt = ("<f", "<I") if dst_type.size == 32 else ("<d", "<Q")
            bits = struct.unpack(fmt[1], struct.pack(fmt[0], csrc.value))[0]
            return CConstant(bits, dst_type, tags=csrc.tags, codegen=self)
        return csrc

    def _fp_operand_type(self, operand: Expr.Expression) -> SimType | None:
        if isinstance(operand, Expr.Const):
            return None
        fp_cls = _FP_TYPES_BY_BITS.get(operand.bits)
        return fp_cls().with_arch(self.project.arch) if fp_cls is not None else None

    def _fp_view_of_int_lvalue(self, cexpr: CExpression, bits: int) -> CExpression:
        """
        An FP operation reads or writes its operand as a floating-point value. When variable typing left that operand
        an integer variable, view its bits as the FP type of the same width (see CReinterpret) instead of letting C
        convert the integer value.
        """
        if not isinstance(cexpr, (CVariable, CIndexedVariable, CVariableField)):
            return cexpr
        ty = unpack_typeref(cexpr.type)
        if not isinstance(ty, (SimTypeInt, SimTypeChar, SimTypeNum)) or ty.size != bits:
            return cexpr
        fp_cls = _FP_TYPES_BY_BITS.get(bits)
        if fp_cls is None:
            return cexpr
        return CReinterpret(ty, fp_cls(), cexpr, codegen=self)

    def _assign_converted(self, cdst: CExpression, csrc: CExpression, cast_other: bool = True, **kwargs) -> CAssignment:
        """
        dst = src where the C types differ. An FP value and an integer of the same width are the same bits in a
        punned location (a union-like field, an x87 register variable typed as an integer), so view the bits
        instead of letting a cast convert the value. Other mismatches get a cast when cast_other is set.
        """
        src_ty = unpack_typeref(csrc.type) if csrc.type is not None else None
        dst_ty = unpack_typeref(cdst.type) if cdst.type is not None else None
        int_types = (SimTypeInt, SimTypeChar, SimTypeNum)
        if (
            src_ty is not None
            and dst_ty is not None
            and (
                (isinstance(src_ty, SimTypeFloat) and isinstance(dst_ty, int_types))
                or (isinstance(dst_ty, SimTypeFloat) and isinstance(src_ty, int_types))
            )
            and src_ty.size == dst_ty.size
        ):
            if is_addressable_lvalue(cdst):
                return CAssignment(CReinterpret(dst_ty, src_ty, cdst, codegen=self), csrc, codegen=self, **kwargs)
            if (
                isinstance(csrc, CUnaryOp)
                and csrc.op == "Dereference"
                and isinstance(csrc.operand, CTypeCast)
                and isinstance(csrc.operand.expr, CUnaryOp)
                and csrc.operand.expr.op == "Reference"
            ):
                # *((double *)&x) viewed as an integer: *((long long *)&x)
                ref = csrc.operand.expr
                ptr_ty = SimTypePointer(dst_ty).with_arch(self.project.arch)
                csrc = CUnaryOp("Dereference", CTypeCast(None, ptr_ty, ref, codegen=self), codegen=self)
                return CAssignment(cdst, csrc, codegen=self, **kwargs)
            return CAssignment(cdst, CReinterpret(src_ty, dst_ty, csrc, codegen=self), codegen=self, **kwargs)
        cdst_type = cdst.type
        if (
            cast_other
            and src_ty is not None
            and dst_ty is not None
            and cdst_type is not None
            and cdst_type != csrc.type
            # C does not have casts to array types
            and not isinstance(dst_ty, SimTypeArray)
        ):
            csrc = CTypeCast(csrc.type, cdst_type, csrc, codegen=self)
        return CAssignment(cdst, csrc, codegen=self, **kwargs)

    def _int_to_fp_operand(self, child: CExpression, from_bits: int, signed: bool) -> CExpression:
        """
        cvtsi2sd and friends read the integer with the signedness of the conversion. When the operand's C type says
        otherwise (a pointer, an unsigned field, ...), (double)x in C would convert the other way, so cast through the
        integer type of the conversion first.
        """
        ty = unpack_typeref(child.type)
        if isinstance(ty, (SimTypeBool, SimTypeFloat, SimTypeBottom)):
            return child
        ws = int_width_and_signedness(ty)
        if ws is not None and ws[0] <= from_bits:
            width = ws[0]
            is_signed = int_operand_signedness(child)
            if is_signed is None or is_signed == signed:
                return child
            if not is_signed:
                # a zero-extended narrower value never has the sign bit set
                if width < from_bits:
                    return child
                if isinstance(child, CTypeCast):
                    inner = int_width_and_signedness(child.expr.type)
                    if inner is not None and inner[0] < from_bits:
                        return child
        return CTypeCast(None, self.default_simtype_from_bits(from_bits, signed), child, codegen=self)

    def _fp_operand_bits(self, child: CExpression, bits: int) -> CExpression:
        """
        An integer-domain AIL operation on an FP-typed C operand reads the operand's bit pattern, not its value.
        """
        ty = unpack_typeref(child.type)
        if isinstance(ty, SimTypeFloat) and bits in {32, 64} and ty.size == bits and not isinstance(child, CConstant):
            return CReinterpret(ty, self.default_simtype_from_bits(bits, False), child, codegen=self)
        return child

    def _variable(
        self, variable: SimVariable, fallback_type_size: int | None, vvar_id: int | None = None, mark_used: bool = True
    ) -> CVariable:
        # TODO: we need to fucking make sure that variable recovery and type inference actually generates a size
        # TODO: for each variable it links into the fucking ail. then we can remove fallback_type_size.
        unified = self.kb.dec_variables[self._func.addr].unified_variable(variable)
        variable_type = self._get_variable_type(
            variable, is_global=isinstance(variable, SimMemoryVariable) and not isinstance(variable, SimStackVariable)
        )
        if variable_type is None:
            variable_type = self.default_simtype_from_bits(
                (fallback_type_size or self.project.arch.bytes) * self.project.arch.byte_width
            )
        else:
            sse_kind = self._sse_variable_kind(variable)
            if sse_kind is not None:
                variable_type = self._m128_type(sse_kind)
        cvar = CVariable(variable, unified_variable=unified, variable_type=variable_type, codegen=self, vvar_id=vvar_id)
        if mark_used:
            self._variables_in_use[variable] = cvar
        return cvar

    def _widest_scalar_type(self, unified: SimVariable | None) -> SimType | None:
        """
        In devirtualized VM code, get the declared type of a unified stack variable whose SSA variables are scalars of
        different sizes. The declared type is the type of the widest SSA variable.
        """
        varman = self.kb.dec_variables[self._func.addr]
        if not getattr(varman, "widest_declared", False) or not isinstance(unified, SimStackVariable):
            return None
        if self._widest_scalar_types is None:
            members: defaultdict[SimVariable, list[SimVariable]] = defaultdict(list)
            for var in varman.get_variables(sort="stack"):
                uv = varman.unified_variable(var)
                if uv is not None:
                    members[uv].append(var)
            self._widest_scalar_types = {}
            for uv, variables in members.items():
                types = [varman.get_variable_type(var) for var in variables]
                declared = varman.get_variable_type(uv)
                if (
                    declared is None
                    or not declared.size
                    or any(ty is None or isinstance(unpack_typeref(ty), (SimStruct, SimTypeArray)) for ty in types)
                    or all(ty.size == declared.size for ty in types)
                    or any(ty.size is None or ty.size > declared.size for ty in types)
                    or any(var.offset != uv.offset for var in variables)
                ):
                    continue
                self._widest_scalar_types[uv] = declared
        return self._widest_scalar_types.get(unified)

    def _is_register_carried(self, variable: SimVariable) -> bool:
        """
        Whether the variable is a register variable or is unified with a register variable.
        """
        varman = self.kb.dec_variables[self._func.addr]
        if self._register_carried_variables is None:
            self._register_carried_variables = {
                varman.unified_variable(v) or v for v in varman.get_variables(sort="reg")
            }
        return (varman.unified_variable(variable) or variable) in self._register_carried_variables

    def _is_leading_bytes_of_composite(self, vvar: Expr.VirtualVariable, variable: SimVariable, ty: SimType) -> bool:
        """
        Whether the vvar only holds the leading bytes of its struct-typed or array-typed variable.
        """
        ty = unpack_typeref(ty)
        if isinstance(ty, SimStruct):
            if ty.size is None or ty.size <= vvar.bits:
                return False
        elif isinstance(ty, SimTypeArray):
            # An array is not a value, so we also access the leading member when the vvar covers the entire array
            if not vvar.was_stack or ty.size is None or ty.size < vvar.bits:
                return False
            if self._is_register_carried(variable):
                # The variable is a scalar that is spilled to the stack, so we keep its plain accesses
                return False
        else:
            return False
        # The vvar must start where the variable starts
        if self._variable_map.variable_offset(vvar):
            return False
        return not (vvar.was_stack and isinstance(variable, SimStackVariable) and vvar.stack_offset != variable.offset)

    def _get_variable_reference(self, cvar: CVariable) -> CExpression:
        """
        Return a reference to a CVariable instance with special handling of arrays and array pointers.

        :param cvar:    The CVariable object.
        :return:        A reference to a CVariable object.
        """

        if isinstance(cvar.type, (SimTypeArray, SimTypeFixedSizeArray)):
            return cvar
        if isinstance(cvar.type, SimTypePointer) and isinstance(
            cvar.type.pts_to, (SimTypeArray, SimTypeFixedSizeArray)
        ):
            return cvar
        return CUnaryOp("Reference", cvar, codegen=self)

    def _access_reference(self, expr: CExpression, data_type: SimType) -> CExpression:
        result = self._access(expr, data_type, True)
        if isinstance(result, CUnaryOp) and result.op == "Dereference":
            result = result.operand
        else:
            result = CUnaryOp("Reference", result, codegen=self)
        return result

    def _access_constant_offset_reference(
        self, expr: CExpression, offset: int, data_type: SimType | None
    ) -> CExpression:
        result = self._access_constant_offset(expr, offset, data_type or SimTypeBottom(), True)
        if isinstance(result, CTypeCast) and data_type is None:
            result = result.expr
        if isinstance(result, CUnaryOp) and result.op == "Dereference":
            result = result.operand
            if isinstance(result, CTypeCast) and data_type is None:
                result = result.expr
        else:
            result = CUnaryOp("Reference", result, codegen=self)
        return result

    def _access_constant_offset(
        self,
        expr: CExpression,
        offset: int,
        data_type: SimType,
        lvalue: bool,
        renegotiate_type: Callable[[SimType, SimType], SimType] = lambda old, proposed: old,
    ) -> CExpression:
        def _force_type_cast(src_type_: SimType, dst_type_: SimType, expr_: CExpression) -> CUnaryOp:
            src_type_ptr = SimTypePointer(src_type_).with_arch(self.project.arch)
            dst_type_ptr = SimTypePointer(dst_type_).with_arch(self.project.arch)
            return CUnaryOp(
                "Dereference",
                CTypeCast(
                    src_type_ptr,
                    dst_type_ptr,
                    CUnaryOp("Reference", expr_, codegen=self),
                    codegen=self,
                ),
                codegen=self,
            )

        # expr must express a POINTER to the base
        # returns a value which has a simtype of data_type as if it were dereferenced out of expr
        data_type = unpack_typeref(data_type)
        base_type = unpack_typeref(unpack_pointer_and_array(expr.type)) if expr.type is not None else None
        if base_type is None:
            # well, not much we can do
            if data_type is None:
                raise TypeError("CStructuredCodeGenerator programming error: no type whatsoever for dereference")
            if offset:
                expr = CBinaryOp("Add", expr, CConstant(offset, SimTypeInt(), codegen=self), codegen=self)
            return CUnaryOp(
                "Dereference",
                CTypeCast(expr.type, SimTypePointer(data_type).with_arch(self.project.arch), expr, codegen=self),
                codegen=self,
            )

        base_expr = expr.operand if isinstance(expr, CUnaryOp) and expr.op == "Reference" else None

        if isinstance(base_type, SimTypeArray) and base_type.length is None and base_type.elem_type.size:
            # An unknown-length array does not have a size, so we index it using its element size
            elem_bytes = base_type.elem_type.size // self.project.arch.byte_width or 1
            index, remainder = divmod(offset, elem_bytes)
            result = CUnaryOp(
                "Reference",
                CIndexedVariable(
                    base_expr or expr,
                    CConstant(index, SimTypeInt(), codegen=self),
                    variable_type=base_type.elem_type,
                    codegen=self,
                ),
                codegen=self,
            )
            return self._access_constant_offset(result, remainder, data_type, lvalue, renegotiate_type)

        if offset == 0:
            data_type = renegotiate_type(data_type, base_type)
            if type_equals(base_type, data_type) or (
                base_type.size is not None and data_type.size is not None and base_type.size <= data_type.size
            ):
                # case 1: we're done because we found it
                # case 2: we're done because we can never find it and we might as well stop early
                if base_expr:
                    if not type_equals(base_type, data_type):
                        return _force_type_cast(base_type, data_type, base_expr)
                    return base_expr

                if not type_equals(base_type, data_type):
                    # expr is the pointer itself: cast it, do not take its address
                    return CUnaryOp(
                        "Dereference",
                        CTypeCast(
                            expr.type, SimTypePointer(data_type).with_arch(self.project.arch), expr, codegen=self
                        ),
                        codegen=self,
                    )
                return CUnaryOp("Dereference", expr, codegen=self)

        stride = 1 if base_type.size is None else base_type.size // self.project.arch.byte_width or 1
        index, remainder = divmod(offset, stride)
        if index != 0:
            index = CConstant(index, SimTypeInt(), codegen=self)
            kernel = expr
            # create a CIndexedVariable indicating the index access
            if base_expr and isinstance(base_expr, CIndexedVariable):
                old_index = base_expr.index
                kernel = base_expr.variable
                if not isinstance(old_index, CConstant) or old_index.value != 0:
                    index = CBinaryOp("Add", old_index, index, codegen=self)
            result = CUnaryOp(
                "Reference", CIndexedVariable(kernel, index, variable_type=base_type, codegen=self), codegen=self
            )
            return self._access_constant_offset(result, remainder, data_type, lvalue, renegotiate_type)

        if isinstance(base_type, SimStruct) and base_type.offsets:
            # find the field that we're accessing
            field_name, field_offset = max(
                ((x, y) for x, y in base_type.offsets.items() if y <= remainder), key=lambda x: x[1]
            )
            field = CStructField(base_type, field_offset, field_name, codegen=self)
            if base_expr:
                result = CUnaryOp("Reference", CVariableField(base_expr, field, False, codegen=self), codegen=self)
            else:
                result = CUnaryOp("Reference", CVariableField(expr, field, True, codegen=self), codegen=self)
            result = self._access_constant_offset(result, remainder - field_offset, data_type, lvalue, renegotiate_type)
            if not lvalue:
                self._tag_stl_accessor(result, base_type, field_name)
            return result

        if isinstance(base_type, (SimTypeFixedSizeArray, SimTypeArray)):
            result = base_expr or expr  # death to C
            if isinstance(result, CIndexedVariable):
                # unpack indexed variable
                var = result.variable
                result = CUnaryOp(
                    "Reference",
                    CIndexedVariable(var, result.index, variable_type=base_type.elem_type, codegen=self),
                    codegen=self,
                )
            else:
                result = CUnaryOp(
                    "Reference",
                    CIndexedVariable(
                        result,
                        CConstant(0, SimTypeInt(), codegen=self),
                        variable_type=base_type.elem_type,
                        codegen=self,
                    ),
                    codegen=self,
                )
            return self._access_constant_offset(result, remainder, data_type, lvalue, renegotiate_type)

        # TODO is it a big-endian downcast?
        # e.g. int x; *((char*)x + 3) is actually just (char)x

        if remainder != 0:
            # pointer cast time!
            # TODO: BYTE2() and other ida-isms if we're okay with an rvalue
            if stride != 1:
                expr = CTypeCast(
                    expr.type, SimTypePointer(SimTypeChar()).with_arch(self.project.arch), expr, codegen=self
                )
            expr_with_offset = CBinaryOp("Add", expr, CConstant(remainder, SimTypeInt(), codegen=self), codegen=self)
            return CUnaryOp(
                "Dereference",
                CTypeCast(
                    expr_with_offset.type,
                    SimTypePointer(data_type).with_arch(self.project.arch),
                    expr_with_offset,
                    codegen=self,
                ),
                codegen=self,
            )

        # the case where we don't need a cast is handled at the start
        # if we've requested the result be an lvalue we have to do a pointer cast
        # if the value is not a trivial reference we have to do a pointer cast (?)
        if lvalue or not base_expr:
            return CUnaryOp(
                "Dereference", CTypeCast(expr.type, SimTypePointer(data_type), expr, codegen=self), codegen=self
            )
        # otherwise, normal cast
        return CTypeCast(base_type, data_type, base_expr, codegen=self)

    def _tag_stl_accessor(self, result: CExpression, base_type: SimStruct, field_name: str) -> None:
        """
        Name a read of a field of a recognized ``cpp::std`` class after the accessor it implements, so that it is
        displayed as e.g. ``std::string::c_str(s)`` instead of ``s->m_data``.

        Unlike the structural KnownPattern matchers, which have to recognize the *code shape* of an inlined accessor
        before variable recovery, this naming is driven purely by the recovered type: it applies only where type
        inference already proved the base is an STL container, so it cannot mislabel an unrelated pointer
        dereference. See :mod:`angr.analyses.decompiler.stl_field_accessors`.

        ``result`` is whatever the field access resolved to; the accessor name is attached only when that is exactly
        the field access itself (optionally wrapped in a cast), not when the access continued into a sub-field of it.
        """

        field_access = result.expr if isinstance(result, CTypeCast) else result
        if not isinstance(field_access, CVariableField) or field_access.field.field != field_name:
            return
        field_access.stl_accessor = stl_accessor_name(base_type, field_name)

    def _fold_negative_offset(self, constant: int, terms: list, data_type: SimType) -> tuple[list, SimType] | None:
        """
        Rewrite `p + s * i - k * s` to `p[i - k]`, where `s` is the size of the pointee.

        We only rewrite when the type that is read is the pointee type or the same integer with the other
        signedness, and when C computes `i - k` as the machine does at the width of the address.
        A 32-bit index on a 64-bit target is widened first.
        """
        bits = self.project.arch.bits
        ptr_types = (SimTypePointer, SimTypeArray)
        pointers = [t for c, t in terms if isinstance(unpack_typeref(t.type), ptr_types) and c == 1]
        if len(pointers) != 1:
            return None
        elem = unpack_typeref(unpack_pointer_and_array(pointers[0].type))
        read = unpack_typeref(data_type)
        if elem is None or not elem.size or not type_equals(elem, read):
            # we only accept an integer of the same width, which is a value cast of the element
            e, r = int_width_and_signedness(elem), int_width_and_signedness(read)
            if e is None or r is None or e[0] != r[0]:
                return None
            if isinstance(elem, SimTypePointer) != isinstance(read, SimTypePointer):
                return None
        stride = elem.size // self.project.arch.byte_width
        if stride == 0 or constant % stride:
            return None
        back = -constant // stride
        for n, (c, t) in enumerate(terms):
            ws = int_width_and_signedness(unpack_typeref(t.type)) if t.type is not None else None
            if c != stride or ws is None or isinstance(unpack_typeref(t.type), (SimTypePointer, SimTypeArray)):
                continue
            if ws[0] < 32:
                if back >= (1 << 31) - (1 << 16):
                    continue
            elif ws[0] != bits:
                # we widen the index as the address arithmetic does
                t = CTypeCast(None, self.default_simtype_from_bits(bits, signed=True), t, codegen=self)
                if getattr(self, "kept_casts", None) is not None:
                    self.kept_casts[id(t)] = t
            index = self._address_binop("Sub", t, CConstant(back, SimTypeInt(), codegen=self))
            return [*terms[:n], (c, index), *terms[n + 1 :]], elem
        return None

    def _address_binop(self, op: str, lhs: CExpression, rhs: CExpression) -> CBinaryOp:
        """
        Create a product or a sum of the terms of an address, which is computed at the width of the address.
        """
        r = CBinaryOp(op, lhs, rhs, codegen=self)
        marks = getattr(self, "address_arithmetic", None)
        if marks is not None:
            marks[id(r)] = r
        return r

    def _access(
        self,
        expr: CExpression,
        data_type: SimType,
        lvalue: bool,
        renegotiate_type: Callable[[SimType, SimType], SimType] = lambda old, proposed: old,
    ) -> CExpression:
        outer, self._folded_read = getattr(self, "_folded_read", None), None
        result = self._access_terms(expr, data_type, lvalue, renegotiate_type)
        read, self._folded_read = self._folded_read, outer
        if read is not None and not lvalue and isinstance(result, CIndexedVariable):
            # the code reads the element with the other signedness, so we add a cast
            result = CTypeCast(result.type, read, result, codegen=self)
            self.kept_casts[id(result)] = result
        return result

    def _access_terms(
        self,
        expr: CExpression,
        data_type: SimType,
        lvalue: bool,
        renegotiate_type: Callable[[SimType, SimType], SimType] = lambda old, proposed: old,
    ) -> CExpression:
        # same rule as _access_constant_offset wrt pointer expressions
        data_type = unpack_typeref(data_type)
        base_type = unpack_pointer_and_array(expr.type) if expr.type is not None else None
        if base_type is None:
            # use the fallback from above
            return self._access_constant_offset(expr, 0, data_type, lvalue, renegotiate_type)

        o_constant, o_terms = extract_terms(expr)

        def bail_out():
            if len(o_terms) == 0:
                # probably a plain integer, return as *(int_type*)expr
                return CUnaryOp(
                    "Dereference", CTypeCast(expr.type, SimTypePointer(data_type), expr, codegen=self), codegen=self
                )
            result = None
            pointer_length_int_type = (
                SimTypeLongLong(signed=False) if self.project.arch.bits == 64 else SimTypeInt(signed=False)
            )
            for c, t in o_terms:
                op = "Add"
                if c == -1 and result is not None:
                    op = "Sub"
                    piece = (
                        t
                        if not isinstance(t.type, SimTypePointer)
                        else CTypeCast(t.type, SimTypePointer(SimTypeChar()), t, codegen=self)
                    )
                elif c == 1:
                    piece = (
                        t
                        if not isinstance(t.type, SimTypePointer)
                        else CTypeCast(t.type, SimTypePointer(SimTypeChar()), t, codegen=self)
                    )
                else:
                    assert t.type is not None
                    piece = self._address_binop(
                        "Mul",
                        CConstant(c, t.type, codegen=self),
                        (
                            t
                            if not isinstance(t.type, SimTypePointer)
                            else CTypeCast(t.type, pointer_length_int_type, t, codegen=self)
                        ),
                    )
                result = piece if result is None else self._address_binop(op, result, piece)
            if o_constant != 0:
                if o_constant < 0:
                    result = CBinaryOp("Sub", result, CConstant(-o_constant, SimTypeInt(), codegen=self), codegen=self)
                else:
                    result = CBinaryOp("Add", result, CConstant(o_constant, SimTypeInt(), codegen=self), codegen=self)

            return CUnaryOp(
                "Dereference", CTypeCast(result.type, SimTypePointer(data_type), result, codegen=self), codegen=self
            )

        # pain.
        # step 1 is split expr into a sum of terms, each of which is a product of a constant stride and an index
        # also identify the "kernel", the root of the expression
        constant, terms = o_constant, list(o_terms)
        # the address is computed modulo the pointer width, so a wrapped constant is a negative offset
        bits = self.project.arch.bits
        constant &= (1 << bits) - 1
        if constant >= 1 << (bits - 1):
            constant -= 1 << bits
        o_constant = constant
        if constant < 0:
            folded = self._fold_negative_offset(constant, terms, data_type)
            if folded is not None:
                terms, constant, elem = folded[0], 0, folded[1]
                if int_width_and_signedness(elem) != int_width_and_signedness(data_type):
                    self._folded_read, data_type = data_type, elem
        if constant < 0:
            return bail_out()

        i = 0
        kernel = None
        while i < len(terms):
            c, t = terms[i]
            if isinstance(unpack_typeref(t.type), (SimTypePointer, SimTypeArray)):
                if kernel is not None:
                    l.warning("Summing two different pointers together. Uh oh!")
                    return bail_out()
                if c == -1:
                    # legit case: you can deduct a pointer from another pointer and get an integer as result in C
                    return bail_out()
                if c != 1:
                    l.warning("Multiplying a pointer by a constant??")
                    return bail_out()
                kernel = t
                terms.pop(i)
                continue
            i += 1

        if kernel is None:
            # Dereferencing a plain integer
            return bail_out()

        terms.sort(key=lambda x: x[0])

        # suffering.
        while terms:
            assert kernel.type is not None
            kernel_type = unpack_typeref(unpack_pointer_and_array(kernel.type))
            assert kernel_type

            if kernel_type.size is None or kernel_type.size == 0:
                return bail_out()
            kernel_stride = kernel_type.size // self.project.arch.byte_width
            if kernel_stride == 0:
                return bail_out()

            # if the constant offset is larger than the current fucker, uh, do something about that first
            if constant >= kernel_stride:
                index, remainder = divmod(constant, kernel_stride)
                kernel = CUnaryOp(
                    "Reference",
                    self._access_constant_offset(kernel, index * kernel_stride, kernel_type, True, renegotiate_type),
                    codegen=self,
                )
                constant = remainder
                continue

            # next, uh, check if there's an appropriately sized stride term that we can apply
            next_stride, next_term = terms[-1]
            if next_stride % kernel_stride == 0:
                index_multiplier = next_stride // kernel_stride
                if index_multiplier != 1:
                    index = self._address_binop(
                        "Mul", CConstant(index_multiplier, SimTypeInt(), codegen=self), next_term
                    )
                else:
                    index = next_term
                if (
                    isinstance(kernel, CUnaryOp)
                    and kernel.op == "Reference"
                    and isinstance(kernel.operand, CIndexedVariable)
                ):
                    old_index = kernel.operand.index
                    kernel = kernel.operand.variable
                    if not isinstance(old_index, CConstant) or old_index.value != 0:
                        index = self._address_binop("Add", old_index, index)
                kernel = CUnaryOp("Reference", CIndexedVariable(kernel, index, codegen=self), codegen=self)
                terms.pop()
                continue

            if next_stride > kernel_stride:
                l.warning("Oddly-sized array access stride. Uh oh!")
                return bail_out()

            # nothing has the ability to escape the kernel
            # go in deeper
            if isinstance(kernel_type, SimStruct) and kernel_type.offsets:
                field_name, field_offset = max(
                    ((x, y) for x, y in kernel_type.offsets.items() if y <= constant), key=lambda x: x[1]
                )
                field_type = kernel_type.fields[field_name]
                kernel = CUnaryOp(
                    "Reference",
                    self._access_constant_offset(kernel, field_offset, field_type, True, renegotiate_type),
                    codegen=self,
                )
                constant -= field_offset
                continue

            if isinstance(kernel_type, (SimTypeArray, SimTypeFixedSizeArray)):
                inner = self._access_constant_offset(kernel, 0, kernel_type.elem_type, True, renegotiate_type)
                if isinstance(inner, CUnaryOp) and inner.op == "Dereference":
                    # unpack
                    kernel = inner.operand
                else:
                    kernel = CUnaryOp("Reference", inner, codegen=self)
                if unpack_typeref(unpack_pointer_and_array(kernel.type)) == kernel_type:
                    # we are not making progress
                    pass
                else:
                    continue

            l.warning("There's a variable offset with stride shorter than the primitive type. What does this mean?")
            return bail_out()

        return self._access_constant_offset(kernel, constant, data_type, lvalue, renegotiate_type)

    #
    # Handlers
    #

    def _handle(
        self,
        node,
        is_expr: bool = True,
        lvalue: bool = False,
        likely_signed=False,
        type_: SimType | None = None,
        ref: bool = False,
    ):
        assert self.ailexpr2cnode is not None
        key = node, is_expr, lvalue
        if key in self.ailexpr2cnode:
            return self.ailexpr2cnode[key]

        handler: Callable | None = self._handlers.get(_dispatch_key(node), None)
        if handler is not None:
            # special case for Call
            converted = (
                handler(node, is_expr=is_expr)
                if isinstance(node, Stmt.SideEffectStatement)
                else handler(node, lvalue=lvalue, likely_signed=likely_signed, type_=type_, ref=ref)
            )
            self.ailexpr2cnode[key] = converted
            return converted
        raise UnsupportedNodeTypeError(
            f"Node type {getattr(node, 'kind', None) or type(node).__name__} is not supported yet."
        )

    def _handle_Code(self, node, **kwargs):
        return self._handle(node.node, is_expr=False)

    def _handle_Sequence(self, seq, **kwargs):
        lines = []

        for node in seq.nodes:
            lines.append(self._handle(node, is_expr=False))

        return lines[0] if len(lines) == 1 else CStatements(lines, codegen=self, addr=seq.addr)

    def _handle_Loop(self, loop_node, **kwargs):
        tags = {"ins_addr": loop_node.addr}

        if loop_node.sort == "while":
            return CWhileLoop(
                None if loop_node.condition is None else self._handle(loop_node.condition),
                None if loop_node.sequence_node is None else self._handle(loop_node.sequence_node, is_expr=False),
                tags=tags,
                codegen=self,
            )
        if loop_node.sort == "do-while":
            return CDoWhileLoop(
                self._handle(loop_node.condition),
                None if loop_node.sequence_node is None else self._handle(loop_node.sequence_node, is_expr=False),
                tags=tags,
                codegen=self,
            )
        if loop_node.sort == "for":
            initializer = (
                None
                if loop_node.initializer is None or self._is_slot_reload(loop_node.initializer)
                else self._handle(loop_node.initializer)
            )
            return CForLoop(
                None if self._is_self_assignment(initializer) else initializer,
                None if loop_node.condition is None else self._handle(loop_node.condition),
                (
                    None
                    if loop_node.iterator is None or self._is_slot_reload(loop_node.iterator)
                    else self._handle(loop_node.iterator)
                ),
                None if loop_node.sequence_node is None else self._handle(loop_node.sequence_node, is_expr=False),
                tags=tags,
                codegen=self,
            )

        raise NotImplementedError

    def _handle_Condition(self, condition_node: ConditionNode, **kwargs):
        tags = {"ins_addr": condition_node.addr}

        condition_and_nodes = [
            (
                self._handle(condition_node.condition),
                self._handle(condition_node.true_node, is_expr=False) if condition_node.true_node else None,
            )
        ]

        else_node = self._handle(condition_node.false_node, is_expr=False) if condition_node.false_node else None

        return CIfElse(
            condition_and_nodes,
            else_node=else_node,
            simplify_else_scope=self.simplify_else_scope
            and structured_node_is_simple_return(condition_node.true_node, self.ail_graph)
            and else_node is not None,
            cstyle_ifs=self.cstyle_ifs,
            tags=tags,
            codegen=self,
        )

    def _handle_CascadingCondition(self, cond_node: CascadingConditionNode, **kwargs):
        tags = {"ins_addr": cond_node.addr}

        condition_and_nodes = [
            (self._handle(cond), self._handle(node, is_expr=False)) for cond, node in cond_node.condition_and_nodes
        ]
        else_node = self._handle(cond_node.else_node) if cond_node.else_node is not None else None

        return CIfElse(
            condition_and_nodes,
            else_node=else_node,
            tags=tags,
            cstyle_ifs=self.cstyle_ifs,
            codegen=self,
        )

    def _handle_ConditionalBreak(self, node, **kwargs):
        tags = {"ins_addr": node.addr}

        return CIfBreak(self._handle(node.condition), cstyle_ifs=self.cstyle_ifs, tags=tags, codegen=self)

    def _handle_Break(self, node, **kwargs):
        tags = {"ins_addr": node.addr}

        return CBreak(tags=tags, codegen=self)

    def _handle_MultiNode(self, node, **kwargs):
        lines = []

        for n in node.nodes:
            r = self._handle(n, is_expr=False)
            lines.append(r)

        return lines[0] if len(lines) == 1 else CStatements(lines, codegen=self, addr=node.addr)

    def _handle_SwitchCase(self, node, **kwargs):
        """

        :param SwitchCaseNode node:
        :return:
        """

        switch_expr = self._handle(node.switch_expr)
        cases = [(idx, self._handle(case, is_expr=False)) for idx, case in node.cases.items()]
        default = self._handle(node.default_node, is_expr=False) if node.default_node is not None else None
        tags = {"ins_addr": node.addr}
        bits = getattr(node.switch_expr, "bits", None)
        return CSwitchCase(switch_expr, cases, default=default, switch_bits=bits, tags=tags, codegen=self)

    def _handle_IncompleteSwitchCase(self, node: IncompleteSwitchCaseNode, **kwargs):
        head = self._handle(node.head, is_expr=False)
        cases = [(case.addr, self._handle(case, is_expr=False)) for case in node.cases]
        tags = {"ins_addr": node.addr}
        return CIncompleteSwitchCase(head, cases, tags=tags, codegen=self)

    def _handle_Continue(self, node, **kwargs):
        tags = {"ins_addr": node.addr}

        return CContinue(tags=tags, codegen=self)

    def _handle_AILBlock(self, node, **kwargs):
        """

        :param Block node:
        :return:
        """

        # return CStatements([ CAILBlock(node) ])
        cstmts = []
        for stmt in node.statements:
            if self._is_slot_reload(stmt):
                continue
            try:
                cstmt = self._handle(stmt, is_expr=False)
            except UnsupportedNodeTypeError:
                l.warning(
                    "Unsupported AIL statement or expression %s.",
                    getattr(stmt, "kind", None) or type(stmt).__name__,
                    exc_info=True,
                )
                cstmt = CUnsupportedStatement(stmt, codegen=self)
            if self._is_self_assignment(cstmt):
                continue
            cstmts.append(cstmt)

        return CStatements(cstmts, codegen=self, addr=node.addr)

    def _is_slot_reload(self, stmt) -> bool:
        # in VM code, the load of a slot into a store-defined stack version of the same slot is a self-assignment
        if not isinstance(stmt, Stmt.Assignment) or not stmt.tags.get("store_defined_version"):
            return False
        var = self._variable_map.variable(stmt.dst)
        slot_var = self._variable_map.variable(stmt.src)
        if var is None or slot_var is None:
            return False
        vmi = self.kb.dec_variables[self._func.addr]
        unified = vmi.unified_variable(var) or var
        # both sides must be the same variable at the same offset
        return (
            isinstance(unified, SimStackVariable)
            and unified is (vmi.unified_variable(slot_var) or slot_var)
            and (self._variable_map.variable_offset(stmt.dst) or 0)
            == (self._variable_map.variable_offset(stmt.src) or 0)
        )

    @staticmethod
    def _is_self_assignment(cstmt) -> bool:
        # this is an out-of-SSA copy between two vvars that are unified into one variable
        return (
            isinstance(cstmt, CAssignment)
            and isinstance(cstmt.lhs, CVariable)
            and isinstance(cstmt.rhs, CVariable)
            and cstmt.lhs.unified_variable is not None
            and cstmt.lhs.unified_variable is cstmt.rhs.unified_variable
        )

    #
    # AIL statement handlers
    #

    def _handle_Stmt_Store(self, stmt: Stmt.Store, **kwargs):
        store_kind = self._sse_vector_kind(stmt.data)
        if store_kind is None and self._sse_typing is not None:
            store_var = self._variable_map.variable(stmt)
            store_kind = self._sse_variable_kind(store_var) if store_var is not None else None
        cdata = self._sse_operand(stmt.data, store_kind) if store_kind is not None else self._handle(stmt.data)

        store_bits = stmt.size * self.project.arch.byte_width
        if cdata.type is not None and cdata.type.size != store_bits:
            if cdata.type.size is not None:
                l.error(
                    "Store data lifted to a C type of a different size: %s is %d bits, the store is %d bits. "
                    "Using the store width.",
                    cdata.type,
                    cdata.type.size,
                    store_bits,
                )
            if qualifies_for_width_cast(unpack_typeref(cdata.type)):
                cdata = CTypeCast(
                    cdata.type,
                    self.default_simtype_from_bits(store_bits, signed=getattr(cdata.type, "signed", False)),
                    cdata,
                    codegen=self,
                )

        def negotiate(old_ty, proposed_ty):
            # transfer casts from the dst to the src if possible
            # if we see something like *(size_t*)&v4 = x; where v4 is a pointer, change to v4 = (void*)x;
            nonlocal cdata
            if old_ty != proposed_ty and qualifies_for_simple_cast(old_ty, proposed_ty):
                cdata = CTypeCast(cdata.type, proposed_ty, cdata, codegen=self)
                return proposed_ty
            return old_ty

        if self._is_errno_location(stmt.addr):
            return CAssignment(self._errno_variable(), cdata, tags=stmt.tags, codegen=self)

        stmt_var = self._variable_map.variable(stmt)
        if stmt_var is not None and cdata.type is not None:
            member = self._variable_map.struct_member(stmt)
            if member is not None:
                cvar = self._variable(member[0], stmt.size)
                offset = member[1]
            else:
                cvar = self._variable(stmt_var, stmt.size)
                offset = self._variable_map.variable_offset(stmt) or 0
            assert type(offset) is int  # I refuse to deal with the alternative
            if offset == 0:
                cdata = self._bit_pattern_constant_for_dst(cdata, cvar.type)
            # still typed: _bit_pattern_constant_for_dst only retypes to a non-None type
            stored_type = cdata.type
            assert stored_type is not None

            cdst = self._access_constant_offset(
                self._get_variable_reference(cvar), offset, stored_type, True, negotiate
            )
        else:
            addr_expr = self._handle(stmt.addr)
            data_type = cdata.type if cdata.type is not None else SimTypeBottom()
            if isinstance(data_type, SimTypeM128) and isinstance(addr_expr.type, SimTypePointer):
                pointee = unpack_typeref(addr_expr.type.pts_to)
                if _is_m128_reinterpretation(data_type, pointee):
                    # store the vector through the 128-bit integer pointer without a pointer cast
                    data_type = pointee
            cdst = self._access(addr_expr, data_type, True, negotiate)

        return CAssignment(cdst, cdata, tags=stmt.tags, codegen=self)

    def variables_unify(self, v1: Expr.VirtualVariable, v2: Expr.VirtualVariable) -> bool:
        vmi = self.kb.dec_variables[self._func.addr]
        v1_var = self._variable_map.variable(v1)
        v2_var = self._variable_map.variable(v2)
        v1v = vmi.unified_variable(v1_var) if v1_var is not None else None
        v2v = vmi.unified_variable(v2_var) if v2_var is not None else None
        return v1v == v2v

    def _handle_Stmt_Assignment(self, stmt, **kwargs):
        if stmt.tags.get("fp_exception_probe", False):
            # the result is dead; the op only raises an FPU exception
            csrc = self._handle(stmt.src, lvalue=False)
            void = CTypeCast(csrc.type, SimTypeBottom(label="void"), csrc, codegen=self)
            return CExpressionStatement(void, tags=stmt.tags, codegen=self)
        if (
            isinstance(stmt.dst, Expr.VirtualVariable)
            and (stmt.dst.was_stack or stmt.dst.was_reg)
            and self._variable_map.variable(stmt.dst) is not None
            and isinstance(stmt.src, Expr.Insert)
            and isinstance(stmt.src.offset, Expr.Const)
            and isinstance(stmt.src.offset.value, int)
            and (
                (isinstance(stmt.src.base, Expr.VirtualVariable) and self.variables_unify(stmt.src.base, stmt.dst))
                or stmt.src.base.tags.get("uninitialized", False)
            )
        ):
            offset = stmt.src.offset.value
            member = self._variable_map.struct_member(stmt.dst)
            if member is not None:
                var = member[0]
                offset += member[1]
            else:
                var = self._variable_map.variable(stmt.dst)
            cvar = self._variable(var, stmt.dst.size, vvar_id=stmt.dst.varid)
            csrc = self._handle(stmt.src.value)
            src_type = csrc.type
            dst_type = src_type
            if "type" in stmt.tags:
                src_type = stmt.tags["type"].get("src")
                dst_type = stmt.tags["type"].get("dst")

            def negotiate(old_ty, proposed_ty):
                # transfer casts from the dst to the src if possible
                # if we see something like *(size_t*)&v4 = x; where v4 is a pointer, change to v4 = (void*)x;
                nonlocal csrc
                if not type_equals(old_ty, proposed_ty) and qualifies_for_simple_cast(old_ty, proposed_ty):
                    csrc = CTypeCast(csrc.type, proposed_ty, csrc, codegen=self)
                    return proposed_ty
                return old_ty

            assert dst_type is not None
            cdst = self._access_constant_offset(self._get_variable_reference(cvar), offset, dst_type, True, negotiate)
        else:
            dst_kind = self._sse_vector_kind(stmt.dst)
            if dst_kind is not None:
                csrc = self._sse_operand(stmt.src, dst_kind)
            else:
                csrc = self._handle(stmt.src, lvalue=False)
            cdst = self._handle(stmt.dst, lvalue=True)
            if (
                isinstance(stmt.dst, Expr.VirtualVariable)
                and isinstance(cdst, CVariable)
                and self._is_leading_bytes_of_composite(stmt.dst, cdst.variable, cdst.type)
                and csrc.type is not None
            ):
                # We write the leading member of the variable
                src_ty = unpack_typeref(csrc.type)
                # An array is not a value, and neither is a struct-typed constant
                src_is_int = isinstance(src_ty, SimTypeArray) or (
                    isinstance(src_ty, SimStruct) and isinstance(csrc, CConstant)
                )
                cdst = self._access_constant_offset(
                    self._get_variable_reference(cdst),
                    0,
                    (
                        csrc.type
                        if csrc.type.size == stmt.dst.bits and not src_is_int
                        else SimTypeNum(stmt.dst.bits, signed=False).with_arch(self.project.arch)
                    ),
                    True,
                    lambda old, proposed: proposed if qualifies_for_simple_cast(old, proposed) else old,
                )
                if isinstance(csrc, CConstant) and src_is_int:
                    # The constant is the value of the leading member
                    csrc = CConstant(
                        csrc.value, cdst.type, reference_values=csrc.reference_values, tags=csrc.tags, codegen=self
                    )
            if (
                isinstance(stmt.src, Expr.Convert)
                and stmt.src.to_type == Expr.ConvertType.TYPE_FP
                and stmt.src.vector_count is None
            ):
                cdst = self._fp_view_of_int_lvalue(cdst, stmt.dst.bits)
                if (
                    isinstance(cdst, CReinterpret)
                    and not is_addressable_lvalue(cdst.expr)
                    and (CReinterpret._type_key(cdst.dst_type) + CReinterpret._type_key(cdst.src_type))
                    in CReinterpret.INTRINSICS
                ):
                    # a register variable has no address: reinterpret the FP value into it instead
                    csrc = CReinterpret(cdst.dst_type, cdst.src_type, csrc, codegen=self)
                    return CAssignment(cdst.expr, csrc, tags=stmt.tags, codegen=self)
                if isinstance(cdst.type, SimTypeFloat) and isinstance(csrc.type, SimTypeFloat):
                    # FP->FP assignment converts implicitly
                    return CAssignment(cdst, csrc, tags=stmt.tags, codegen=self)
            if csrc.type is not None and cdst.type is not None and cdst.type != csrc.type:
                if _is_m128_reinterpretation(cdst.type, csrc.type) or _is_m128_reinterpretation(csrc.type, cdst.type):
                    return CAssignment(cdst, csrc, tags=stmt.tags, codegen=self)
                csrc = self._bit_pattern_constant_for_dst(csrc, cdst.type)
            return self._assign_converted(cdst, csrc, tags=stmt.tags)

        return CAssignment(cdst, csrc, tags=stmt.tags, codegen=self)

    def _handle_Stmt_SideEffectStatement(self, stmt: Stmt.SideEffectStatement, is_expr: bool = False, **kwargs):
        try:
            # Try to handle it as a normal function call
            target = (
                self._handle(stmt.expr.target, lvalue=True)
                if not isinstance(stmt.expr.target, str)
                else stmt.expr.target
            )
        except UnsupportedNodeTypeError:
            target = stmt.expr.target

        if (
            isinstance(target, CUnaryOp)
            and target.op == "Reference"
            and isinstance(target.operand, CVariable)
            and isinstance(target.operand.variable, SimMemoryVariable)
            and not isinstance(target.operand.variable, SimStackVariable)
            and target.operand.variable.size == 1
        ):
            # special case: convert &global_var to just global_var if it's used as the call target
            target = target.operand

        target_func = self.kb.functions.function(addr=target.value) if isinstance(target, CConstant) else None

        args = []
        if stmt.expr.args is not None:
            for i, arg in enumerate(stmt.expr.args):
                type_ = None
                if (
                    target_func is not None
                    and target_func.prototype is not None
                    and i < len(target_func.prototype.args)
                ):
                    type_ = target_func.prototype.args[i].with_arch(self.project.arch)

                if isinstance(arg, Expr.Const):
                    pointer_arg = isinstance(unpack_typeref(type_), SimTypePointer)
                    if isinstance(arg.value, int) and (
                        type_ is None or is_machine_word_size_type(type_, self.project.arch)
                    ):
                        type_ = guess_value_type(arg.value, self.project) or type_

                    new_arg = self._handle_Expr_Const(arg, type_=type_, pointer_arg=pointer_arg)
                else:
                    new_arg = self._handle(arg, type_=type_)
                args.append(new_arg)

        ret_expr = None
        if not is_expr and stmt.ret_expr is not None:
            ret_expr = self._handle(stmt.ret_expr)

        call_expr = CFunctionCall(
            target,
            target_func,
            args,
            tags=stmt.tags,
            show_demangled_name=self.show_demangled_name,
            show_disambiguated_name=self.show_disambiguated_name,
            codegen=self,
            callsite_prototype=self._variable_map.prototype(stmt.expr) if isinstance(target, str) else None,
        )

        if is_expr:
            # Used as an expression (e.g. nested in another expression)
            if call_expr.type.size != stmt.size * self.project.arch.byte_width:
                call_expr = CTypeCast(
                    call_expr.type,
                    self.default_simtype_from_bits(
                        stmt.size * self.project.arch.byte_width, signed=getattr(call_expr.type, "signed", False)
                    ),
                    call_expr,
                    codegen=self,
                )
            return call_expr

        returning = target_func.returning if target_func is not None else True

        if ret_expr is not None:
            # ret_expr = call()  =>  CAssignment(ret_expr, call_expr)
            return self._assign_converted(ret_expr, call_expr, cast_other=False, tags=stmt.tags)

        # Standalone call statement
        return CExpressionStatement(call_expr, returning=returning, tags=stmt.tags, codegen=self)

    def _handle_Expr_Call(self, expr: Expr.Call, **kwargs):
        """Handle a Call expression (not wrapped in SideEffectStatement)."""
        try:
            target = self._handle(expr.target, lvalue=True) if not isinstance(expr.target, str) else expr.target
        except UnsupportedNodeTypeError:
            target = expr.target

        if (
            isinstance(target, CUnaryOp)
            and target.op == "Reference"
            and isinstance(target.operand, CVariable)
            and isinstance(target.operand.variable, SimMemoryVariable)
            and not isinstance(target.operand.variable, SimStackVariable)
            and target.operand.variable.size == 1
        ):
            target = target.operand

        target_func = self.kb.functions.function(addr=target.value) if isinstance(target, CConstant) else None

        args = []
        if expr.args is not None:
            for i, arg in enumerate(expr.args):
                type_ = None
                if (
                    target_func is not None
                    and target_func.prototype is not None
                    and i < len(target_func.prototype.args)
                ):
                    type_ = target_func.prototype.args[i].with_arch(self.project.arch)

                if isinstance(arg, Expr.Const):
                    pointer_arg = isinstance(unpack_typeref(type_), SimTypePointer)
                    if isinstance(arg.value, int) and (
                        type_ is None or is_machine_word_size_type(type_, self.project.arch)
                    ):
                        type_ = guess_value_type(arg.value, self.project) or type_
                    new_arg = self._handle_Expr_Const(arg, type_=type_, pointer_arg=pointer_arg)
                else:
                    new_arg = self._handle(arg, type_=type_)
                args.append(new_arg)

        call_expr = CFunctionCall(
            target,
            target_func,
            args,
            tags=expr.tags,
            show_demangled_name=self.show_demangled_name,
            show_disambiguated_name=self.show_disambiguated_name,
            codegen=self,
            callsite_prototype=self._variable_map.prototype(expr) if isinstance(target, str) else None,
        )

        # a call narrower than a byte is a predicate (a known-pattern call standing in for a 1-bit comparison);
        # its declared return type is the right type, and a cast to a zero-byte integer is not a type at all
        if (
            expr.bits
            and expr.bits >= self.project.arch.byte_width
            and call_expr.type is not None
            and call_expr.type.size != expr.size * self.project.arch.byte_width
            # Don't insert an integer widening cast when the prototype return type is
            # FP.  On x87, the fpreg register is 64-bit but the return type may be
            # float (32-bit); the size mismatch is a VEX implementation detail.
            and not isinstance(call_expr.type, (SimTypeFloat, SimTypeDouble))
        ):
            call_expr = CTypeCast(
                call_expr.type,
                self.default_simtype_from_bits(
                    expr.size * self.project.arch.byte_width, signed=getattr(call_expr.type, "signed", False)
                ),
                call_expr,
                codegen=self,
            )
        return call_expr

    def _handle_Stmt_Jump(self, stmt: Stmt.Jump, **kwargs):
        return CGoto(self._handle(stmt.target), stmt.target_idx, tags=stmt.tags, codegen=self)

    def _handle_Stmt_ConditionalJump(self, stmt: Stmt.ConditionalJump, **kwargs):
        else_node = (
            None
            if stmt.false_target is None
            else CGoto(self._handle(stmt.false_target), stmt.false_target_idx, tags=stmt.tags, codegen=self)
        )
        return CIfElse(
            [
                (
                    self._handle(stmt.condition),
                    CGoto(self._handle(stmt.true_target), stmt.true_target_idx, tags=stmt.tags, codegen=self),
                )
            ],
            else_node=else_node,
            cstyle_ifs=self.cstyle_ifs,
            tags=stmt.tags,
            codegen=self,
        )

    def _handle_Stmt_IncompleteSwitchCaseHead(self, stmt: IncompleteSwitchCaseHeadStatement, **kwargs):
        # an IncompleteSwitchCaseHeadStatement only reaches the code generator when structuring failed to turn it
        # into a proper switch-case construct. degrade gracefully: render the dispatch semantics that the statement
        # describes as a cascade of if-gotos instead of an unsupported-statement placeholder.
        switch_var = self._handle(stmt.switch_variable)
        bits = getattr(stmt.switch_variable, "bits", None) or self.project.arch.bits
        const_type = self.default_simtype_from_bits(bits, signed=False)
        condition_and_nodes = []
        default_goto = None
        for _, case_value, target_addr, target_idx, _ in stmt.case_addrs:
            goto = CGoto(target_addr, target_idx, tags=stmt.tags, codegen=self)
            if isinstance(case_value, str):
                if case_value == "default":
                    default_goto = goto
                continue
            cond = CBinaryOp(
                "CmpEQ",
                switch_var,
                CConstant(case_value, const_type, codegen=self, tags=stmt.tags),
                codegen=self,
                tags=stmt.tags,
            )
            condition_and_nodes.append((cond, goto))
        if not condition_and_nodes:
            return default_goto if default_goto is not None else CUnsupportedStatement(stmt, codegen=self)
        return CIfElse(
            condition_and_nodes,
            else_node=default_goto,
            cstyle_ifs=self.cstyle_ifs,
            tags=stmt.tags,
            codegen=self,
        )

    def _handle_Stmt_Return(self, stmt: Stmt.Return, **kwargs):
        if not stmt.ret_exprs:
            return CReturn(None, tags=stmt.tags, codegen=self)
        if len(stmt.ret_exprs) == 1:
            ret_expr = stmt.ret_exprs[0]
            return CReturn(self._handle(ret_expr), tags=stmt.tags, codegen=self)
        if not self._returnty_holds_every_ret_expr(stmt.ret_exprs):
            l.warning("StructuredCodeGen does not support multiple return expressions yet. Only picking the first one.")
            return CReturn(self._handle(stmt.ret_exprs[0]), tags=stmt.tags, codegen=self)
        # SimComboArg lists its locations least significant first, so build the Concat up from the first
        # expression: every piece joins on the left of what is already there, as the high half.
        retval = self._handle(stmt.ret_exprs[0])
        for ret_expr in stmt.ret_exprs[1:]:
            retval = CBinaryOp("Concat", self._handle(ret_expr), retval, tags=stmt.tags, codegen=self)
        return CReturn(retval, tags=stmt.tags, codegen=self)

    def _returnty_holds_every_ret_expr(self, ret_exprs: list[Expr.Expression]) -> bool:
        """
        Whether the recovered return type accounts for every one of a return statement's expressions.

        ``SimCC.return_val()`` answers with a :class:`SimComboArg` whenever the return type is wider than one
        register -- a ``long long`` in ``edx:eax`` on x86, an ``__int128`` in ``rax:rdx`` on amd64, the two-word
        values Go returns in ``rax:rbx`` -- and ``ReturnMaker`` expands that into one return expression per
        location. Two things can put the expressions and the return type out of step afterwards, and in both the
        pieces must not be rendered as one value:

        - The return type is an aggregate or a floating-point value spread over several registers, which is not a
          scalar with a high and a low half. angr/angr#6851 tracks carrying those through as one typed value.
        - ``Clinic._make_function_prototype`` rewrote the prototype after ``ReturnMaker`` ran, leaving a return
          type that is not as wide as the expressions it left behind.
        """
        if self._func.prototype is None or self._func.prototype.returnty is None:
            return False
        returnty = unpack_typeref(self._func.prototype.returnty).with_arch(self.project.arch)
        if not qualifies_for_width_cast(returnty):
            return False
        return returnty.size == sum(ret_expr.bits for ret_expr in ret_exprs)

    def _handle_Stmt_Label(self, stmt: Stmt.Label, **kwargs):
        clabel = CLabel(stmt.name, tags=stmt.tags, codegen=self)
        if "ins_addr" in stmt.tags:
            self.map_addr_to_label[(stmt.tags["ins_addr"], stmt.tags.get("block_idx"))] = clabel
        return clabel

    def _handle_Stmt_Dirty(self, stmt: Stmt.DirtyStatement, **kwargs):
        dirty = self._handle(stmt.dirty)
        return CDirtyStatement(dirty, codegen=self)

    def _handle_Stmt_CAS(self, stmt: Stmt.CAS, **kwargs):
        # CASIntrinsics normally rewrites compare-and-swap statements into intrinsic calls before we get here, but it
        # only recognizes a handful of statement shapes. Render whatever it left behind as the same intrinsic call
        # instead of failing the whole function.
        if stmt.old_hi is None:
            os_name = self.project.simos.name if self.project.simos is not None else None
            call = Expr.Call(
                stmt.idx,
                cas_intrinsic_name(f"cmpxchg{stmt.bits}", os_name),
                args=[stmt.addr, stmt.data_lo, stmt.expd_lo],
                bits=stmt.bits,
                **stmt.tags,
            )
            return self._handle(Stmt.Assignment(stmt.idx, stmt.old_lo, call, **stmt.tags), is_expr=False)
        # a double-width CAS writes two destinations, which no single C expression captures
        return CUnsupportedStatement(stmt, codegen=self)

    #
    # AIL expression handlers
    #

    def _handle_Expr_Register(self, expr: Expr.Register, lvalue: bool = False, **kwargs):
        def negotiate(old_ty: SimType, proposed_ty: SimType) -> SimType:
            # we do not allow returning a struct for a primitive type
            if old_ty.size == proposed_ty.size and (
                not isinstance(proposed_ty, SimStruct) or isinstance(old_ty, SimStruct)
            ):
                return proposed_ty
            return old_ty

        expr_var = self._variable_map.variable(expr)
        if expr_var:
            cvar = self._variable(expr_var, None)
            if expr_var.size == expr.size:
                return cvar
            expr_var_offset = self._variable_map.variable_offset(expr)
            offset = 0 if expr_var_offset is None else expr_var_offset
            # FIXME: The type should be associated to the register expression itself
            type_ = self.default_simtype_from_bits(expr.bits, signed=False)
            return self._access_constant_offset(self._get_variable_reference(cvar), offset, type_, lvalue, negotiate)
        return CRegister(
            register_display_name(self.project.arch, expr.reg_offset, expr.size), tags=expr.tags, codegen=self
        )

    def _handle_Expr_IRegister(self, expr: Expr.IRegister, **kwargs):
        # an indexed register-array access whose index could not be resolved (x87 fpreg[ftop]); render it as a
        # pseudo register rather than failing
        base = self.project.arch.translate_register_name(expr.array_base)
        index = self._handle(expr.reg_offset).c_repr()
        if expr.array_bias:
            index = f"{index} + {expr.array_bias}"
        type_ = SimTypeDouble() if base == "fpreg" else self.default_simtype_from_bits(expr.bits, signed=False)
        return CFakeVariable(f"{base}[{index}]", type_, codegen=self)

    #: The libc functions that return ``&errno``. ``errno`` is a macro that
    #: dereferences one of them, so it never survives into a binary as a symbol;
    #: what reaches decompilation is ``*(__errno_location())``, which is both
    #: correct and unreadable.
    ERRNO_LOCATION_FUNCS = frozenset(
        {
            "__errno_location",  # glibc
            "__error",  # BSD, macOS
            "__errno",  # musl, bionic
            "_errno",  # MSVC
        }
    )

    def _is_errno_call(self, expr) -> bool:
        """Whether ``expr`` is a call to one of :attr:`ERRNO_LOCATION_FUNCS`."""
        if not isinstance(expr, Expr.Call):
            return False
        target = expr.target
        if isinstance(target, str):
            return target in self.ERRNO_LOCATION_FUNCS
        if not isinstance(target, Expr.Const) or not isinstance(target.value, int):
            return False
        func = self.kb.functions.function(addr=target.value)
        return func is not None and func.name in self.ERRNO_LOCATION_FUNCS

    def _errno_vvar_ids(self) -> frozenset[int]:
        """Virtual variables that hold ``&errno``.

        ``errno`` expands per use, but the compiler calls the location function
        once and keeps the pointer in a register, so most uses reach codegen as
        a read through a variable rather than as the call itself. Copies of that
        variable count too, hence the fixpoint.
        """
        if self._errno_vvars is not None:
            return self._errno_vvars
        found: set[int] = set()
        if self.ail_graph is not None:
            changed = True
            while changed:
                changed = False
                for block in self.ail_graph.nodes():
                    for stmt in block.statements:
                        if not isinstance(stmt, Stmt.Assignment) or not isinstance(stmt.dst, Expr.VirtualVariable):
                            continue
                        if stmt.dst.varid in found:
                            continue
                        src = stmt.src
                        if self._is_errno_call(src) or (isinstance(src, Expr.VirtualVariable) and src.varid in found):
                            found.add(stmt.dst.varid)
                            changed = True
        self._errno_vvars = frozenset(found)
        return self._errno_vvars

    def _is_errno_location(self, expr) -> bool:
        """Whether ``expr`` evaluates to ``&errno``."""
        if self._is_errno_call(expr):
            return True
        return isinstance(expr, Expr.VirtualVariable) and expr.varid in self._errno_vvar_ids()

    def _errno_variable(self):
        """``errno`` as a plain name. A CFakeVariable rather than a CVariable
        because there is no address to point at: the thread-local slot is
        wherever the libc function said it was."""
        return CFakeVariable("errno", SimTypeInt().with_arch(self.project.arch), codegen=self)

    def _handle_Expr_Load(self, expr: Expr.Load, **kwargs):
        if expr.size == UNDETERMINED_SIZE:
            # the size is undetermined; we force it to 1
            expr_size = 1
            expr_bits = 8
        else:
            expr_size = expr.size
            expr_bits = expr.bits

        if expr_size > 100 and isinstance(expr.addr, Expr.Const):
            return self._handle_Expr_Const(expr.addr, type_=SimTypePointer(SimTypeChar()).with_arch(self.project.arch))

        ty = self.default_simtype_from_bits(expr_bits)

        if expr.tags.get("long_double_load"):
            ty = SimTypeLongDouble().with_arch(self.project.arch)
        load_data_type = expr.tags.get("data_type", None)
        if load_data_type is not None:
            _mapping = {
                "Ity_F32": SimTypeFloat,
                "Ity_F64": SimTypeDouble,
                "Ity_F128": SimTypeFloat128,
            }
            if load_data_type in _mapping:
                ty = _mapping[load_data_type]().with_arch(self.project.arch)

        def negotiate(old_ty: SimType, proposed_ty: SimType) -> SimType:
            old_is_fp = isinstance(old_ty, (SimTypeFloat, SimTypeDouble))
            proposed_is_fp = isinstance(proposed_ty, (SimTypeFloat, SimTypeDouble))
            if old_is_fp != proposed_is_fp:
                # When the proposed type is FP (from the pointer's basetype)
                # and the old type is a same-sized integer default, accept the
                # FP type -- the pointer is more informative than the Load's
                # default integer sizing.
                if proposed_is_fp and old_ty.size == proposed_ty.size:
                    return proposed_ty
                return old_ty

            # we do not allow returning a struct or an array with multiple elements for a primitive type
            if (
                old_ty.size == proposed_ty.size
                and not isinstance(proposed_ty, SimStruct)
                and not (isinstance(proposed_ty, SimTypeArray) and proposed_ty.length != 1)
                and not isinstance(old_ty, SimStruct)
            ):
                return proposed_ty
            return old_ty

        if self._is_errno_location(expr.addr):
            return self._errno_variable()

        expr_var = self._variable_map.variable(expr)
        if expr_var is not None:
            member = self._variable_map.struct_member(expr)
            if member is not None:
                cvar = self._variable(member[0], expr_size)
                offset = member[1]
            else:
                cvar = self._variable(expr_var, expr_size)
                offset = self._variable_map.variable_offset(expr) or 0

            assert type(offset) is int  # I refuse to deal with the alternative
            result = self._access_constant_offset(self._get_variable_reference(cvar), offset, ty, False, negotiate)
        else:
            addr_expr = self._handle(expr.addr)
            result = self._access(addr_expr, ty, False, negotiate)
        return self._tagged_load(result, expr)

    @staticmethod
    def _tagged_load(result: CExpression, expr: Expr.Load) -> CExpression:
        # a field access consumes the pointer arithmetic that carried the instruction address; keep the load's
        # address on the access itself. variables are shared objects and are mapped separately
        if "ins_addr" in expr.tags and not isinstance(result, CVariable) and "ins_addr" not in result.tags:
            result.tags = {**result.tags, **expr.tags}
        return result

    def _handle_Expr_Tmp(self, expr: Tmp, **kwargs):
        l.warning("FIXME: Leftover Tmp expressions are found.")
        return self._variable(SimTemporaryVariable(expr.tmp_idx, expr.bits), expr.size)

    def _handle_Expr_Const(
        self,
        expr: Expr.Const,
        type_=None,
        reference_values: dict[SimType, str | bytes | int | float | Function | MemoryData] | None = None,
        variable=None,
        likely_signed=True,
        **kwargs,
    ):
        inline_string = False
        function_pointer = False

        if type_ is None and "type" in expr.tags:
            type_ = expr.tags["type"]

        expr_var = self._variable_map.variable(expr)
        if type_ is None and expr_var is not None:
            type_ = self._get_variable_type(expr_var)

        expr_reference_values = self._variable_map.reference_values(expr)
        if reference_values is None and expr_reference_values is not None:
            reference_values = expr_reference_values.copy()
        if type_ is None and reference_values is not None and len(reference_values) == 1:  # type: ignore
            type_ = next(iter(reference_values))  # type: ignore

        if isinstance(expr.value, float) and not isinstance(unpack_typeref(type_), SimTypeFloat):
            # a float-valued constant cannot be rendered through an integer type; use the FP type of its width
            type_ = (SimTypeFloat() if expr.bits == 32 else SimTypeDouble()).with_arch(self.project.arch)

        if reference_values is None:
            reference_values = {}
            type_ = unpack_typeref(type_)
            if expr.value in self.kb.obfuscations.type1_deobfuscated_strings:
                deobf_str = self.kb.obfuscations.type1_deobfuscated_strings[expr.value]
                reference_values[SimTypePointer(SimTypeChar())] = deobf_str
                if "deobfuscated_strings" not in self.notes:
                    self.notes["deobfuscated_strings"] = DeobfuscatedStringsNote()
                self.notes["deobfuscated_strings"].add_string("1", deobf_str, ref_addr=expr.value)
                inline_string = True
            elif expr.value in self.kb.obfuscations.type2_deobfuscated_strings:
                deobf_str = self.kb.obfuscations.type2_deobfuscated_strings[expr.value]
                reference_values[SimTypePointer(SimTypeChar())] = deobf_str
                if "deobfuscated_strings" not in self.notes:
                    self.notes["deobfuscated_strings"] = DeobfuscatedStringsNote()
                self.notes["deobfuscated_strings"].add_string("2", deobf_str, ref_addr=expr.value)
                inline_string = True
            elif isinstance(type_, SimTypePointer) and isinstance(type_.pts_to, (SimTypeChar, SimTypeBottom)):
                # char* or void*
                # Try to get a string
                if (
                    self._cfg is not None
                    and expr.value in self._cfg.memory_data
                    and self._cfg.memory_data[expr.value].sort == MemoryDataSort.String
                ):
                    reference_values[type_] = self._cfg.memory_data[expr.value]
                    inline_string = True
            elif isinstance(type_, SimTypeInt):
                # int
                reference_values[type_] = u2s(expr.value, expr.bits) if type_.signed else expr.value

            # we don't know the type of this argument, or the type is not what we are expecting
            # edge cases: (void*)"this is a constant string pointer". in this case, the type_ will be a void*
            # (BOT*) instead of a char*.

            if not reference_values and isinstance(expr.value, int):
                if expr.value in self.project.kb.functions:
                    # It's a function pointer
                    # We don't care about the actual prototype here
                    type_ = SimTypePointer(SimTypeBottom(label="void")).with_arch(self.project.arch)
                    reference_values[type_] = self.project.kb.functions[expr.value]
                    function_pointer = True

                # pure guessing: is it possible that it's a string?
                elif (
                    self._cfg is not None
                    and expr.bits == self.project.arch.bits
                    and expr.value > 0x10000
                    and expr.value in self._cfg.memory_data
                ):
                    md = self._cfg.memory_data[expr.value]
                    if md.sort == MemoryDataSort.String:
                        type_ = SimTypePointer(SimTypeChar().with_arch(self.project.arch)).with_arch(self.project.arch)
                        reference_values[type_] = self._cfg.memory_data[expr.value]
                        # is it a constant string?
                        if is_in_readonly_segment(self.project, expr.value) or is_in_readonly_section(
                            self.project, expr.value
                        ):
                            inline_string = True
                    elif md.sort == MemoryDataSort.UnicodeString:
                        type_ = SimTypePointer(SimTypeWideChar().with_arch(self.project.arch)).with_arch(
                            self.project.arch
                        )
                        reference_values[type_] = self._cfg.memory_data[expr.value]
                        # is it a constant string?
                        if is_in_readonly_segment(self.project, expr.value) or is_in_readonly_section(
                            self.project, expr.value
                        ):
                            inline_string = True

        if type_ is None:
            if isinstance(expr.value, float):
                if expr.bits == 32:
                    type_ = SimTypeFloat().with_arch(self.project.arch)
                else:
                    type_ = SimTypeDouble().with_arch(self.project.arch)
            else:
                # default to int or unsigned int, determined by likely_signed
                type_ = self.default_simtype_from_bits(expr.bits, signed=likely_signed)

        expr_reference_variable = self._variable_map.reference_variable(expr)
        if variable is None and expr_reference_variable is not None:
            variable = expr_reference_variable
            if inline_string:
                self._inlined_strings.add(expr_reference_variable)
            elif function_pointer:
                self._function_pointers.add(expr_reference_variable)

        if (
            variable is not None
            and not reference_values
            and self._const_is_global_reference(expr.value, variable, kwargs.get("pointer_arg", False))
        ):
            cvar = self._variable(variable, None)
            offset = self._variable_map.reference_variable_offset(expr)
            return self._access_constant_offset_reference(self._get_variable_reference(cvar), offset, None)

        return CConstant(expr.value, type_, reference_values=reference_values, tags=expr.tags, codegen=self)

    # constants below this address never become references
    MIN_LOW_DATA_ADDR = 0x1000

    def _const_is_global_reference(self, value: int, variable: SimVariable, pointer_arg: bool = False) -> bool:
        """
        Check whether a constant with a reference variable is shown as a variable reference.

        A constant at or above `min_data_addr` is always shown as a variable reference.
        A lower constant must lie in a section or a segment, and the global must be known as data. This requires that
        the constant is a pointer-typed call argument, that this function loads, stores or passes the global as a
        pointer-typed argument, or that the global has a read/write xref.
        """
        if value >= self.min_data_addr:
            return True
        if value < self.MIN_LOW_DATA_ADDR:
            return False
        loader = self.project.loader
        if loader.find_section_containing(value) is None and loader.find_segment_containing(value) is None:
            return False
        if pointer_arg:
            return True
        start, end = value, value + 1
        if isinstance(variable, SimMemoryVariable) and isinstance(variable.addr, int):
            start, end = min(start, variable.addr), max(end, variable.addr + max(variable.size or 1, 1))
        if self._accessed_data_addrs is None:
            collector = _DataAccessCollector(self._variable_map)
            collector.walk(self._sequence)
            self._accessed_data_addrs = sorted(collector.viewer.addrs)
        i = bisect.bisect_left(self._accessed_data_addrs, start)
        if i < len(self._accessed_data_addrs) and self._accessed_data_addrs[i] < end:
            return True
        return any(
            start <= xref.dst < end and xref.type in (XRefType.Read, XRefType.Write)
            for xref in self.kb.xrefs.get_xrefs_by_dst_region(start, end - 1)
        )

    def _handle_Expr_UnaryOp(self, expr: Expr.UnaryOp, type_: SimType | None = None, **kwargs):
        data_type = None
        ref = False
        if expr.op == UnaryOpKind.Reference:
            ref = True
            if isinstance(type_, SimTypePointer) and not isinstance(type_.pts_to, SimTypeBottom):
                data_type = type_.pts_to

        if expr.op in {UnaryOpKind.SignBit, UnaryOpKind.MovMskPD, UnaryOpKind.MovMskPS}:
            return self._handle_sign_mask(expr)

        operand = self._handle(expr.operand, lvalue=expr.op == UnaryOpKind.Reference, type_=data_type, ref=ref)

        if expr.op == UnaryOpKind.Reference and isinstance(operand, CUnaryOp) and operand.op == "Dereference":
            # cancel out
            return operand.operand
        if expr.op in {UnaryOpKind.Neg, UnaryOpKind.Not}:
            operand = self._fp_operand_bits(operand, expr.operand.bits)
        return CUnaryOp(
            expr.op,
            operand,
            tags=expr.tags,
            codegen=self,
        )

    def _handle_sign_mask(self, expr: Expr.UnaryOp) -> CExpression:
        """SignBit(x) -> signbit(x); MovMskPD/PS(v) -> _mm[256]_movemask_pd/ps(v), or signbit(v) when v is a scalar
        float variable (its upper lanes carry nothing in a scalar context)."""
        name = "signbit"
        if expr.op != UnaryOpKind.SignBit:
            operand = self._handle(expr.operand)
            if not isinstance(operand.type, SimTypeFloat):
                prefix = "_mm256" if expr.operand.bits == 256 else "_mm"
                name = f"{prefix}_movemask_{'ps' if expr.op == Expr.UnaryOpKind.MovMskPS else 'pd'}"
        call = Expr.Call(expr.idx, name, args=[expr.operand], bits=max(expr.bits, 32), **expr.tags)
        return self._handle(call)

    def _fp_constant(self, operand: CExpression, ail_operand: Expr.Expression, scalar: bool = True) -> CExpression:
        """An integer constant operand of an FP operation carries the bit pattern of a float or double; render it as
        that value. Formatting flags would not do: they are shared by every constant of the same value and
        instruction address, including the integer ones."""
        if not (isinstance(operand, CConstant) and isinstance(operand.value, int)) or ail_operand.bits not in (
            32,
            64,
            128,
        ):
            return operand
        if ail_operand.bits == 128:
            if not scalar:
                return operand
            return CConstant(
                operand.value, SimTypeFloat128().with_arch(self.project.arch), tags=operand.tags, codegen=self
            )
        if ail_operand.bits == 32:
            value = struct.unpack("<f", struct.pack("<I", operand.value & 0xFFFF_FFFF))[0]
            type_ = SimTypeFloat()
        else:
            value = struct.unpack("<d", struct.pack("<Q", operand.value & 0xFFFF_FFFF_FFFF_FFFF))[0]
            type_ = SimTypeDouble()
        return CConstant(value, type_, tags=operand.tags, codegen=self)

    # VEX IRRoundingMode constants
    _ROUND_UNOPS = {0: "RoundEven", 1: "Floor", 2: "Ceil", 3: "Trunc", 4: "RoundAway"}

    @classmethod
    def _round_unop(cls, rm: Expr.Expression) -> str | None:
        """The libm-shaped CUnaryOp op for `Round(rm, x)`: rint() for the dynamic (current) mode, a fixed-mode
        function for a constant one; None for a constant mode with no C counterpart."""
        if isinstance(rm, Expr.Const):
            return cls._ROUND_UNOPS.get(rm.value) if isinstance(rm.value, int) else None
        return "Rint"

    def _handle_Expr_BinaryOp(self, expr: BinaryOp, **kwargs):
        expr_var = self._variable_map.variable(expr)
        if expr_var is not None:
            cvar = self._variable(expr_var, None)
            return self._access_constant_offset_reference(
                self._get_variable_reference(cvar), self._variable_map.variable_offset(expr) or 0, None
            )

        sse = self._handle_sse_binop(expr)
        if sse is not None:
            return sse

        if expr.op in {BinaryOpKind.CmpEQF, BinaryOpKind.CmpNEF} and expr.operands[0].likes(expr.operands[1]):
            # the self-compare is the NaN test
            isnan = self._handle(Expr.Call(expr.idx, "isnan", args=[expr.operands[0]], bits=expr.bits, **expr.tags))
            if expr.op == BinaryOpKind.CmpNEF:
                return isnan
            return CUnaryOp("Not", isnan, tags=expr.tags, codegen=self)

        if expr.op == BinaryOpKind.Round:
            round_op = self._round_unop(expr.operands[0])
            if round_op is not None:
                return CUnaryOp(round_op, self._handle(expr.operands[1]), tags=expr.tags, codegen=self)

        if expr.op in Expr.FLOAT_OPS and expr.vector_count is None:
            # an FP operation reads its operands as FP values of their own width; constants keep _fp_constant
            lhs = self._handle(expr.operands[0], type_=self._fp_operand_type(expr.operands[0]))
            rhs_type = None if expr.op == BinaryOpKind.Scale else self._fp_operand_type(expr.operands[1])
            rhs = self._handle(expr.operands[1], type_=rhs_type)
        else:
            lhs = self._handle(expr.operands[0])
            rhs = self._handle(expr.operands[1], likely_signed=expr.op not in {BinaryOpKind.And, BinaryOpKind.Or})

        if expr.op in Expr.FLOAT_OPS:
            scalar = expr.vector_count is None
            lhs = self._fp_view_of_int_lvalue(self._fp_constant(lhs, expr.operands[0], scalar), expr.operands[0].bits)
            if expr.op != BinaryOpKind.Scale:  # ldexp's exponent operand is an integer
                rhs = self._fp_view_of_int_lvalue(
                    self._fp_constant(rhs, expr.operands[1], scalar), expr.operands[1].bits
                )
        else:
            # an integer operation on an FP-typed operand works on its bit pattern
            lhs = self._fp_operand_bits(lhs, expr.operands[0].bits)
            rhs = self._fp_operand_bits(rhs, expr.operands[1].bits)

        if expr.op == BinaryOpKind.Mull:
            # A widening multiplication reads its operands with its own signedness, e.g. `imul dil`.
            # A constant operand takes its value at that signedness, so 0x93 is -109.
            bits = expr.operands[0].bits
            lhs, rhs = self._compare_operands(lhs, rhs, bits, bool(expr.signed))
            if expr.signed:
                factors = []
                for factor in (lhs, rhs):
                    if isinstance(factor, CConstant) and isinstance(factor.value, int):
                        value = factor.value & ((1 << bits) - 1)
                        if value >> (bits - 1):
                            ty = self.default_simtype_from_bits(max(bits, 32), signed=True)
                            factor = CConstant(value - (1 << bits), ty, tags=factor.tags, codegen=self)
                    factors.append(factor)
                lhs, rhs = factors

        if expr.op == BinaryOpKind.Mull:
            # The operands of an n x n -> 2n bits multiplication are read with the signedness of the multiplication.
            # We widen one operand so that C computes the product at its width.
            bits = expr.operands[0].bits
            lhs = self._read_as(lhs, bits, bool(expr.signed))
            rhs = self._read_as(rhs, bits, bool(expr.signed))
            wide = self.default_simtype_from_bits(expr.bits, signed=bool(expr.signed))
            lhs = CKeptCast(None, wide, lhs, codegen=self)
        elif (
            expr.op in {BinaryOpKind.Shr, BinaryOpKind.Sar}
            and isinstance(expr.operands[0], BinaryOp)
            and expr.operands[0].op in {BinaryOpKind.Mul, BinaryOpKind.Mull}
            and isinstance(lhs, CBinaryOp)
        ):
            # the code takes the high bits of a product, so we compute the product at its width
            bits = expr.operands[0].bits
            for side, other in (("lhs", lhs.rhs), ("rhs", lhs.lhs)):
                factor = getattr(lhs, side)
                other_bits = c_literal_bits(other)
                if (
                    type(factor) is CTypeCast  # pylint:disable=unidiomatic-typecheck
                    and other_bits is not None
                    and max(other_bits, 32) < bits
                    and int_width_and_signedness(unpack_typeref(factor.dst_type)) is not None
                    and factor.dst_type.size == bits
                ):
                    # C multiplies two ints unless this factor is widened, so we keep the cast
                    inner = factor.expr
                    if type(inner) is CTypeCast and is_sign_fixing_cast(inner):  # pylint:disable=unidiomatic-typecheck
                        # `(long long)(int)x` reads x with the signedness of the inner cast
                        inner = CKeptCast(inner.src_type, inner.dst_type, inner.expr, codegen=self)
                    setattr(lhs, side, CKeptCast(inner.type, factor.dst_type, inner, codegen=self))
            # a literal factor takes the signedness of the other factor
            factors = [lhs.lhs, lhs.rhs]
            typed = [f for f in factors if not isinstance(f, CConstant)] or factors
            signs = [int_width_and_signedness(unpack_typeref(f.type)) if f.type is not None else None for f in typed]
            if signs and None not in signs and all(sg[1] for sg in signs) != (expr.op == BinaryOpKind.Sar):
                shifted = self.default_simtype_from_bits(bits, signed=expr.op == BinaryOpKind.Sar)
                lhs = CKeptCast(None, shifted, lhs, codegen=self)

        if (
            expr.op in {BinaryOpKind.Rol, BinaryOpKind.Ror, BinaryOpKind.Shr, BinaryOpKind.Sar}
            and expr.operands[0].bits in {8, 16}
        ):
            lhs = self._narrow_shift_operand(expr.op, lhs, expr.operands[0].bits)

        div_signed = None
        if expr.op in {BinaryOpKind.Div, BinaryOpKind.Mod}:
            # a division reads its operands with its own signedness
            div_signed = bool(expr.signed)
            bits = expr.operands[0].bits
            lhs, rhs = self._compare_operands(lhs, rhs, bits, div_signed)
            if div_signed and isinstance(rhs, CConstant) and isinstance(rhs.value, int):
                # we print a negative divisor as a negative value, not as 253 or 0xfffffffd
                value = rhs.value & ((1 << bits) - 1)
                if value >> (bits - 1):
                    ty = self.default_simtype_from_bits(max(bits, 32), signed=True)
                    rhs = CConstant(value - (1 << bits), ty, tags=rhs.tags, codegen=self)

        cmp_signed = None
        if expr.op in _ORDER_CMP_OPS:
            cmp_signed = expr.signed
            bits = expr.operands[0].bits
            lhs, rhs = self._compare_operands(lhs, rhs, bits, cmp_signed)
            if bits in {8, 16}:
                # C computes narrow wrapping arithmetic as an int, so we cast the operand
                ty = self.default_simtype_from_bits(bits, signed=cmp_signed)
                lhs, rhs = (
                    CTypeCast(None, ty, o, codegen=self) if is_wrapping_arithmetic(o) else o for o in (lhs, rhs)
                )
        elif expr.op in {BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE}:
            bits = expr.operands[0].bits
            truncated = False
            if bits in {8, 16}:
                # C computes narrow wrapping arithmetic as an int, and the compare only needs the low bits
                for operand in (lhs, rhs):
                    truncated |= is_wrapping_arithmetic(operand)
                if truncated:
                    ty = self.default_simtype_from_bits(bits, signed=False)
                    lhs, rhs = (
                        CTypeCast(None, ty, o, codegen=self) if is_wrapping_arithmetic(o) else o for o in (lhs, rhs)
                    )
            cmp_signed = self._equality_signedness(lhs, rhs, bits)
            if cmp_signed is None and truncated:
                cmp_signed = False
            if cmp_signed is not None:
                lhs, rhs = self._compare_operands(lhs, rhs, bits, cmp_signed)
                lhs, rhs = self._narrow_constant(lhs, bits, cmp_signed), self._narrow_constant(rhs, bits, cmp_signed)

        return CBinaryOp(
            expr.op,
            lhs,
            rhs,
            signed=div_signed if cmp_signed is None else cmp_signed,
            tags=expr.tags,
            codegen=self,
            # a chain of && and || is long, not deep; its operands collapse on their own
            collapsed=expr.depth > self.binop_depth_cutoff
            and expr.op not in {BinaryOpKind.LogicalAnd, BinaryOpKind.LogicalOr},
        )

    @staticmethod
    def _equality_signedness(lhs: CExpression, rhs: CExpression, bits: int) -> bool | None:
        """
        Get the signedness with which both operands of a narrow equality compare must be read. This is needed when
        the operands differ in signedness, or when a constant is out of the range of the other operand's type.
        Return None when C compares the operands as the code does.
        """
        if bits >= 32:
            return None
        signs = []
        for operand in (lhs, rhs):
            if isinstance(operand, CConstant):
                continue
            if is_promoted_arithmetic(operand):
                # C computes this operand as an int, so we cannot use its narrow type
                return None
            ws = compare_width_and_signedness(unpack_typeref(operand.type))
            if ws is None or ws[0] != bits:
                return None
            signs.append(ws[1])
        if len(signs) == 2:
            return None if signs[0] == signs[1] else False
        if len(signs) == 1:
            const = lhs if isinstance(lhs, CConstant) else rhs
            if not isinstance(const.value, int) or isinstance(const.value, bool):
                return None
            lo, hi = (-(1 << (bits - 1)), 1 << (bits - 1)) if signs[0] else (0, 1 << bits)
            return None if lo <= const.value < hi else signs[0]
        return None

    def _narrow_constant(self, operand: CExpression, bits: int, signed: bool) -> CExpression:
        """
        Retype a constant that is compared at a narrow width, so that it is printed as the value of that width and
        signedness. For example, 255 against a char is -1.
        """
        if not isinstance(operand, CConstant) or not isinstance(operand.value, int) or isinstance(operand.value, bool):
            return operand
        uval = operand.value & ((1 << bits) - 1)
        value = u2s(uval, bits) if signed else uval
        if value == operand.value:
            return operand
        ty = self.default_simtype_from_bits(bits, signed=signed)
        return CConstant(operand.value, ty, reference_values={ty: value}, tags=operand.tags, codegen=self)

    def _read_as(self, operand: CExpression, bits: int, signed: bool) -> CExpression:
        # cast an operand of a widening multiplication to the signedness of the multiplication
        if isinstance(operand, CConstant):
            return self._compare_operand(operand, bits, signed)
        ws = int_width_and_signedness(unpack_typeref(operand.type)) if operand.type is not None else None
        if ws is None or ws[0] != bits or ws[1] == signed:
            return operand
        return CKeptCast(None, self.default_simtype_from_bits(bits, signed=signed), operand, codegen=self)

    def _compare_operands(
        self, lhs: CExpression, rhs: CExpression, bits: int, signed: bool
    ) -> tuple[CExpression, CExpression]:
        lty, rty = unpack_typeref(lhs.type), unpack_typeref(rhs.type)
        if (
            isinstance(lty, SimTypePointer)
            and lty == rty
            and not isinstance(lhs, CConstant)
            and not isinstance(rhs, CConstant)
        ):
            # two pointers of the same type are compared as addresses
            return lhs, rhs
        return self._compare_operand(lhs, bits, signed), self._compare_operand(rhs, bits, signed)

    def _narrow_shift_operand(self, op: BinaryOpKind, operand: CExpression, bits: int) -> CExpression:
        """
        Get the operand of an 8-bit or 16-bit shift or rotation as C must read it.

        C computes narrow arithmetic as an int. A rotation macro rotates at the width of the type of its operand, and
        a right shift brings down the bits of the int above the narrow width.
        We cast the operand to the narrow width with the signedness of the shift, unless the operand is already
        printed with that type or, for a shift, the int value is the narrow value extended.
        """
        signed = op == BinaryOpKind.Sar
        if op in {BinaryOpKind.Rol, BinaryOpKind.Ror}:
            ws = int_width_and_signedness(unpack_typeref(operand.type)) if operand.type is not None else None
            if (
                ws is not None
                and ws[0] == bits
                and not is_promoted_arithmetic(operand)
                and not isinstance(operand, CConstant)
            ):
                return operand
        elif self._int_value_is_narrow(operand, bits, signed):
            return operand
        return CKeptCast(None, self.default_simtype_from_bits(bits, signed=signed), operand, codegen=self)

    def _int_value_is_narrow(self, expr: CExpression, bits: int, signed: bool) -> bool:
        """Check if the int C computes for `expr` is its low `bits` bits extended with the given signedness."""
        if isinstance(expr, CConstant):
            return isinstance(expr.value, int) and 0 <= expr.value < 1 << (bits - 1)
        if isinstance(expr, CBinaryOp):
            if expr.op in _TRUTH_OPS:
                return True
            if expr.op in {"And", "Or", "Xor"}:
                fits = [self._int_value_is_narrow(o, bits, signed) for o in (expr.lhs, expr.rhs)]
                if all(fits):
                    return True
                # a mask without high bits clears the high bits of the other operand
                return (
                    expr.op == "And"
                    and not signed
                    and any(f and self._int_value_is_narrow(o, bits, False) for f, o in zip(fits, (expr.lhs, expr.rhs)))
                )
            return False
        if is_promoted_arithmetic(expr):
            return False
        ws = int_width_and_signedness(unpack_typeref(expr.type)) if expr.type is not None else None
        return ws is not None and ws[0] == bits and ws[1] == signed

    def _compare_operand(self, operand: CExpression, bits: int, signed: bool) -> CExpression:
        """
        Make an operand of an integer ordering compare read with the compare's signedness: retype constants (so
        0x80000058 prints as -2147483560 under a signed compare) and cast same-width variables of the other signedness.
        A pointer is unsigned.
        """
        ws = compare_width_and_signedness(unpack_typeref(operand.type))
        if ws is None or ws[0] != bits:
            return operand
        if isinstance(operand, CConstant):
            if not isinstance(operand.value, int) or isinstance(operand.value, bool):
                return operand
            if operand.reference_values is not None and any(
                not isinstance(v, int) for v in operand.reference_values.values()
            ):
                return operand
            uval = operand.value & ((1 << bits) - 1)
            if uval < 1 << (bits - 1) and not isinstance(unpack_typeref(operand.type), SimTypePointer):
                # prints the same either way
                return operand
            # The constant takes the value that the compare reads.
            # 222 typed as char is -34 under a signed 8-bit compare.
            value = u2s(uval, bits) if signed else uval
            if ws[1] == signed and operand.value == value and operand.reference_values is None:
                return operand
            ty = self.default_simtype_from_bits(bits, signed=signed)
            return CConstant(operand.value, ty, reference_values={ty: value}, tags=operand.tags, codegen=self)
        if int_operand_signedness(operand) in (None, signed):
            return operand
        if isinstance(operand, CTypeCast):
            inner_ws = int_width_and_signedness(unpack_typeref(operand.src_type))
            if inner_ws is not None and inner_ws[0] == bits and int_operand_signedness(operand.expr) == signed:
                # (unsigned int)x with int x under a signed operation: drop the cast
                return operand.expr
        return CTypeCast(None, self.default_simtype_from_bits(bits, signed=signed), operand, codegen=self)

    def _handle_Expr_Convert(self, expr: Expr.Convert, **kwargs):
        sse = self._handle_sse_lane_read(expr)
        if sse is not None:
            return sse
        if expr.vector_count is not None:
            child = self._handle(expr.operand)
            return CVectorConvert(expr, child, tags=expr.tags, codegen=self)

        child = self._handle(expr.operand)
        if (
            isinstance(expr.operand, BinaryOp)
            and expr.operand.op == BinaryOpKind.Mull
            and expr.to_bits <= expr.operand.operands[0].bits
            and isinstance(child, CBinaryOp)
        ):
            # only the low half of a widening product is used, so we drop the casts on the operands
            for side in ("lhs", "rhs"):
                factor = getattr(child, side)
                while isinstance(factor, CKeptCast):
                    factor = factor.expr
                setattr(child, side, factor)
        if expr.from_type == Expr.ConvertType.TYPE_FP:
            child = self._fp_view_of_int_lvalue(child, expr.operand.bits)
        if (
            expr.from_bits == 1
            and expr.to_bits > 1
            and isinstance(child, CBinaryOp)
            and child.op in {"CmpNE", "CmpNEF"}
        ):
            # a bool used as an integer value: `x != 0` must not be shortened to `x`
            child._cstyle_null_cmp = False

        is_fp = expr.to_type == Expr.ConvertType.TYPE_FP
        if is_fp:
            # FP->FP or INT->FP
            fp_dst_type: SimTypeFloat | None = None
            if expr.to_bits == 32:
                fp_dst_type = SimTypeFloat()
            elif expr.to_bits == 64:
                fp_dst_type = SimTypeDouble()
            elif expr.to_bits == 80:
                # VEX models x87 as F64; the widening to 80 bits is implicit in C
                return child
            elif expr.to_bits == 128:
                fp_dst_type = SimTypeFloat128()
            else:
                # no C float type of this width: fall back to an integer cast of the same width
                is_fp = False
            if fp_dst_type is not None:
                if expr.from_type == Expr.ConvertType.TYPE_INT:
                    child = self._int_to_fp_operand(child, expr.from_bits, expr.is_signed)
                return CTypeCast(None, fp_dst_type.with_arch(self.project.arch), child, tags=expr.tags, codegen=self)

        if expr.from_type == Expr.ConvertType.TYPE_INT:
            child = self._fp_operand_bits(child, expr.from_bits)

        # Use a mask to represent non-standard size conversions
        if (
            expr.from_type != Expr.ConvertType.TYPE_FP
            and expr.to_bits < expr.from_bits
            and expr.to_bits not in _CAST_TYPES_BY_BITS
        ):
            const_type = child.type if child.type is not None else self.default_simtype_from_bits(expr.from_bits, False)
            mask = CConstant((1 << expr.to_bits) - 1, const_type, codegen=self, tags=expr.tags)
            return CBinaryOp("And", child, mask, codegen=self, tags=expr.tags)

        # Cast to the smallest size that can hold the new value
        dst_type_cls = next((cls for bits, cls in _CAST_TYPES_BY_BITS.items() if bits >= expr.to_bits), None)
        if dst_type_cls is None or expr.to_bits < 1:
            raise UnsupportedNodeTypeError(f"Unsupported conversion bits {expr.to_bits}.")
        dst_type: SimTypeInt | SimTypeChar = dst_type_cls()

        orig_child_signed = getattr(child.type, "signed", False)
        # C computes 8/16-bit arithmetic as an int, but the conversion only extends the low bits
        wraps = expr.from_bits in {8, 16} and expr.to_bits > expr.from_bits and is_wrapping_arithmetic(child)

        # signedness of converted type is hard (only relevant for integer destination types)
        if not is_fp and expr.from_type != Expr.ConvertType.TYPE_FP:
            if expr.to_bits < expr.from_bits:
                # very sketchy. basically a guess
                # can we even generate signed downcasts?
                dst_type.signed = orig_child_signed | expr.is_signed
            else:
                dst_type.signed = expr.is_signed
        elif not is_fp:
            # FP->INT: signedness from the expression
            dst_type.signed = expr.is_signed

        # do we need an intermediate cast?
        if (
            not is_fp
            and expr.from_type != Expr.ConvertType.TYPE_FP
            and orig_child_signed != expr.is_signed
            and expr.to_bits > expr.from_bits
            and child.type is not None
        ):
            # this is a problem. sign-extension only happens when the SOURCE of the cast is signed
            # a child whose type has no size (e.g., a function or a bottom type) is as wide as the conversion says
            # The conversion reads `from_bits` bits, so we prefer `from_bits` to the width of the child type.
            child_bits = expr.from_bits if expr.from_bits in _CAST_TYPES_BY_BITS else child.type.size
            if child_bits is None:
                child_bits = expr.from_bits
            child_ty = self.default_simtype_from_bits(child_bits, expr.is_signed)
            child = CTypeCast(None, child_ty, child, codegen=self)
        if (
            wraps
            and not is_fp
            and expr.from_type != Expr.ConvertType.TYPE_FP
            and not (isinstance(child, CTypeCast) and child.dst_type.size == expr.from_bits)
        ):
            child = CTypeCast(None, self.default_simtype_from_bits(expr.from_bits, expr.is_signed), child, codegen=self)

        return CTypeCast(None, dst_type.with_arch(self.project.arch), child, tags=expr.tags, codegen=self)

    def _handle_Expr_Extract(self, expr: Expr.Extract, **kwargs):
        sse = self._handle_sse_extract(expr)
        if sse is not None:
            return sse
        child = self._handle(expr.base)
        target_type = self.default_simtype_from_bits(expr.bits, False)
        offset = (
            expr.offset.value if isinstance(expr.offset, Expr.Const) and isinstance(expr.offset.value, int) else None
        )
        child_type = child.type
        assert child_type is not None
        if isinstance(child_type, TypeRef):
            child_type = child_type.type
        wanted = kwargs.get("type_")
        if (
            offset == 0
            and isinstance(child, CVariable)
            and isinstance(wanted, SimType)
            and _reinterpretation_cancels(child_type, wanted, expr.bits)
        ):
            # the consumer takes the variable's own type: the bit-pattern view is a no-op
            return child
        if isinstance(child_type, SimStruct) and offset is not None:
            field = next((name for name, off in child_type.offsets.items() if off == offset), None)
            if field is not None and expr.bits == child_type.fields[field].size:
                return CVariableField(child, CStructField(child_type, offset, field, codegen=self), codegen=self)
        if isinstance(child_type, (SimTypeInt, SimTypePointer)) and is_lsb_extract(expr):
            return CTypeCast(child_type, target_type, child, codegen=self)
        uncast = child
        while isinstance(uncast, CTypeCast):
            uncast = uncast.expr
        if (
            isinstance(child_type, (SimTypeInt, SimTypeChar, SimTypeNum))
            and offset is not None
            and not isinstance(uncast, (CVariable, CVariableField, CIndexedVariable))
            and not is_addressable_lvalue(uncast)
        ):
            # a computed scalar (a conversion, a call) has no address to offset: read the bits by shifting
            shifted = CBinaryOp(
                "Shr",
                child,
                CConstant(offset * self.project.arch.byte_width, SimTypeInt(), codegen=self),
                codegen=self,
            )
            return CTypeCast(child_type, target_type, shifted, codegen=self)

        if (
            isinstance(child, CTypeCast)
            and self._is_lvalue(child.expr)
            and offset is not None
            and expr.endness == Endness.LE
            and child.expr.type is not None
            and isinstance(unpack_typeref(child.expr.type), (SimTypeInt, SimTypeChar, SimTypeNum))
            and child.expr.type.size is not None
            and child.expr.type.size >= offset * 8 + expr.bits
        ):
            # a widened lvalue: the bytes live in the variable itself
            child = child.expr
            assert child.type is not None
            child_type = unpack_typeref(child.type)

        if not self._is_lvalue(child):
            # a non-lvalue has no address: (T)(expr >> 8*k)
            if offset is not None:
                shift = offset * 8 if expr.endness == Endness.LE else expr.base.bits - offset * 8 - expr.bits
                shift_expr: CExpression = CConstant(shift, SimTypeInt(), codegen=self)
            else:
                shift_expr = CBinaryOp(
                    "Mul", self._handle(expr.offset), CConstant(8, SimTypeInt(), codegen=self), codegen=self
                )
                if expr.endness != Endness.LE:
                    shift_expr = CBinaryOp(
                        "Sub",
                        CConstant(expr.base.bits - expr.bits, SimTypeInt(), codegen=self),
                        shift_expr,
                        codegen=self,
                    )
            shifted = CBinaryOp("Shr", child, shift_expr, codegen=self)
            return CTypeCast(shifted.type, target_type, shifted, codegen=self)

        voidp = SimTypePointer(SimTypeBottom()).with_arch(self.project.arch)
        child_ref = None
        if isinstance(child, CUnaryOp) and child.op == "Dereference":
            # &*p is p
            child_ref = child.operand
            while isinstance(child_ref, CTypeCast) and isinstance(child_ref.type, SimTypePointer):
                child_ref = child_ref.expr
            ref_ty = unpack_typeref(child_ref.type)
            if isinstance(ref_ty, SimTypePointer) and isinstance(
                array_ty := unpack_typeref(ref_ty.pts_to), SimTypeArray
            ):
                end_bits = None if offset is None else offset * self.project.arch.byte_width + expr.bits
                if end_bits is None or array_ty.size is None or array_ty.size < end_bits:
                    # We do not add an offset to a pointer to an array that does not hold the extracted bytes
                    child_ref = None
        if child_ref is None:
            child_ref = CUnaryOp("Reference", child, codegen=self)
        inner_expr = CTypeCast(
            SimTypePointer(child_type).with_arch(self.project.arch),
            voidp,
            child_ref,
            codegen=self,
        )
        if offset != 0:
            inner_expr = CBinaryOp(
                "Add",
                inner_expr,
                CConstant(offset, SimTypeInt(), codegen=self),
                codegen=self,
            )
        return CUnaryOp(
            "Dereference",
            CTypeCast(
                voidp,
                SimTypePointer(target_type).with_arch(self.project.arch),
                inner_expr,
                codegen=self,
            ),
            codegen=self,
        )

    def _handle_Expr_Insert(self, expr: Expr.Insert, **kwargs):
        # should never really be used - should be handled by Assignment
        return CFunctionCall(
            "_INSERT",
            None,
            [self._handle(expr.base), self._handle(expr.offset), self._handle(expr.value)],
            codegen=self,
        )

    def _handle_Expr_VEXCCallExpression(self, expr: Expr.VEXCCallExpression, **kwargs):
        operands = [self._handle(arg) for arg in expr.operands]
        return CVEXCCallExpression(expr.callee, operands, tags=expr.tags, codegen=self)

    def _handle_Expr_Dirty(self, expr: Expr.DirtyExpression, **kwargs):
        operands = [self._handle(operand) for operand in expr.operands]
        return CDirtyExpression(expr, operands, codegen=self)

    def _handle_Expr_ITE(self, expr: Expr.ITE, **kwargs):
        iftrue = self._handle(expr.iftrue)
        iffalse = self._handle(expr.iffalse)
        # an ITE selects bits: an FP-typed arm next to an integer-typed one is read as its bit pattern
        true_fp = isinstance(unpack_typeref(iftrue.type), SimTypeFloat) if iftrue.type is not None else False
        false_fp = isinstance(unpack_typeref(iffalse.type), SimTypeFloat) if iffalse.type is not None else False
        if true_fp != false_fp:
            if true_fp and iffalse.type is not None and isinstance(unpack_typeref(iffalse.type), _INT_TYPES):
                iftrue = self._fp_operand_bits(iftrue, expr.iftrue.bits)
            elif false_fp and iftrue.type is not None and isinstance(unpack_typeref(iftrue.type), _INT_TYPES):
                iffalse = self._fp_operand_bits(iffalse, expr.iffalse.bits)
        return CITE(self._handle(expr.cond), iftrue, iffalse, tags=expr.tags, codegen=self)

    def _handle_Reinterpret(self, expr: Expr.Reinterpret, **kwargs):
        def _to_type(bits, typestr):
            if typestr == "I":
                if bits == 32:
                    r = SimTypeInt(signed=False)
                elif bits == 64:
                    r = SimTypeLongLong(signed=False)
                else:
                    raise TypeError(f"Unsupported integer type with bits {bits} in Reinterpret")
            elif typestr == "F":
                if bits == 32:
                    r = SimTypeFloat()
                elif bits == 64:
                    r = SimTypeDouble()
                else:
                    raise TypeError(f"Unsupported floating-point type with bits {bits} in Reinterpret")
            else:
                raise TypeError(f"Unexpected reinterpret type {typestr}")
            return r.with_arch(self.project.arch)

        src_type = _to_type(expr.from_bits, expr.from_type)
        dst_type = _to_type(expr.to_bits, expr.to_type)
        operand = self._handle(expr.operand)
        wanted = kwargs.get("type_")
        if (
            isinstance(operand, CVariable)
            and isinstance(wanted, SimType)
            and expr.from_bits == expr.to_bits
            and _reinterpretation_cancels(operand.type, wanted, expr.from_bits)
        ):
            return operand
        if (
            expr.to_type == "I"
            and isinstance(operand, CFunctionCall)
            and isinstance(operand.callee_target, str)
            and operand.callee_target.startswith("_mm_")
            and isinstance(operand.type, SimTypeInt)
            and operand.type.size == expr.to_bits
        ):
            # an SSE lane read already yields the integer bits; keep its own C type
            return operand
        return CReinterpret(src_type, dst_type, operand, tags=expr.tags, codegen=self)

    def _handle_MultiStatementExpression(self, expr: Expr.MultiStatementExpression, **kwargs):
        cstmts = CStatements(
            [self._handle(stmt, is_expr=False) for stmt in expr.stmts if not self._is_slot_reload(stmt)], codegen=self
        )
        cexpr = self._handle(expr.expr)
        return CMultiStatementExpression(cstmts, cexpr, tags=expr.tags, codegen=self)

    def _handle_VirtualVariable(
        self,
        expr: Expr.VirtualVariable,
        lvalue: bool = False,
        type_: SimType | None = None,
        ref: bool = False,
        **kwargs,
    ):
        expr_var = self._variable_map.variable(expr)
        member = self._variable_map.struct_member(expr) if expr_var is not None else None
        if member is None and ref and expr.was_stack and isinstance(expr_var, SimStackVariable):
            # this is the address of a slot inside a wider variable
            offset = self._variable_map.variable_offset(expr)
            if offset and expr_var.offset + offset == expr.stack_offset:
                member = expr_var, offset
        if member is not None:
            # the vvar is a member of a struct- or array-typed stack variable
            cbasevar = self._variable(member[0], None, vvar_id=expr.varid)
            if ref and member[1] == 0:
                return cbasevar
            data_type = type_ if type_ is not None else SimTypeNum(expr.bits, signed=False).with_arch(self.project.arch)
            return self._access_constant_offset(
                self._get_variable_reference(cbasevar),
                member[1],
                data_type,
                lvalue,
                lambda old, proposed: proposed if qualifies_for_simple_cast(old, proposed) else old,
            )
        if expr_var is not None:
            cvar = self._variable(expr_var, None, vvar_id=expr.varid)
            self.occurrence_bits[id(cvar)] = (cvar, expr.bits)

            declared = self._widest_scalar_type(cvar.unified_variable) if expr.was_stack and not ref else None
            if (
                declared is not None
                and declared.size > expr.bits
                and isinstance(expr_var, SimStackVariable)
                and expr_var.offset == cvar.unified_variable.offset
                and not self._variable_map.variable_offset(expr)
            ):
                # this version only covers the leading bytes of the wider declared variable
                part = cvar.type
                if (
                    part is None
                    or part.size != expr.bits
                    or isinstance(unpack_typeref(part), (SimStruct, SimTypeArray))
                ):
                    part = SimTypeNum(expr.bits, signed=False).with_arch(self.project.arch)
                whole = CVariable(
                    expr_var,
                    unified_variable=cvar.unified_variable,
                    variable_type=declared,
                    codegen=self,
                    vvar_id=expr.varid,
                )
                if not lvalue:
                    return CTypeCast(declared, part, whole, tags=expr.tags, codegen=self)
                return CUnaryOp(
                    "Dereference",
                    CTypeCast(
                        SimTypePointer(declared).with_arch(self.project.arch),
                        SimTypePointer(part).with_arch(self.project.arch),
                        CUnaryOp("Reference", whole, codegen=self),
                        codegen=self,
                    ),
                    tags=expr.tags,
                    codegen=self,
                )

            if not lvalue and self._is_leading_bytes_of_composite(expr, expr_var, cvar.type):
                # We read the leading member of the variable. This check goes before the size check because the
                # variable may still have its placeholder size.
                return self._access_constant_offset(
                    self._get_variable_reference(cvar),
                    0,
                    SimTypeNum(expr.bits, signed=False).with_arch(self.project.arch),
                    False,
                    lambda old, proposed: proposed if qualifies_for_simple_cast(old, proposed) else old,
                )
            if not lvalue and expr_var.size != expr.size:
                l.warning(
                    "VirtualVariable size (%d) and variable size (%d) do not match. Force a type cast.",
                    expr.size,
                    expr_var.size,
                )
                src_type = cvar.type
                dst_type = {
                    64: SimTypeLongLong(signed=False),
                    32: SimTypeInt(signed=False),
                    16: SimTypeShort(signed=False),
                    8: SimTypeChar(signed=False),
                }.get(expr.bits)
                if dst_type is not None:
                    dst_type = dst_type.with_arch(self.project.arch)
                    return CTypeCast(src_type, dst_type, cvar, tags=expr.tags, codegen=self)
            return cvar

        if expr.was_reg:
            # Variable recovery does not create variables for the stack pointer, the instruction
            # pointer or the link register, so a surviving write to one of them arrives here with
            # nothing mapped. A register we could not name as a variable is still a register.
            return CRegister(
                register_display_name(self.project.arch, expr.oident, expr.size), tags=expr.tags, codegen=self
            )

        return CDirtyExpression(expr, codegen=self)

    def _handle_Expr_StackBaseOffset(self, expr: StackBaseOffset, **kwargs):
        expr_var = self._variable_map.variable(expr)
        if expr_var is not None:
            var_thing = self._variable(expr_var, expr.size)
            var_thing.tags = dict(expr.tags)
            if "def_at" in var_thing.tags and "ins_addr" not in var_thing.tags:
                var_thing.tags["ins_addr"] = var_thing.tags["def_at"].tags["ins_addr"]
            return self._get_variable_reference(var_thing)

        # FIXME
        stack_base = CFakeVariable("stack_base", SimTypePointer(SimTypeBottom()), codegen=self)
        return CBinaryOp("Add", stack_base, CConstant(expr.offset, SimTypeInt(), codegen=self), codegen=self)

    #
    # Serialization
    #

    @classmethod
    def _get_cmsg(cls):
        from angr.protos import codegen_pb2  # pylint:disable=import-outside-toplevel

        return codegen_pb2.Codegen()  # pylint:disable=no-member

    def serialize_to_cmessage(self):
        from . import c_serialize  # pylint:disable=import-outside-toplevel

        return c_serialize.serialize_codegen(self)

    @classmethod
    def parse_from_cmessage(cls, cmsg, *, project=None, kb=None, func=None, **kwargs):
        from . import c_serialize  # pylint:disable=import-outside-toplevel

        return c_serialize.parse_codegen(cmsg, project=project, kb=kb, func=func)


class CStructuredCodeWalker:
    def handle(self, obj):
        handler = getattr(self, "handle_" + type(obj).__name__, self.handle_default)
        return handler(obj)

    def handle_default(self, obj):
        return obj

    def handle_CFunction(self, obj):
        obj.statements = self.handle(obj.statements)
        return obj

    def handle_CStatements(self, obj):
        obj.statements = [self.handle(stmt) for stmt in obj.statements]
        return obj

    def handle_CWhileLoop(self, obj):
        obj.condition = self.handle(obj.condition)
        obj.body = self.handle(obj.body)
        return obj

    def handle_CDoWhileLoop(self, obj):
        obj.condition = self.handle(obj.condition)
        obj.body = self.handle(obj.body)
        return obj

    def handle_CForLoop(self, obj):
        obj.initializer = self.handle(obj.initializer)
        obj.condition = self.handle(obj.condition)
        obj.iterator = self.handle(obj.iterator)
        obj.body = self.handle(obj.body)
        return obj

    def handle_CIfElse(self, obj):
        obj.condition_and_nodes = [
            (self.handle(condition), self.handle(node)) for condition, node in obj.condition_and_nodes
        ]
        obj.else_node = self.handle(obj.else_node)
        return obj

    def handle_CIfBreak(self, obj):
        obj.condition = self.handle(obj.condition)
        return obj

    def handle_CSwitchCase(self, obj):
        obj.switch = self.handle(obj.switch)
        obj.cases = [(case, self.handle(body)) for case, body in obj.cases]
        obj.default = self.handle(obj.default)
        return obj

    def handle_CAssignment(self, obj):
        obj.lhs = self.handle(obj.lhs)
        obj.rhs = self.handle(obj.rhs)
        return obj

    def handle_CExpressionStatement(self, obj):
        obj.expr = self.handle(obj.expr)
        return obj

    def handle_CFunctionCall(self, obj):
        obj.callee_target = self.handle(obj.callee_target)
        obj.args = [self.handle(arg) for arg in obj.args]
        return obj

    def handle_CReturn(self, obj):
        obj.retval = self.handle(obj.retval)
        return obj

    def handle_CGoto(self, obj):
        obj.target = self.handle(obj.target)
        return obj

    def handle_CIndexedVariable(self, obj):
        obj.variable = self.handle(obj.variable)
        obj.index = self.handle(obj.index)
        return obj

    def handle_CVariableField(self, obj):
        obj.variable = self.handle(obj.variable)
        return obj

    def handle_CUnaryOp(self, obj):
        obj.operand = self.handle(obj.operand)
        return obj

    def handle_CBinaryOp(self, obj):
        obj.lhs = self.handle(obj.lhs)
        obj.rhs = self.handle(obj.rhs)
        return obj

    def handle_CTypeCast(self, obj):
        obj.expr = self.handle(obj.expr)
        return obj

    def handle_CKeptCast(self, obj):
        obj.expr = self.handle(obj.expr)
        return obj

    def handle_CITE(self, obj):
        obj.cond = self.handle(obj.cond)
        obj.iftrue = self.handle(obj.iftrue)
        obj.iffalse = self.handle(obj.iffalse)
        return obj

    def handle_CMultiStatementExpression(self, obj):
        obj.stmts = self.handle(obj.stmts)
        obj.expr = self.handle(obj.expr)
        return obj

    def handle_CVectorConvert(self, obj):
        obj.operand = self.handle(obj.operand)
        return obj

    def handle_CVEXCCallExpression(self, obj):
        obj.operands = [self.handle(operand) for operand in obj.operands]
        return obj

    def handle_CDirtyExpression(self, obj):
        obj.operands = [self.handle(operand) for operand in obj.operands]
        return obj


class ExpressionTypeCollector(CStructuredCodeWalker):
    """Collect types from C expressions."""

    def __init__(self):
        self.types: list = []

    def handle_CTypeCast(self, obj: CTypeCast):
        self.types.append(obj.dst_type)
        return super().handle_CTypeCast(obj)

    def handle_CConstant(self, obj: CConstant):
        ty = obj.type
        if ty is not None:
            self.types.append(ty)
        return obj


class MakeTypecastsImplicit(CStructuredCodeWalker):
    def __init__(self):
        # expressions by id whose value does not depend on their signedness in the current use
        self._sign_blind: dict[int, tuple[CExpression, Any]] = {}
        # the constructs that we are handling, outermost first
        self._handling: list = []
        self._declared: dict[SimVariable, SimType | None] = {}
        # casts by id that widen an operand and are kept until the operation decides
        self._widenings: dict[int, CExpression] = {}
        # casts by id that take the low part of a wider declaration, which we always keep
        self._low_parts: dict[int, CExpression] = {}
        # how many low bits of an expression its consumer uses, by id
        self._low_bits: dict[int, tuple[CExpression, int]] = {}

    @staticmethod
    def _wrapping_width(expr) -> int | None:
        """
        Get the width at which 8-bit or 16-bit wrapping arithmetic wraps in the code.
        """
        if not is_wrapping_arithmetic(expr) or expr.type is None:
            return None
        ws = int_width_and_signedness(unpack_typeref(expr.type))
        return ws[0] if ws is not None and ws[0] < 32 else None

    def _cut_to_width(self, expr: CExpression, used: int | None) -> CExpression:
        """
        Cast narrow wrapping arithmetic to its width when the consumer uses more bits than the width.
        `used` is the number of bits that the consumer uses, and None means all bits.
        """
        width = self._wrapping_width(expr)
        if width is None or (used is not None and used <= width):
            return expr
        cut = CTypeCast(expr.type, expr.type, expr, codegen=expr.codegen)
        self._low_parts[id(cut)] = cut
        return cut

    def _use_low_bits(self, expr, bits: int | None) -> None:
        if bits is not None and isinstance(expr, CExpression):
            known = self._low_bits.get(id(expr))
            self._low_bits[id(expr)] = (expr, bits if known is None else min(bits, known[1]))

    def _take_low_bits(self, expr) -> int | None:
        """
        Get and remove the number of low bits of an expression that its consumer uses. None means all bits.
        An expression can be shared, and its next consumer may use more bits.
        """
        known = self._low_bits.pop(id(expr), None)
        return None if known is None else known[1]

    @staticmethod
    def _fewer_bits(a: int | None, b: int | None) -> int | None:
        if a is None or b is None:
            return a if b is None else b
        return min(a, b)

    def handle(self, obj):
        if not self._handling:
            # the code generator created these casts on purpose, so we keep them
            self._low_parts.update(getattr(getattr(obj, "codegen", None), "kept_casts", {}))
        self._handling.append(obj)
        try:
            return super().handle(obj)
        finally:
            self._handling.pop()

    def _mark_sign_blind(self, expr) -> None:
        # The mark only holds for the operands of the consumer that set the mark. An expression can be shared,
        # and its next consumer may depend on its signedness, even when the next consumer is nested in the
        # first one.
        self._sign_blind[id(expr)] = (expr, self._handling[-1] if self._handling else None)

    def _is_sign_blind(self, expr) -> bool:
        mark = self._sign_blind.get(id(expr))
        if mark is None:
            return False
        if mark[1] is None:
            return True
        stack = self._handling
        if stack and stack[-1] is expr:
            # the expression is being handled, so its consumer is the construct below
            return len(stack) > 1 and stack[-2] is mark[1]
        return bool(stack) and stack[-1] is mark[1]

    def handle_CWhileLoop(self, obj):
        self._mark_sign_blind(obj.condition)
        return super().handle_CWhileLoop(obj)

    def handle_CDoWhileLoop(self, obj):
        self._mark_sign_blind(obj.condition)
        return super().handle_CDoWhileLoop(obj)

    def handle_CForLoop(self, obj):
        self._mark_sign_blind(obj.condition)
        return super().handle_CForLoop(obj)

    def handle_CIfElse(self, obj):
        for cond, _ in obj.condition_and_nodes:
            self._mark_sign_blind(cond)
        return super().handle_CIfElse(obj)

    def handle_CIfBreak(self, obj):
        self._mark_sign_blind(obj.condition)
        return super().handle_CIfBreak(obj)

    def handle_CITE(self, obj):
        bits = self._take_low_bits(obj)
        self._mark_sign_blind(obj.cond)
        obj.cond = self.handle(obj.cond)
        if self._is_sign_blind(obj):
            self._mark_sign_blind(obj.iftrue)
            self._mark_sign_blind(obj.iffalse)
        self._use_low_bits(obj.iftrue, bits)
        self._use_low_bits(obj.iffalse, bits)
        # the branches are converted to a common type
        obj.iftrue = self._handle_promoted_operand(obj.iftrue)
        obj.iffalse = self._handle_promoted_operand(obj.iffalse)
        return obj

    def handle_CIndexedVariable(self, obj):
        obj.variable = self._access_base(self.handle(obj.variable), obj.type)
        if self._is_index_sign_cast(obj.index):
            obj.index = self._collapse_cast(obj.index, under_extension=True)
        else:
            obj.index = self._handle_promoted_operand(obj.index)
        return obj

    def _is_index_sign_cast(self, index: CExpression) -> bool:
        # The address arithmetic extends an index to the pointer width, so a sign-fixing cast to a narrower type
        # decides between the zero-extension and the sign-extension.
        if not isinstance(index, CTypeCast) or self._is_sign_blind(index):
            return False
        d = int_width_and_signedness(unpack_typeref(index.dst_type))
        return (
            d is not None
            and d[0] < index.codegen.project.arch.bits
            and self._is_sign_fixing_cast(index)
            and not self._is_truth_value(index.expr)
        )

    def handle_CSwitchCase(self, obj):
        obj.switch = self._handle_promoted_operand(obj.switch)
        obj.cases = [(self._case_labels(obj, case), self.handle(body)) for case, body in obj.cases]
        obj.default = self.handle(obj.default)
        return obj

    def _case_labels(self, obj: CSwitchCase, labels):
        """
        Convert case labels to the values that C reads from the printed switch expression.
        Labels recovered from a compare narrower than int are bit patterns of that width. An unsigned expression
        of that width is 248 and never -8, and a signed expression is never 248.
        Labels of int width and above are returned unchanged, because C converts them to the type of the expression.
        """
        ty = self._printed_type(obj.switch)
        ws = None if ty is None else int_width_and_signedness(unpack_typeref(ty))
        if ws is None or ws[0] >= 32 or ws[0] != obj.switch_bits:
            return labels

        def as_read(label):
            if not isinstance(label, int) or isinstance(label, bool):
                return label
            value = label & ((1 << ws[0]) - 1)
            return value - (1 << ws[0]) if ws[1] and value >> (ws[0] - 1) else value

        return as_read(labels) if isinstance(labels, int) else tuple(as_read(label) for label in labels)

    @classmethod
    def collapse(cls, dst_ty: SimType, child: CExpression) -> CExpression:
        result = child
        if isinstance(child, CTypeCast) and not isinstance(child, CKeptCast):
            intermediate_ty = child.dst_type
            start_ty = child.src_type

            # step 1: collapse pointer-integer casts of the same size
            if qualifies_for_simple_cast(intermediate_ty, dst_ty) and qualifies_for_simple_cast(start_ty, dst_ty):
                result = child.expr
            # step 2: collapse integer conversions which are redundant
            if (
                isinstance(dst_ty, (SimTypeChar, SimTypeInt, SimTypeNum))
                and isinstance(intermediate_ty, (SimTypeChar, SimTypeInt, SimTypeNum))
                and isinstance(start_ty, (SimTypeChar, SimTypeInt, SimTypeNum))
            ):
                assert dst_ty.size and start_ty.size and intermediate_ty.size
                if dst_ty.size <= start_ty.size and dst_ty.size <= intermediate_ty.size:
                    # this is a down- or neutral-cast with an intermediate step that doesn't matter
                    result = child.expr
                elif (
                    dst_ty.size >= intermediate_ty.size >= start_ty.size
                    and intermediate_ty.signed == start_ty.signed
                    # 8/16-bit arithmetic is an int in C, so a cast to its own width truncates the int
                    and not (intermediate_ty.size < 32 and is_wrapping_arithmetic(child.expr))
                ):
                    # this is an up- or neutral-cast which is monotonically ascending
                    # we can leave out the dst_ty.signed check
                    result = child.expr
                # more cases go here...

        if result is not child:
            # TODO this is not the best since it prohibits things like the BinaryOp optimizer from working incrementally
            return cls.collapse(dst_ty, result)
        return result

    def _converted(self, dst_ty: SimType | None, expr: CExpression) -> CExpression:
        """
        Handle an expression that C converts to `dst_ty`, e.g. in an assignment, an argument or a return value.
        When the conversion widens the collapsed expression, the expression is extended with its own signedness,
        so we keep a sign-fixing cast on the expression.
        """
        if dst_ty is None:
            # the default promotions apply when there is no parameter type
            return self._handle_promoted_operand(expr)
        expr = self.collapse(dst_ty, expr)
        dst = unpack_typeref(dst_ty)
        dst_ws = int_width_and_signedness(dst)
        if dst_ws is not None:
            self._use_low_bits(expr, dst_ws[0])
        if isinstance(expr, CTypeCast) and (
            isinstance(dst, SimTypeFloat) or self._is_integer_widening(dst, expr.dst_type)
        ):
            return self._collapse_cast(expr, under_extension=True)
        bare = not isinstance(expr, CTypeCast) and not self._is_sign_blind(expr)
        expr = self.handle(expr)
        if (
            bare
            and isinstance(expr, CExpression)
            and expr.type is not None
            and (isinstance(dst, SimTypeFloat) or self._is_integer_widening(dst, expr.type))
        ):
            expr = self._read_as_typed(expr)
        return expr

    def handle_CAssignment(self, obj):
        # a store does not read the lhs
        self._mark_sign_blind(obj.lhs)
        if isinstance(obj.lhs, CVariable):
            obj.lhs = self._narrow_occurrence(obj.lhs, lvalue=True)
        else:
            obj.lhs = self.handle(obj.lhs)
        if (
            isinstance(obj.rhs, CUnaryOp)
            and obj.rhs.op == "Dereference"
            and not self._is_integer_widening(obj.lhs.type, obj.rhs.type)
        ):
            # the value is stored as it is read
            self._mark_sign_blind(obj.rhs)
        obj.rhs = self._converted(obj.lhs.type, obj.rhs)
        return obj

    def handle_CUnaryOp(self, obj: CUnaryOp):
        if obj.op == "Not":
            self._mark_sign_blind(obj.operand)
        if obj.op == "Reference" and isinstance(obj.operand, CVariable):
            # the address is the same for every part of the variable
            return obj
        if obj.op in {"Neg", "NegF", "BitwiseNeg"}:
            outer = self._take_low_bits(obj)
            used = self._fewer_bits(outer, self._wrapping_width(obj))
            self._use_low_bits(obj.operand, used)
            obj.operand = self._handle_promoted_operand(obj.operand, keep_widening=True)
            if id(obj.operand) in self._widenings:
                # `-(long long)x` equals `-x` only in the bits that x has
                narrow = self._c_type(obj.operand.expr)
                if used is not None and narrow is not None and used <= narrow[0]:
                    obj.operand = obj.operand.expr
            return self._cut_to_width(obj, outer)
        if obj.op == "Dereference":
            # We drop the casts below a dereference as pointer no-ops, except a cast that changes the signedness
            # of the read. For example, `*(char *)p` with an unsigned char *p reads a signed byte.
            read_ty = obj.type
            obj.operand = self._access_base(self.handle(obj.operand), read_ty)
            if read_ty is not None and not self._is_sign_blind(obj):
                read_ptr = SimTypePointer(read_ty).with_arch(obj.codegen.project.arch)
                if self._pointee_signedness_differs(read_ptr, self._printed_type(obj.operand)):
                    obj.operand = CTypeCast(obj.operand.type, read_ptr, obj.operand, codegen=obj.codegen)
            if read_ty is not None and isinstance(obj.operand, CConstant):
                # `*0x6f856d6b` gives neither the number of bytes that are read nor the signedness, so we add a cast
                read_ptr = SimTypePointer(read_ty).with_arch(obj.codegen.project.arch)
                obj.operand = CTypeCast(obj.operand.type, read_ptr, obj.operand, codegen=obj.codegen)
            return obj
        return super().handle_CUnaryOp(obj)

    def handle_CVariable(self, obj: CVariable):
        return self._narrow_occurrence(obj, lvalue=False)

    def _narrow_occurrence(self, cvar: CVariable, lvalue: bool) -> CExpression:
        """
        Make an occurrence that is typed with a narrower integer than the declaration of its variable access the
        low part only. Unified variables of different sizes share one declaration, and a bare occurrence would use
        the whole declared variable.
        """
        occ_ty = self._narrower_occurrence_type(cvar)
        if occ_ty is None:
            return cvar
        declared = self._declared_type(cvar)
        codegen = cvar.codegen
        arch = codegen.project.arch
        if not lvalue and (isinstance(cvar.variable, SimRegisterVariable) or arch.memory_endness == "Iend_LE"):
            low = CTypeCast(declared, occ_ty, cvar, codegen=codegen)
            self._low_parts[id(low)] = low
            return low
        ref = CUnaryOp("Reference", cvar, codegen=codegen)
        ptr = CTypeCast(ref.type, SimTypePointer(occ_ty).with_arch(arch), ref, codegen=codegen)
        return CUnaryOp("Dereference", ptr, codegen=codegen)

    def _narrower_occurrence_type(self, cvar: CVariable) -> SimType | None:
        """
        Get the integer type of an occurrence whose variable and type are narrower than its declaration. Return
        None when the occurrence is as wide as the declaration. The width comes from the variable.
        """
        if cvar.type is None or not cvar.variable.size:
            return None
        declared = self._declared_type(cvar)
        occ = int_width_and_signedness(unpack_typeref(cvar.type))
        dec = None if declared is None else int_width_and_signedness(unpack_typeref(declared))
        bits = cvar.variable.size * cvar.codegen.project.arch.byte_width
        if occ is None or dec is None or bits >= dec[0] or occ[0] >= dec[0]:
            return None
        read = getattr(cvar.codegen, "occurrence_bits", {}).get(id(cvar))
        if read is not None and read[1] >= dec[0]:
            # the code reads the variable at its declared width here, e.g. an argument that is passed whole
            return None
        if occ[0] == bits:
            return cvar.type
        if bits not in {8, 16, 32, 64}:
            return None
        return cvar.codegen.default_simtype_from_bits(bits, signed=occ[1]).with_arch(cvar.codegen.project.arch)

    def _access_base(self, expr: CExpression, accessed: SimType | None) -> CExpression:
        """
        Cast `&v` when it is the base of an access whose width differs from the declared width of `v`. An access is
        an index, a dereference or address arithmetic. `v` may be declared as an array or a struct.
        """
        if accessed is None or not (
            isinstance(expr, CUnaryOp) and expr.op == "Reference" and isinstance(expr.operand, CVariable)
        ):
            return expr
        declared = self._declared_type(expr.operand)
        acc = int_width_and_signedness(unpack_typeref(accessed))
        if acc is None or declared is None:
            return expr
        declared_ty = unpack_typeref(declared)
        # The address of an array is printed as the array, which steps by its elements
        by_element = isinstance(declared_ty, SimTypeArray) and isinstance(
            unpack_typeref(expr.operand.type), SimTypeArray
        )
        if by_element:
            declared_ty = unpack_typeref(declared_ty.elem_type)
        dec = int_width_and_signedness(declared_ty)
        if dec is not None:
            width = dec[0]
        elif by_element or isinstance(declared_ty, (SimTypeArray, SimStruct)):
            width = declared_ty.size
        else:
            return expr
        if acc[0] == width:
            return expr
        arch = expr.codegen.project.arch
        base = CTypeCast(
            SimTypePointer(declared).with_arch(arch),
            SimTypePointer(accessed).with_arch(arch),
            expr,
            codegen=expr.codegen,
        )
        self._low_parts[id(base)] = base
        return base

    def _declared_type(self, cvar: CVariable) -> SimType | None:
        """
        Get the type that a variable is declared with. An occurrence may be typed differently.
        """
        var = cvar.unified_variable if cvar.unified_variable is not None else cvar.variable
        if var in self._declared:
            return self._declared[var]
        ty = cvar.type
        codegen = cvar.codegen
        cfunc = getattr(codegen, "cfunc", None)
        if cfunc is not None:
            arg = next(
                (i for i, a in enumerate(cfunc.arg_list) if cvar.variable in (a.variable, a.unified_variable)), None
            )
            if arg is not None:
                # the prototype in the header declares a parameter, and may differ from the type of the variable
                functy = cfunc.functy
                ty = functy.args[arg] if functy is not None and arg < len(functy.args) else cfunc.arg_list[arg].type
            elif var in (cfunc.unified_local_vars or {}):
                types = cfunc.sorted_local_types(var)
                if types:
                    ty = types[0]
            elif isinstance(cvar.variable, SimMemoryVariable) and not isinstance(cvar.variable, SimStackVariable):
                # an extern
                ty = codegen._get_variable_type(cvar.variable, is_global=True) or ty
        self._declared[var] = ty
        return ty

    def _printed_type(self, expr: CExpression) -> SimType | None:
        """
        Get the type that C gives an expression as printed, which may differ from the type the codegen holds.
        A variable has the type of its declaration. An element or a pointee follows the printed type of its base.
        """
        if isinstance(expr, CTypeCast):
            return expr.dst_type
        if isinstance(expr, CVariable):
            return self._declared_type(expr)
        if isinstance(expr, CBinaryOp) and expr.op in {"Add", "Sub"}:
            lhs_ptr = isinstance(unpack_typeref(expr.lhs.type), SimTypePointer)
            rhs_ptr = expr.op == "Add" and isinstance(unpack_typeref(expr.rhs.type), SimTypePointer)
            if lhs_ptr != rhs_ptr:
                return self._printed_type(expr.lhs if lhs_ptr else expr.rhs)
            return expr.type
        if isinstance(expr, CUnaryOp) and expr.op == "Reference":
            inner = self._printed_type(expr.operand)
            return None if inner is None else SimTypePointer(inner).with_arch(expr.codegen.project.arch)
        if isinstance(expr, CIndexedVariable) or (isinstance(expr, CUnaryOp) and expr.op == "Dereference"):
            base = unpack_typeref(
                self._printed_type(expr.variable if isinstance(expr, CIndexedVariable) else expr.operand)
            )
            if isinstance(base, SimTypePointer):
                return base.pts_to
            if isinstance(base, SimTypeArray):
                return base.elem_type
            return expr.type
        return expr.type

    def _is_sign_fixing_cast(self, cast: CTypeCast) -> bool:
        return is_sign_fixing_cast(cast, self._printed_type)

    @staticmethod
    def _pointee_signedness_differs(dst_ty: SimType | None, src_ty: SimType | None) -> bool:
        dst, src = unpack_typeref(dst_ty), unpack_typeref(src_ty)
        if not isinstance(dst, SimTypePointer) or not isinstance(src, SimTypePointer):
            return False
        d = int_width_and_signedness(unpack_typeref(dst.pts_to))
        s = int_width_and_signedness(unpack_typeref(src.pts_to))
        return d is not None and s is not None and d[0] == s[0] and d[1] != s[1]

    def handle_CFunctionCall(self, obj: CFunctionCall):
        obj.callee_target = self.handle(obj.callee_target)
        prototype_args = [] if obj.prototype is None else obj.prototype.args
        obj.args = [
            self._converted(prototype_args[i] if i < len(prototype_args) else None, arg)
            for i, arg in enumerate(obj.args)
        ]
        return obj

    def handle_CReturn(self, obj: CReturn):
        assert obj.codegen._func.prototype is not None
        obj.retval = self._converted(obj.codegen._func.prototype.returnty, obj.retval)
        return obj

    def _is_compare_sign_cast(self, obj: CBinaryOp, operand: CExpression) -> bool:
        # a cast that makes a compare operand read with the compare's signedness, or cuts wrapping arithmetic to the
        # width that is compared
        if obj.signed is None or not isinstance(operand, CTypeCast):
            return False
        d = int_width_and_signedness(operand.dst_type)
        if d is None or d[1] != obj.signed:
            return False
        return self._is_sign_fixing_cast(operand) or (d[0] < 32 and is_wrapping_arithmetic(operand.expr))

    def _is_promoted_sign_cast(self, operand: CExpression) -> bool:
        # a sign-fixing cast to a type below int, which the operation promotes with that signedness
        if not isinstance(operand, CTypeCast) or self._is_sign_blind(operand):
            return False
        d = int_width_and_signedness(unpack_typeref(operand.dst_type))
        return (
            d is not None
            and d[0] < 32
            and self._is_sign_fixing_cast(operand)
            and not self._is_truth_value(operand.expr)
        )

    def _handle_promoted_operand(self, operand: CExpression, keep_widening: bool = False) -> CExpression:
        if self._is_promoted_sign_cast(operand):
            assert isinstance(operand, CTypeCast)
            return self._collapse_cast(operand, under_extension=True)
        if keep_widening and isinstance(operand, CTypeCast):
            return self._collapse_cast(operand, under_extension=False, keep_widening=True)
        # the codegen relies on the signedness of an occurrence that is printed bare
        bare = not isinstance(operand, CTypeCast) and not self._is_sign_blind(operand)
        operand = self.handle(operand)
        if not isinstance(operand, CExpression):
            return operand
        ws = None if operand.type is None else int_width_and_signedness(unpack_typeref(operand.type))
        if bare and ws is not None and ws[0] < 32:
            operand = self._read_as_typed(operand)
        return operand

    def _handle_compare_operand(self, obj: CBinaryOp, operand: CExpression) -> CExpression:
        if self._is_compare_sign_cast(obj, operand):
            assert isinstance(operand, CTypeCast)
            self._mark_cast_operand(operand)
            operand.expr = self.collapse(operand.dst_type, self.handle(operand.expr))
            if operand.expr.type is not None:
                operand.src_type = operand.expr.type
            if self._is_compare_sign_cast(obj, operand):
                return operand
            return self._collapse_cast(operand, under_extension=False, keep_widening=True)
        if isinstance(operand, CTypeCast):
            return self._collapse_cast(operand, under_extension=False, keep_widening=True)
        return self.handle(operand)

    def _read_as_typed(self, expr: CExpression, any_width: bool = False, ordered: bool = False) -> CExpression:
        """
        C reads a bare variable, element or pointee with the type of its declaration. We add a cast when this
        occurrence has the other signedness.
        We do this for chars, because SimTypeChar compares equal across signedness and one declaration stands for
        both. We also do this at any width for the operands of a division.
        """
        if isinstance(expr, (CVariable, CIndexedVariable, CUnaryOp)) and expr.type is not None:
            printed = self._printed_type(expr)
            if (
                ordered
                and isinstance(unpack_typeref(printed), SimTypePointer)
                and int_width_and_signedness(unpack_typeref(expr.type)) is not None
            ):
                # the variable is declared as a pointer, so C would order or divide addresses without a cast
                return CTypeCast(printed, expr.type, expr, codegen=expr.codegen)
            if any_width or isinstance(unpack_typeref(printed), SimTypeChar):
                p = int_width_and_signedness(unpack_typeref(printed))
                t = int_width_and_signedness(unpack_typeref(expr.type))
                if p is not None and t is not None and p[0] == t[0] and p[1] != t[1]:
                    return CTypeCast(printed, expr.type, expr, codegen=expr.codegen)
        return expr

    def handle_CBinaryOp(self, obj: CBinaryOp):
        outer = self._take_low_bits(obj)
        bits = outer
        if obj.op == "And":
            # a non-negative mask only keeps its own bits
            for o in (obj.lhs, obj.rhs):
                if isinstance(o, CConstant) and isinstance(o.value, int) and o.value >= 0:
                    bits = self._fewer_bits(bits, o.value.bit_length())
        bits = self._fewer_bits(bits, self._wrapping_width(obj))
        if obj.op in _LOW_BITS_OPS:
            # the low bits of the result only depend on the low bits of the operands
            self._use_low_bits(obj.lhs, bits)
            if obj.op != "Shl":
                self._use_low_bits(obj.rhs, bits)
        if (
            obj.op in {"Shr", "Sar"}
            and isinstance(obj.rhs, CConstant)
            and isinstance(obj.rhs.value, int)
            and bits is not None
            and obj.rhs.value >= 0
        ):
            # the low k bits of `x >> c` are bits c .. c+k of x
            self._use_low_bits(obj.lhs, bits + obj.rhs.value)
        if obj.op in {"LogicalAnd", "LogicalOr"}:
            self._mark_sign_blind(obj.lhs)
            self._mark_sign_blind(obj.rhs)
        elif obj.op in {"CmpEQ", "CmpNE", "CmpEQF", "CmpNEF"}:
            # the read can hold this constant with either signedness
            for o, other in ((obj.lhs, obj.rhs), (obj.rhs, obj.lhs)):
                ws = int_width_and_signedness(unpack_typeref(o.type)) if o.type is not None else None
                if (
                    ws is not None
                    and isinstance(other, CConstant)
                    and isinstance(other.value, int)
                    and 0 <= other.value < 1 << (ws[0] - 1)
                ):
                    self._mark_sign_blind(o)
        bare = [not isinstance(o, CTypeCast) and not self._is_sign_blind(o) for o in (obj.lhs, obj.rhs)]
        if obj.signed is not None:
            obj.lhs = self._handle_compare_operand(obj, obj.lhs)
            obj.rhs = self._handle_compare_operand(obj, obj.rhs)
        else:
            obj.lhs = self._handle_promoted_operand(obj.lhs, keep_widening=True)
            obj.rhs = self._handle_promoted_operand(obj.rhs, keep_widening=True)
        if obj.op in {"Add", "Sub"}:
            # address arithmetic on `&v` steps by the width of the occurrence
            pointee = unpack_typeref(obj.type)
            pointee = pointee.pts_to if isinstance(pointee, SimTypePointer) else None
            obj.lhs = self._access_base(obj.lhs, pointee)
            obj.rhs = self._access_base(obj.rhs, pointee)
        while True:
            new_lhs = self.collapse(obj.common_type, obj.lhs)
            widening = id(obj.lhs) in self._widenings
            if widening and new_lhs is obj.lhs:
                new_lhs = obj.lhs.expr
            assert obj.rhs.type is not None and new_lhs.type is not None
            if (
                new_lhs is not obj.lhs
                and id(obj.lhs) not in self._low_parts
                and not self._is_compare_sign_cast(obj, obj.lhs)
                and not self._is_promoted_sign_cast(obj.lhs)
                and (widening or CBinaryOp.compute_common_type(obj.op, new_lhs.type, obj.rhs.type) == obj.common_type)
                and self._computes_alike(obj, (obj.lhs, obj.rhs), (new_lhs, obj.rhs), bits)
            ):
                obj.lhs = new_lhs
            else:
                new_rhs = self.collapse(obj.common_type, obj.rhs)
                widening = id(obj.rhs) in self._widenings
                if widening and new_rhs is obj.rhs:
                    new_rhs = obj.rhs.expr
                assert new_rhs.type is not None and obj.lhs.type is not None
                if (
                    new_rhs is not obj.rhs
                    and id(obj.rhs) not in self._low_parts
                    and not self._is_compare_sign_cast(obj, obj.rhs)
                    and not self._is_promoted_sign_cast(obj.rhs)
                    and (
                        widening or CBinaryOp.compute_common_type(obj.op, obj.lhs.type, new_rhs.type) == obj.common_type
                    )
                    and self._computes_alike(obj, (obj.lhs, obj.rhs), (obj.lhs, new_rhs), bits)
                ):
                    obj.rhs = new_rhs
                else:
                    break
        if obj.signed is not None:
            division = obj.op in {"Div", "Mod"}
            if bare[0]:
                obj.lhs = self._read_as_typed(obj.lhs, any_width=division, ordered=True)
            if bare[1]:
                obj.rhs = self._read_as_typed(obj.rhs, any_width=division, ordered=True)
        elif obj.op in {"Add", "Sub"}:
            obj.lhs, obj.rhs = self._integer_term(obj.lhs), self._integer_term(obj.rhs)
        return self._cut_to_width(obj, outer)

    def _integer_term(self, expr: CExpression) -> CExpression:
        """
        Cast an integer occurrence of a variable that is declared as a pointer, so that C does not scale the other
        operand of the sum by the size of the pointee.
        """
        if not isinstance(expr, CVariable) or int_width_and_signedness(unpack_typeref(expr.type)) is None:
            return expr
        declared = unpack_typeref(self._declared_type(expr))
        if not isinstance(declared, SimTypePointer):
            return expr
        pointee = unpack_typeref(declared.pts_to)
        if isinstance(pointee, SimTypeBottom) or pointee.size == expr.codegen.project.arch.byte_width:
            # C steps these pointers by one byte
            return expr
        return CTypeCast(declared, expr.type, expr, codegen=expr.codegen)

    def handle_CTypeCast(self, obj: CTypeCast):
        # note that the expression that this method returns may no longer be a CTypeCast
        return self._collapse_cast(obj, under_extension=False)

    def _c_type(self, expr: CExpression, promote: bool = True) -> tuple[int, bool] | None:
        """
        Get the `(bits, signed)` that C computes with for an integer operand as printed. A literal has the type that
        C gives its spelling. Any other operand has its printed type. Both are promoted to int.
        """
        if isinstance(expr, CConstant):
            if not isinstance(expr.value, int) or isinstance(unpack_typeref(expr.type), (SimTypeFloat, SimTypePointer)):
                return None
            text = "".join(chunk for chunk, _ in expr.c_repr_chunks()).lstrip("-").strip().lower()
            is_hex = text.startswith("0x")
            try:
                value = int(text, 16 if is_hex else 10)
            except ValueError:
                # a character literal is an int
                return 32, True
            if value < 1 << 31:
                return 32, True
            if is_hex and value < 1 << 32:
                return 32, False
            return (64, True) if value < 1 << 63 else (64, False)
        ty = self._printed_type(expr)
        ws = None if ty is None else int_width_and_signedness(unpack_typeref(ty))
        if ws is None:
            return None
        return (32, True) if promote and ws[0] < 32 else ws

    def _c_operation_type(self, op: str, lhs: CExpression, rhs: CExpression) -> tuple[int, bool] | None:
        l, r = self._c_type(lhs), self._c_type(rhs)
        if l is None or r is None:
            return None
        if op in {"Shl", "Shr", "Sar"}:
            return l
        if l[1] == r[1]:
            return max(l, r)
        unsigned_ty, signed_ty = (r, l) if l[1] else (l, r)
        return unsigned_ty if unsigned_ty[0] >= signed_ty[0] else signed_ty

    def _computes_alike(
        self,
        obj: CBinaryOp,
        before: tuple[CExpression, CExpression],
        after: tuple[CExpression, CExpression],
        used: int | None,
    ) -> bool:
        """
        Check whether C computes the operation on `after`, the operands with a cast dropped, to the same value as on
        `before`. A cast that widens an operand is implicit only when the operation has that width without the cast,
        or when the lost bits are not used.
        """
        op = obj.op
        for old, new in zip(before, after):
            # a cast that truncates its operand is implicit only if the removed bits are not used
            if old is not new and isinstance(old, CTypeCast):
                cut = int_width_and_signedness(unpack_typeref(old.dst_type))
                wide = self._c_type(new, promote=False)
                if (
                    cut is not None
                    and wide is not None
                    and cut[0] < wide[0]
                    and not (op in _LOW_BITS_OPS and used is not None and used <= cut[0])
                ):
                    return False
        b, a = self._c_operation_type(op, *before), self._c_operation_type(op, *after)
        if b is None or a is None or a == b:
            return True
        if op in _LOW_BITS_OPS and used is not None and used <= a[0]:
            return True
        if op.startswith("Cmp"):
            # the compare is unchanged when C reads both operands with the same signedness
            if not all(self._reads_as(o, a[1]) for o in after):
                return False
            return op in {"CmpEQ", "CmpNE", "CmpEQF", "CmpNEF"} or a[1] == b[1]
        if op in {"Div", "Mod", "DivF"}:
            # the division is unchanged when it also keeps its signedness
            return a[1] == b[1] and all(self._reads_as(o, a[1]) for o in after)
        if op in {"Shr", "Sar"}:
            amount = after[1]
            return (
                a[1] == b[1]
                and self._reads_as(after[0], a[1])
                and isinstance(amount, CConstant)
                and isinstance(amount.value, int)
                and 0 <= amount.value < a[0]
            )
        return False

    def _reads_as(self, expr: CExpression, signed: bool) -> bool:
        # a non-negative literal has the same value with either signedness
        if isinstance(expr, CConstant) and isinstance(expr.value, int) and expr.value >= 0:
            return True
        c = self._c_type(expr)
        return c is not None and c[1] == signed

    def _collapse_cast(self, obj: CTypeCast, under_extension: bool, keep_widening: bool = False) -> CExpression:
        if id(obj) in self._low_parts:
            # we reach this cast again through a shared expression
            return obj
        if isinstance(obj, CKeptCast):
            # we handle the operand like the operand of any cast and keep the cast
            self._collapse_plain_cast(obj, under_extension, keep_widening)
            return obj
        return self._collapse_plain_cast(obj, under_extension, keep_widening)

    def _collapse_plain_cast(self, obj: CTypeCast, under_extension: bool, keep_widening: bool) -> CExpression:
        outer = self._take_low_bits(obj)
        self._mark_cast_operand(obj)
        ws = int_width_and_signedness(unpack_typeref(obj.dst_type))
        if ws is not None:
            self._use_low_bits(obj.expr, ws[0])
        self._use_low_bits(obj.expr, outer)
        if isinstance(obj.expr, CTypeCast) and (
            isinstance(obj.dst_type, SimTypeFloat) or self._is_integer_widening(obj.dst_type, obj.expr.dst_type)
        ):
            # the conversion extends the operand with its own signedness, so we keep a sign-fixing cast
            obj.expr = self._collapse_cast(obj.expr, under_extension=True)
        else:
            bare = not isinstance(obj.expr, CTypeCast)
            obj.expr = self.handle(obj.expr)
            if (
                bare
                and obj.expr.type is not None
                and (isinstance(obj.dst_type, SimTypeFloat) or self._is_integer_widening(obj.dst_type, obj.expr.type))
            ):
                obj.expr = self._read_as_typed(obj.expr)
                if isinstance(obj.expr, CTypeCast):
                    obj.src_type = obj.expr.type
        inner = self.collapse(obj.dst_type, obj.expr)
        assert inner.type is not None
        if inner is not obj.expr:
            obj.src_type = inner.type
            obj.expr = inner
        if under_extension and self._is_sign_fixing_cast(obj) and not self._is_truth_value(obj.expr):
            # the int->FP or widening conversion reads its operand with this signedness, so we keep the cast
            return self._kept_cast(obj)
        if obj.src_type == obj.dst_type:
            width = self._wrapping_width(obj.expr)
            if width is not None and (outer is None or outer > width):
                # C computes the operand as an int, and the cast truncates the int to the width in the code
                self._low_parts[id(obj)] = obj
                return obj
            return obj.expr
        if qualifies_for_implicit_cast(obj.src_type, obj.dst_type):
            if not keep_widening:
                return obj.expr
            # in an operation, the cast is implicit only when C gives the operand this type anyway
            ws = int_width_and_signedness(unpack_typeref(obj.dst_type))
            c = self._c_type(obj.expr)
            if ws is None or c is None or c[0] >= ws[0]:
                return obj.expr
            self._widenings[id(obj)] = obj
            return obj
        return self._kept_cast(obj)

    def _mark_cast_operand(self, cast: CTypeCast) -> None:
        # a cast that is not wider than the read decides the signedness of the value
        read = cast.expr
        if (
            isinstance(read, CUnaryOp)
            and read.op == "Dereference"
            and read.type is not None
            and int_width_and_signedness(unpack_typeref(cast.dst_type)) is not None
            and not self._is_integer_widening(cast.dst_type, read.type)
        ):
            self._mark_sign_blind(read)

    def _kept_cast(self, obj: CTypeCast) -> CTypeCast:
        printed = self._printed_type(obj.expr)
        if printed is not None:
            p = int_width_and_signedness(unpack_typeref(printed))
            s = int_width_and_signedness(unpack_typeref(obj.src_type))
            if p is not None and s is not None and p[0] == s[0]:
                obj.src_type = printed
        return obj

    @staticmethod
    def _is_truth_value(expr: CExpression) -> bool:
        # 0 and 1 extend the same with either signedness
        return (isinstance(expr, CBinaryOp) and expr.op in _TRUTH_OPS) or (
            isinstance(expr, CUnaryOp) and expr.op == "Not"
        )

    @staticmethod
    def _is_integer_widening(dst_ty: SimType, src_ty: SimType) -> bool:
        d = int_width_and_signedness(unpack_typeref(dst_ty))
        s = int_width_and_signedness(unpack_typeref(src_ty))
        return d is not None and s is not None and d[0] > s[0]


class FieldReferenceCleanup(CStructuredCodeWalker):
    def handle_CTypeCast(self, obj):
        if isinstance(obj.dst_type, SimTypePointer) and not isinstance(obj.dst_type.pts_to, SimTypeBottom):
            new_obj = obj.codegen._access_reference(obj.expr, obj.dst_type.pts_to)
            if not isinstance(new_obj, CTypeCast):
                return self.handle(new_obj)
        return super().handle_CTypeCast(obj)


class PointerArithmeticFixer(CStructuredCodeWalker):
    """
    Before calling this fixer class, pointer arithmetics are purely integer-based and ignoring the pointer type.

    For example, in the following case:

    struct A* a_ptr;  // assume struct A is 24 bytes in size
    a_ptr = a_ptr + 24;

    It means adding 24 to the address of a_ptr, without considering the size of struct A. This fixer class will make
    pointer arithmetics aware of the pointer type. In this case, the fixer class will convert the code to
    a_ptr = a_ptr + 1.

    Statements with the same AIL expression share one C node. We only fix each C node once, because fixing a_ptr + 1
    again would scale the offset again.
    """

    def __init__(self):
        # Maps the ID of each visited node to the node and its replacement. We store the node to keep its ID unique.
        self._fixed: dict[int, tuple] = {}

    def handle(self, obj):
        if id(obj) in self._fixed:
            return self._fixed[id(obj)][1]
        result = super().handle(obj)
        self._fixed[id(obj)] = obj, result
        self._fixed[id(result)] = result, result
        return result

    def handle_CAssignment(self, obj: CAssignment):
        if "type" in obj.tags and "dst" in obj.tags["type"] and "src" in obj.tags["type"]:
            # HACK: do not attempt to fix pointer arithmetic if dst and src types are explicitly given
            # FIXME: Properly propagate dst and src types to lhs and rhs
            return obj
        return super().handle_CAssignment(obj)

    def handle_CBinaryOp(self, obj: CBinaryOp):  # type: ignore
        obj: CBinaryOp = super().handle_CBinaryOp(obj)
        if (
            obj.op in ("Add", "Sub")
            and isinstance(obj.type, SimTypePointer)
            and not isinstance(obj.type.pts_to, SimTypeBottom)
        ):
            out = obj.codegen._access_reference(obj, obj.type.pts_to)
            if (
                isinstance(out, CUnaryOp)
                and out.op == "Reference"
                and isinstance(out.operand, CIndexedVariable)
                and isinstance(out.operand.index, CConstant)
            ):
                # rewrite &a[1] to a + 1
                const = out.operand.index
                base = out.operand.variable
                array = (
                    unpack_typeref(base.operand.type)
                    if isinstance(base, CUnaryOp) and base.op == "Reference" and base.operand.type is not None
                    else None
                )
                if isinstance(array, SimTypeArray) and array.length and isinstance(const.value, int):
                    # the address of an array is printed as the array, which steps by its elements
                    index = CConstant(const.value * array.length, const.type, tags=const.tags, codegen=const.codegen)
                    element = CIndexedVariable(
                        base.operand, index, variable_type=array.elem_type, tags=out.operand.tags, codegen=out.codegen
                    )
                    return CUnaryOp("Reference", element, tags=out.tags, codegen=out.codegen)
                if isinstance(const.value, int) and const.value < 0:
                    op = "Sub"
                    const = CConstant(
                        -const.value,
                        const.type,
                        reference_values=const.reference_values,
                        tags=const.tags,
                        codegen=const.codegen,
                    )
                else:
                    op = "Add"
                return CBinaryOp(op, out.operand.variable, const, tags=out.operand.tags, codegen=out.codegen)
            return out
        return obj


# StructuredCodeGenerator = CStructuredCodeGenerator
register_analysis(CStructuredCodeGenerator, "CStructuredCodeGenerator")


# Register protobuf serializer/parser pairs for every concrete CConstruct subclass. Imported after all classes are
# defined so that ``c_serialize.register_all`` can reference them by name.
from . import c_serialize as _c_serialize  # pylint: disable=wrong-import-position

_c_serialize.register_all()
