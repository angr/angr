"""Type stubs for ``angr.rustylib.ailment`` -- the Rust port of the AIL
data classes.

The per-class hierarchy is collapsed into a single ``Expression``
pyclass (wrapping the inline ``AilExpression`` / ``ExprInner`` fat
enum) and a single ``Statement`` pyclass (wrapping ``AilStatement`` /
``StmtInner``). Per-variant marker classes (``Const``, ``BinaryOp``,
``Assignment``, ...) live on the Python side in
``angr.ailment.expression`` and ``angr.ailment.statement`` and dispatch
via metaclass ``__instancecheck__`` on the variant tag.

The rustlib surface is intentionally minimal:

* ``Expression`` / ``Statement`` -- the universal pyclasses
* ``Block`` -- the AIL Block container
* ``Manager`` -- atom-index allocation + per-conversion scratch state
* ``VEXIRSBConverter`` -- the VEX -> AIL converter
* ``VirtualVariableCategory`` / ``ConvertType`` / ``UnaryOpKind`` / ``BinaryOpKind`` -- the AIL enums
* ``TagsView`` / ``TagsKeyIter`` -- the tag plumbing

Variant-specific properties (``Const.value``, ``BinaryOp.op``, ...)
are accessible on the ``Expression`` / ``Statement`` instance through
the same getter names the legacy per-class pyclasses exposed -- the
attribute is dispatched on the variant tag and raises
``AttributeError`` when called on the wrong variant.
"""

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from typing import Any, ClassVar, Self

from angr.code_location import AILCodeLocation

# ---------------------------------------------------------------------------
# Addresses
# ---------------------------------------------------------------------------

# An AIL address is an unsigned 64-bit guest address. INVALID_ADDR is the
# address of a node that stands for control flow rather than for lifted code.
INVALID_ADDR: int

# ---------------------------------------------------------------------------
# Tags
# ---------------------------------------------------------------------------

class TagsView:
    def __init__(self) -> None: ...
    def __getitem__(self, key: str) -> Any: ...
    def __setitem__(self, key: str, value: Any) -> None: ...
    def __delitem__(self, key: str) -> None: ...
    def __contains__(self, key: str) -> bool: ...
    def __iter__(self) -> Iterator[str]: ...
    def __len__(self) -> int: ...
    def keys(self) -> TagsKeyIter: ...
    def values(self) -> list[Any]: ...
    def items(self) -> list[tuple[str, Any]]: ...
    def get(self, key: str, default: Any = ...) -> Any: ...
    def pop(self, key: str, default: Any = ...) -> Any: ...
    def update(self, other: Any) -> None: ...
    def clear(self) -> None: ...
    def copy(self) -> dict[str, Any]: ...
    def __eq__(self, other: object) -> bool: ...

class TagsKeyIter:
    def __iter__(self) -> Iterator[str]: ...
    def __next__(self) -> str: ...

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class VirtualVariableCategory:
    REGISTER: ClassVar[VirtualVariableCategory]
    STACK: ClassVar[VirtualVariableCategory]
    PARAMETER: ClassVar[VirtualVariableCategory]
    TMP: ClassVar[VirtualVariableCategory]
    COMBO_REGISTER: ClassVar[VirtualVariableCategory]
    UNKNOWN: ClassVar[VirtualVariableCategory]
    @staticmethod
    def from_int(value: int) -> VirtualVariableCategory | None: ...
    @property
    def value(self) -> int: ...
    @property
    def name(self) -> str: ...

class ConvertType:
    TYPE_INT: ClassVar[ConvertType]
    TYPE_FP: ClassVar[ConvertType]
    @property
    def value(self) -> int: ...
    @property
    def name(self) -> str: ...
    @staticmethod
    def _from_int_py(v: int) -> ConvertType: ...

class UnaryOpKind:
    """Operator of a ``UnaryOp`` expression."""

    Not: ClassVar[UnaryOpKind]
    BitwiseNeg: ClassVar[UnaryOpKind]
    Neg: ClassVar[UnaryOpKind]
    Abs: ClassVar[UnaryOpKind]
    NegF: ClassVar[UnaryOpKind]
    AbsF: ClassVar[UnaryOpKind]
    Reference: ClassVar[UnaryOpKind]
    Dereference: ClassVar[UnaryOpKind]
    Clz: ClassVar[UnaryOpKind]
    ClzNat: ClassVar[UnaryOpKind]
    Ctz: ClassVar[UnaryOpKind]
    CtzNat: ClassVar[UnaryOpKind]
    PopCount: ClassVar[UnaryOpKind]
    CmpNEZ: ClassVar[UnaryOpKind]
    Sqrt: ClassVar[UnaryOpKind]
    RSqrtEst: ClassVar[UnaryOpKind]
    RSqrtEstF: ClassVar[UnaryOpKind]
    RoundF: ClassVar[UnaryOpKind]
    Sin: ClassVar[UnaryOpKind]
    Cos: ClassVar[UnaryOpKind]
    Tan: ClassVar[UnaryOpKind]
    Exp2: ClassVar[UnaryOpKind]
    Log2: ClassVar[UnaryOpKind]
    IsNaN: ClassVar[UnaryOpKind]
    IsInf: ClassVar[UnaryOpKind]
    IsFinite: ClassVar[UnaryOpKind]
    IsNormal: ClassVar[UnaryOpKind]
    SignBit: ClassVar[UnaryOpKind]
    SqrtV: ClassVar[UnaryOpKind]
    Dup: ClassVar[UnaryOpKind]
    GetMSBs: ClassVar[UnaryOpKind]
    MovMskPS: ClassVar[UnaryOpKind]
    MovMskPD: ClassVar[UnaryOpKind]
    Reverse: ClassVar[UnaryOpKind]
    @staticmethod
    def from_name(name: str) -> UnaryOpKind:
        """The member with this name."""
    @property
    def name(self) -> str: ...
    def __hash__(self) -> int: ...

class BinaryOpKind:
    """Operator of a ``BinaryOp`` expression."""

    Add: ClassVar[BinaryOpKind]
    Sub: ClassVar[BinaryOpKind]
    Mul: ClassVar[BinaryOpKind]
    Mull: ClassVar[BinaryOpKind]
    Div: ClassVar[BinaryOpKind]
    Mod: ClassVar[BinaryOpKind]
    DivMod: ClassVar[BinaryOpKind]
    Max: ClassVar[BinaryOpKind]
    QAdd: ClassVar[BinaryOpKind]
    QSub: ClassVar[BinaryOpKind]
    And: ClassVar[BinaryOpKind]
    Or: ClassVar[BinaryOpKind]
    Xor: ClassVar[BinaryOpKind]
    Shl: ClassVar[BinaryOpKind]
    Shr: ClassVar[BinaryOpKind]
    Sar: ClassVar[BinaryOpKind]
    Rol: ClassVar[BinaryOpKind]
    Ror: ClassVar[BinaryOpKind]
    Concat: ClassVar[BinaryOpKind]
    LogicalAnd: ClassVar[BinaryOpKind]
    LogicalOr: ClassVar[BinaryOpKind]
    LogicalXor: ClassVar[BinaryOpKind]
    CmpEQ: ClassVar[BinaryOpKind]
    CmpNE: ClassVar[BinaryOpKind]
    CmpLT: ClassVar[BinaryOpKind]
    CmpLE: ClassVar[BinaryOpKind]
    CmpGT: ClassVar[BinaryOpKind]
    CmpGE: ClassVar[BinaryOpKind]
    CmpORD: ClassVar[BinaryOpKind]
    CmpF: ClassVar[BinaryOpKind]
    CasCmpEQ: ClassVar[BinaryOpKind]
    CasCmpNE: ClassVar[BinaryOpKind]
    ExpCmpNE: ClassVar[BinaryOpKind]
    Carry: ClassVar[BinaryOpKind]
    SCarry: ClassVar[BinaryOpKind]
    SBorrow: ClassVar[BinaryOpKind]
    AddF: ClassVar[BinaryOpKind]
    SubF: ClassVar[BinaryOpKind]
    MulF: ClassVar[BinaryOpKind]
    DivF: ClassVar[BinaryOpKind]
    MaxF: ClassVar[BinaryOpKind]
    MinF: ClassVar[BinaryOpKind]
    CmpEQF: ClassVar[BinaryOpKind]
    CmpNEF: ClassVar[BinaryOpKind]
    CmpLTF: ClassVar[BinaryOpKind]
    CmpLEF: ClassVar[BinaryOpKind]
    CmpGTF: ClassVar[BinaryOpKind]
    CmpGEF: ClassVar[BinaryOpKind]
    CmpUN: ClassVar[BinaryOpKind]
    Round: ClassVar[BinaryOpKind]
    Atan2: ClassVar[BinaryOpKind]
    PRem: ClassVar[BinaryOpKind]
    PRem1: ClassVar[BinaryOpKind]
    Scale: ClassVar[BinaryOpKind]
    AddV: ClassVar[BinaryOpKind]
    SubV: ClassVar[BinaryOpKind]
    MulV: ClassVar[BinaryOpKind]
    MullV: ClassVar[BinaryOpKind]
    MulHiV: ClassVar[BinaryOpKind]
    DivV: ClassVar[BinaryOpKind]
    MaxV: ClassVar[BinaryOpKind]
    MinV: ClassVar[BinaryOpKind]
    QAddV: ClassVar[BinaryOpKind]
    QSubV: ClassVar[BinaryOpKind]
    HAddV: ClassVar[BinaryOpKind]
    HSubV: ClassVar[BinaryOpKind]
    ShlV: ClassVar[BinaryOpKind]
    ShrV: ClassVar[BinaryOpKind]
    SarV: ClassVar[BinaryOpKind]
    ShlNV: ClassVar[BinaryOpKind]
    ShrNV: ClassVar[BinaryOpKind]
    SarNV: ClassVar[BinaryOpKind]
    RolNV: ClassVar[BinaryOpKind]
    RorNV: ClassVar[BinaryOpKind]
    CmpEQV: ClassVar[BinaryOpKind]
    CmpNEV: ClassVar[BinaryOpKind]
    CmpLTV: ClassVar[BinaryOpKind]
    CmpLEV: ClassVar[BinaryOpKind]
    CmpGTV: ClassVar[BinaryOpKind]
    CmpGEV: ClassVar[BinaryOpKind]
    CmpUNV: ClassVar[BinaryOpKind]
    AddFV: ClassVar[BinaryOpKind]
    SubFV: ClassVar[BinaryOpKind]
    MulFV: ClassVar[BinaryOpKind]
    DivFV: ClassVar[BinaryOpKind]
    MaxFV: ClassVar[BinaryOpKind]
    MinFV: ClassVar[BinaryOpKind]
    CmpEQFV: ClassVar[BinaryOpKind]
    CmpNEFV: ClassVar[BinaryOpKind]
    CmpLTFV: ClassVar[BinaryOpKind]
    CmpLEFV: ClassVar[BinaryOpKind]
    CmpGTFV: ClassVar[BinaryOpKind]
    CmpGEFV: ClassVar[BinaryOpKind]
    InterleaveLOV: ClassVar[BinaryOpKind]
    InterleaveHIV: ClassVar[BinaryOpKind]
    CatEvenLanesV: ClassVar[BinaryOpKind]
    CatOddLanesV: ClassVar[BinaryOpKind]
    PermV: ClassVar[BinaryOpKind]
    PermOrZeroV: ClassVar[BinaryOpKind]
    GetElemV: ClassVar[BinaryOpKind]
    QNarrowBinV: ClassVar[BinaryOpKind]
    Set: ClassVar[BinaryOpKind]
    ExpandBitsTo: ClassVar[BinaryOpKind]
    ExpandBitsToInt: ClassVar[BinaryOpKind]
    @staticmethod
    def from_name(name: str) -> BinaryOpKind:
        """The member with this name."""
    @property
    def name(self) -> str: ...
    def __hash__(self) -> int: ...

class ExpressionKind:
    Const: ClassVar[ExpressionKind]
    Tmp: ClassVar[ExpressionKind]
    Register: ClassVar[ExpressionKind]
    ComboRegister: ClassVar[ExpressionKind]
    VirtualVariable: ClassVar[ExpressionKind]
    Phi: ClassVar[ExpressionKind]
    UnaryOp: ClassVar[ExpressionKind]
    BinaryOp: ClassVar[ExpressionKind]
    Convert: ClassVar[ExpressionKind]
    Reinterpret: ClassVar[ExpressionKind]
    Load: ClassVar[ExpressionKind]
    ITE: ClassVar[ExpressionKind]
    Extract: ClassVar[ExpressionKind]
    Insert: ClassVar[ExpressionKind]
    Call: ClassVar[ExpressionKind]
    DirtyExpression: ClassVar[ExpressionKind]
    VEXCCallExpression: ClassVar[ExpressionKind]
    MultiStatementExpression: ClassVar[ExpressionKind]
    StringLiteral: ClassVar[ExpressionKind]
    Struct: ClassVar[ExpressionKind]
    RustEnum: ClassVar[ExpressionKind]
    Array: ClassVar[ExpressionKind]
    Let: ClassVar[ExpressionKind]
    Macro: ClassVar[ExpressionKind]
    FunctionLikeMacro: ClassVar[ExpressionKind]
    BasePointerOffset: ClassVar[ExpressionKind]
    StackBaseOffset: ClassVar[ExpressionKind]
    @property
    def value(self) -> int: ...
    @property
    def name(self) -> str: ...
    def __int__(self) -> int: ...
    def __hash__(self) -> int: ...
    @staticmethod
    def _from_int_py(v: int) -> ExpressionKind: ...

class StatementKind:
    Assignment: ClassVar[StatementKind]
    WeakAssignment: ClassVar[StatementKind]
    Label: ClassVar[StatementKind]
    Store: ClassVar[StatementKind]
    Jump: ClassVar[StatementKind]
    ConditionalJump: ClassVar[StatementKind]
    SideEffectStatement: ClassVar[StatementKind]
    Return: ClassVar[StatementKind]
    CAS: ClassVar[StatementKind]
    DirtyStatement: ClassVar[StatementKind]
    NoOp: ClassVar[StatementKind]
    IncompleteSwitchCaseHeadStatement: ClassVar[StatementKind]
    @property
    def value(self) -> int: ...
    @property
    def name(self) -> str: ...
    def __int__(self) -> int: ...
    def __hash__(self) -> int: ...
    @staticmethod
    def _from_int_py(v: int) -> StatementKind: ...

class RoundingMode:
    RM_NearestTiesEven: ClassVar[RoundingMode]
    RM_TowardsNegativeInf: ClassVar[RoundingMode]
    RM_TowardsPositiveInf: ClassVar[RoundingMode]
    RM_TowardsZero: ClassVar[RoundingMode]
    RM_NearestTiesAwayFromZero: ClassVar[RoundingMode]
    @property
    def value(self) -> int: ...
    @property
    def name(self) -> str: ...
    def __int__(self) -> int: ...
    def __hash__(self) -> int: ...
    @staticmethod
    def _from_int_py(v: int) -> RoundingMode: ...

# ---------------------------------------------------------------------------
# Expression -- single fat-enum pyclass
# ---------------------------------------------------------------------------

class Expression:
    """Universal AIL Expression pyclass.

    Backs every per-variant Expression marker (Const, BinaryOp,
    Load, ...) via the inline ``ExprInner`` fat enum. The variant tag is
    exposed as the ``kind`` property; per-variant accessors below raise
    ``AttributeError`` when called on the wrong variant.
    """

    # Constructors are the per-variant ``_new_*`` staticmethods below; the
    # Python marker classes (``angr.ailment.expression.Const`` etc.)
    # forward their constructor arguments to them. Statically the marker
    # names alias this class, so accept anything here.
    def __init__(self, *args: Any, **kwargs: Any) -> None: ...

    # --- Header accessors (common to every variant) --------------------
    @property
    def idx(self) -> int: ...
    @property
    def bits(self) -> int: ...
    @property
    def depth(self) -> int: ...
    @property
    def variable_offset(self) -> int: ...
    @property
    def size(self) -> int: ...
    @property
    def tags(self) -> TagsView: ...
    def copy_with(self, *, idx: int = ..., bits: int = ..., tags: Mapping[str, Any] = ...) -> Self:
        """A copy with the given fields replaced: ``idx``, ``bits``, ``tags`` (all of them) or one of the variant's
        fields that its ``copy_with`` lists. Expressions are immutable; this is how a changed expression is made."""
    @property
    def kind(self) -> ExpressionKind:
        """Variant discriminator. Python-side metaclass uses this for ``isinstance(load, Load)`` dispatch."""
    @property
    def kind_name(self) -> str:
        """String name of the variant, for repr/debug."""
    # ``variable`` / ``variable_offset`` are side-channel utility accessors
    # shared across the atom-shaped variants; kept on the base rather than
    # duplicated onto each atom.
    @property
    def variable(self) -> Any | None: ...

    # --- Variant factories ---------------------------------------------
    # One per ``ExprInner`` variant; the Python marker classes
    # (``angr.ailment.expression.Const`` etc.) forward to these.
    @staticmethod
    def _new_const(idx: int, value: Any, bits: int, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_tmp(idx: int, tmp_idx: int, bits: int, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_register(idx: int, reg_offset: int, bits: int, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_iregister(
        idx: int,
        reg_offset: Expression,
        bits: int,
        *,
        array_base: int = ...,
        array_bias: int = ...,
        array_nElems: int = ...,
        array_shift: int = ...,
        **tags: Any,
    ) -> Expression: ...
    @staticmethod
    def _new_combo_register(idx: int, registers: Any, *, bits: int | None = ..., **tags: Any) -> Expression: ...
    @staticmethod
    def _new_phi(
        idx: int, bits: int, src_and_vvars: Sequence[tuple[tuple[int, int] | None, VirtualVariable | None]], **tags: Any
    ) -> Expression: ...
    @staticmethod
    def _new_virtual_variable(
        idx: int,
        varid: int,
        bits: int,
        category: VirtualVariableCategory,
        oident: Any | None = ...,
        reg_vvars: Any | None = ...,
        **tags: Any,
    ) -> Expression: ...
    @staticmethod
    def _new_unary_op(
        idx: int, op: UnaryOpKind, operand: Expression, bits: int | None = ..., **tags: Any
    ) -> Expression: ...
    @staticmethod
    def _new_convert(
        idx: int,
        from_bits: int,
        to_bits: int,
        is_signed: bool,
        operand: Expression,
        from_type: ConvertType | None = ...,
        to_type: ConvertType | None = ...,
        rounding_mode: RoundingMode | Expression | None = ...,
        **tags: Any,
    ) -> Expression: ...
    @staticmethod
    def _new_reinterpret(
        idx: int,
        from_bits: int,
        from_type: str,
        to_bits: int,
        to_type: str,
        operand: Expression,
        **tags: Any,
    ) -> Expression: ...
    @staticmethod
    def _new_binary_op(
        idx: int,
        op: BinaryOpKind,
        operands: Any,
        signed: bool = ...,
        *,
        bits: int | None = ...,
        rounding_mode: RoundingMode | Expression | None = ...,
        vector_count: int | None = ...,
        vector_size: int | None = ...,
        **tags: Any,
    ) -> Expression: ...
    @staticmethod
    def _new_ite(idx: int, cond: Expression, iftrue: Expression, iffalse: Expression, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_extract(
        idx: int, bits: int, base: Expression, offset: Expression, endness: str, **tags: Any
    ) -> Expression: ...
    @staticmethod
    def _new_insert(
        idx: int, base: Expression, offset: Expression, value: Expression, endness: str, **tags: Any
    ) -> Expression: ...
    @staticmethod
    def _new_string_literal(idx: int, data: str, bits: int, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_base_pointer_offset(idx: int, bits: int, base: str, offset: Any, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_stack_base_offset(idx: int, bits: int, offset: Any, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_load(
        idx: int,
        addr: Expression,
        size: int,
        endness: str,
        guard: Expression | None = ...,
        alt: Expression | None = ...,
        **tags: Any,
    ) -> Expression: ...
    @staticmethod
    def _new_call(
        idx: int,
        target: Any,
        args: Any | None = ...,
        bits: int | None = ...,
        arg_vvars: Any | None = ...,
        **tags: Any,
    ) -> Expression: ...
    @staticmethod
    def _new_dirty_expression(
        idx: int,
        callee: str,
        operands: Any,
        guard: Expression | None = ...,
        mfx: str | None = ...,
        maddr: Expression | None = ...,
        msize: int | None = ...,
        bits: int = ...,
        **tags: Any,
    ) -> Expression: ...
    @staticmethod
    def _new_vex_ccall_expression(idx: int, callee: str, operands: Any, bits: int, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_multi_statement_expression(idx: int, stmts: Any, expr: Expression, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_struct(idx: int, name: str, fields: Any, field_offsets: Any, bits: int, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_rust_enum(idx: int, name: str, fields: Any, bits: int, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_array(idx: int, elements: Any, bits: int, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_let(idx: int, defs: Any, src: Expression, **tags: Any) -> Expression: ...
    @staticmethod
    def _new_macro(idx: int, name: str, delimiter: str = ..., **tags: Any) -> Expression: ...
    @staticmethod
    def _new_function_like_macro(
        idx: int, name: str, args: Any, bits: int | None = ..., delimiter: str = ..., **tags: Any
    ) -> Expression: ...

    # --- Equality / hash / methods -------------------------------------
    def __hash__(self) -> int: ...
    def __eq__(self, other: object) -> bool: ...
    def likes(self, other: Any) -> bool:
        """Structural equality (ignores ``idx``). Same logic as ``__eq__`` after the kind/idx short-circuit; exposed as a method because ~160 callers in angr/analyses use ``a.likes(b)`` rather than ``a == b``."""
    def matches(self, other: Any) -> bool:
        """Structural-only equality. See ``AilExpression::matches`` for the full contract. In one line: ``matches`` is ``likes`` with SSA identifying info (notably ``VirtualVariable.varid``) stripped, so two structurally identical expressions originating from different SSA definitions compare equal. Used by dedup/similarity passes; not used by Python ``__eq__``."""
    def replace(self, old_expr: Any, new_expr: Any) -> tuple[bool, Expression]:
        """``replace(old, new)`` -- substitute any ``__eq__``-matching node (idx-aware; see ``eq_ail``) in the operand subtrees. Returns ``(replaced, new_expr)`` to match the legacy contract; analyses use ``replaced`` to gate further work."""
    def has_atom(self, atom: Any, identity: bool = True) -> bool:
        """``has_atom(atom, identity=True)`` -- recursive subtree search."""
    def copy(self) -> Self:
        """``copy()`` -- shallow clone (same ``idx``). Mirrors the legacy per-class ``copy`` contract: produce a new Python wrapper over the same AIL tree without re-numbering."""
    def deep_copy(self, manager: Any) -> Self:
        """``deep_copy(manager)`` -- recursive clone with fresh ``idx`` from ``manager.next_atom()`` at every node. Used by clinic to re-number atoms when cloning blocks."""
    def __copy__(self) -> Self:
        """Python ``copy.copy`` protocol -- delegates to ``copy()``."""
    def __deepcopy__(self, memo: Any) -> Self:
        """Python ``copy.deepcopy`` protocol -- routes through ``deep_copy`` with a stand-in ``Manager`` from ``angr.ailment._deepcopy``."""
    def __reduce__(self) -> tuple[Any, ...]:
        """Python ``pickle`` protocol. Routes through ``to_bytes`` / ``from_bytes`` to preserve the full ``AilExpression`` shape."""

    # --- Serialization -------------------------------------------------
    def to_bytes(self) -> bytes: ...
    @classmethod
    def from_bytes(cls, data: bytes) -> Expression:
        """Inverse of ``to_bytes``; the pickle path (``__reduce__``) restores through this classmethod."""

# ---------------------------------------------------------------------------
# Statement -- single fat-enum pyclass
# ---------------------------------------------------------------------------

class Statement:
    """Universal AIL Statement pyclass.

    Backs every per-variant Statement marker (Assignment, Store,
    Jump, ...) via the inline ``StmtInner`` fat enum. Per-variant
    accessors raise ``AttributeError`` on the wrong variant.
    """

    # Constructors are the per-variant ``_new_*`` staticmethods below; the
    # Python marker classes (``angr.ailment.statement.Assignment`` etc.)
    # forward their constructor arguments to them. Statically the marker
    # names alias this class, so accept anything here.
    def __init__(self, *args: Any, **kwargs: Any) -> None: ...

    # --- Header accessors (common to every variant) -------------------
    idx: int
    @property
    def tags(self) -> TagsView: ...
    @property
    def kind(self) -> StatementKind:
        """Variant discriminator. Python-side metaclass uses this for ``isinstance(x, Assignment)`` dispatch."""
    @property
    def kind_name(self) -> str:
        """String name of the variant, for repr/debug."""
    @property
    def depth(self) -> int:
        """Assignment/WeakAssignment/Store/CJump/SES/Return/CAS/Dirty depth"""
    peephole_optimized: bool
    """True once a peephole-optimization pass has run this statement to fixpoint, letting later passes skip it.
    Runtime-only: never serialized, ignored by ``__eq__``/``__hash__``/``likes()``, and reset on clone."""
    def copy_with(self, *, idx: int = ..., tags: Mapping[str, Any] = ...) -> Self:
        """A copy with the given fields replaced: ``idx``, ``tags`` (all of them) or any constructor field of the
        variant. Statements are immutable; this is how a changed statement is made."""
    # Utility query available on any statement (true only for Assignments
    # whose source is a ``Phi``); kept on the base.
    @property
    def is_phi_assignment(self) -> bool:
        """True iff this is an SSA phi assignment: an ``Assignment`` whose ``dst`` is a ``VirtualVariable`` and whose ``src`` is a ``Phi``.  Cheap projection for the hot ``is_phi_assignment`` helpers in ``angr.utils.ail`` / ``angr.utils.ssa``: answers the question in one FFI call without materializing ``dst`` / ``src`` wrappers (each of which deep-clones its whole subtree)."""

    # --- Variant factories ---------------------------------------------
    # One per ``StmtInner`` variant; the Python marker classes
    # (``angr.ailment.statement.Assignment`` etc.) forward to these.
    @staticmethod
    def _new_assignment(idx: int, dst: Expression, src: Expression, **tags: Any) -> Statement: ...
    @staticmethod
    def _new_weak_assignment(idx: int, dst: Expression, src: Expression, **tags: Any) -> Statement: ...
    @staticmethod
    def _new_label(idx: int, name: str, **tags: Any) -> Statement: ...
    @staticmethod
    def _new_store(
        idx: int,
        addr: Expression,
        data: Expression,
        size: int,
        endness: str,
        guard: Expression | None = ...,
        **tags: Any,
    ) -> Statement: ...
    @staticmethod
    def _new_jump(idx: int, target: Any, target_idx: int = ..., **tags: Any) -> Statement: ...
    @staticmethod
    def _new_conditional_jump(
        idx: int,
        condition: Expression,
        true_target: Any | None,
        false_target: Any | None,
        *,
        true_target_idx: int = ...,
        false_target_idx: int = ...,
        **tags: Any,
    ) -> Statement: ...
    @staticmethod
    def _new_side_effect_statement(
        idx: int,
        expr: Expression,
        ret_expr: Expression | None = ...,
        fp_ret_expr: Expression | None = ...,
        **tags: Any,
    ) -> Statement: ...
    @staticmethod
    def _new_return(idx: int, ret_exprs: Any, **tags: Any) -> Statement: ...
    @staticmethod
    def _new_cas(
        idx: int,
        addr: Expression,
        data_lo: Expression,
        data_hi: Expression | None,
        expd_lo: Expression,
        expd_hi: Expression | None,
        old_lo: Expression,
        old_hi: Expression | None,
        endness: str,
        **tags: Any,
    ) -> Statement: ...
    @staticmethod
    def _new_dirty_statement(idx: int, dirty: Expression, **tags: Any) -> Statement: ...
    @staticmethod
    def _new_no_op(idx: int, **tags: Any) -> Statement: ...

    # --- Equality / hash / methods -------------------------------------
    def __hash__(self) -> int: ...
    def __eq__(self, other: object) -> bool: ...
    def likes(self, other: Any) -> bool:
        """Structural-with-identity equality. See ``AilStatement::likes`` for the full contract. Backs Python ``Statement.__eq__`` after the idx-first short-circuit and is used by rewriting passes that swap a statement for an SSA-equivalent one; in particular, two statements that operate on the same source-level register through different SSA ``varid``s will *not* ``likes`` each other."""
    def matches(self, other: Any) -> bool:
        """Structural-only equality. See ``AilStatement::matches`` for the full contract. In one line: ``matches`` is ``likes`` with SSA identifying info on sub-expressions stripped, so two statements that compile from the same source but landed in different SSA numberings compare equal. Primary callers are dedup / similarity passes; not used by Python ``__eq__``."""
    def replace(self, old_expr: Any, new_expr: Any) -> tuple[bool, Statement]:
        """``replace(old, new)`` -- substitute any expression node in operand subtrees that ``__eq__``-matches ``old``."""
    def has_atom(self, atom: Any, identity: bool = True) -> bool:
        """``has_atom(atom, identity=True)`` -- recursive subtree search."""
    def copy(self) -> Self:
        """``copy()`` -- shallow clone (same idx)."""
    def deep_copy(self, manager: Any) -> Self:
        """``deep_copy(manager)`` -- recursive clone with fresh idx."""
    def __copy__(self) -> Self:
        """Python ``copy.copy`` protocol -- delegates to ``copy()``."""
    def __deepcopy__(self, memo: Any) -> Self:
        """Python ``copy.deepcopy`` protocol -- routes through ``deep_copy`` with a stand-in ``Manager`` from ``angr.ailment._deepcopy``."""
    def __reduce__(self) -> tuple[Any, ...]:
        """Python ``pickle`` protocol via ``to_bytes`` / ``from_bytes``. Same lossy-field caveat as ``Expression.__reduce__``."""

    # --- Serialization -------------------------------------------------
    def to_bytes(self) -> bytes: ...
    @classmethod
    def from_bytes(cls, data: bytes) -> Statement:
        """Inverse of ``to_bytes``; the pickle path (``__reduce__``) restores through this classmethod."""

# ---------------------------------------------------------------------------
# Block
# ---------------------------------------------------------------------------

class StatementList(list[Statement]):
    """The list type of ``Block.statements``: a ``list`` that takes a new version whenever it is mutated, so what is
    derived from a block's statements can tell that they changed. Slices and copies are plain lists."""

class Block:
    addr: int
    original_size: int | None
    idx: int
    # a StatementList at runtime; assigning any other iterable stores its items in a new one. Declared as a plain
    # attribute so that type checkers keep narrowing ``block.statements[i]``.
    statements: list[Statement]
    @property
    def phi_stmt_count(self) -> int:
        """The number of phi assignments. They sit together at the start of a block, after any leading labels."""
    @property
    def non_phi_stmt_count(self) -> int:
        """The number of statements that are not phi assignments."""
    def __init__(
        self,
        addr: int,
        original_size: int | None = ...,
        *,
        statements: list[Statement] | None = ...,
        idx: int = ...,
    ) -> None: ...
    def __lt__(self, other: Self) -> bool: ...
    def __hash__(self) -> int: ...
    def __eq__(self, other: object) -> bool: ...
    def __copy__(self) -> Self: ...
    def __deepcopy__(self, memo: Any) -> Self: ...
    def copy(self, statements: list[Statement] | None = ...) -> Self: ...
    def dbg_repr(self, indent: int = ...) -> str: ...
    # --- Serialization -------------------------------------------------
    def to_bytes(self) -> bytes: ...
    @classmethod
    def from_bytes(cls, data: bytes) -> Block: ...
    def likes(self, other: Block) -> bool:
        """
        Check structural equality of two Blocks ignoring `idx` and `tags` on statements and expressions.
        """

    def deep_copy(self, manager: Manager) -> Block: ...
    def pp(self) -> None:
        """Pretty-print the block as a string."""

# ---------------------------------------------------------------------------
# Manager + VEX -> AIL converter
# ---------------------------------------------------------------------------

class Manager:
    """AIL manager: hands out atom indices and holds per-conversion scratch state."""

    variable_map: Any | None
    ins_addr: int | None
    vex_stmt_idx: int | None
    tyenv: Any | None
    block_addr: int | None
    atom_ctr: int
    def __init__(self) -> None: ...
    def next_atom(self) -> int: ...
    def reset(self) -> None: ...

class VEXIRSBConverter:
    """The VEX -> AIL converter."""

    @staticmethod
    def convert(irsb: Any, manager: Manager) -> Block:
        """Convert a cached pyvex Python ``IRSB``."""

    @staticmethod
    def convert_from_lift(
        arch: Any,
        addr: int,
        data: bytes | bytearray | memoryview,
        manager: Manager,
        *,
        opt_level: int = ...,
        traceflags: int = ...,
        strict_block_end: bool = ...,
        collect_data_refs: bool = ...,
        load_from_ro_regions: bool = ...,
        const_prop: bool = ...,
        cross_insn_opt: bool = ...,
        max_inst: int = ...,
        max_bytes: int | None = ...,
        bytes_offset: int = ...,
    ) -> Block:
        """Lift ``data`` at ``addr`` directly into libVEX and convert the C IRSB."""

def _vexop_debug(op_int: int) -> dict[str, Any] | None:
    """Classify a VEX op integer via the Rust port; ``None`` if unsupported."""

# ---------------------------------------------------------------------------
# Expression variant marker classes
# ---------------------------------------------------------------------------
#
# At runtime these are ``angr.ailment.expression`` marker classes whose
# ``isinstance`` dispatches on the variant tag; every instance is really an
# ``Expression``. For the type checker each variant subclasses ``Expression``
# (directly, or via the ``Atom`` / ``Op`` union markers) so that ``isinstance``
# narrows and constructors carry the right signature. All variant accessors are
# inherited from ``Expression`` -- only the constructor and any class-level
# marker attributes are declared here.

class Atom(Expression):
    """isinstance-only union marker for atom-shaped expressions."""

class Op(Expression):
    """isinstance-only union marker for op-shaped expressions."""

# --- Atom subclasses -------------------------------------------------------

class Const(Atom):
    @property
    def value(self) -> Any:
        """Const.value (literal)"""
    @property
    def value_int(self) -> int:
        """``Const.value_int`` -- the int value (errors on float constants)."""
    @property
    def value_float(self) -> float:
        """``Const.value_float`` -- the float value (errors on int constants)."""
    @property
    def is_int(self) -> bool:
        """``Const.is_int`` (only int constants -- not floats)."""
    @property
    def sign_bit(self) -> int:
        """``Const.sign_bit`` -- the top bit of the int value at the Const's declared width. Computed as a bit-extract (not an arithmetic shift) so values stored as their u64 two's-complement form -- e.g. ``-8`` carried as ``2^64 - 8`` from the lifter -- correctly report ``1``."""
    def __init__(self, idx: int | None, value: float, bits: int, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        value: Any = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Tmp(Atom):
    @property
    def tmp_idx(self) -> int:
        """Tmp.tmp_idx (i64)"""
    def __init__(self, idx: int | None, tmp_idx: int, bits: int, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        tmp_idx: int = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Register(Atom):
    @property
    def reg_offset(self) -> int:
        """Register.reg_offset"""
    def __init__(self, idx: int | None, reg_offset: int, bits: int, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        reg_offset: int = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class ComboRegister(Atom):
    @property
    def registers(self) -> list[Expression]:
        """ComboRegister.registers -- list of Register Expression instances."""
    def __init__(
        self, idx: int | None, registers: list[Expression], *, bits: int | None = ..., **tags: Any
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        registers: list[Expression] = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class IRegister(Atom):
    """A register addressed through a VEX GetI/PutI register array:
    ``array_base + (((ix + array_bias) % array_nElems) << array_shift)``."""

    @property
    def reg_offset(self) -> Expression:
        """IRegister.reg_offset -- the raw index expression (ix)"""
    @property
    def array_base(self) -> int: ...
    @property
    def array_bias(self) -> int: ...
    @property
    def array_nElems(self) -> int: ...
    @property
    def array_shift(self) -> int: ...
    def concrete_reg_offset(self) -> int | None:
        """The concrete register offset when reg_offset is a Const, else None."""
    def __init__(
        self,
        idx: int | None,
        reg_offset: Expression,
        bits: int,
        *,
        array_base: int = ...,
        array_bias: int = ...,
        array_nElems: int = ...,
        array_shift: int = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        reg_offset: Expression = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class VirtualVariable(Atom):
    @property
    def varid(self) -> int:
        """VirtualVariable.varid"""
    @property
    def category(self) -> VirtualVariableCategory:
        """VirtualVariable.category"""
    @property
    def oident(self) -> Any:
        """VirtualVariable.oident"""
    @property
    def reg_vvars(self) -> list[VirtualVariable] | None:
        """VirtualVariable.reg_vvars  Returns ``None`` for non-COMBO_REGISTER vvars, an empty list for COMBO_REGISTER vvars whose sub-registers haven't been populated yet, and a list of ``VirtualVariable`` Expression wrappers otherwise. Each call mints fresh wrappers around clones of the inner ``AilExpression`` nodes (same pattern as ``.operands``)."""
    @property
    def was_reg(self) -> bool:
        """VirtualVariable.was_reg"""
    @property
    def was_stack(self) -> bool:
        """VirtualVariable.was_stack"""
    @property
    def was_parameter(self) -> bool:
        """VirtualVariable.was_parameter"""
    @property
    def was_tmp(self) -> bool:
        """VirtualVariable.was_tmp"""
    @property
    def was_combo_reg(self) -> bool:
        """VirtualVariable.was_combo_reg"""
    @property
    def reg_offset(self) -> int:
        """VirtualVariable.reg_offset (when category is REGISTER, or parameter with REGISTER inner category)"""
    @property
    def reg_offsets(self) -> tuple[int, ...]:
        """VirtualVariable.reg_offsets (combo register)"""
    @property
    def stack_offset(self) -> int:
        """VirtualVariable.stack_offset"""
    # ``int`` on TMP-category vvars; None otherwise (at runtime).
    @property
    def tmp_idx(self) -> int:
        """VirtualVariable.tmp_idx (Option<i64>, present when category is TMP)"""
    @property
    def parameter_category(self) -> VirtualVariableCategory | None:
        """VirtualVariable.parameter_category"""
    @property
    def parameter_reg_offset(self) -> int | None:
        """VirtualVariable.parameter_reg_offset"""
    @property
    def parameter_stack_offset(self) -> int | None:
        """VirtualVariable.parameter_stack_offset"""
    def __init__(
        self,
        idx: int | None,
        varid: int,
        bits: int,
        category: VirtualVariableCategory,
        oident: Any | None = ...,
        reg_vvars: list[VirtualVariable] | None = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        varid: int = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Phi(Atom):
    """Phi.src_and_vvars  Returns a Python list of ``((src_addr, src_idx), vvar)`` tuples. The ``vvar`` slot is a ``VirtualVariable`` Expression (or ``None``)."""

    @property
    def src_and_vvars(self) -> Sequence[tuple[tuple[int, int] | None, VirtualVariable | None]]: ...
    def __init__(
        self,
        idx: int | None,
        bits: int,
        src_and_vvars: Sequence[tuple[tuple[int, int] | None, VirtualVariable | None]],
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        src_and_vvars: Sequence[tuple[tuple[int, int] | None, VirtualVariable | None]] = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

# --- Op subclasses ---------------------------------------------------------

class UnaryOp(Op):
    @property
    def operand(self) -> Expression:
        """UnaryOp.operand"""
    @property
    def operands(self) -> Any:
        """UnaryOp.operands (single-element list, legacy quirk)"""
    @property
    def op(self) -> UnaryOpKind:
        """UnaryOp.op"""
    def __init__(
        self,
        idx: int | None,
        op: UnaryOpKind,
        operand: Expression,
        bits: int | None = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        operand: Expression = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class BinaryOp(Op):
    COMPARISON_NEGATION: ClassVar[dict[BinaryOpKind, BinaryOpKind]]
    @property
    def operands(self) -> Any:
        """BinaryOp.operands"""
    @property
    def op(self) -> BinaryOpKind:
        """BinaryOp.op"""
    @property
    def signed(self) -> bool:
        """BinaryOp.signed"""
    @property
    def rounding_mode(self) -> RoundingMode | Expression | None:
        """BinaryOp.rounding_mode"""
    @property
    def vector_count(self) -> int | None:
        """BinaryOp.vector_count"""
    @property
    def vector_size(self) -> int | None:
        """BinaryOp.vector_size"""
    def __init__(
        self,
        idx: int | None,
        op: BinaryOpKind,
        operands: Any,
        signed: bool = ...,
        *,
        bits: int | None = ...,
        rounding_mode: RoundingMode | Expression | None = ...,
        vector_count: int | None = ...,
        vector_size: int | None = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        operands: Any = ...,
        signed: bool = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Convert(Op):
    TYPE_INT: ClassVar[ConvertType]
    TYPE_FP: ClassVar[ConvertType]
    @property
    def operand(self) -> Expression:
        """Convert.operand"""
    @property
    def operands(self) -> Any:
        """Convert.operands"""
    @property
    def from_bits(self) -> int:
        """Convert.from_bits"""
    @property
    def to_bits(self) -> int:
        """Convert.to_bits"""
    @property
    def is_signed(self) -> bool:
        """Convert.is_signed"""
    @property
    def from_type(self) -> Any:
        """Convert.from_type"""
    @property
    def to_type(self) -> Any:
        """Convert.to_type"""
    @property
    def rounding_mode(self) -> RoundingMode | Expression | None:
        """Convert.rounding_mode"""
    @property
    def vector_count(self) -> int | None:
        """Convert.vector_count: lane count of a lane-wise (vector) conversion; from_bits/to_bits are total widths"""
    def __init__(
        self,
        idx: int | None,
        from_bits: int,
        to_bits: int,
        is_signed: bool,
        operand: Expression,
        from_type: ConvertType | None = ...,
        to_type: ConvertType | None = ...,
        rounding_mode: RoundingMode | Expression | None = ...,
        vector_count: int | None = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        operand: Expression = ...,
        from_bits: int = ...,
        is_signed: bool = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Reinterpret(Op):
    @property
    def operand(self) -> Expression:
        """Reinterpret.operand"""
    @property
    def operands(self) -> Any:
        """Reinterpret.operands (same single-element wrap for legacy compat)"""
    @property
    def from_bits(self) -> int:
        """Reinterpret.from_bits"""
    @property
    def to_bits(self) -> int:
        """Reinterpret.to_bits"""
    @property
    def from_type(self) -> Any:
        """Reinterpret.from_type (different types -- Reinterpret is a String)"""
    @property
    def to_type(self) -> Any:
        """Reinterpret.to_type"""
    def __init__(
        self,
        idx: int | None,
        from_bits: int,
        from_type: str,
        to_bits: int,
        to_type: str,
        operand: Expression,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        operand: Expression = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Let(Op):
    @property
    def defs(self) -> list[Any]:
        """Let.defs  Returns a fresh ``list[Statement]`` built from the inner ``Vec<Arc<AilStatement>>`` -- each call mints new ``Py<Statement>`` wrappers around clones of the inner statements, matching the wrapper-minting semantics of ``.operands`` / ``Array.elements``."""
    @property
    def src(self) -> Expression:
        """Let.src"""
    def __init__(self, idx: int | None, defs: Any, src: Expression, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

# --- Expression subclasses -------------------------------------------------

class Array(Expression):
    @property
    def elements(self) -> Any:
        """Array.elements  Returns a fresh ``list[Expression]`` built from the inner ``Vec<Arc<AilExpression>>`` -- each call mints new ``Py<Expression>`` wrappers, matching the wrapper-minting semantics of ``.operands``."""
    @property
    def length(self) -> int:
        """Array.length"""
    def __init__(self, idx: int | None, elements: Any, bits: int, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        elements: Any = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class BasePointerOffset(Expression):
    @property
    def base(self) -> Any:
        """BasePointerOffset.base (str)"""
    @property
    def offset(self) -> Any:
        """BasePointerOffset.offset (int)"""
    def __init__(self, idx: int | None, bits: int, base: str, offset: Any, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        base: Any = ...,
        offset: Any = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class StackBaseOffset(Expression):
    @property
    def base(self) -> Any:
        """StackBaseOffset.base (== ``"stack_base"``, the legacy contract)"""
    @property
    def offset(self) -> Any:
        """StackBaseOffset.offset (int)"""
    def __init__(self, idx: int | None, bits: int, offset: Any, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        offset: Any = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Call(Expression):
    """Call expression. Represents a function call that produces a value.

    When used as a standalone statement (not part of an assignment), wrap it in a SideEffectStatement.
    """

    @property
    def target(self) -> Any:
        """Call.target"""
    @property
    def args(self) -> Any: ...
    @property
    def arg_vvars(self) -> Any:
        """Call.arg_vvars"""
    def __init__(
        self,
        idx: int | None,
        target: Any,
        args: Any | None = ...,
        bits: int | None = ...,
        arg_vvars: Any | None = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        target: Any = ...,
        args: Any = ...,
        arg_vvars: Any = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class DirtyExpression(Expression):
    @property
    def callee(self) -> str:
        """DirtyExpression.callee"""
    @property
    def operands(self) -> Any:
        """DirtyExpression.operands"""
    @property
    def guard(self) -> Expression | None:
        """DirtyExpression.guard"""
    @property
    def mfx(self) -> str | None:
        """DirtyExpression.mfx"""
    @property
    def maddr(self) -> Expression | None:
        """DirtyExpression.maddr"""
    @property
    def msize(self) -> int | None:
        """DirtyExpression.msize"""
    def __init__(
        self,
        idx: int | None,
        callee: str,
        operands: Any,
        *,
        guard: Expression | None = ...,
        mfx: str | None = ...,
        maddr: Expression | None = ...,
        msize: int | None = ...,
        bits: int,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        callee: str = ...,
        operands: Any = ...,
        guard: Expression | None = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Extract(Expression):
    @property
    def base(self) -> Any:
        """Extract.base (Expression)"""
    @property
    def offset(self) -> Any:
        """Extract.offset (Expression)"""
    @property
    def endness(self) -> str:
        """Extract.endness"""
    def __init__(
        self, idx: int | None, bits: int, base: Expression, offset: Expression, endness: str, **tags: Any
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        base: Any = ...,
        offset: Any = ...,
        endness: str = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class FunctionLikeMacro(Expression):
    @property
    def args(self) -> Any:
        """FunctionLikeMacro.args"""
    @property
    def name(self) -> str:
        """FunctionLikeMacro.name"""
    @property
    def delimiter(self) -> str:
        """FunctionLikeMacro.delimiter"""
    def __init__(
        self,
        idx: int | None,
        name: str,
        args: Any,
        bits: int | None = ...,
        delimiter: str = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        args: Any = ...,
        name: str = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class ITE(Expression):
    @property
    def cond(self) -> Expression:
        """ITE.cond"""
    @property
    def iftrue(self) -> Expression:
        """ITE.iftrue"""
    @property
    def iffalse(self) -> Expression:
        """ITE.iffalse"""
    def __init__(
        self, idx: int | None, cond: Expression, iftrue: Expression, iffalse: Expression, **tags: Any
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        cond: Expression = ...,
        iftrue: Expression = ...,
        iffalse: Expression = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Insert(Expression):
    @property
    def base(self) -> Any:
        """Insert.base (Expression)"""
    @property
    def offset(self) -> Any:
        """Insert.offset (Expression)"""
    @property
    def value(self) -> Any:
        """Insert.value (Expression operand)"""
    @property
    def endness(self) -> str:
        """Insert.endness"""
    def __init__(
        self, idx: int | None, base: Expression, offset: Expression, value: Expression, endness: str, **tags: Any
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        base: Any = ...,
        offset: Any = ...,
        value: Any = ...,
        endness: str = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Load(Expression):
    @property
    def addr(self) -> Expression:
        """Load.addr"""
    @property
    def guard(self) -> Expression | None:
        """Load.guard"""
    @property
    def endness(self) -> str:
        """Load.endness"""
    @property
    def alt(self) -> Expression | None:
        """Load.alt"""
    def __init__(
        self,
        idx: int | None,
        addr: Expression,
        size: int,
        endness: str,
        *,
        guard: Expression | None = ...,
        alt: Expression | None = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        addr: Expression = ...,
        guard: Expression | None = ...,
        endness: str = ...,
        alt: Expression | None = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Macro(Expression):
    @property
    def name(self) -> str:
        """Macro.name"""
    @property
    def delimiter(self) -> str:
        """Macro.delimiter"""
    def __init__(self, idx: int | None, name: str, delimiter: str = ..., **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        name: str = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class MultiStatementExpression(Expression):
    """For representing comma-separated statements and expression in C."""

    @property
    def stmts(self) -> Any:
        """MultiStatementExpression.stmts -- materializes a fresh ``list[Statement]`` on each read."""
    @property
    def expr(self) -> Expression:
        """MultiStatementExpression.expr"""
    def __init__(self, idx: int | None, stmts: Any, expr: Expression, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        stmts: Any = ...,
        expr: Expression = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class RustEnum(Expression):
    @property
    def fields(self) -> Any:
        """RustEnum.fields (list)"""
    @property
    def name(self) -> str:
        """RustEnum.name"""
    def __init__(self, idx: int | None, name: str, fields: Any, bits: int, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        fields: Any = ...,
        name: str = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class StringLiteral(Expression):
    @property
    def data(self) -> Any:
        """StringLiteral.data"""
    def __init__(self, idx: int | None, data: str, bits: int, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        data: str = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Struct(Expression):
    @property
    def fields(self) -> Any:
        """Struct.fields (dict)"""
    @property
    def name(self) -> str:
        """Struct.name"""
    @property
    def field_offsets(self) -> dict[str, int]:
        """Struct.field_offsets"""
    @property
    def field_names(self) -> dict[int, str]:
        """Struct.field_names"""
    def get_field(self, name: str) -> Any | None:
        """Struct.get_field(name) -- dotted-path lookup through nested Structs"""
    def __init__(self, idx: int | None, name: str, fields: Any, field_offsets: Any, bits: int, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        fields: Any = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class VEXCCallExpression(Expression):
    @property
    def callee(self) -> str:
        """VEXCCallExpression.callee"""
    @property
    def operands(self) -> Any:
        """VEXCCallExpression.operands"""
    def __init__(self, idx: int | None, callee: str, operands: Any, bits: int, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        bits: int = ...,
        callee: str = ...,
        operands: Any = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

# ---------------------------------------------------------------------------
# Statement variant marker classes
# ---------------------------------------------------------------------------
#
# As with the expression variants above: runtime marker classes that all wrap a
# single ``Statement`` pyclass; statically each subclasses ``Statement`` so
# ``isinstance`` narrows and constructors carry the right signature. All variant
# accessors are inherited from ``Statement``.

class Assignment(Statement):
    """Assignment statement: expr_a = expr_b"""

    @property
    def dst(self) -> Expression:
        """Assignment.dst"""
    @property
    def src(self) -> Expression:
        """Assignment.src"""
    def __init__(self, idx: int | None, dst: Expression, src: Expression, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        dst: Expression = ...,
        src: Expression = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class WeakAssignment(Statement):
    """An assignment statement that does not create a new variable at its destination; It should be seen as
    operator=(&dst, &src) in C++-like syntax.
    """

    @property
    def dst(self) -> Expression:
        """WeakAssignment.dst (operand subtree)"""
    @property
    def src(self) -> Expression:
        """WeakAssignment.src"""
    def __init__(self, idx: int | None, dst: Expression, src: Expression, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        dst: Expression = ...,
        src: Expression = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Label(Statement):
    """A dummy statement that indicates a label with a name."""
    @property
    def name(self) -> str:
        """Label.name"""
    def __init__(self, idx: int | None, name: str, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        name: str = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Store(Statement):
    """Store statement: ``*addr = data``"""
    @property
    def addr(self) -> Expression:
        """Store.addr"""
    @property
    def data(self) -> Expression:
        """Store.data"""
    @property
    def size(self) -> int:
        """Store.size"""
    @property
    def endness(self) -> str:
        """Store.endness"""
    @property
    def guard(self) -> Expression | None:
        """Store.guard"""
    def __init__(
        self,
        idx: int | None,
        addr: Expression,
        data: Expression,
        size: int,
        endness: str,
        guard: Expression | None = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        addr: Expression = ...,
        data: Expression = ...,
        size: int = ...,
        endness: str = ...,
        guard: Expression | None = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Jump(Statement):
    """Jump statement: goto target"""

    @property
    def target(self) -> Any:
        """Jump.target / ConditionalJump callers reach for true_target/false_target (distinct getters below)"""
    @property
    def target_idx(self) -> int:
        """Jump.target_idx"""
    def __init__(self, idx: int | None, target: Any, target_idx: int = ..., **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        target: Any = ...,
        target_idx: int = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class ConditionalJump(Statement):
    """if (cond) {true_target} else {false_target}"""

    @property
    def condition(self) -> Expression:
        """ConditionalJump.condition"""
    @property
    def true_target(self) -> Any:
        """ConditionalJump.true_target"""
    @property
    def false_target(self) -> Any:
        """ConditionalJump.false_target"""
    @property
    def true_target_idx(self) -> int:
        """ConditionalJump.true_target_idx"""
    @property
    def false_target_idx(self) -> int:
        """ConditionalJump.false_target_idx"""
    def __init__(
        self,
        idx: int | None,
        condition: Expression,
        true_target: Any,
        false_target: Any,
        *,
        true_target_idx: int = ...,
        false_target_idx: int = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        condition: Expression = ...,
        true_target: Any = ...,
        false_target: Any = ...,
        true_target_idx: int = ...,
        false_target_idx: int = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class SideEffectStatement(Statement):
    """A statement wrapping an expression that has side effects (e.g., a function call).

    When wrapping a Call expression, ret_expr and fp_ret_expr hold the return value destinations.
    """

    @property
    def expr(self) -> Expression:
        """SideEffectStatement.expr"""
    @property
    def ret_expr(self) -> Expression | None:
        """SideEffectStatement.ret_expr"""
    @property
    def fp_ret_expr(self) -> Expression | None:
        """SideEffectStatement.fp_ret_expr"""
    @property
    def size(self) -> int: ...
    def __init__(
        self,
        idx: int | None,
        expr: Expression,
        ret_expr: Expression | None = ...,
        fp_ret_expr: Expression | None = ...,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        expr: Expression = ...,
        ret_expr: Expression | None = ...,
        fp_ret_expr: Expression | None = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class Return(Statement):
    """Return statement: (return expr_a), (return)"""

    @property
    def ret_exprs(self) -> Any:
        """Return.ret_exprs"""
    def __init__(self, idx: int | None, ret_exprs: Any, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        ret_exprs: Sequence[Expression] = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class CAS(Statement):
    """Atomic compare-and-swap.

    ``*_lo`` and ``*_hi`` are used to represent the low and high parts of a 128-bit CAS operation; ``*_hi`` is None if
    the CAS operation works on values that are less than or equal to 64 bits.

    addr: The address to be compared and swapped.
    data: The value to be written if the comparison is successful.
    expd: The expected value to be compared against.
    old: The value that is currently stored at addr before compare-and-swap; it will be returned after compare-and-swap.
    """
    @property
    def addr(self) -> Expression:
        """CAS.addr"""
    @property
    def endness(self) -> str:
        """CAS.endness"""
    @property
    def size(self) -> int: ...
    @property
    def data_lo(self) -> Expression:
        """CAS.data_lo / data_hi / expd_lo / expd_hi / old_lo / old_hi"""
    @property
    def data_hi(self) -> Expression | None: ...
    @property
    def expd_lo(self) -> Expression: ...
    @property
    def expd_hi(self) -> Expression | None: ...
    @property
    def old_lo(self) -> Expression: ...
    @property
    def old_hi(self) -> Expression | None: ...
    def __init__(
        self,
        idx: int | None,
        addr: Expression,
        data_lo: Expression,
        data_hi: Expression | None,
        expd_lo: Expression,
        expd_hi: Expression | None,
        old_lo: Expression,
        old_hi: Expression | None,
        endness: str,
        **tags: Any,
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        addr: Expression = ...,
        data_lo: Expression = ...,
        data_hi: Expression | None = ...,
        expd_lo: Expression = ...,
        expd_hi: Expression | None = ...,
        old_lo: Expression = ...,
        old_hi: Expression | None = ...,
        endness: str = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class DirtyStatement(Statement):
    """Wrapper around the original statement, which is usually not convertible (temporarily)."""
    @property
    def dirty(self) -> Expression:
        """DirtyStatement.dirty"""
    def __init__(self, idx: int | None, dirty: Expression, **tags: Any) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        dirty: Expression = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

class NoOp(Statement):
    """A statement that does nothing. It defines and uses no atoms. It is primarily used as an in-place placeholder for a
    removed statement so that the indices of the surrounding statements (and code locations referencing them) remain
    stable until the block is compacted.
    """
    def __init__(self, idx: int | None, **tags: Any) -> None: ...

# (cmp_node, value, target_addr, target_idx, next_addr)
type SwitchCase = tuple[Block | None, int | str, int, int | None, int | None]

class IncompleteSwitchCaseHeadStatement(Statement):
    """Describes a switch-case head. This is only created by LoweredSwitchSimplifier."""

    @property
    def switch_variable(self) -> Expression: ...
    @property
    def case_addrs(self) -> list[SwitchCase]: ...
    def __init__(
        self, idx: int | None, switch_variable: Expression, case_addrs: Sequence[SwitchCase], **tags: Any
    ) -> None: ...
    def copy_with(
        self,
        *,
        idx: int = ...,
        switch_variable: Expression = ...,
        case_addrs: Sequence[SwitchCase] = ...,
        tags: Mapping[str, Any] = ...,
    ) -> Self: ...

# ---------------------------------------------------------------------------
# Block-level SSA def/use lists (see native/angr/src/ailment/ssa.rs)
# ---------------------------------------------------------------------------

def collect_uses_defs(
    blocks: Iterable[Block],
    vvar_deflocs: dict | None = ...,
    phi_vvars: dict | None = ...,
    vvar_uselocs: dict | None = ...,
    tmp_deflocs: dict | None = ...,
    tmp_uselocs: dict | None = ...,
    tmp_mode: int = ...,
) -> None:
    """
    Merge the memoized per-block def/use sites of ``blocks`` into whichever containers are given, reproducing the
    insertion order and overwrite semantics of the original whole-graph scan in ``angr.utils.ssa``.
    """

def spropagator_run(
    blocks: Iterable[Block],
    func_graph: Any | None,
    func_args: Iterable[Expression] | None,
    only_consts: bool,
    stack_arg_offsets: set[int] | None,
    sp_tracker: Any | None,
    arch_info: tuple[int | None, int | None, int | None, int | None, int] | None,
    bp_as_gpr: Callable[[], bool],
    func_addr: int | None,
    ail_manager: Manager,
    replacements: dict,
) -> set[int]:
    """
    Run ``SPropagator`` over blocks and fill ``replacements``. Returns the set of dead vvar IDs. Raises ValueError on
    an input that the implementation does not support.
    """

def replace_and_build(
    block: Block,
    replacements: Mapping[Any, Mapping[Expression, Expression]],
    ail_manager: Manager,
    replace_assignment_dsts: bool,
    replace_loads: bool,
    gp: int | None,
    replace_registers: bool,
    max_expr_depth: int | None,
    max_stmt_size: int,
    growth_watch_min_replacements: int,
    limit_rejections: list[tuple[Any, Expression]] | None = None,
) -> tuple[bool, Block]:
    """
    Apply the replacements of ``SPropagator`` to a block. Returns ``(replaced, block)``. Raises ValueError on an input
    that the implementation does not support.

    ``limit_rejections`` records ``(location, old expression)`` of each replacement that the depth limit or the
    statement size limit rejects.
    """

def block_defuse_is_cached(block: Block) -> bool:
    """Whether the block's memoized def/use lists are present and still valid."""

def block_tmp_defs_uses(block: Block) -> tuple[dict[int, int], dict[int, set[int]]] | None:
    """
    ``({tmp_idx: statement index of its definition}, {tmp_idx: statement indices of its uses})`` of a block, from
    its memoized def/use sites; None when the block defines no tmp.
    """

def block_has_ccalls(block: Block) -> bool:
    """Whether any statement of the block holds a VEX ccall, including nested statements and expressions."""

def block_has_dirty_or_reinterpret(block: Block) -> bool:
    """
    Whether any statement of the block holds a dirty statement, a dirty expression or a Reinterpret, including nested
    statements and expressions.
    """

def block_fp_source_stmts(block: Block) -> list[tuple[int, int]]:
    """
    ``(statement index, flags)`` of the statements of a block that hold an x87 status word source (flag 1: CmpF,
    ``__fxam``, an fprem helper, a C2 boolean or an unrewritten fxam ccall) or a float comparison or NaN test (flag 2),
    including nested statements and expressions.
    """

def expr_has_fp_source(expr: Expression) -> bool:
    """
    Whether an expression holds an x87 status word source, a float comparison or a NaN test, including nested
    statements and expressions.
    """

class UsesDefs:
    """
    The def/use sites of a sequence of blocks (with distinct ``(addr, idx)``), taken from the sites memoized on
    each block. A later definition of a vvar replaces an earlier one. Python values are built only for what a
    method returns. It is a snapshot: editing the blocks afterwards does not change it.
    """

    def __init__(self, blocks: Iterable[Block]) -> None: ...
    def vvar_defs(
        self, phi_vvars: dict[int, set[int | None]] | None = ...
    ) -> dict[int, tuple[VirtualVariable, AILCodeLocation]]:
        """Every vvar definition. ``phi_vvars`` is filled with the source varids of each phi vvar."""

    def argless_call_stmts(self) -> list[tuple[tuple[int, int], int]]:
        """``((addr, idx), stmt_idx)`` of the call statements, call assignments and call returns without ``args``."""

    def block_reg_defs(self, base_of: Callable[[int, int], int]) -> dict[tuple[int, int], dict[tuple[int, int], int]]:
        """
        ``{(addr, idx): {(base register offset, size): varid}}``: the last definition of each register in each
        block. ``base_of(reg_offset, size)`` gives the base register offset.
        """

    def vvar_use_ids(self) -> list[int]:
        """The varids that are used, in first-use order."""

    def has_vvar_uses(self, varid: int) -> bool: ...
    def has_vvar_def(self, varid: int) -> bool: ...
    def vvar_def_count(self) -> int: ...
    def vvar_def_ids(self) -> list[int]:
        """The varids that are defined, in definition order."""

    def undefined_vvar_use_ids(self) -> list[int]:
        """The varids that are used and not defined, in first-use order."""

    def vvar_def_ids_in_block(self, addr: int, idx: int) -> list[int]:
        """The varids whose definitions are in one block."""

    def vvar(self, varid: int) -> VirtualVariable | None:
        """The vvar at the definition of one varid. None if no block defines it."""

    def first_vvar_use(self, varid: int) -> VirtualVariable | None:
        """The vvar at the first use of one varid. None if no block uses it."""

    def vvar_def(self, varid: int) -> tuple[VirtualVariable, AILCodeLocation] | None:
        """The definition of one vvar. None if no block defines it."""

    def vvar_def_loc(self, varid: int) -> AILCodeLocation | None:
        """The location of the definition of one vvar. None if no block defines it."""

    def vvar_use_locs(self, varid: int) -> list[AILCodeLocation]:
        """The locations of the uses of one vvar, in the order of ``vvar_uses``."""

    def uses_at(self, addr: int, idx: int, stmt_idx: int) -> list[int]:
        """The varids used at one statement, once per use."""

    def defs_at(self, addr: int, idx: int, stmt_idx: int) -> list[int]:
        """The varids defined at one statement."""

    def phi_vvars(self, with_unknown: bool = ...) -> dict[int, set[int | None]]:
        """
        The source varids of every phi vvar. None stands for an unknown source. The unknown sources are left out
        when ``with_unknown`` is False.
        """

    def is_phi(self, varid: int) -> bool: ...
    def phi_count(self) -> int: ...
    def phi_ids(self) -> list[int]:
        """The varids of the phi vvars, in the order of ``phi_vvars``."""

    def phi_sources(self, varid: int, with_unknown: bool = ...) -> set[int | None] | None:
        """
        The source varids of one phi vvar. None if the varid is not a phi vvar. The unknown sources are left out
        when ``with_unknown`` is False.
        """

    def with_edited_blocks(self, edited_blocks: Iterable[Block]) -> UsesDefs:
        """
        The sites of the same blocks, with each edited block in place of the one with its ``(addr, idx)``. An edited
        block that is not one of the blocks is added after the blocks.
        """

    def cyclic_phi_and_dirty_vvars(self, dead: set[int], implicit_uses: set[int]) -> set[int]:
        """
        The vvars of every cycle of phi, dirty/ccall and call-free register assignments that nothing outside the
        cycle uses. ``dead`` holds the varids to leave out, ``implicit_uses`` those used without an expression.

        A cycle is not dead when a statement that is kept for its side effects defines a member of the cycle.
        """

    def dead_statements(
        self,
        removed: set[int],
        propagator_dead: set[int],
        func_args: Iterable[VirtualVariable] | None,
        implicit_uses: list[tuple[int, int, int, int]],
        retpoints: set[tuple[int, int]],
        stackarg_vvars: set[int] | None,
        remove_dead_memdefs: bool,
    ) -> tuple[dict[tuple[int, int], set[int]], dict[tuple[int, int], set[int]], set[int]]:
        """
        The statements that dead assignment removal removes and keeps, each as ``{(addr, idx): {stmt_idx}}``, and the
        dead varids. ``implicit_uses`` holds ``(varid, block addr, block idx, stmt_idx)`` of the uses without an
        expression. ``stackarg_vvars`` is None when there is no stack argument manager.
        """

    def vvar_uses(self, varid: int) -> list[tuple[VirtualVariable, AILCodeLocation]]:
        """The uses of one vvar; the same list on every call."""

    def all_vvar_uses(self) -> dict[int, list[tuple[VirtualVariable, AILCodeLocation]]]:
        """The uses of every used vvar, in first-use order."""

    def register_use_ids(self, reg_offsets: list[int], also: set[int]) -> list[int]:
        """
        The used varids, in first-use order, that are in ``also`` or whose definition or first use is a register
        vvar of one of ``reg_offsets``.
        """

    def tmp_defs_uses(self) -> list[tuple[tuple[int, int], int, set[tuple[Tmp, int]]]]:
        """
        ``((addr, idx), statement index of the definition, {(Tmp, statement index of a use)})`` of every tmp that
        is defined and used in the same block.
        """
