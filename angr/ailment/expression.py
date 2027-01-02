"""AIL Expression classes.

Every AIL expression is an ``angr.rustylib.ailment.Expression``, a Rust class that holds the data of all variants. The
per-variant classes re-exported here (``Const``, ``BinaryOp``, ``Load``, ...) are data-less Rust subclasses of it that
construct their variant and make ``isinstance`` a plain type check. They cannot be subclassed in Python.
"""

# pylint:disable=import-error,no-name-in-module
from __future__ import annotations

from angr.rustylib.ailment import (
    ITE,
    Array,
    Atom,
    BasePointerOffset,
    BinaryOp,
    BinaryOpKind,
    Call,
    ComboRegister,
    Const,
    Convert,
    ConvertType,
    DirtyExpression,
    Expression,
    Extract,
    FunctionLikeMacro,
    Insert,
    IRegister,
    Let,
    Load,
    Macro,
    MultiStatementExpression,
    Op,
    Phi,
    Register,
    Reinterpret,
    RustEnum,
    StackBaseOffset,
    StringLiteral,
    Struct,
    Symbol,
    Tmp,
    UnaryOp,
    UnaryOpKind,
    VEXCCallExpression,
    VirtualVariable,
    VirtualVariableCategory,
)

# The operations on floating-point values. CmpF, the three-way comparison, is not one of them: it yields an integer
# condition code and is handled as an integer op.
FLOAT_OPS: frozenset[UnaryOpKind | BinaryOpKind] = frozenset(
    {
        # arithmetic
        BinaryOpKind.AddF,
        BinaryOpKind.SubF,
        BinaryOpKind.MulF,
        BinaryOpKind.DivF,
        UnaryOpKind.NegF,
        UnaryOpKind.AbsF,
        BinaryOpKind.MaxF,
        BinaryOpKind.MinF,
        UnaryOpKind.Sqrt,
        UnaryOpKind.RSqrtEstF,
        UnaryOpKind.RoundF,
        BinaryOpKind.Scale,
        BinaryOpKind.PRem,
        BinaryOpKind.PRem1,
        # comparisons and classification
        BinaryOpKind.CmpEQF,
        BinaryOpKind.CmpNEF,
        BinaryOpKind.CmpLTF,
        BinaryOpKind.CmpLEF,
        BinaryOpKind.CmpGTF,
        BinaryOpKind.CmpGEF,
        BinaryOpKind.CmpUN,
        UnaryOpKind.SignBit,
        # trigonometric, exponential and logarithmic functions
        UnaryOpKind.Sin,
        UnaryOpKind.Cos,
        UnaryOpKind.Tan,
        BinaryOpKind.Atan2,
        UnaryOpKind.Exp2,
        UnaryOpKind.Log2,
        # lane-wise vector operations
        BinaryOpKind.AddFV,
        BinaryOpKind.SubFV,
        BinaryOpKind.MulFV,
        BinaryOpKind.DivFV,
        BinaryOpKind.MaxFV,
        BinaryOpKind.MinFV,
        UnaryOpKind.SqrtV,
        BinaryOpKind.CmpEQFV,
        BinaryOpKind.CmpNEFV,
        BinaryOpKind.CmpLTFV,
        BinaryOpKind.CmpLEFV,
        BinaryOpKind.CmpGTFV,
        BinaryOpKind.CmpGEFV,
        BinaryOpKind.CmpUNV,
    }
)

# The comparisons: integer, floating-point and lane-wise.
COMPARISON_OPS: frozenset[BinaryOpKind] = frozenset(
    {
        BinaryOpKind.CmpEQ,
        BinaryOpKind.CmpNE,
        BinaryOpKind.CmpLT,
        BinaryOpKind.CmpLE,
        BinaryOpKind.CmpGT,
        BinaryOpKind.CmpGE,
        BinaryOpKind.CmpORD,
        BinaryOpKind.CmpF,
        BinaryOpKind.CmpEQF,
        BinaryOpKind.CmpNEF,
        BinaryOpKind.CmpLTF,
        BinaryOpKind.CmpLEF,
        BinaryOpKind.CmpGTF,
        BinaryOpKind.CmpGEF,
        BinaryOpKind.CmpUN,
        BinaryOpKind.CmpEQV,
        BinaryOpKind.CmpNEV,
        BinaryOpKind.CmpLTV,
        BinaryOpKind.CmpLEV,
        BinaryOpKind.CmpGTV,
        BinaryOpKind.CmpGEV,
        BinaryOpKind.CmpUNV,
        BinaryOpKind.CmpEQFV,
        BinaryOpKind.CmpNEFV,
        BinaryOpKind.CmpLTFV,
        BinaryOpKind.CmpLEFV,
        BinaryOpKind.CmpGTFV,
        BinaryOpKind.CmpGEFV,
    }
)

# The lane-wise vector operations.
VECTOR_OPS: frozenset[BinaryOpKind] = frozenset(
    {
        BinaryOpKind.AddV,
        BinaryOpKind.SubV,
        BinaryOpKind.MulV,
        BinaryOpKind.MullV,
        BinaryOpKind.MulHiV,
        BinaryOpKind.DivV,
        BinaryOpKind.MaxV,
        BinaryOpKind.MinV,
        BinaryOpKind.QAddV,
        BinaryOpKind.QSubV,
        BinaryOpKind.HAddV,
        BinaryOpKind.HSubV,
        BinaryOpKind.ShlV,
        BinaryOpKind.ShrV,
        BinaryOpKind.SarV,
        BinaryOpKind.ShlNV,
        BinaryOpKind.ShrNV,
        BinaryOpKind.SarNV,
        BinaryOpKind.RolNV,
        BinaryOpKind.RorNV,
        BinaryOpKind.CmpEQV,
        BinaryOpKind.CmpNEV,
        BinaryOpKind.CmpLTV,
        BinaryOpKind.CmpLEV,
        BinaryOpKind.CmpGTV,
        BinaryOpKind.CmpGEV,
        BinaryOpKind.CmpUNV,
        BinaryOpKind.AddFV,
        BinaryOpKind.SubFV,
        BinaryOpKind.MulFV,
        BinaryOpKind.DivFV,
        BinaryOpKind.MaxFV,
        BinaryOpKind.MinFV,
        BinaryOpKind.CmpEQFV,
        BinaryOpKind.CmpNEFV,
        BinaryOpKind.CmpLTFV,
        BinaryOpKind.CmpLEFV,
        BinaryOpKind.CmpGTFV,
        BinaryOpKind.CmpGEFV,
        BinaryOpKind.InterleaveLOV,
        BinaryOpKind.InterleaveHIV,
        BinaryOpKind.CatEvenLanesV,
        BinaryOpKind.CatOddLanesV,
        BinaryOpKind.PermV,
        BinaryOpKind.PermOrZeroV,
        BinaryOpKind.GetElemV,
        BinaryOpKind.QNarrowBinV,
    }
)

_LOGICAL_DUAL = {BinaryOpKind.LogicalAnd: BinaryOpKind.LogicalOr, BinaryOpKind.LogicalOr: BinaryOpKind.LogicalAnd}


def _negates_without_not(expr: Expression) -> bool:
    """True when negate() can rewrite expr without wrapping any leaf in a Not."""
    if isinstance(expr, UnaryOp):
        return expr.op == UnaryOpKind.Not
    if isinstance(expr, BinaryOp):
        if expr.op in BinaryOp.COMPARISON_NEGATION:
            return True
        if expr.op in _LOGICAL_DUAL:
            return all(_negates_without_not(operand) for operand in expr.operands)
    return False


def negate(expr: Expression, manager) -> Expression:
    """Negate a comparison or boolean expression."""
    if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.Not:
        return expr.operand
    if isinstance(expr, BinaryOp):
        if expr.op in BinaryOp.COMPARISON_NEGATION:
            return BinaryOp(
                expr.idx,
                BinaryOp.COMPARISON_NEGATION[expr.op],
                expr.operands,
                signed=expr.signed,
                bits=expr.bits,
                rounding_mode=expr.rounding_mode,
                **dict(expr.tags),
            )
        if expr.op in _LOGICAL_DUAL and _negates_without_not(expr):
            # De Morgan, only when every leaf negates into a plain comparison
            return BinaryOp(
                expr.idx,
                _LOGICAL_DUAL[expr.op],
                [negate(operand, manager) for operand in expr.operands],
                signed=expr.signed,
                bits=expr.bits,
                **dict(expr.tags),
            )
    return UnaryOp(manager.next_atom(), UnaryOpKind.Not, expr, **dict(expr.tags))


__all__ = [
    "COMPARISON_OPS",
    "FLOAT_OPS",
    "ITE",
    "VECTOR_OPS",
    "Array",
    "Atom",
    "BasePointerOffset",
    "BinaryOp",
    "BinaryOpKind",
    "Call",
    "ComboRegister",
    "Const",
    "Convert",
    "ConvertType",
    "DirtyExpression",
    "Expression",
    "Extract",
    "FunctionLikeMacro",
    "IRegister",
    "Insert",
    "Let",
    "Load",
    "Macro",
    "MultiStatementExpression",
    "Op",
    "Phi",
    "Register",
    "Reinterpret",
    "RustEnum",
    "StackBaseOffset",
    "StringLiteral",
    "Struct",
    "Symbol",
    "Tmp",
    "UnaryOp",
    "UnaryOpKind",
    "VEXCCallExpression",
    "VirtualVariable",
    "VirtualVariableCategory",
    "negate",
]
