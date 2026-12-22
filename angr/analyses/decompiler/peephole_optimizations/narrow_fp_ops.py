from __future__ import annotations

import math
import struct

from angr.ailment.expression import COMPARISON_OPS, FLOAT_OPS, BinaryOp, Const, Convert, UnaryOp, UnaryOpKind

from .base import PeepholeOptimizationExprBase


def _is_fp_widening(expr) -> int | None:
    """Return the source bit-width if *expr* is a FP->FP widening Convert, else None."""
    if (
        isinstance(expr, Convert)
        and expr.from_type == expr.to_type == Convert.TYPE_FP
        and expr.from_bits < expr.to_bits
    ):
        return expr.from_bits
    return None


def _narrowed_const(expr, bits: int) -> Const | None:
    """Return `expr` as a float constant of `bits` bits if a float of this width represents its value exactly."""
    if not (isinstance(expr, Const) and isinstance(expr.value, float)):
        return None
    if bits == 32:
        narrowed = struct.unpack("<f", struct.pack("<f", expr.value))[0]
    elif bits == 64:
        narrowed = expr.value
    else:
        return None
    if narrowed != expr.value and not (math.isnan(narrowed) and math.isnan(expr.value)):
        return None
    return Const(expr.idx, narrowed, bits, **expr.tags)


# Classification tests that FP widening does not change. A float denormal is a normal double, so we exclude isnormal.
_WIDENING_INVARIANT_TESTS = frozenset({UnaryOpKind.IsNaN, UnaryOpKind.IsInf, UnaryOpKind.IsFinite})


class NarrowFPOperations(PeepholeOptimizationExprBase):
    """
    Narrow floating-point operations when all FP operands are VEX FP
    promotions from the same source width.

    VEX emulates x87 with F64, so float operations appear as::

        AddF64(Conv(32F->64F, a), Conv(32F->64F, b))

    Since both operands are 32-bit floats promoted for emulation, the
    operation is semantically 32-bit.  Narrow to::

        Conv(32F->64F, AddF32(a, b))

    The conversion keeps the width the parent expression was built with.  A
    parent whose other operand is also a promotion is narrowed in turn.

    A comparison against a constant that the narrower format represents exactly is narrowed as well: widening is
    exact, so ``(double)a < c`` and ``a < (float)c`` agree on every input.

    """

    __slots__ = ()

    NAME = "Narrow FP operations with promoted float operands"
    expr_classes = (BinaryOp, UnaryOp)
    expr_ops = (*FLOAT_OPS, *_WIDENING_INVARIANT_TESTS)

    def optimize(self, expr: BinaryOp | UnaryOp, **kwargs):
        if isinstance(expr, UnaryOp):
            if expr.op not in _WIDENING_INVARIANT_TESTS or _is_fp_widening(expr.operand) is None:
                return None
            return UnaryOp(expr.idx, expr.op, expr.operand.operand, bits=expr.bits, **expr.tags)
        if expr.op not in FLOAT_OPS or len(expr.operands) != 2:
            return None
        op0, op1 = expr.operands
        w0 = _is_fp_widening(op0)
        w1 = _is_fp_widening(op1)
        is_cmp = expr.op in COMPARISON_OPS
        if w0 is not None and w1 is not None and w0 == w1:
            operands = [op0.operand, op1.operand]
        elif is_cmp and w0 is not None and (c := _narrowed_const(op1, w0)) is not None:
            operands = [op0.operand, c]
        elif is_cmp and w1 is not None and (c := _narrowed_const(op0, w1)) is not None:
            operands = [c, op1.operand]
            w0 = w1
        else:
            return None
        assert w0 is not None
        # For comparisons (CmpLE etc.), the result is boolean -- keep the
        # original result width.  For arithmetic (Add, Mul etc.), compute at
        # the operand width and widen the result back to the original width.
        narrowed = BinaryOp(
            expr.idx if is_cmp else self.manager.next_atom(),
            expr.op,
            operands,
            expr.signed,
            bits=expr.bits if is_cmp else w0,
            **expr.tags,
        )
        if is_cmp:
            return narrowed
        return Convert(
            expr.idx, w0, expr.bits, False, narrowed, from_type=Convert.TYPE_FP, to_type=Convert.TYPE_FP, **expr.tags
        )
