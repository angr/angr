from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, UnaryOp, UnaryOpKind

from .base import PeepholeOptimizationExprBase


def _as_constant_minus(expr, bits: int) -> tuple[int, object] | None:
    """
    Read `expr` as `K - inner` for a constant `K`, or return None.

    `-x` is `0 - x` and `~x` is `-1 - x`. A constant displacement under the negation shifts `K`.
    """
    if not isinstance(expr, UnaryOp) or expr.op not in (UnaryOpKind.Neg, UnaryOpKind.BitwiseNeg):
        return None
    base = -1 if expr.op == UnaryOpKind.BitwiseNeg else 0
    inner = expr.operand
    if getattr(inner, "bits", None) != bits:
        return None

    if isinstance(inner, BinaryOp) and inner.op in (BinaryOpKind.Add, BinaryOpKind.Sub):
        left, right = inner.operands
        if isinstance(right, Const) and isinstance(right.value, int):
            # `-(y - c)` is `c - y` and `-(y + c)` is `-c - y`. BitwiseNeg lowers both constants by one.
            displacement = right.value if inner.op == BinaryOpKind.Sub else -right.value
            return base + displacement, left
        if inner.op == BinaryOpKind.Add and isinstance(left, Const) and isinstance(left.value, int):
            return base - left.value, right
    return base, inner


class NegPlusConstToSub(PeepholeOptimizationExprBase):
    """
    Fold a negation added to a constant into a single subtraction.

    `-(x) + 64` is `64 - x` and `-(x - 99) + 64` is `163 - x`.
    """

    __slots__ = ()

    NAME = "-(x) + C => C - x"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op not in (BinaryOpKind.Add, BinaryOpKind.Sub) or len(expr.operands) != 2:
            return None

        op0, op1 = expr.operands
        # `C - negation` does not match because the negation must be the displaced operand
        candidates = ((op0, op1), (op1, op0)) if expr.op == BinaryOpKind.Add else ((op0, op1),)
        for negated, other in candidates:
            if not isinstance(other, Const) or not isinstance(other.value, int):
                continue
            split = _as_constant_minus(negated, expr.bits)
            if split is None:
                continue
            constant, inner = split
            displacement = other.value if expr.op == BinaryOpKind.Add else -other.value
            total = (constant + displacement) & ((1 << expr.bits) - 1)
            if expr.bits > 16 and total >= 1 << (expr.bits - 1):
                # A negative constant prints as a full-width hex literal, which is longer than the
                # negation that it replaces. We only skip the fold above 16 bits because `163 - x`
                # is readable at 8 or 16 bits.
                continue
            return BinaryOp(
                expr.idx,
                BinaryOpKind.Sub,
                [Const(self.manager.next_atom(), total, expr.bits), inner],
                expr.signed,
                bits=expr.bits,
                **expr.tags,
            )
        return None
