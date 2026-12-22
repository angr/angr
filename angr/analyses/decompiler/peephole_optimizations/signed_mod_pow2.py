from __future__ import annotations

from angr.ailment.expression import ITE, BinaryOp, BinaryOpKind, Const, Expression, UnaryOp, UnaryOpKind

from .base import PeepholeOptimizationExprBase


def _negated(expr: Expression) -> Expression | None:
    if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.Neg:
        return expr.operand
    return None


def _masked(expr: Expression) -> tuple[Expression, int] | None:
    if (
        isinstance(expr, BinaryOp)
        and expr.op == BinaryOpKind.And
        and isinstance(expr.operands[1], Const)
        and isinstance(expr.operands[1].value, int)
    ):
        return expr.operands[0], expr.operands[1].value
    return None


class SignedModPow2(PeepholeOptimizationExprBase):
    """
    Recognize the branchless signed remainder of a division by a power of two, which compilers emit for THUMB-2 as
    `rsbs r2, r3, #0; and r3, #M; and r2, #M; it pl; rsbpl r3, r2, #0`.
    """

    __slots__ = ()

    NAME = "ITE(-a >= 0, -(-a & M), a & M) => a % (M + 1)"
    expr_classes = (ITE,)

    def optimize(self, expr: ITE, **kwargs):
        cond = expr.cond
        if not (
            isinstance(cond, BinaryOp)
            and cond.op == BinaryOpKind.CmpGE
            and cond.signed
            and isinstance(cond.operands[1], Const)
            and cond.operands[1].value == 0
        ):
            return None
        a = _negated(cond.operands[0])
        positive = _masked(expr.iffalse)
        negative_inner = _negated(expr.iftrue)
        negative = _masked(negative_inner) if negative_inner is not None else None
        if a is None or positive is None or negative is None:
            return None
        mask = positive[1]
        negative_a = _negated(negative[0])
        if (
            mask != negative[1]
            or mask <= 0
            or mask & (mask + 1) != 0
            or not a.likes(positive[0])
            or negative_a is None
            or not a.likes(negative_a)
        ):
            return None
        return BinaryOp(
            expr.idx,
            BinaryOpKind.Mod,
            [a, Const(self.manager.next_atom(), mask + 1, a.bits)],
            signed=True,
            bits=expr.bits,
            **expr.tags,
        )
