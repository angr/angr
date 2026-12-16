from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind

from .base import PeepholeOptimizationExprBase


class ASubASubN(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "expr - (expr - N) => N"
    expr_classes = (BinaryOp,)  # all expressions are allowed
    expr_ops = (BinaryOpKind.Sub,)

    def optimize(self, expr: BinaryOp, **kwargs):
        # Sub(A, Sub(A, N)) ==> N
        if (
            expr.op == BinaryOpKind.Sub
            and isinstance(expr.operands[1], BinaryOp)
            and expr.operands[1].op == BinaryOpKind.Sub
            and expr.operands[0] == expr.operands[1].operands[0]
        ):
            return expr.operands[1].operands[1]

        return None
