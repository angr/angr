from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const

from .base import PeepholeOptimizationExprBase


class ASubADiv(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "a - a / N => a * (N - 1) / N"
    expr_classes = (BinaryOp,)
    expr_ops = (BinaryOpKind.Sub,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op == BinaryOpKind.Sub and len(expr.operands) == 2:
            expr0, expr1 = expr.operands
            if isinstance(expr1, BinaryOp) and expr1.op == BinaryOpKind.Div and isinstance(expr1.operands[1], Const):
                a = expr0
                if expr1.operands[0].likes(a):
                    N = expr1.operands[1].value
                    mul = BinaryOp(
                        expr.idx,
                        BinaryOpKind.Mul,
                        [a, Const(self.manager.next_atom(), N - 1, expr.bits)],
                        False,
                        **expr.tags,
                    )
                    return BinaryOp(
                        expr1.idx,
                        BinaryOpKind.Div,
                        [mul, Const(self.manager.next_atom(), N, expr.bits, **expr1.tags)],
                        expr1.signed,
                        **expr1.tags,
                    )

        return None
