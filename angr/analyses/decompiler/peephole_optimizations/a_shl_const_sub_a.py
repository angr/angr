# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const

from .base import PeepholeOptimizationExprBase


class AShlConstSubA(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "(a << N) - a => (a * (2 ** N - 1))"
    expr_classes = (BinaryOp,)
    expr_ops = (BinaryOpKind.Sub,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if (
            expr.op == BinaryOpKind.Sub
            and len(expr.operands) == 2
            and isinstance(expr.operands[0], BinaryOp)
            and expr.operands[0].op == BinaryOpKind.Shl
            and isinstance(expr.operands[0].operands[1], Const)
            and expr.signed == expr.operands[0].signed
        ):
            a = expr.operands[1]
            if expr.operands[0].operands[0].likes(a):
                N = expr.operands[0].operands[1].value
                return BinaryOp(
                    expr.idx,
                    BinaryOpKind.Mul,
                    [
                        a,
                        Const(self.manager.next_atom(), 2**N - 1, expr.bits, **expr.operands[0].operands[1].tags),
                    ],
                    expr.signed,
                    **expr.tags,
                )

        return None
