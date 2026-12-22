from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const

from .base import PeepholeOptimizationExprBase


class AMulConstDivShrConst(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "(A * N0 / N1) >> N2 => (A * (N0 / 2 ** N2) / N1)"
    expr_classes = (BinaryOp,)
    expr_ops = (BinaryOpKind.Shr,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if (
            expr.op == BinaryOpKind.Shr
            and len(expr.operands) == 2
            and isinstance(expr.operands[1], Const)
            and isinstance(expr.operands[0], BinaryOp)
            and expr.operands[0].op == BinaryOpKind.Div
            and isinstance(expr.operands[0].operands[1], Const)
        ):
            inner = expr.operands[0].operands[0]
            if isinstance(inner, BinaryOp) and inner.op == BinaryOpKind.Mul and isinstance(inner.operands[1], Const):
                a = inner.operands[0]
                N0 = inner.operands[1].value
                N1 = expr.operands[0].operands[1]
                N2 = expr.operands[1].value

                mul = BinaryOp(
                    inner.idx,
                    BinaryOpKind.Mul,
                    [
                        a,
                        Const(
                            self.manager.next_atom(),
                            N0 // (2**N2),
                            expr.bits,
                            **expr.operands[0].operands[1].tags,
                        ),
                    ],
                    False,
                    **inner.tags,
                )
                return BinaryOp(expr.idx, BinaryOpKind.Div, [mul, N1], expr.operands[0].signed, **expr.tags)

        return None
