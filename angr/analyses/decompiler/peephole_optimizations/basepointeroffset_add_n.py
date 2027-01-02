from __future__ import annotations

from angr.ailment.expression import BasePointerOffset, BinaryOp, BinaryOpKind, Const, StackBaseOffset

from .base import PeepholeOptimizationExprBase


class BasePointerOffsetAddN(PeepholeOptimizationExprBase):
    __slots__ = ()

    NAME = "(Ptr - M) + N => Ptr - (M - N)"
    expr_classes = (BinaryOp,)  # all expressions are allowed
    expr_ops = (BinaryOpKind.Add, BinaryOpKind.Sub)

    def optimize(self, expr: BinaryOp, **kwargs):
        if (
            expr.op in (BinaryOpKind.Add, BinaryOpKind.Sub)
            and isinstance(expr.operands[0], BasePointerOffset)
            and isinstance(expr.operands[1], Const)
        ):
            offset = expr.operands[0].offset
            if expr.op == BinaryOpKind.Add:
                offset += expr.operands[1].value
            else:  # expr.op == "Sub"
                offset -= expr.operands[1].value

            # convert offset to a signed integer
            max_int = (1 << (self.project.arch.bits - 1)) - 1
            if offset > max_int:
                offset -= 1 << self.project.arch.bits

            base = expr.operands[0]
            if isinstance(base, StackBaseOffset):
                return StackBaseOffset(base.idx, base.bits, offset, **base.tags)
            return BasePointerOffset(base.idx, base.bits, base.base, offset, **base.tags)

        return None
