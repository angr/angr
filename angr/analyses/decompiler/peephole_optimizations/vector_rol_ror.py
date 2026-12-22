from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const
from angr.analyses.decompiler.block_walkers import HasCallExprWalker, HasCallNotification

from .base import PeepholeOptimizationExprBase

_HAS_CALL_WALKER = HasCallExprWalker()


class VectorRolRorRewriter(PeepholeOptimizationExprBase):
    """
    ShlNV(a, n) | ShrNV(a, w - n)  =>  RolNV(a, n)
    ShrNV(a, n) | ShlNV(a, w - n)  =>  RorNV(a, n)

    w is the lane size. Like RolRorRewriter, the first operand of the Or decides the direction of the rotation.
    """

    __slots__ = ()

    NAME = "ShlNV(a, n) | ShrNV(a, w - n) => RolNV(a, n)"
    expr_classes = (BinaryOp,)
    expr_ops = (BinaryOpKind.Or,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op != BinaryOpKind.Or:
            return None
        op0, op1 = expr.operands
        if not (isinstance(op0, BinaryOp) and isinstance(op1, BinaryOp)):
            return None
        if op0.op == BinaryOpKind.ShlNV and op1.op == BinaryOpKind.ShrNV:
            rotate_op = BinaryOpKind.RolNV
        elif op0.op == BinaryOpKind.ShrNV and op1.op == BinaryOpKind.ShlNV:
            rotate_op = BinaryOpKind.RorNV
        else:
            return None
        if (
            op0.vector_size is None
            or op0.vector_size != op1.vector_size
            or op0.vector_count != op1.vector_count
            or op0.bits != expr.bits
            or op1.bits != expr.bits
        ):
            return None

        amount0, amount1 = op0.operands[1], op1.operands[1]
        if not (
            isinstance(amount0, Const)
            and isinstance(amount0.value, int)
            and isinstance(amount1, Const)
            and isinstance(amount1.value, int)
            and amount0.value > 0
            and amount1.value > 0
            and amount0.value + amount1.value == op0.vector_size
        ):
            return None

        a = op0.operands[0]
        if not a.likes(op1.operands[0]):
            return None
        # a occurs twice, and folding two calls into one would drop a side effect
        try:
            _HAS_CALL_WALKER.walk_expression(a)
        except HasCallNotification:
            return None

        return BinaryOp(
            expr.idx,
            rotate_op,
            [a, amount0],
            False,
            bits=expr.bits,
            vector_count=op0.vector_count,
            vector_size=op0.vector_size,
            **expr.tags,
        )
