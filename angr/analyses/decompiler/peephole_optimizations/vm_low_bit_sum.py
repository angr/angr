from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind

from .base import PeepholeOptimizationExprBase
from .bool_scaled_mask import _int_const
from .vm_bool_mba import _bitwise


class LowBitOfSum(PeepholeOptimizationExprBase):
    """
    The low bit of a sum or a difference is the exclusive or of the low bits, because no carry reaches bit 0::

        (a + b) & 1  ==>  (a ^ b) & 1
        (a - b) & 1  ==>  (a ^ b) & 1
    """

    __slots__ = ()

    NAME = "(a +/- b) & 1 => (a ^ b) & 1"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if not _bitwise(expr, BinaryOpKind.And):
            return None
        s, m = expr.operands
        if _int_const(s) is not None:
            s, m = m, s
        if _int_const(m) != 1 or not (_bitwise(s, BinaryOpKind.Add) or _bitwise(s, BinaryOpKind.Sub)):
            return None
        a, b = s.operands
        if _int_const(a) is not None or _int_const(b) is not None:
            return None
        x = BinaryOp(s.idx, BinaryOpKind.Xor, [a, b], False, bits=s.bits, **s.tags)
        return BinaryOp(expr.idx, BinaryOpKind.And, [x, m], False, bits=expr.bits, **expr.tags)
