from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Expression

from .base import PeepholeOptimizationExprBase
from .bool_scaled_mask import _int_const
from .vm_bool_mba import _bitwise


def _ones(e: Expression, must: bool) -> int:
    """Return the bits of `e` that are always one if `must` is set, or the bits that may be one."""
    mask = (1 << e.bits) - 1
    c = _int_const(e)
    if c is not None:
        return c & mask
    for op in (BinaryOpKind.And, BinaryOpKind.Or):
        if _bitwise(e, op):
            x, y = (_ones(o, must) for o in e.operands)
            return x & y if op == BinaryOpKind.And else x | y
    return 0 if must else mask


class BorrowlessSub(PeepholeOptimizationExprBase):
    """
    A subtraction that cannot borrow is a bitwise operation.
    This optimization applies when every bit that may be set in `b` is always set in `a`::

        a - b  ==>  a ^ b          e.g. (K | x) - (K & y)
    """

    __slots__ = ()

    NAME = "(K | x) - (K & y) => (K | x) ^ (K & y)"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if not _bitwise(expr, BinaryOpKind.Sub):
            return None
        a, b = expr.operands
        if _int_const(a) is not None or _int_const(b) is not None:
            return None
        may = _ones(b, False)
        if may & ~_ones(a, True):
            return None
        return BinaryOp(expr.idx, BinaryOpKind.Xor, [a, b], False, bits=expr.bits, **expr.tags)
