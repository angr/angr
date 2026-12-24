from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, UnaryOp, UnaryOpKind

from .base import PeepholeOptimizationExprBase


class SignedRemainderFixup(PeepholeOptimizationExprBase):
    """
    `-(~(x - 1) & (2^k - 1))` ==> `((x - 1) | ~(2^k - 1)) + 1`.
    This is the fix-up that a compiler emits for a negative remainder by a power of two.
    `-z` is `~z + 1` and `~(~y & m)` is `y | ~m`.
    """

    __slots__ = ()

    NAME = "-(~(x - 1) & (2^k - 1)) => ((x - 1) | ~(2^k - 1)) + 1"
    expr_classes = (UnaryOp,)

    def optimize(self, expr: UnaryOp, **kwargs):
        if expr.op != UnaryOpKind.Neg or not isinstance(expr.operand, BinaryOp) or expr.operand.op != BinaryOpKind.And:
            return None
        bits = expr.bits
        allones = (1 << bits) - 1
        for compl, mask in (expr.operand.operands, expr.operand.operands[::-1]):
            if not (isinstance(mask, Const) and isinstance(mask.value, int) and mask.bits == bits):
                continue
            m = mask.value
            if not (0 < m < allones and m & (m + 1) == 0):
                continue
            if not (isinstance(compl, UnaryOp) and compl.op == UnaryOpKind.BitwiseNeg and compl.bits == bits):
                continue
            y = compl.operand
            if not (isinstance(y, BinaryOp) and y.op in {BinaryOpKind.Add, BinaryOpKind.Sub} and y.bits == bits):
                continue
            c = y.operands[1]
            if not (isinstance(c, Const) and c.value == (1 if y.op == BinaryOpKind.Sub else allones)):
                continue
            high = BinaryOp(
                self.manager.next_atom(),
                BinaryOpKind.Or,
                [y, Const(self.manager.next_atom(), allones ^ m, bits)],
                False,
                bits=bits,
                **expr.operand.tags,
            )
            return BinaryOp(
                expr.idx,
                BinaryOpKind.Add,
                [high, Const(self.manager.next_atom(), 1, bits)],
                False,
                bits=bits,
                **expr.tags,
            )
        return None
