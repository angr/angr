from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const

from .base import PeepholeOptimizationExprBase
from .bool_scaled_mask import _int_const
from .known_bits import block_defs_resolver, frame_regs, known_bits

_UNSIGNED_OK = {
    BinaryOpKind.CmpEQ,
    BinaryOpKind.CmpNE,
    BinaryOpKind.CmpLT,
    BinaryOpKind.CmpLE,
    BinaryOpKind.CmpGT,
    BinaryOpKind.CmpGE,
}


class ShiftedCmpZero(PeepholeOptimizationExprBase):
    """
    Rewrite `(x >> k) cmp 0` to `x cmp 0` when the `k` bits shifted out of `x` are known zero.
    The unsigned bound forms `x <= 2**k - 1` and `x > 2**k - 1` become `x == 0` and `x != 0`.
    For example, `(flags & 64) >> 3 == 0` of a VM, which is printed as `(flags & 64) <= 7`, becomes
    `(flags & 64) == 0`.
    """

    __slots__ = ()

    NAME = "(x >> k) cmp 0 => x cmp 0 for known-zero low bits"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, *, block_defs=None, block=None, stmt_idx=None, **kwargs):
        if expr.op not in _UNSIGNED_OK:
            return None
        op0, op1 = expr.operands
        c = _int_const(op1)
        if c is None or isinstance(op0, Const):
            return None
        op = expr.op
        if (
            c == 0
            and isinstance(op0, BinaryOp)
            and op0.op in {BinaryOpKind.Shr, BinaryOpKind.Sar}
            and op0.operands[0].bits == op0.bits
        ):
            k = _int_const(op0.operands[1])
            if k is None or not 0 < k < op0.bits:
                return None
            if expr.signed and op0.op == BinaryOpKind.Shr:
                # a logical shift clears the sign bit
                return None
            x = op0.operands[0]
        elif not expr.signed and op in {BinaryOpKind.CmpLE, BinaryOpKind.CmpGT} and c > 0 and (c + 1) & c == 0:
            # x <=u 2**k - 1
            k = c.bit_length()
            if k >= op0.bits:
                return None
            x = op0
            op = BinaryOpKind.CmpEQ if op == BinaryOpKind.CmpLE else BinaryOpKind.CmpNE
        else:
            return None
        resolver = block_defs_resolver(block_defs, (block, stmt_idx), frame_regs(self))
        zeros, _ = known_bits(x, resolver, tmps=block_defs.tmps if block_defs is not None else None)
        low = (1 << k) - 1
        if zeros & low != low:
            return None
        return BinaryOp(
            expr.idx,
            op,
            [x, Const(self.manager.next_atom(), 0, x.bits)],
            expr.signed,
            bits=expr.bits,
            **expr.tags,
        )
