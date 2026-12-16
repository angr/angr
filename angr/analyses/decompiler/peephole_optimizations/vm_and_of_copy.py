from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Expression, Extract, VirtualVariable

from .base import PeepholeOptimizationExprBase
from .flags_word_bit import VVarDefReader, _pure_vvars
from .known_bits import frame_regs


def _copy_vvars(expr: Expression, out: list[VirtualVariable]) -> bool:
    # a register copy may also read a part of the register
    if isinstance(expr, Extract):
        return isinstance(expr.offset, Const) and _pure_vvars(expr.base, out)
    return _pure_vvars(expr, out)


class AndOfCopy(PeepholeOptimizationExprBase):
    """
    Rewrite `x & w` to `x` when `w` is a variable that holds a copy of `x`.
    A devirtualized VM tests a register against a copy of the same register, such as `test dil, dl` after
    `mov dl, dil`.
    """

    __slots__ = ()

    NAME = "x & copy of x => x"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, *, block_defs=None, block=None, stmt_idx=None, **kwargs):
        if (
            expr.op != BinaryOpKind.And
            or expr.vector_count
            or block_defs is None
            or block is None
            or stmt_idx is None
        ):
            return None
        op0, op1 = expr.operands
        if op0.bits != expr.bits or op1.bits != expr.bits:
            return None
        reader = VVarDefReader(block_defs, frame_regs(self))
        use = block, stmt_idx
        for x, w in ((op0, op1), (op1, op0)):
            if not isinstance(w, VirtualVariable):
                continue
            src = reader.read_local(w, use)
            if src is None:
                read = reader.read(w, use)
                src = None if read is None else read[0]
            if src is None or not src.likes(x):
                continue
            # the copy has the value of `x` when every variable of `x` still holds its value at the use
            vvars: list[VirtualVariable] = []
            if _copy_vvars(src, vvars) and all(reader.stable(v, use) for v in vvars):
                return x
        return None
