from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Tmp, VEXCCallExpression, VirtualVariable
from angr.utils.ail import BlockDefs, is_side_effect_free

from .base import PeepholeOptimizationExprBase

# the masks of ID at bit 21, AC at bit 18 and DF at bit 10 of a pushed rflags word
_ID_AC_D_MASKS = frozenset({0x200000, 0x40000, 0x400})


class RemoveIdFlag(PeepholeOptimizationExprBase):
    """
    Remove the ID, AC and D flags from an rflags word to simplify the flag handling of VM handlers.

    This pass is a heuristic for VM deobfuscation, where we assume that the deobfuscated code never observes these
    flags. This pass does not check whether a later statement reads these flags, so it must only be in
    `VM_PEEPHOLE_OPTS` and not in `ALL_PEEPHOLE_OPTS`.
    """

    __slots__ = ()

    NAME = "Remove id, ac and d flags"
    expr_classes = (BinaryOp,)  # all expressions are allowed

    def optimize(self, expr: BinaryOp, *, block=None, block_defs: BlockDefs | None = None, **kwargs):
        # amd64g_calculate_rflags_all(...) | (reg << N & MASK)  =>  amd64g_calculate_rflags_all(...)
        if not (
            expr.op == BinaryOpKind.Or
            and isinstance(expr.operands[1], BinaryOp)
            and expr.operands[1].op == BinaryOpKind.And
        ):
            return None
        mask = expr.operands[1].operands[1]
        if not (isinstance(mask, Const) and mask.is_int and mask.value_int in _ID_AC_D_MASKS):
            return None
        if self._is_rflags_all(expr.operands[0], block, block_defs) and is_side_effect_free(expr.operands[1]):
            return expr.operands[0]
        return None

    @staticmethod
    def _is_rflags_all(expr, block, block_defs: BlockDefs | None) -> bool:
        # The ccall is usually assigned to a tmp, or to a vvar after SSA. The tmp or the vvar is ORed with the flags.
        if isinstance(expr, (Tmp, VirtualVariable)):
            defs = BlockDefs.of(block, block_defs)
            expr = defs.tmps.get(expr.tmp_idx) if isinstance(expr, Tmp) else defs.vvars.get(expr.varid)
        return isinstance(expr, VEXCCallExpression) and expr.callee == "amd64g_calculate_rflags_all"
