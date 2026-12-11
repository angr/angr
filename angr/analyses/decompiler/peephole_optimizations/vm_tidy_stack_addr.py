from __future__ import annotations

from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, Expression, StackBaseOffset

from .tidy_stack_addr import TidyStackAddr


class TidyStackAddrExactAlignment(TidyStackAddr):
    """
    TidyStackAddr for devirtualized VM bodies.
    We align `stack address & alignment mask` exactly from the sp that the VM body was explored with.
    """

    __slots__ = ()

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op == BinaryOpKind.And:
            return self._align(expr)
        return super().optimize(expr, **kwargs)

    def _align(self, expr: BinaryOp) -> Expression | None:
        from angr.engines.vm_deobfuscation.context import vm_entry_sp_alignment

        op0, op1 = expr.operands
        if not (isinstance(op0, StackBaseOffset) and isinstance(op0.offset, int) and isinstance(op1, Const)):
            return None
        if self.project is None or not isinstance(op1.value, int):
            return None
        low = ~op1.value & ((1 << expr.bits) - 1)
        gran = low + 1
        modulus, residue = vm_entry_sp_alignment(self.project)
        if low == 0 or low & gran or modulus % gran:
            return None
        # the VM pipeline never inlines, so stack offsets are relative to the entry sp and no `sp_shift` applies
        aligned = op0.copy()
        aligned.offset = op0.offset - (residue + op0.offset) % gran
        return aligned
