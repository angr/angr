#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr import ailment
from angr.ailment.expression import BinaryOp, Convert, VirtualVariable, VirtualVariableCategory
from angr.analyses.decompiler.block_simplifier import PeepholeOptimizationBundle
from angr.analyses.decompiler.peephole_optimizations import (
    RemoveRedundantConversions,
    RemoveRedundantConversionsOfProvenWidths,
    vm_pass_peephole_optimizations,
    vm_peephole_optimizations,
)


class TestWidenedNarrowSum(unittest.TestCase):
    """
    In VM code `Conv(16->64, Conv(64->16, a) + Conv(64->16, b))` keeps the 16-bit sum.
    `a + b` carries out of bit 15.
    """

    def setUp(self):
        self.proj = angr.load_shellcode(b"\xc3", "AMD64")
        self.opt = RemoveRedundantConversionsOfProvenWidths(self.proj, self.proj.kb, ailment.Manager(), 0)

    @staticmethod
    def _reg(varid, bits):
        return VirtualVariable(None, varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def _sum(self, outer_from, outer_to, op=BinaryOpKind.Add):
        a, b = self._reg(1, outer_to), self._reg(2, outer_to)
        inner = BinaryOp(
            None,
            op,
            [Convert(None, outer_to, outer_from, False, a), Convert(None, outer_to, outer_from, False, b)],
            False,
            bits=outer_from,
        )
        return Convert(None, outer_from, outer_to, False, inner)

    def test_widening_of_a_narrow_sum_is_kept(self):
        for op in (BinaryOpKind.Add, BinaryOpKind.Sub, BinaryOpKind.Mul, BinaryOpKind.Shl):
            assert self.opt.optimize(self._sum(16, 64, op)) is None, op

    def test_c_code_keeps_the_fold(self):
        opt = RemoveRedundantConversions(self.proj, self.proj.kb, ailment.Manager(), 0)
        assert isinstance(opt.optimize(self._sum(16, 64)), BinaryOp)

    def test_only_vm_peephole_lists_keep_the_widening(self):
        def conversions(opts):
            bundle = PeepholeOptimizationBundle(self.proj, self.proj.kb, ailment.Manager(), peephole_optimizations=opts)
            return [type(opt) for opt in bundle.expr_opts if isinstance(opt, RemoveRedundantConversions)]

        assert conversions(None) == [RemoveRedundantConversions]
        assert conversions(vm_peephole_optimizations()) == [RemoveRedundantConversionsOfProvenWidths]
        assert conversions(vm_pass_peephole_optimizations()) == [RemoveRedundantConversionsOfProvenWidths]

    def test_narrowing_of_a_wide_sum_still_folds(self):
        out = self.opt.optimize(self._sum(64, 16))
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Add and out.bits == 16
        assert all(isinstance(o, VirtualVariable) for o in out.operands)


if __name__ == "__main__":
    unittest.main()
