#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.ailment.expression import BinaryOp, Const, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.analyses.decompiler.peephole_optimizations import LowBitOfSum

from .ail_equivalence import equivalent


class TestLowBitOfSum(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = LowBitOfSum(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits=32):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=a.bits)

    def _v(self, varid, bits=32):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def test_low_bit_of_a_sum_is_xor(self):
        f, c = self._bin, self._c
        x, y = self._v(1), self._v(2)
        for expr in (
            f(
                BinaryOpKind.And,
                f(BinaryOpKind.Add, f(BinaryOpKind.Shr, x, c(11, 8)), f(BinaryOpKind.Shr, x, c(7, 8))),
                c(1),
            ),
            f(BinaryOpKind.And, c(1), f(BinaryOpKind.Sub, x, y)),
            f(BinaryOpKind.And, f(BinaryOpKind.Add, f(BinaryOpKind.Add, x, y), f(BinaryOpKind.Mul, x, y)), c(1)),
        ):
            out = self.opt.optimize(expr)
            assert out is not None and out.op == BinaryOpKind.And, expr
            assert any(isinstance(o, BinaryOp) and o.op == BinaryOpKind.Xor for o in out.operands)
            assert equivalent(expr, out), expr

    def test_other_masks_and_constants_are_kept(self):
        f, c = self._bin, self._c
        x, y = self._v(1), self._v(2)
        for expr in (
            f(BinaryOpKind.And, f(BinaryOpKind.Add, x, y), c(3)),
            f(BinaryOpKind.And, f(BinaryOpKind.Add, x, y), c(2)),
            f(BinaryOpKind.And, f(BinaryOpKind.Add, x, c(1)), c(1)),
            f(BinaryOpKind.And, f(BinaryOpKind.Mul, x, y), c(1)),
            f(BinaryOpKind.Or, f(BinaryOpKind.Add, x, y), c(1)),
        ):
            assert self.opt.optimize(expr) is None, expr


if __name__ == "__main__":
    unittest.main()
