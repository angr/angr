#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind, UnaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.ailment.expression import BinaryOp, Const, UnaryOp, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.analyses.decompiler.peephole_optimizations import BorrowlessSub

from .ail_equivalence import equivalent

K = 0x815


class TestBorrowlessSub(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = BorrowlessSub(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits=64):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=a.bits)

    def _v(self, varid, bits=64):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def _n(self, e):
        return UnaryOp(self.m.next_atom(), UnaryOpKind.BitwiseNeg, e, bits=e.bits)

    def test_subtrahend_under_the_ones_of_the_minuend(self):
        f, c, n = self._bin, self._c, self._n
        x, y, z = self._v(1), self._v(2), self._v(3)
        cases = [
            f(BinaryOpKind.Sub, f(BinaryOpKind.Or, c(K), n(x)), f(BinaryOpKind.And, c(K), y)),
            f(BinaryOpKind.Sub, f(BinaryOpKind.Or, n(x), c(K)), f(BinaryOpKind.And, y, c(0x14))),
            # The known ones come through both arms of an And. The possible ones come through both arms of an Or.
            f(
                BinaryOpKind.Sub,
                f(BinaryOpKind.And, f(BinaryOpKind.Or, x, c(0xFF)), f(BinaryOpKind.Or, z, c(0x3F))),
                f(BinaryOpKind.Or, f(BinaryOpKind.And, y, c(0x30)), f(BinaryOpKind.And, z, c(7))),
            ),
            f(
                BinaryOpKind.Sub,
                f(BinaryOpKind.Or, f(BinaryOpKind.Or, x, c(0xF0)), c(0xF)),
                f(BinaryOpKind.And, f(BinaryOpKind.Add, y, z), c(0x81)),
            ),
        ]
        for expr in cases:
            out = self.opt.optimize(expr)
            assert out is not None and out.op == BinaryOpKind.Xor, expr
            assert out.operands[0].likes(expr.operands[0]) and out.operands[1].likes(expr.operands[1])
            assert equivalent(expr, out), expr

    def test_possible_borrow_is_kept(self):
        f, c, n = self._bin, self._c, self._n
        x, y = self._v(1), self._v(2)
        for expr in (
            f(BinaryOpKind.Sub, f(BinaryOpKind.Or, c(K), n(x)), f(BinaryOpKind.And, c(K | 2), y)),
            f(BinaryOpKind.Sub, f(BinaryOpKind.Or, c(K), x), y),
            f(BinaryOpKind.Sub, f(BinaryOpKind.And, c(K), x), f(BinaryOpKind.And, c(K), y)),
            f(BinaryOpKind.Sub, f(BinaryOpKind.Xor, c(K), x), f(BinaryOpKind.And, c(K), y)),
            f(BinaryOpKind.Sub, x, c(0)),
            f(BinaryOpKind.Add, f(BinaryOpKind.Or, c(K), x), f(BinaryOpKind.And, c(K), y)),
        ):
            assert self.opt.optimize(expr) is None, expr


if __name__ == "__main__":
    unittest.main()
