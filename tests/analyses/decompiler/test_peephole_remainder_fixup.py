#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind, UnaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.ailment.expression import BinaryOp, Const, UnaryOp, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.analyses.decompiler.peephole_optimizations import VM_PEEPHOLE_OPTS, SignedRemainderFixup

from .ail_equivalence import equivalent


class TestSignedRemainderFixup(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = SignedRemainderFixup(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=a.bits)

    def _un(self, op, a):
        return UnaryOp(self.m.next_atom(), op, a, bits=a.bits)

    def _v(self, varid, bits):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def test_fixup_of_a_negative_remainder(self):
        assert SignedRemainderFixup in VM_PEEPHOLE_OPTS
        f, u, c = self._bin, self._un, self._c
        for bits in (8, 16, 32, 64):
            x = self._v(1, bits)
            for m in (1, 7, (1 << (bits - 1)) - 1):
                for dec in (f(BinaryOpKind.Sub, x, c(1, bits)), f(BinaryOpKind.Add, x, c((1 << bits) - 1, bits))):
                    for operands in (
                        (u(UnaryOpKind.BitwiseNeg, dec), c(m, bits)),
                        (c(m, bits), u(UnaryOpKind.BitwiseNeg, dec)),
                    ):
                        expr = u(UnaryOpKind.Neg, f(BinaryOpKind.And, *operands))
                        out = self.opt.optimize(expr)
                        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Add, expr
                        high, one = out.operands
                        assert one.value == 1 and high.op == BinaryOpKind.Or and high.operands[0].likes(dec)
                        assert high.operands[1].value == ((1 << bits) - 1) ^ m
                        assert equivalent(expr, out), expr

    def test_other_shapes_are_kept(self):
        f, u, c = self._bin, self._un, self._c
        x, y = self._v(1, 32), self._v(2, 32)
        dec = f(BinaryOpKind.Sub, x, c(1, 32))
        for expr in (
            u(UnaryOpKind.Neg, f(BinaryOpKind.And, u(UnaryOpKind.BitwiseNeg, dec), c(6, 32))),
            u(UnaryOpKind.Neg, f(BinaryOpKind.And, u(UnaryOpKind.BitwiseNeg, dec), c(0xFFFFFFFF, 32))),
            u(UnaryOpKind.Neg, f(BinaryOpKind.And, u(UnaryOpKind.BitwiseNeg, dec), y)),
            u(
                UnaryOpKind.Neg,
                f(BinaryOpKind.And, u(UnaryOpKind.BitwiseNeg, f(BinaryOpKind.Sub, x, c(2, 32))), c(7, 32)),
            ),
            u(UnaryOpKind.Neg, f(BinaryOpKind.And, u(UnaryOpKind.BitwiseNeg, x), c(7, 32))),
            u(UnaryOpKind.Neg, f(BinaryOpKind.And, dec, c(7, 32))),
            u(UnaryOpKind.Neg, f(BinaryOpKind.Or, u(UnaryOpKind.BitwiseNeg, dec), c(7, 32))),
            u(UnaryOpKind.BitwiseNeg, f(BinaryOpKind.And, u(UnaryOpKind.BitwiseNeg, dec), c(7, 32))),
        ):
            assert self.opt.optimize(expr) is None, expr


if __name__ == "__main__":
    unittest.main()
