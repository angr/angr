#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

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
                for dec in (f("Sub", x, c(1, bits)), f("Add", x, c((1 << bits) - 1, bits))):
                    for operands in ((u("BitwiseNeg", dec), c(m, bits)), (c(m, bits), u("BitwiseNeg", dec))):
                        expr = u("Neg", f("And", *operands))
                        out = self.opt.optimize(expr)
                        assert isinstance(out, BinaryOp) and out.op == "Add", expr
                        high, one = out.operands
                        assert one.value == 1 and high.op == "Or" and high.operands[0].likes(dec)
                        assert high.operands[1].value == ((1 << bits) - 1) ^ m
                        assert equivalent(expr, out), expr

    def test_other_shapes_are_kept(self):
        f, u, c = self._bin, self._un, self._c
        x, y = self._v(1, 32), self._v(2, 32)
        dec = f("Sub", x, c(1, 32))
        for expr in (
            u("Neg", f("And", u("BitwiseNeg", dec), c(6, 32))),
            u("Neg", f("And", u("BitwiseNeg", dec), c(0xFFFFFFFF, 32))),
            u("Neg", f("And", u("BitwiseNeg", dec), y)),
            u("Neg", f("And", u("BitwiseNeg", f("Sub", x, c(2, 32))), c(7, 32))),
            u("Neg", f("And", u("BitwiseNeg", x), c(7, 32))),
            u("Neg", f("And", dec, c(7, 32))),
            u("Neg", f("Or", u("BitwiseNeg", dec), c(7, 32))),
            u("BitwiseNeg", f("And", u("BitwiseNeg", dec), c(7, 32))),
        ):
            assert self.opt.optimize(expr) is None, expr


if __name__ == "__main__":
    unittest.main()
