#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.ailment.expression import BinaryOp, Const, UnaryOp, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.analyses.decompiler.peephole_optimizations import XorAbsorb, XorFromAndOr

from .ail_equivalence import equivalent

K = 0xFFFFFFFA


class TestBoolMBA(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.a, self.b = self._v(1), self._v(2)

    def _c(self, v, bits=32):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=a.bits)

    def _v(self, varid, bits=32):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def _n(self, e):
        return UnaryOp(self.m.next_atom(), "BitwiseNeg", e, bits=e.bits)

    def _nodes(self, e):
        if isinstance(e, BinaryOp):
            return 1 + sum(self._nodes(o) for o in e.operands)
        return 1 + self._nodes(e.operand) if isinstance(e, UnaryOp) else 1

    def test_xor_spellings(self):
        a, b, n, f = self.a, self.b, self._n, self._bin
        opt = XorFromAndOr(self.proj, self.proj.kb, self.m)
        cases = [
            # `(a | b) & (~a | ~b)` and the De Morgan forms of it
            f("And", f("Or", a, b), f("Or", n(a), n(b))),
            f("And", f("Or", a, b), n(f("And", b, a))),
            f("And", n(f("And", a, b)), n(f("And", n(a), n(b)))),
            f("And", f("Or", self._c(1), a), f("Or", self._c(0xFFFFFFFE), n(a))),
            f("And", f("Or", self._c(1), n(a)), f("Or", self._c(0xFFFFFFFE), a)),
            f("And", f("Or", self._c(1), a), n(f("And", self._c(1), a))),
            # (a & b) | (~a & ~b)
            f("Or", f("And", n(a), n(b)), f("And", a, b)),
            f("Or", n(f("Or", a, b)), f("And", a, b)),
            f("Or", f("And", n(a), b), n(f("Or", n(a), b))),
            f("Or", f("And", self._c(K), a), f("And", self._c(5), n(a))),
        ]
        for expr in cases:
            out = opt.optimize(expr)
            assert out is not None, expr
            assert self._nodes(out) <= 4 < self._nodes(expr), out
            assert equivalent(expr, out), expr
        # these pairs are not complementary
        for expr in (
            f("And", f("Or", a, b), f("Or", n(a), b)),
            f("Or", f("And", self._c(K), a), f("And", self._c(4), n(a))),
            f("And", f("Or", a, b), f("Or", n(a), n(self._v(3)))),
            f("Or", f("Or", a, b), f("Or", n(a), n(b))),
        ):
            assert opt.optimize(expr) is None, expr

    def test_xor_next_to_its_operand(self):
        a, b, n, f = self.a, self.b, self._n, self._bin
        opt = XorAbsorb(self.proj, self.proj.kb, self.m)
        for op in ("And", "Or"):
            for x in (f("Xor", a, b), f("Xor", b, a), n(f("Xor", a, b)), f("Xor", n(a), b), f("Xor", self._c(K), b)):
                for u in (b, n(b)):
                    for expr in (f(op, x, u), f(op, u, x)):
                        out = opt.optimize(expr)
                        assert out is not None, expr
                        assert self._nodes(out) < self._nodes(expr), out
                        assert equivalent(expr, out), expr
        assert opt.optimize(f("And", f("Xor", a, b), self._v(3))) is None
        assert opt.optimize(f("Add", f("Xor", a, b), b)) is None

    def test_nor_of_xnor_and_operand(self):
        # ~(~(a | b) | (a & b) | b) ==> ~(~a | b)
        a, b, n, f = self.a, self.b, self._n, self._bin
        inner = XorFromAndOr(self.proj, self.proj.kb, self.m).optimize(f("Or", n(f("Or", a, b)), f("And", a, b)))
        out = XorAbsorb(self.proj, self.proj.kb, self.m).optimize(f("Or", inner, b))
        assert out is not None and self._nodes(out) == 4
        assert equivalent(f("Or", f("Or", n(f("Or", a, b)), f("And", a, b)), b), out)


if __name__ == "__main__":
    unittest.main()
