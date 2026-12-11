#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind, UnaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    Const,
    Convert,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.analyses.decompiler.peephole_optimizations import BitToMask, InnerMaskUnderMask, OrOfMasks

from .ail_equivalence import equivalent


class TestBitToMask(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = BitToMask(self.proj, self.proj.kb, self.m)
        self.merge = OrOfMasks(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits=32):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b, bits=None):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=bits or a.bits)

    def _v(self, varid, bits=32):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def _shr(self, x, k):
        return self._bin(BinaryOpKind.Shr, x, self._c(k, 8), bits=x.bits)

    def _conds(self, x, k):
        zero = self._c(0, x.bits)
        yield Convert(self.m.next_atom(), x.bits, 1, False, self._shr(x, k))
        yield self._bin(BinaryOpKind.CmpNE, self._bin(BinaryOpKind.And, x, self._c(1 << k, x.bits)), zero, bits=1)
        yield self._bin(
            BinaryOpKind.CmpNE, zero, self._bin(BinaryOpKind.And, self._c(1, x.bits), self._shr(x, k)), bits=1
        )

    def _is_mask(self, out, x, k):
        return (
            isinstance(out, BinaryOp)
            and out.op == BinaryOpKind.And
            and out.operands[0].likes(x)
            and out.operands[1].value == 1 << k
        )

    def test_select_of_a_bit(self):
        x = self._bin(BinaryOpKind.Or, self._v(1), self._c(0x202))
        for k in (0, 10, 31):
            for cond in self._conds(x, k):
                e = ITE(self.m.next_atom(), cond, self._c(1 << k), self._c(0))
                out = self.opt.optimize(e)
                assert self._is_mask(out, x, k), k
                assert equivalent(e, out), k
        # a select with another bit position, other arms or another width is left alone
        cond = next(self._conds(x, 10))
        assert self.opt.optimize(ITE(self.m.next_atom(), cond, self._c(0x800), self._c(0))) is None
        assert self.opt.optimize(ITE(self.m.next_atom(), cond, self._c(0), self._c(0x400))) is None
        assert self.opt.optimize(ITE(self.m.next_atom(), cond, self._c(0x400), self._c(1))) is None
        assert self.opt.optimize(ITE(self.m.next_atom(), cond, self._c(0x400, 64), self._c(0, 64))) is None

    def test_scaled_bit(self):
        x = self._v(1)
        for k in (0, 18, 21, 31):
            bit = self._bin(BinaryOpKind.And, self._shr(x, k), self._c(1))
            for e in (
                self._bin(BinaryOpKind.Mul, bit, self._c(1 << k)),
                self._bin(BinaryOpKind.Mul, self._c(1 << k), bit),
                self._bin(BinaryOpKind.Shl, bit, self._c(k, 8), bits=32),
            ):
                out = self.opt.optimize(e)
                assert self._is_mask(out, x, k), k
                assert equivalent(e, out), k
        bit = self._bin(BinaryOpKind.And, self._shr(x, 21), self._c(1))
        assert self.opt.optimize(self._bin(BinaryOpKind.Mul, bit, self._c(1 << 20))) is None
        assert self.opt.optimize(self._bin(BinaryOpKind.Mul, bit, self._c(3 << 21))) is None
        assert (
            self.opt.optimize(
                self._bin(BinaryOpKind.Mul, self._bin(BinaryOpKind.And, self._shr(x, 21), self._c(3)), self._c(1 << 21))
            )
            is None
        )

    def test_or_of_masks(self):
        x, y, z = self._v(1), self._v(2), self._v(3)
        m = lambda v, c: self._bin(BinaryOpKind.And, v, self._c(c))
        e = self._bin(
            BinaryOpKind.Or,
            self._bin(
                BinaryOpKind.Or,
                self._bin(BinaryOpKind.Or, self._bin(BinaryOpKind.Or, z, self._c(0x202)), m(x, 0x400)),
                m(y, 0x80),
            ),
            m(x, 0x200000),
        )
        e = self._bin(BinaryOpKind.Or, e, self._bin(BinaryOpKind.And, self._c(0x40000), x))
        out = self.merge.optimize(e)
        assert out is not None and equivalent(e, out)
        masks = []

        def walk(o):
            if isinstance(o, BinaryOp) and o.op == BinaryOpKind.Or:
                walk(o.operands[0])
                walk(o.operands[1])
            else:
                masks.append(o)

        walk(out)
        assert len(masks) == 4
        assert masks[2].operands[0].likes(x) and masks[2].operands[1].value == 0x240400
        assert masks[1].value == 0x202
        # Two masks alone become one And. Masks of different values stay.
        e = self._bin(BinaryOpKind.Or, m(x, 0x400), m(x, 0x200000))
        out = self.merge.optimize(e)
        assert out.op == BinaryOpKind.And and out.operands[1].value == 0x200400 and equivalent(e, out)
        assert self.merge.optimize(self._bin(BinaryOpKind.Or, m(x, 0x400), m(y, 0x200000))) is None

    def test_mask_of_a_chain_with_masks(self):
        x, y = self._v(1), self._v(2)
        m = lambda v, c: self._bin(BinaryOpKind.And, v, self._c(c))
        inner = lambda c: self._bin(BinaryOpKind.Or, y, m(x, c))
        # We build `y | 0x202 | (y | x & c) & c` for three bits. y absorbs the masks of y, and the masks of x merge.
        e = self._bin(BinaryOpKind.Or, y, self._c(0x202))
        for c in (0x400, 0x200000, 0x40000):
            e = self._bin(BinaryOpKind.Or, e, m(inner(c), c))
        out = self.merge.optimize(e)
        assert out is not None and equivalent(e, out)
        assert (
            out.op == BinaryOpKind.Or
            and out.operands[1].op == BinaryOpKind.And
            and out.operands[1].operands[1].value == 0x240400
        )
        assert out.operands[1].operands[0].likes(x)
        # In `y | (y | x) & c`, y absorbs the masked copy of y.
        e = self._bin(BinaryOpKind.Or, y, m(self._bin(BinaryOpKind.Or, y, x), 0x3C))
        out = self.merge.optimize(e)
        assert out is not None and equivalent(e, out)
        assert out.operands[0].likes(y) and out.operands[1].operands[0].likes(x)
        # nothing merges
        e = self._bin(BinaryOpKind.Or, y, m(self._bin(BinaryOpKind.Or, x, m(self._v(3), 0xF0)), 0x3C))
        assert self.merge.optimize(e) is None

    def test_inner_mask_under_mask(self):
        x, y, z = self._v(1), self._v(2), self._v(3)
        m = lambda v, c: self._bin(BinaryOpKind.And, v, self._c(c))
        opt = InnerMaskUnderMask(self.proj, self.proj.kb, self.m)
        e = m(self._bin(BinaryOpKind.Or, self._bin(BinaryOpKind.Or, y, m(x, 0x240400)), m(z, 0x3)), 0x400)
        out = opt.optimize(e)
        assert out is not None and equivalent(e, out)
        inner = out.operands[0]
        assert inner.operands[1].op == BinaryOpKind.And and inner.operands[0].operands[1].likes(x)
        # the inner mask drops bits that the outer mask keeps
        assert opt.optimize(m(self._bin(BinaryOpKind.Or, y, m(x, 0x240000)), 0x400)) is None
        # And, xor and complement are bitwise too. This case tests bit 6 of a merged pair of flags words.
        neg = lambda v: UnaryOp(self.m.next_atom(), UnaryOpKind.BitwiseNeg, v, bits=v.bits)
        either = self._bin(BinaryOpKind.Or, self._bin(BinaryOpKind.Or, x, self._c(0x200202)), y)
        not_both = self._bin(BinaryOpKind.Or, m(neg(x), 0xFFDFFDFD), m(neg(y), 0xFFDFFDFD))
        e = m(self._bin(BinaryOpKind.And, either, not_both), 0x40)
        out = opt.optimize(e)
        assert out is not None and equivalent(e, out)
        want = self._bin(BinaryOpKind.And, self._bin(BinaryOpKind.Or, x, y), self._bin(BinaryOpKind.Or, neg(x), neg(y)))
        assert out.operands[0].likes(want) and out.operands[1].value == 0x40
        e = m(self._bin(BinaryOpKind.Xor, self._bin(BinaryOpKind.Xor, y, self._c(0x800)), m(x, 0x240400)), 0x400)
        out = opt.optimize(e)
        assert out.operands[0].likes(self._bin(BinaryOpKind.Xor, y, x)) and equivalent(e, out)
        # a constant that the mask can see stays
        e = m(self._bin(BinaryOpKind.Xor, y, self._bin(BinaryOpKind.Or, x, self._c(0x402))), 0x600)
        out = opt.optimize(e)
        assert out is None
        e = m(self._bin(BinaryOpKind.And, self._bin(BinaryOpKind.Or, y, self._c(0x200)), m(x, 0x440)), 0x600)
        assert opt.optimize(e) is None
        assert self.merge.optimize(self._bin(BinaryOpKind.Xor, m(x, 0x400), m(x, 0x200000))) is None


if __name__ == "__main__":
    unittest.main()
