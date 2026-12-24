#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

from angr.ailment.expression import BinaryOpKind, UnaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    Const,
    Convert,
    Extract,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.peephole_optimizations.vm_variable_rotate import (
    VariableRotateFromShifts,
    VariableRotateRewriter,
)

from .ail_equivalence import equivalent


class TestVariableRotateFromShifts(unittest.TestCase):
    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()
        self.opt = VariableRotateFromShifts(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits=64):
        return Const(self.m.next_atom(), v, bits)

    def _bin(self, op, a, b, bits=None):
        return BinaryOp(self.m.next_atom(), op, [a, b], False, bits=bits or a.bits)

    def _v(self, varid, bits=64):
        return VirtualVariable(self.m.next_atom(), varid, bits, VirtualVariableCategory.REGISTER, oident=16 + 8 * varid)

    def _conv(self, a, to_bits):
        return Convert(self.m.next_atom(), a.bits, to_bits, False, a)

    def _wide_n(self, bits):
        # `1 | (15 & (v >> 1))` at the width of the rotated value
        return self._bin(
            BinaryOpKind.Or,
            self._c(1, bits),
            self._bin(
                BinaryOpKind.And,
                self._c(15, bits),
                self._bin(BinaryOpKind.Shr, self._v(2, bits), self._c(1, 8), bits=bits),
            ),
        )

    def _narrow_n(self, bits):
        # the same amount computed at 8 bits
        sh = self._bin(BinaryOpKind.Shr, self._v(2, bits), self._c(1, 8), bits=bits)
        return self._bin(BinaryOpKind.Or, self._c(1, 8), self._bin(BinaryOpKind.And, self._c(15, 8), self._conv(sh, 8)))

    def _amounts(self, bits, widen):
        # `(-n & (w-1), n & (w-1))` as VM code writes them
        neg = self._bin(
            BinaryOpKind.And,
            self._conv(self._bin(BinaryOpKind.Sub, self._c(bits, bits), self._wide_n(bits)), 8),
            self._c(bits - 1, 8),
        )
        pos = self._bin(BinaryOpKind.And, self._narrow_n(bits), self._c(bits - 1, 8))
        if widen and bits > 8:
            neg, pos = self._conv(neg, bits), self._conv(pos, bits)
        return neg, pos

    def test_rotate_by_a_variable_amount(self):
        for bits in (8, 16, 64):
            for widen in (False, True):
                neg, pos = self._amounts(bits, widen)
                x = self._bin(BinaryOpKind.Add, self._v(1, bits), self._c(3, bits))
                for shr_amount, shl_amount, rot in ((neg, pos, BinaryOpKind.Rol), (pos, neg, BinaryOpKind.Ror)):
                    shr = self._bin(BinaryOpKind.Shr, x, shr_amount, bits=bits)
                    shl = self._bin(BinaryOpKind.Shl, x, shl_amount, bits=bits)
                    for operands in ((shr, shl), (shl, shr)):
                        e = self._bin(BinaryOpKind.Or, *operands)
                        out = self.opt.optimize(e)
                        assert isinstance(out, BinaryOp) and out.op == rot, (bits, widen, rot)
                        assert out.operands[0].likes(x)
                        assert equivalent(e, out), (bits, widen, rot)

    def test_negated_amount_spelled_with_neg(self):
        n = self._bin(BinaryOpKind.And, self._conv(self._v(2), 8), self._c(63, 8))
        neg = self._bin(
            BinaryOpKind.And,
            UnaryOp(self.m.next_atom(), UnaryOpKind.Neg, self._conv(self._v(2), 8), bits=8),
            self._c(63, 8),
        )
        x = self._v(1)
        e = self._bin(
            BinaryOpKind.Or, self._bin(BinaryOpKind.Shl, x, n, bits=64), self._bin(BinaryOpKind.Shr, x, neg, bits=64)
        )
        out = self.opt.optimize(e)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Rol
        assert equivalent(e, out)

    def test_amount_narrowed_by_extract(self):
        v, x = self._v(2), self._v(1)
        low = Extract(self.m.next_atom(), 8, v, self._c(0, 64), "Iend_LE")
        pos = self._bin(
            BinaryOpKind.And,
            self._bin(BinaryOpKind.Or, self._c(1, 8), self._bin(BinaryOpKind.And, self._c(15, 8), low)),
            self._c(63, 8),
        )
        wide = self._bin(BinaryOpKind.Or, self._c(1), self._bin(BinaryOpKind.And, self._c(15), v))
        neg = self._bin(BinaryOpKind.And, self._conv(self._bin(BinaryOpKind.Sub, self._c(64), wide), 8), self._c(63, 8))
        e = self._bin(
            BinaryOpKind.Or, self._bin(BinaryOpKind.Shl, x, neg, bits=64), self._bin(BinaryOpKind.Shr, x, pos, bits=64)
        )
        out = self.opt.optimize(e)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Ror
        assert equivalent(e, out)

    def test_not_a_rotate(self):
        neg, pos = self._amounts(64, False)
        x, y = self._v(1), self._v(3)
        shr, shl = self._bin(BinaryOpKind.Shr, x, neg, bits=64), self._bin(BinaryOpKind.Shl, x, pos, bits=64)
        # the sum of the two halves is not a rotate when the amount is 0
        assert self.opt.optimize(self._bin(BinaryOpKind.Add, shr, shl)) is None
        # the two halves shift different values
        assert self.opt.optimize(self._bin(BinaryOpKind.Or, shr, self._bin(BinaryOpKind.Shl, y, pos, bits=64))) is None
        # the amounts are unrelated, or the amounts are equal
        other = self._bin(BinaryOpKind.And, self._conv(self._v(4), 8), self._c(63, 8))
        assert (
            self.opt.optimize(self._bin(BinaryOpKind.Or, shr, self._bin(BinaryOpKind.Shl, x, other, bits=64))) is None
        )
        assert self.opt.optimize(self._bin(BinaryOpKind.Or, self._bin(BinaryOpKind.Shr, x, pos, bits=64), shl)) is None
        # the amount may reach the width
        unmasked = self._narrow_n(64)
        wide_neg = self._conv(self._bin(BinaryOpKind.Sub, self._c(64), self._wide_n(64)), 8)
        e = self._bin(
            BinaryOpKind.Or,
            self._bin(BinaryOpKind.Shr, x, wide_neg, bits=64),
            self._bin(BinaryOpKind.Shl, x, unmasked, bits=64),
        )
        assert self.opt.optimize(e) is None
        # the negation is taken modulo a width that is not the rotated one
        neg32 = self._bin(
            BinaryOpKind.And, self._conv(self._bin(BinaryOpKind.Sub, self._c(32), self._wide_n(64)), 8), self._c(63, 8)
        )
        assert (
            self.opt.optimize(self._bin(BinaryOpKind.Or, self._bin(BinaryOpKind.Shr, x, neg32, bits=64), shl)) is None
        )

    def test_rotate_by_a_constant_inside_an_expression(self):
        for bits in (8, 16, 32, 64):
            x = self._bin(BinaryOpKind.Add, self._v(1, bits), self._c(3, bits))
            for c in (1, 7, bits - 1):
                shr = self._bin(BinaryOpKind.Shr, x, self._c(bits - c, 8), bits=bits)
                for left in (
                    self._bin(BinaryOpKind.Shl, x, self._c(c, 8), bits=bits),
                    self._bin(BinaryOpKind.Mul, x, self._c(1 << c, bits)),
                ):
                    for operands, rot in (((left, shr), BinaryOpKind.Rol), ((shr, left), BinaryOpKind.Ror)):
                        e = self._bin(BinaryOpKind.Or, *operands)
                        out = self.opt.optimize(e)
                        assert isinstance(out, BinaryOp) and out.op == rot, (bits, c, left.op)
                        assert isinstance(out.operands[1], Const)
                        assert equivalent(e, out), (bits, c, left.op)
        x, y = self._v(1), self._v(3)
        shr = self._bin(BinaryOpKind.Shr, x, self._c(7, 8), bits=64)
        # we refuse amounts that do not add up to the width, a factor that is not a shift, and different values
        assert (
            self.opt.optimize(self._bin(BinaryOpKind.Or, self._bin(BinaryOpKind.Shl, x, self._c(56, 8), bits=64), shr))
            is None
        )
        assert (
            self.opt.optimize(self._bin(BinaryOpKind.Or, self._bin(BinaryOpKind.Mul, x, self._c(3 << 56)), shr)) is None
        )
        assert (
            self.opt.optimize(self._bin(BinaryOpKind.Or, self._bin(BinaryOpKind.Shl, y, self._c(57, 8), bits=64), shr))
            is None
        )

    def test_rotate_amount_made_from_a_factor_is_a_new_atom(self):
        # The codegen uses idx as the key of constants. An amount with no idx took the type of an unrelated variable.
        x = self._v(1, 16)
        e = self._bin(
            BinaryOpKind.Or,
            self._bin(BinaryOpKind.Mul, x, self._c(2, 16)),
            self._bin(BinaryOpKind.Shr, x, self._c(15, 8), bits=16),
        )
        out = self.opt.optimize(e)
        assert out.op == BinaryOpKind.Rol and out.operands[1].value == 1
        # The idx is an atom of this manager. It is not None, which reads back as 0, and it is not shared.
        assert out.operands[1].idx and out.operands[1].idx not in {n.idx for n in (e, *e.operands)}

    def test_amounts_holding_two_spellings_of_a_constant_rotate(self):
        # One amount has the rotate that RolRorRewriter made of a whole assignment. The other has the inlined shifts.
        x, v, w = self._v(1), self._v(5), self._v(4)
        spelled = self._bin(BinaryOpKind.Rol, v, self._c(57, 8), bits=64)
        shifts = self._bin(
            BinaryOpKind.Or,
            self._bin(BinaryOpKind.Mul, v, self._c(1 << 57)),
            self._bin(BinaryOpKind.Shr, v, self._c(7, 8), bits=64),
        )

        def n(rot):
            return self._bin(
                BinaryOpKind.Or,
                self._c(1),
                self._bin(
                    BinaryOpKind.And,
                    self._c(15),
                    self._bin(BinaryOpKind.Shr, self._bin(BinaryOpKind.Add, rot, w), self._c(2, 8), bits=64),
                ),
            )

        neg = self._bin(
            BinaryOpKind.And, self._conv(self._bin(BinaryOpKind.Sub, self._c(64), n(spelled)), 8), self._c(63, 8)
        )
        pos = self._bin(BinaryOpKind.And, self._conv(n(shifts), 8), self._c(63, 8))
        outer = self._bin(
            BinaryOpKind.Or, self._bin(BinaryOpKind.Shr, x, neg, bits=64), self._bin(BinaryOpKind.Shl, x, pos, bits=64)
        )
        assert self.opt.optimize(outer) is None
        blk = Block(0x10, 1, statements=[Assignment(self.m.next_atom(), self._v(9), outer)])
        rewriter = VariableRotateRewriter(self.opt)
        out = rewriter.walk(blk).statements[0].src
        assert rewriter.rewritten == 2
        assert out.op == BinaryOpKind.Rol and out.operands[0].likes(x)
        assert equivalent(outer, out)

    def test_nested_rotates_innermost_first(self):
        neg, pos = self._amounts(16, True)
        x = self._v(1, 16)
        inner = self._bin(
            BinaryOpKind.Or, self._bin(BinaryOpKind.Shr, x, neg, bits=16), self._bin(BinaryOpKind.Shl, x, pos, bits=16)
        )
        n2 = self._bin(BinaryOpKind.And, self._conv(self._v(5, 16), 8), self._c(15, 8))
        neg2 = self._bin(
            BinaryOpKind.And,
            self._conv(self._bin(BinaryOpKind.Sub, self._c(16, 16), self._v(5, 16)), 8),
            self._c(15, 8),
        )
        outer = self._bin(
            BinaryOpKind.Or,
            self._bin(BinaryOpKind.Shl, inner, n2, bits=16),
            self._bin(BinaryOpKind.Shr, inner, neg2, bits=16),
        )
        blk = Block(0x10, 1, statements=[Assignment(self.m.next_atom(), self._v(9, 16), outer)])
        rewriter = VariableRotateRewriter(self.opt)
        new_blk = rewriter.walk(blk)
        # the inner pair occurs twice
        assert rewriter.rewritten == 3
        out = new_blk.statements[0].src
        assert (
            out.op == BinaryOpKind.Rol
            and out.operands[0].op == BinaryOpKind.Rol
            and out.operands[0].operands[0].likes(x)
        )
        assert equivalent(outer, out)


if __name__ == "__main__":
    unittest.main()
