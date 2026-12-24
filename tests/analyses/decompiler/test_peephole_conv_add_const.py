from __future__ import annotations

from angr.ailment.expression import BinaryOpKind

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin
# pylint:disable=missing-class-docstring,no-self-use

import unittest

from angr.ailment.expression import BinaryOp, Const, Convert, VirtualVariable, VirtualVariableCategory
from angr.analyses.decompiler.peephole_optimizations.remove_redundant_conversions import RemoveRedundantConversions

from .test_peephole_fp import _make_peephole


class TestConvAddConst(unittest.TestCase):
    def _opt(self, expr):
        return _make_peephole(RemoveRedundantConversions).optimize(expr)

    def _zext_byte(self):
        x = VirtualVariable(1, 10, 8, category=VirtualVariableCategory.REGISTER, oident=16)
        return x, Convert(2, 8, 32, False, x)

    def test_add_of_a_wide_constant_stays_wide(self):
        # `0x6025a0 + zext(x)` is an address into a table. Truncating the constant to 0xa0 loses the table base.
        _, zext = self._zext_byte()
        assert self._opt(BinaryOp(3, BinaryOpKind.Add, [zext, Const(4, 0x6025A0, 32)], False)) is None

    def test_add_of_a_narrow_constant_stays_wide_unless_truncated(self):
        # `zext(x) + 10` at 32 bits is not `zext(x + 10)` at 8 bits. With x = 250 the sum is 260 and not 4.
        x, zext = self._zext_byte()
        assert self._opt(BinaryOp(3, BinaryOpKind.Add, [zext, Const(4, 10, 32)], False)) is None
        # The low 8 bits of the sum are the 8-bit sum, so we narrow the sum under a truncation or a mask.
        add = BinaryOp(3, BinaryOpKind.Add, [zext, Const(4, 10, 32)], False)
        r = self._opt(Convert(5, 32, 8, False, add))
        assert isinstance(r, BinaryOp) and r.op == BinaryOpKind.Add and r.bits == 8 and r.operands[0].likes(x)
        assert r.operands[1].value == 10 and r.operands[1].bits == 8
        r = self._opt(BinaryOp(6, BinaryOpKind.And, [add, Const(7, 0xFF, 32)], False))
        assert isinstance(r, Convert) and not r.is_signed and r.operand.op == BinaryOpKind.Add and r.operand.bits == 8
        # `x - 1` written as `x + 0xffffffff`
        add = BinaryOp(5, BinaryOpKind.Add, [zext, Const(6, 0xFFFFFFFF, 32)], False)
        r = self._opt(Convert(8, 32, 8, False, add))
        assert isinstance(r, BinaryOp) and r.operands[1].value == 0xFF and r.operands[1].bits == 8


if __name__ == "__main__":
    unittest.main()
