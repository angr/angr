# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.ailment import Expr
from angr.ailment.expression import BinaryOpKind, UnaryOpKind
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestConstHexBitwise(unittest.TestCase):
    """We display a constant in hexadecimal when the constant is a direct operand of a bitwise And, Or or Xor."""

    @classmethod
    def setUpClass(cls):
        proj = angr.Project(
            os.path.join(test_location, "x86_64", "decompiler", "known_patterns_ctype"), auto_load_libs=False
        )
        cfg = proj.analyses.CFGFast(normalize=True)
        cls.dec = proj.analyses.Decompiler(cfg.functions["space_or_alnum"], cfg=cfg.model, fail_fast=True)

    def _c(self, expr) -> str:
        return self.dec.codegen._handle(expr).c_repr()

    @staticmethod
    def _binop(op, lhs, rhs, bits=32):
        return Expr.BinaryOp(None, op, [lhs, rhs], bits=bits)

    def test_decompiled_mask(self):
        text = self.dec.codegen.text
        assert "& 0x2008" in text
        assert "8200" not in text

    def test_bitwise_operands(self):
        x = Expr.Register(None, 16, 32)
        for op in (BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.Xor):
            for value in (16386, 280, 1301, 2363394, 0x49534F50):
                for operands in ([x, Expr.Const(None, value, 32)], [Expr.Const(None, value, 32), x]):
                    text = self._c(self._binop(op, *operands))
                    assert hex(value) in text and str(value) not in text, text

    def test_kept_in_decimal(self):
        x = Expr.Register(None, 16, 32)
        y = Expr.Register(None, 24, 32)

        def const(v):
            return Expr.Const(None, v, 32)

        # constants below 256 and constants that the decimal rules cover stay in decimal
        for value in (10, 100, 254, 5000, 10000, 111112):
            text = self._c(self._binop(BinaryOpKind.And, x, const(value)))
            assert str(value) in text and hex(value) not in text, text
        # constants of other operators stay in decimal
        for op in (BinaryOpKind.Add, BinaryOpKind.Sub, BinaryOpKind.Mul, BinaryOpKind.CmpEQ):
            text = self._c(self._binop(op, x, const(12345)))
            assert "12345" in text and "0x3039" not in text, text
        # Only a direct operand is displayed in hexadecimal.
        # A 32-bit constant at or above 2**31 is always hexadecimal, because in decimal it is a 64-bit literal in C.
        text = self._c(self._binop(BinaryOpKind.Xor, self._binop(BinaryOpKind.Mul, x, const(1266489917)), y))
        assert "1266489917" in text, text
        text = self._c(self._binop(BinaryOpKind.And, self._binop(BinaryOpKind.Add, x, const(12345)), const(1301)))
        assert "12345" in text and "0x515" in text, text
        # an And with a negated condition selects a number, so the number stays in decimal
        cond = Expr.Convert(None, 1, 32, False, self._binop(BinaryOpKind.CmpEQ, y, const(0), bits=1))
        neg = Expr.UnaryOp(None, UnaryOpKind.Neg, cond, bits=32)
        for operands in ([neg, const(362500)], [const(362500), neg]):
            text = self._c(self._binop(BinaryOpKind.And, *operands))
            assert "362500" in text, text
        text = self._c(self._binop(BinaryOpKind.Or, neg, const(362501)))
        assert "0x58805" in text, text


if __name__ == "__main__":
    unittest.main()
