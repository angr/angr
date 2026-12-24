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
    Call,
    Const,
    Convert,
    DirtyExpression,
    Load,
    UnaryOp,
    VEXCCallExpression,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.analyses.decompiler.peephole_optimizations import (
    BinaryOpCanonicalization,
    CarryOfConstAdd,
    ITEConstArms,
    KnownBitsAndMask,
    KnownBitsITECondition,
    OrOfMasks,
    RedundantITE,
    RemoveIdFlag,
    SignOverflowCompare,
    XorAbsorb,
    XorFromAndOr,
    XorSimplifications,
)
from angr.analyses.decompiler.peephole_optimizations.vm_variable_rotate import VariableRotateFromShifts
from angr.utils.ail import is_side_effect_free


class TestPeepholeSideEffects(unittest.TestCase):
    """
    Each test builds one expression twice.
    The first copy uses a variable and must be rewritten.
    The second copy uses a call in place of the variable and must stay.
    """

    def setUp(self):
        self.proj = angr.load_shellcode(b"\x90", "AMD64")
        self.m = Manager()

    def _opt(self, cls):
        return cls(self.proj, self.proj.kb, self.m)

    def _c(self, v, bits=32):
        return Const(self.m.next_atom(), v & ((1 << bits) - 1), bits)

    def _v(self, bits=32):
        return VirtualVariable(self.m.next_atom(), 1, bits, VirtualVariableCategory.REGISTER, oident=16)

    def _w(self, bits=32):
        return VirtualVariable(self.m.next_atom(), 2, bits, VirtualVariableCategory.REGISTER, oident=24)

    def _f(self, bits=32):
        return Call(self.m.next_atom(), "f", args=[], bits=bits)

    def _bin(self, op, a, b, bits=None, signed=False):
        return BinaryOp(self.m.next_atom(), op, [a, b], signed, bits=bits or a.bits)

    def _not(self, e):
        return UnaryOp(self.m.next_atom(), UnaryOpKind.BitwiseNeg, e, bits=e.bits)

    def _check(self, cls, build, **kwargs):
        opt = self._opt(cls)
        assert opt.optimize(build(self._v), **kwargs) is not None
        assert opt.optimize(build(self._f), **kwargs) is None

    def test_is_side_effect_free(self):
        load = Load(self.m.next_atom(), self._v(64), 4, "Iend_LE")
        assert is_side_effect_free(self._bin(BinaryOpKind.Add, load, self._c(1)))
        assert is_side_effect_free(VEXCCallExpression(self.m.next_atom(), "amd64g_calculate_condition", (), bits=64))
        assert is_side_effect_free(Call(self.m.next_atom(), "__CFADD__", args=[self._v(), self._w()], bits=1))
        assert not is_side_effect_free(self._f())
        assert not is_side_effect_free(Call(self.m.next_atom(), "__CFADD__", args=[self._f(), self._w()], bits=1))
        # `operands` does not cover the children of an ITE or a Load
        cond = self._bin(BinaryOpKind.CmpEQ, self._f(), self._c(0), 1)
        assert not is_side_effect_free(ITE(self.m.next_atom(), cond, load, load))
        assert not is_side_effect_free(Load(self.m.next_atom(), self._f(64), 4, "Iend_LE"))
        rdtsc = DirtyExpression(self.m.next_atom(), "amd64g_dirtyhelper_RDTSC", [], bits=64, mfx="Ifx_None")
        assert not is_side_effect_free(self._bin(BinaryOpKind.Add, rdtsc, self._c(1, 64)))

    def test_canonicalization_sub(self):
        self._check(BinaryOpCanonicalization, lambda x: self._bin(BinaryOpKind.Sub, x(), x()))
        out = self._opt(BinaryOpCanonicalization).optimize(self._bin(BinaryOpKind.Sub, self._v(), self._v()))
        assert isinstance(out, Const) and out.value == 0

    def test_canonicalization_add_sub_chain(self):
        self._check(
            BinaryOpCanonicalization,
            lambda x: self._bin(BinaryOpKind.Sub, self._bin(BinaryOpKind.Add, self._w(), x()), x()),
        )

    def test_canonicalization_xor(self):
        self._check(BinaryOpCanonicalization, lambda x: self._bin(BinaryOpKind.Xor, x(), x()))

    def test_canonicalization_still_folds_constants_next_to_calls(self):
        expr = self._bin(BinaryOpKind.Add, self._bin(BinaryOpKind.Add, self._f(), self._c(1)), self._c(2))
        out = self._opt(BinaryOpCanonicalization).optimize(expr)
        assert isinstance(out, BinaryOp) and isinstance(out.operands[0], Call) and out.operands[1].value == 3

    def test_xor_simplifications(self):
        self._check(
            XorSimplifications, lambda x: self._bin(BinaryOpKind.Xor, self._bin(BinaryOpKind.Xor, self._w(), x()), x())
        )
        # (a | b) & (~a | ~b)
        self._check(
            XorSimplifications,
            lambda x: self._bin(
                BinaryOpKind.And,
                self._bin(BinaryOpKind.Or, x(), self._w()),
                self._bin(BinaryOpKind.Or, self._not(x()), self._not(self._w())),
            ),
        )

    def test_redundant_ite(self):
        def same_arms(x):
            return ITE(self.m.next_atom(), self._bin(BinaryOpKind.CmpEQ, self._w(), self._c(0), 1), x(), x())

        def call_in_cond(x):
            return ITE(self.m.next_atom(), self._bin(BinaryOpKind.CmpEQ, x(), self._c(0), 1), self._w(), self._w())

        self._check(RedundantITE, same_arms)
        self._check(RedundantITE, call_in_cond)

    def test_sign_overflow_compare(self):
        def less(x):
            # SF != OF of `a - w`
            def diff():
                return self._bin(BinaryOpKind.Sub, x(), self._w())

            def sign(e):
                return self._bin(BinaryOpKind.CmpLT, e, self._c(0), 1, signed=True)

            ov = self._bin(
                BinaryOpKind.And, self._bin(BinaryOpKind.Xor, x(), self._w()), self._bin(BinaryOpKind.Xor, x(), diff())
            )
            return self._bin(BinaryOpKind.CmpNE, sign(diff()), sign(ov), 1)

        self._check(SignOverflowCompare, less)

    def test_ite_const_arms(self):
        def two_selects(x):
            def sel(a, b):
                cond = self._bin(BinaryOpKind.CmpEQ, x(), self._c(0), 1)
                return ITE(self.m.next_atom(), cond, self._c(a), self._c(b))

            return self._bin(BinaryOpKind.Add, sel(1, 2), sel(10, 20))

        self._check(ITEConstArms, two_selects)
        # one evaluation of the call is kept
        one = self._bin(BinaryOpKind.Add, ITE(self.m.next_atom(), self._f(1), self._c(1), self._c(2)), self._c(5))
        assert isinstance(self._opt(ITEConstArms).optimize(one), ITE)

    def test_xor_from_and_or(self):
        self._check(
            XorFromAndOr,
            lambda x: self._bin(
                BinaryOpKind.And,
                self._bin(BinaryOpKind.Or, x(), self._w()),
                self._bin(BinaryOpKind.Or, self._not(x()), self._not(self._w())),
            ),
        )

    def test_xor_absorb(self):
        self._check(XorAbsorb, lambda x: self._bin(BinaryOpKind.And, self._bin(BinaryOpKind.Xor, self._w(), x()), x()))

    def test_or_of_masks(self):
        self._check(
            OrOfMasks,
            lambda x: self._bin(
                BinaryOpKind.Or,
                self._bin(BinaryOpKind.And, x(), self._c(1)),
                self._bin(BinaryOpKind.And, x(), self._c(2)),
            ),
        )

    def test_known_bits(self):
        self._check(
            KnownBitsAndMask,
            lambda x: self._bin(BinaryOpKind.And, self._bin(BinaryOpKind.Shl, x(), self._c(8, 8), 32), self._c(15)),
        )

        def decided(x):
            cond = Convert(self.m.next_atom(), 32, 1, False, self._bin(BinaryOpKind.Shl, x(), self._c(8, 8), 32))
            return ITE(self.m.next_atom(), cond, self._c(1), self._c(2))

        self._check(KnownBitsITECondition, decided)

    def test_remove_id_flag(self):
        def flags(x):
            ccall = VEXCCallExpression(
                self.m.next_atom(),
                "amd64g_calculate_rflags_all",
                (self._c(0, 64), self._c(0, 64), self._c(0, 64), self._c(0, 64)),
                bits=64,
            )
            id_flag = self._bin(
                BinaryOpKind.And, self._bin(BinaryOpKind.Shl, x(64), self._c(21, 8), 64), self._c(0x200000, 64)
            )
            return self._bin(BinaryOpKind.Or, ccall, id_flag)

        self._check(RemoveIdFlag, flags)

    def test_carry_of_const_add(self):
        self._check(CarryOfConstAdd, lambda x: Call(self.m.next_atom(), "__CFADD__", args=[x(), self._c(0)], bits=1))

    def test_variable_rotate(self):
        self._check(
            VariableRotateFromShifts,
            lambda x: self._bin(
                BinaryOpKind.Or,
                self._bin(BinaryOpKind.Shl, x(), self._c(3, 8), 32),
                self._bin(BinaryOpKind.Shr, x(), self._c(29, 8), 32),
            ),
        )


if __name__ == "__main__":
    unittest.main()
