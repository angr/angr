#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import itertools
import os
import unittest

import archinfo
import networkx

import angr
from angr import ailment
from angr.ailment.block import Block
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    Extract,
    Insert,
    Load,
    Register,
    StackBaseOffset,
    Tmp,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.block_simplifier import BlockSimplifier
from angr.analyses.decompiler.peephole_optimizations import (
    EXPR_OPTS,
    ADivConstAddAMulNDivConst,
    AMulConstDivShrConst,
    ARMCmpF,
    ASubADiv,
    ASubAShrConstShrConst,
    Bswap,
    CmpFFlagTests,
    CmpMaskedShift,
    CmpSubConst,
    ConcatSimplifier,
    ConstantDereferences,
    EagerEvaluation,
    EvaluateConstConversions,
    MagicDivisionSimplifier,
    OptimizedDivisionSimplifier,
    RemoveNoopConversions,
    RemoveRedundantConversions,
    RemoveRedundantShifts,
    SarToSignedDiv,
    SimplifyBitwiseInserts,
)
from angr.analyses.decompiler.peephole_optimizations.remove_redundant_ite_branch import RemoveRedundantITEBranches
from angr.analyses.decompiler.utils import peephole_optimize_expr
from angr.utils.ail import BlockDefs, GraphVVarDefs
from tests.analyses.decompiler.test_division_proof import _fn
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestPeepholeOptimizations(unittest.TestCase):
    def test_narrow_division_preserves_signedness(self):
        manager = Manager()
        opt = RemoveRedundantConversions(None, None, manager)
        for op in (BinaryOpKind.Div, BinaryOpKind.Mod):
            for signed in (False, True):
                for lhs_signed, rhs_signed in ((False, False), (False, True), (True, False), (True, True)):
                    with self.subTest(op=op, signed=signed, lhs_signed=lhs_signed, rhs_signed=rhs_signed):
                        operands = (Register(manager.next_atom(), 0, 32), Register(manager.next_atom(), 8, 32))
                        widened = [
                            Convert(manager.next_atom(), 32, 64, extension_signed, operand)
                            for extension_signed, operand in zip((lhs_signed, rhs_signed), operands)
                        ]
                        div = BinaryOp(manager.next_atom(), op, widened, signed, bits=64)
                        result = opt.optimize(Convert(manager.next_atom(), 64, 32, not signed, div))
                        if lhs_signed == rhs_signed == signed:
                            assert isinstance(result, BinaryOp) and result.op == op
                            assert result.signed == signed and result.bits == 32
                            assert result.operands == operands
                        else:
                            assert result is None

    def test_a_sub_a_shr_const_shr_const_preserves_root_atom_id(self):
        manager = Manager()
        value = Register(manager.next_atom(), 16, 32)
        sign = BinaryOp(
            manager.next_atom(), BinaryOpKind.Sar, [value, Const(manager.next_atom(), 31, 8)], True, bits=32
        )
        adjusted = BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [value, sign], True, bits=32)
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.Sar, [adjusted, Const(manager.next_atom(), 1, 8)], True, bits=32
        )

        result = ASubAShrConstShrConst(None, None, manager).optimize(expr)

        # A replacement root keeps the replaced expression's ID; reusing the operand's ID aliases VariableMap entries.
        assert isinstance(result, BinaryOp) and result.op == BinaryOpKind.Div
        assert result.signed is True
        assert result.idx == expr.idx
        assert result.idx != result.operands[0].idx

    def test_a_div_const_add_a_mul_n_div_const_preserves_signedness(self):
        manager = Manager()
        opt = ADivConstAddAMulNDivConst(None, None, manager)
        a = Register(manager.next_atom(), 16, 32)

        def build(signed0: bool, signed1: bool) -> BinaryOp:
            div0 = BinaryOp(
                manager.next_atom(), BinaryOpKind.Div, [a, Const(manager.next_atom(), 10, 32)], signed0, bits=32
            )
            mul = BinaryOp(
                manager.next_atom(), BinaryOpKind.Mul, [a, Const(manager.next_atom(), 3, 32)], False, bits=32
            )
            div1 = BinaryOp(
                manager.next_atom(), BinaryOpKind.Div, [mul, Const(manager.next_atom(), 10, 32)], signed1, bits=32
            )
            return BinaryOp(manager.next_atom(), BinaryOpKind.Add, [div0, div1], False, bits=32)

        for signed in (False, True):
            with self.subTest(signed=signed):
                result = opt.optimize(build(signed, signed))
                assert isinstance(result, BinaryOp) and result.op == BinaryOpKind.Div
                assert result.signed is signed
                assert isinstance(result.operands[0], BinaryOp) and result.operands[0].op == BinaryOpKind.Mul
                assert result.operands[0].operands[1].value == 4
                assert result.operands[1].value == 10

        # a signed division and an unsigned division cannot be merged into one division
        for signed0, signed1 in ((False, True), (True, False)):
            with self.subTest(signed0=signed0, signed1=signed1):
                assert opt.optimize(build(signed0, signed1)) is None

    def test_a_sub_a_div_preserves_signedness(self):
        manager = Manager()
        opt = ASubADiv(None, None, manager)
        a = Register(manager.next_atom(), 16, 32)

        for signed in (False, True):
            with self.subTest(signed=signed):
                div = BinaryOp(
                    manager.next_atom(), BinaryOpKind.Div, [a, Const(manager.next_atom(), 5, 32)], signed, bits=32
                )
                expr = BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [a, div], False, bits=32)
                result = opt.optimize(expr)
                assert isinstance(result, BinaryOp) and result.op == BinaryOpKind.Div
                assert result.signed is signed
                assert isinstance(result.operands[0], BinaryOp) and result.operands[0].op == BinaryOpKind.Mul
                assert result.operands[0].operands[1].value == 4
                assert result.operands[1].value == 5

    def test_a_mul_const_div_shr_const_preserves_signedness(self):
        manager = Manager()
        opt = AMulConstDivShrConst(None, None, manager)
        a = Register(manager.next_atom(), 16, 32)

        for signed in (False, True):
            with self.subTest(signed=signed):
                mul = BinaryOp(
                    manager.next_atom(), BinaryOpKind.Mul, [a, Const(manager.next_atom(), 8, 32)], False, bits=32
                )
                div = BinaryOp(
                    manager.next_atom(), BinaryOpKind.Div, [mul, Const(manager.next_atom(), 3, 32)], signed, bits=32
                )
                expr = BinaryOp(
                    manager.next_atom(), BinaryOpKind.Shr, [div, Const(manager.next_atom(), 2, 8)], False, bits=32
                )
                result = opt.optimize(expr)
                assert isinstance(result, BinaryOp) and result.op == BinaryOpKind.Div
                assert result.signed is signed
                assert isinstance(result.operands[0], BinaryOp) and result.operands[0].op == BinaryOpKind.Mul
                assert result.operands[0].operands[1].value == 2
                assert result.operands[1].value == 3

    def test_eager_eval_div_shr_requires_unsigned_division(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = EagerEvaluation(proj, proj.kb, manager)
        a = Register(manager.next_atom(), 16, 32)

        def build(signed: bool) -> BinaryOp:
            div = BinaryOp(
                manager.next_atom(), BinaryOpKind.Div, [a, Const(manager.next_atom(), 3, 32)], signed, bits=32
            )
            return BinaryOp(
                manager.next_atom(), BinaryOpKind.Shr, [div, Const(manager.next_atom(), 2, 8)], False, bits=32
            )

        # (a /u 3) >> 2  ==>  a /u 12
        result = opt.optimize(build(False))
        assert isinstance(result, BinaryOp) and result.op == BinaryOpKind.Div
        assert result.signed is False
        assert result.operands[0].likes(a)
        assert result.operands[1].value == 12

        # a logical shift of a signed quotient is not a division
        assert opt.optimize(build(True)) is None

    def test_constant_dereference(self):
        # a = *(A) :=> a = the variable at at A iff
        # - A is a pointer that points to a read-only section.

        proj = angr.Project(os.path.join(test_location, "armel", "decompiler", "rm"), auto_load_libs=False)
        manager = Manager()

        expr = ailment.Expr.Load(
            manager.next_atom(),
            ailment.Expr.Const(manager.next_atom(), 0xA000, proj.arch.bits),
            proj.arch.bytes,
            archinfo.Endness.LE,
            ins_addr=0x400100,
        )
        opt = ConstantDereferences(proj, proj.kb, manager, 0)
        optimized = opt.optimize(expr)
        assert isinstance(optimized, ailment.Const)
        assert optimized.value == 0x183F8
        assert optimized.tags.get("ins_addr", None) == 0x400100, "Peephole optimizer lost tags."

        # multiple cases that no optimization should happen
        # a. Loading a pointer from a writable location
        expr = ailment.Expr.Load(
            manager.next_atom(),
            ailment.Expr.Const(manager.next_atom(), 0x21DF4, proj.arch.bits),
            1,
            archinfo.Endness.LE,
        )
        opt = ConstantDereferences(proj, proj.kb, manager, 0)
        optimized = opt.optimize(expr)
        assert optimized is None

    def test_eager_eval_mod(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")

        manager = Manager()
        opt = EagerEvaluation(proj, proj.kb, manager)

        # Optimize 12 % 5 --> 2
        expr = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Mod,
            [Const(manager.next_atom(), 12, 32), Const(manager.next_atom(), 5, 32)],
        )
        expr_opt = opt.optimize(expr)
        assert isinstance(expr_opt, Const)
        assert expr_opt.value == 2

        # Don't optimize x % 0
        expr = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Mod,
            [Const(manager.next_atom(), 12, 32), Const(manager.next_atom(), 0, 32)],
        )
        expr_opt = opt.optimize(expr)
        assert expr_opt is None

    def test_eager_eval_stack_base_offset_sub(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = EagerEvaluation(proj, proj.kb, manager)

        def sbo():
            return StackBaseOffset(manager.next_atom(), 64, -464)

        def const():
            return Const(manager.next_atom(), 18, 64)

        folded = opt.optimize(BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [sbo(), const()], False, bits=64))
        assert isinstance(folded, StackBaseOffset) and folded.offset == -482
        # `18 - (sp - 464)` is `482 - sp`, which is not a stack address
        folded = opt.optimize(BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [const(), sbo()], False, bits=64))
        assert not isinstance(folded, StackBaseOffset)

    def test_eager_eval_ite(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = EagerEvaluation(proj, proj.kb, manager)

        a = Register(manager.next_atom(), 16, 64)
        b = Register(manager.next_atom(), 24, 64)

        # ITE(0, a, b) --> b
        expr = ITE(manager.next_atom(), Const(manager.next_atom(), 0, 1), a, b)
        assert opt.optimize(expr).likes(b)

        # ITE(1, a, b) --> a
        expr = ITE(manager.next_atom(), Const(manager.next_atom(), 1, 1), a, b)
        assert opt.optimize(expr).likes(a)

        # ITE(cond, 2, 2) --> 2
        cond = BinaryOp(manager.next_atom(), BinaryOpKind.CmpEQ, [a, b], False, bits=1)
        expr = ITE(manager.next_atom(), cond, Const(manager.next_atom(), 2, 64), Const(manager.next_atom(), 2, 64))
        expr_opt = opt.optimize(expr)
        assert isinstance(expr_opt, Const) and expr_opt.value == 2

        # ITE(cond, a, b) is left alone
        expr = ITE(manager.next_atom(), cond, a, b)
        assert opt.optimize(expr) is None

    def test_eager_eval_mul_div_cancellation_requires_integers(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = EagerEvaluation(proj, proj.kb, manager)
        # x is a zero-extended 16-bit value, so the product by 6 cannot wrap at 32 bits. For a full 32-bit x the
        # product can wrap, and then `(x * 6) / 8` is not `(x * 3) / 4`.
        x = Convert(manager.next_atom(), 16, 32, False, Register(manager.next_atom(), 0, 16))

        def mul_div(multiplier, divisor, *, mul_op=BinaryOpKind.Mul, div_op=BinaryOpKind.Div):
            mul = BinaryOp(
                manager.next_atom(),
                mul_op,
                [x, Const(manager.next_atom(), multiplier, 32)],
                False,
                bits=32,
            )
            return BinaryOp(
                manager.next_atom(),
                div_op,
                [mul, Const(manager.next_atom(), divisor, 32)],
                False,
                bits=32,
            )

        # (x * 6) / 8 -> (x * 3) / 4
        out = opt.optimize(mul_div(6, 8))
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Div
        assert isinstance(out.operands[0], BinaryOp) and out.operands[0].op == BinaryOpKind.Mul
        assert out.operands[0].operands[1].value == 3
        assert out.operands[1].value == 4

        # AIL constants may contain floats. Integer cancellation does not apply to them.
        for multiplier, divisor in ((6.0, 8), (6, 8.0), (6.0, 8.0)):
            with self.subTest(multiplier=multiplier, divisor=divisor):
                assert opt.optimize(mul_div(multiplier, divisor)) is None

        # Integer-valued constants do not make floating-point Mul or Div cancellable by an integer GCD.
        for mul_op, div_op in (
            (BinaryOpKind.MulF, BinaryOpKind.Div),
            (BinaryOpKind.Mul, BinaryOpKind.DivF),
            (BinaryOpKind.MulF, BinaryOpKind.DivF),
        ):
            with self.subTest(mul_op=mul_op, div_op=div_op):
                assert opt.optimize(mul_div(6, 8, mul_op=mul_op, div_op=div_op)) is None

    def test_eager_eval_skips_floating_point_binary_operations(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = EagerEvaluation(proj, proj.kb, manager)
        x = Register(manager.next_atom(), 0, 32)

        for op, operands, bits in (
            (BinaryOpKind.MulF, (x, Const(manager.next_atom(), 1, 32)), 32),
            (BinaryOpKind.AddF, (x, Const(manager.next_atom(), 0, 32)), 32),
            (BinaryOpKind.AddF, (x, Const(manager.next_atom(), -1, 32)), 32),
            (BinaryOpKind.CmpEQF, (x, x), 1),
        ):
            with self.subTest(op=op, operands=operands):
                expr = BinaryOp(
                    manager.next_atom(),
                    op,
                    operands,
                    False,
                    bits=bits,
                )
                assert opt.optimize(expr) is None

    def test_eager_eval_keeps_floating_point_negation_of_a_bit_pattern(self):
        # a long double constant is held as its 80-bit pattern, an integer: negating it is not an integer operation
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = EagerEvaluation(proj, proj.kb, manager)
        pi_4 = Const(manager.next_atom(), 0x3FFEC90FDAA22168C235, 80)
        assert opt.optimize(UnaryOp(manager.next_atom(), UnaryOpKind.NegF, pi_4, bits=80)) is None
        assert isinstance(opt.optimize(UnaryOp(manager.next_atom(), UnaryOpKind.Neg, pi_4, bits=80)), Const)

    def test_eager_eval_keeps_shift_of_floating_point_division(self):
        # (a / M0) >> M1 => a / (M0 * 2 ** M1) is an integer identity. A shift that takes the high half of a
        # floating-point quotient's bit pattern (a 128-bit long double on s390x) must stay as it is.
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = EagerEvaluation(proj, proj.kb, manager)
        x = Register(manager.next_atom(), 0, 128)

        def div_shr(div_op):
            div = BinaryOp(
                manager.next_atom(),
                div_op,
                [x, Const(manager.next_atom(), 4, 128)],
                False,
                bits=128,
            )
            return BinaryOp(
                manager.next_atom(), BinaryOpKind.Shr, [div, Const(manager.next_atom(), 64, 8)], False, bits=128
            )

        folded = opt.optimize(div_shr(BinaryOpKind.Div))
        assert isinstance(folded, BinaryOp) and folded.op == BinaryOpKind.Div
        assert folded.operands[1].value == 4 << 64
        assert opt.optimize(div_shr(BinaryOpKind.DivF)) is None

    def test_eager_eval_doubling_constant_has_its_own_idx(self):
        # x + x => x * 2: the Mul replaces the Add, but the new constant must not share its idx, because the
        # variable map would hand the constant's variable to the Mul
        manager = Manager()
        opt = EagerEvaluation(None, None, manager)
        x = Register(manager.next_atom(), 16, 64)
        expr = BinaryOp(manager.next_atom(), BinaryOpKind.Add, [x, x], False, bits=64)

        out = opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Mul and out.idx == expr.idx
        count = out.operands[1]
        assert isinstance(count, Const) and count.value == 2
        assert count.idx not in {expr.idx, x.idx}

    def test_eager_eval_xor_common_operand(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = EagerEvaluation(proj, proj.kb, manager)
        a = Register(manager.next_atom(), 16, 32)
        b = Register(manager.next_atom(), 24, 32)
        c = Register(manager.next_atom(), 32, 32)
        d = Register(manager.next_atom(), 40, 32)

        def xor(x, y, bits=32):
            return BinaryOp(manager.next_atom(), BinaryOpKind.Xor, [x, y], False, bits=bits)

        # `(a ^ b) ^ (a ^ c) ==> b ^ c`, wherever a is in either operand
        for lhs, rhs in itertools.product((xor(a, b), xor(b, a)), (xor(a, c), xor(c, a))):
            out = opt.optimize(xor(lhs, rhs))
            assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Xor and out.bits == 32, f"{lhs} ^ {rhs}"
            assert out.operands[0].likes(b) and out.operands[1].likes(c), f"{lhs} ^ {rhs} -> {out}"

        # a constant ends up on the right
        k = Const(manager.next_atom(), 0x55, 32)
        out = opt.optimize(xor(xor(a, k), xor(a, c)))
        assert isinstance(out, BinaryOp) and out.operands[0].likes(c) and out.operands[1].likes(k)

        # the two xors have no common operand
        assert opt.optimize(xor(xor(a, b), xor(c, d))) is None
        # the same register offset at a different width is not the same operand
        al = Register(manager.next_atom(), 16, 8)
        out = opt.optimize(xor(xor(a, b), xor(Convert(manager.next_atom(), 8, 32, False, al), c)))
        assert out is None
        # the inner xor is narrower than the outer xor
        assert opt.optimize(xor(xor(a, b, bits=16), xor(a, c))) is None
        # one side is not an xor
        assert (
            opt.optimize(xor(xor(a, b), BinaryOp(manager.next_atom(), BinaryOpKind.Or, [a, c], False, bits=32))) is None
        )

    def test_eager_eval_neg_plus_self(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = EagerEvaluation(proj, proj.kb, manager)
        x = Register(manager.next_atom(), 16, 32)
        y = Register(manager.next_atom(), 24, 32)

        def add(p, q):
            return BinaryOp(manager.next_atom(), BinaryOpKind.Add, [p, q], False, bits=32)

        def neg(p):
            return UnaryOp(manager.next_atom(), UnaryOpKind.Neg, p)

        # -x + x ==> 0 and x + -x ==> 0
        for expr in (add(neg(x), x), add(x, neg(x))):
            out = opt.optimize(expr)
            assert isinstance(out, Const) and out.value == 0 and out.bits == 32, f"{expr} -> {out}"

        # the operands are different
        assert opt.optimize(add(neg(x), y)) is None
        # ~x + x is -1, not 0
        assert opt.optimize(add(UnaryOp(manager.next_atom(), UnaryOpKind.BitwiseNeg, x), x)) is None
        # -eax + Convert(ax) does not cancel
        ax = Register(manager.next_atom(), 16, 16)
        assert opt.optimize(add(neg(x), Convert(manager.next_atom(), 16, 32, False, ax))) is None
        # the negation is narrower than the add
        assert opt.optimize(add(neg(ax), x)) is None

    def test_eager_eval_var_mul_a_mul_b(self):
        bin_path = os.path.join(test_location, "x86_64", "ls_ubuntu_2004")
        proj = angr.Project(bin_path)
        _ = proj.analyses.CFGFast(normalize=True, regions=[(0x410FC0, 0x410FC0 + 1000)])
        f = proj.kb.functions[0x410FC0]
        d = proj.analyses.Decompiler(f, fail_fast=True)
        assert d.codegen is not None and d.codegen.text is not None

        # a * 2 * 5 ==> a * 10
        # we should see `a * 10`` or `a % 10` in the output
        if "* 2" in d.codegen.text or "* 5" in d.codegen.text:
            raise AssertionError(
                "The decompiler output should not contain `* 2` or `* 5` after peephole optimization, but it does."
            )
        assert "* 10" in d.codegen.text or "% 10" in d.codegen.text

    def test_cmp_masked_shift(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = CmpMaskedShift(proj, proj.kb, manager)

        x = ailment.Expr.Register(manager.next_atom(), 0, 32)

        # Convert(32->28, x >> 4) == 0x184d2a5  ==>  (x & 0xfffffff0) == 0x184d2a50
        shr = BinaryOp(manager.next_atom(), BinaryOpKind.Shr, [x, Const(manager.next_atom(), 4, 32)], False, bits=32)
        conv = ailment.Expr.Convert(manager.next_atom(), 32, 28, False, shr)
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpEQ, [conv, Const(manager.next_atom(), 0x184D2A5, 28)], False, bits=1
        )
        out = opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpEQ
        and_expr, rhs = out.operands
        assert isinstance(and_expr, BinaryOp) and and_expr.op == BinaryOpKind.And
        assert isinstance(and_expr.operands[1], Const) and and_expr.operands[1].value == 0xFFFFFFF0
        assert isinstance(rhs, Const) and rhs.value == 0x184D2A50

        # bare (x >> 8) != 0x12  ==>  (x & 0xffffff00) != 0x1200
        shr = BinaryOp(manager.next_atom(), BinaryOpKind.Shr, [x, Const(manager.next_atom(), 8, 32)], False, bits=32)
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpNE, [shr, Const(manager.next_atom(), 0x12, 32)], False, bits=1
        )
        out = opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpNE
        and_expr, rhs = out.operands
        assert isinstance(and_expr, BinaryOp) and and_expr.op == BinaryOpKind.And
        assert isinstance(and_expr.operands[1], Const)
        assert and_expr.operands[1].value == 0xFFFFFF00
        assert isinstance(rhs, Const) and rhs.value == 0x1200

        # n == 0 (low-mask / cast case) is left alone
        expr = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.CmpEQ,
            [
                BinaryOp(manager.next_atom(), BinaryOpKind.Shr, [x, Const(manager.next_atom(), 0, 32)], False, bits=32),
                Const(manager.next_atom(), 5, 32),
            ],
            False,
            bits=1,
        )
        assert opt.optimize(expr) is None

        # arithmetic shift (Sar) is left alone
        sar = BinaryOp(manager.next_atom(), BinaryOpKind.Sar, [x, Const(manager.next_atom(), 4, 32)], True, bits=32)
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpEQ, [sar, Const(manager.next_atom(), 5, 28)], False, bits=1
        )
        assert opt.optimize(expr) is None

        # constant too wide for the compared width: not this pattern
        conv = ailment.Expr.Convert(
            manager.next_atom(),
            32,
            28,
            False,
            BinaryOp(manager.next_atom(), BinaryOpKind.Shr, [x, Const(manager.next_atom(), 4, 32)], False, bits=32),
        )
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpEQ, [conv, Const(manager.next_atom(), 1 << 28, 32)], False, bits=1
        )
        assert opt.optimize(expr) is None

    def test_cmp_sub_const(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = CmpSubConst(proj, proj.kb, manager)

        x = ailment.Expr.Register(manager.next_atom(), 0, 32)

        # (x - 50) == 0  ==>  x == 50
        sub = BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [x, Const(manager.next_atom(), 50, 32)], False, bits=32)
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpEQ, [sub, Const(manager.next_atom(), 0, 32)], False, bits=1
        )
        out = opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpEQ
        assert out.operands[0] == x
        assert isinstance(out.operands[1], Const) and out.operands[1].value == 50

        # (x - 1) != 1  ==>  x != 2
        sub = BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [x, Const(manager.next_atom(), 1, 32)], False, bits=32)
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpNE, [sub, Const(manager.next_atom(), 1, 32)], False, bits=1
        )
        out = opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpNE
        assert out.operands[0] == x
        assert isinstance(out.operands[1], Const) and out.operands[1].value == 2

        # (x + 5) == 12  ==>  x == 7
        add = BinaryOp(manager.next_atom(), BinaryOpKind.Add, [x, Const(manager.next_atom(), 5, 32)], False, bits=32)
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpEQ, [add, Const(manager.next_atom(), 12, 32)], False, bits=1
        )
        out = opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpEQ
        assert out.operands[0] == x
        assert isinstance(out.operands[1], Const) and out.operands[1].value == 7

        # (50 - x) == 0  ==>  x == 50  (constant minus variable)
        sub = BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [Const(manager.next_atom(), 50, 32), x], False, bits=32)
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpEQ, [sub, Const(manager.next_atom(), 0, 32)], False, bits=1
        )
        out = opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpEQ
        assert out.operands[0] == x
        assert isinstance(out.operands[1], Const) and out.operands[1].value == 50

        # the compared constant on the left is also handled: 0 == (x - 7) => x == 7
        sub = BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [x, Const(manager.next_atom(), 7, 32)], False, bits=32)
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpEQ, [Const(manager.next_atom(), 0, 32), sub], False, bits=1
        )
        out = opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpEQ
        assert out.operands[0] == x
        assert isinstance(out.operands[1], Const) and out.operands[1].value == 7

        # ordered comparisons must NOT be folded (unsound under wraparound)
        sub = BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [x, Const(manager.next_atom(), 1, 32)], False, bits=32)
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpLT, [sub, Const(manager.next_atom(), 0, 32)], False, bits=1
        )
        assert opt.optimize(expr) is None

        # both sides non-constant: nothing to fold
        sub = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Sub,
            [x, ailment.Expr.Register(manager.next_atom(), 8, 32)],
            False,
            bits=32,
        )
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpEQ, [sub, Const(manager.next_atom(), 0, 32)], False, bits=1
        )
        assert opt.optimize(expr) is None

    def test_cmp_sub_const_chain_canonicalization(self):
        # Behavior-level regression: a strength-reduced sub/dec cascade
        # ((x - 50) - 1) - 1 == 0  must canonicalize to the absolute  x == 52
        # via the full expression peephole pipeline (running to a fixpoint).
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opts = [cls(proj, proj.kb, manager) for cls in EXPR_OPTS]

        x = ailment.Expr.Register(manager.next_atom(), 0, 32)
        chain = BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [x, Const(manager.next_atom(), 50, 32)], False, bits=32)
        chain = BinaryOp(
            manager.next_atom(), BinaryOpKind.Sub, [chain, Const(manager.next_atom(), 1, 32)], False, bits=32
        )
        chain = BinaryOp(
            manager.next_atom(), BinaryOpKind.Sub, [chain, Const(manager.next_atom(), 1, 32)], False, bits=32
        )
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.CmpEQ, [chain, Const(manager.next_atom(), 0, 32)], False, bits=1
        )

        out = peephole_optimize_expr(expr, opts)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpEQ
        assert out.operands[0] == x, f"expected bare register on lhs, got {out.operands[0]}"
        assert isinstance(out.operands[1], Const) and out.operands[1].value == 52, f"expected x == 52, got {out}"

    def test_optimized_division_simplifier_keeps_width(self):
        # gcc computes `x / k` and `x % k` of a zero-extended 32-bit value with a magic multiply.
        # The Div is 32 bits wide.
        for magic, shift, divisor in [(0xCCCCCCCD, 34, 5), (0xAAAAAAAB, 33, 3), (0xD1B71759, 45, 10000)]:
            with self.subTest(divisor=divisor):
                mgr = Manager()
                x = Register(mgr.next_atom(), 16, 32)
                wide = Convert(mgr.next_atom(), 32, 64, False, x)
                mul = BinaryOp(mgr.next_atom(), BinaryOpKind.Mul, [Const(mgr.next_atom(), magic, 64), wide], False)
                shr = BinaryOp(mgr.next_atom(), BinaryOpKind.Shr, [mul, Const(mgr.next_atom(), shift, 8)], False)
                expr = Convert(mgr.next_atom(), 64, 32, False, shr)
                r = OptimizedDivisionSimplifier(None, None, mgr).optimize(expr)
                assert (
                    isinstance(r, BinaryOp) and r.op == BinaryOpKind.Div and not r.signed and r.bits == expr.bits == 32
                )
                assert r.operands[0].likes(x)
                divisor_operand = r.operands[1]
                assert isinstance(divisor_operand, Const) and divisor_operand.value == divisor
                # a 64-bit register is multiplied as it is, and nothing says that its high half is zero
                reg = Register(mgr.next_atom(), 16, 64)
                mul = BinaryOp(mgr.next_atom(), BinaryOpKind.Mul, [Const(mgr.next_atom(), magic, 64), reg], False)
                shr = BinaryOp(mgr.next_atom(), BinaryOpKind.Shr, [mul, Const(mgr.next_atom(), shift, 8)], False)
                expr = Convert(mgr.next_atom(), 64, 32, False, shr)
                assert OptimizedDivisionSimplifier(None, None, mgr).optimize(expr) is None

    def test_optimized_division_simplifier_sign_corrected_quotient_is_signed(self):
        # gcc's `x / 12` for a signed x: ((int64)x * 0x2aaaaaab >> 33) - (x >> 31)
        mgr = Manager()
        x = Register(mgr.next_atom(), 16, 32)
        mul = BinaryOp(
            mgr.next_atom(),
            BinaryOpKind.Mul,
            [Convert(mgr.next_atom(), 32, 64, True, x), Const(mgr.next_atom(), 0x2AAAAAAB, 64)],
            False,
        )
        quotient = Convert(
            mgr.next_atom(),
            64,
            32,
            False,
            BinaryOp(mgr.next_atom(), BinaryOpKind.Sar, [mul, Const(mgr.next_atom(), 33, 8)], False),
        )
        sign = BinaryOp(mgr.next_atom(), BinaryOpKind.Sar, [x, Const(mgr.next_atom(), 31, 8)], False)
        expr = BinaryOp(mgr.next_atom(), BinaryOpKind.Sub, [quotient, sign], False)
        r = OptimizedDivisionSimplifier(None, None, mgr).optimize(expr)
        assert isinstance(r, BinaryOp) and r.op == BinaryOpKind.Div and r.signed
        assert r.operands[0] == x
        assert isinstance(r.operands[1], Const) and r.operands[1].value == 12

    def test_division_rewrites_keep_the_value(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")

        def run(build, values, bits=32):
            mgr = Manager()
            x = Register(mgr.next_atom(), 16, bits)
            expr = build(mgr, x)
            out = peephole_optimize_expr(expr, [cls(proj, proj.kb, mgr) for cls in EXPR_OPTS])
            f0, f1 = _fn(expr), _fn(out)
            bad = [v for v in values if f0(v) != f1(v)]
            assert not bad, f"{expr} => {out} differs at {[hex(v) for v in bad[:3]]}"
            return out

        def c(m, v, bits=32):
            return Const(m.next_atom(), v, bits)

        def op(m, name, a, b, signed=False):
            return BinaryOp(m.next_atom(), name, [a, b], signed, bits=a.bits)

        edge = [0, 1, 6, 7, 62, 63, 620535794, 625349402, 50000000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]
        # In `(x * 7) / 7` and `(x * 7) / 63` at 32 bits the product wraps, so we cannot cancel the gcd.
        for c1, c0 in ((7, 7), (7, 63), (100, 1000)):
            run(
                lambda m, x, c1=c1, c0=c0: op(m, BinaryOpKind.Div, op(m, BinaryOpKind.Mul, x, c(m, c1)), c(m, c0)), edge
            )
            run(
                lambda m, x, c1=c1, c0=c0: op(
                    m, BinaryOpKind.Div, op(m, BinaryOpKind.Mul, x, c(m, c1)), c(m, c0), True
                ),
                edge,
            )
        # we can cancel the gcd when the multiplicand is known to be small enough
        out = run(
            lambda m, x: op(
                m,
                BinaryOpKind.Div,
                op(m, BinaryOpKind.Mul, op(m, BinaryOpKind.And, x, c(m, 0xFFFF)), c(m, 100)),
                c(m, 1000),
            ),
            edge,
        )
        assert out.op == BinaryOpKind.Div and out.operands[1].value == 10, out
        # `(x /u 7) >> 62` at 64 bits is 0, not a division by a constant that does not fit
        edge64 = [0, 7, (1 << 62) * 7, (1 << 64) - 1, 0x8000000000000000]
        out = run(
            lambda m, x: op(m, BinaryOpKind.Shr, op(m, BinaryOpKind.Div, x, c(m, 7, 64)), c(m, 62, 8)), edge64, 64
        )
        assert isinstance(out, Const) and out.value == 0, out
        out = run(lambda m, x: op(m, BinaryOpKind.Shr, op(m, BinaryOpKind.Div, x, c(m, 7, 64)), c(m, 3, 8)), edge64, 64)
        assert out.op == BinaryOpKind.Div and out.operands[1].value == 56
        # an arithmetic shift of a constant fills with its sign bit, as in `mov rax, 0x8000000000000000; cqto`
        mgr = Manager()
        opt = EagerEvaluation(proj, proj.kb, mgr)
        for value, amount, want in (
            (0x8000000000000000, 63, 0xFFFFFFFFFFFFFFFF),
            (0xF000000000000000, 4, 0xFF00000000000000),
            (0x7000000000000000, 4, 0x0700000000000000),
        ):
            out = opt.optimize(op(mgr, BinaryOpKind.Sar, c(mgr, value, 64), c(mgr, amount, 8)))
            assert isinstance(out, Const) and out.value == want, out
        out = opt.optimize(op(mgr, BinaryOpKind.Shr, c(mgr, 0x8000000000000000, 64), c(mgr, 63, 8)))
        assert isinstance(out, Const) and out.value == 1, out
        # `-1:c` is the sign extension of c. A division of `-1:c` by a sign-extended divisor is the narrow division.
        wide = op(mgr, BinaryOpKind.Concat, c(mgr, 0xFFFFFFFFFFFFFFFF, 64), c(mgr, 0x8000000000000000, 64))
        wide.bits = 128
        out = ConcatSimplifier(proj, proj.kb, mgr).optimize(wide)
        assert isinstance(out, Convert) and out.is_signed and out.operand.value == 0x8000000000000000, out
        divisor = Register(mgr.next_atom(), 16, 64)
        div = BinaryOp(
            mgr.next_atom(),
            BinaryOpKind.Div,
            [Const(mgr.next_atom(), (1 << 128) - (1 << 63), 128), Convert(mgr.next_atom(), 64, 128, True, divisor)],
            True,
            bits=128,
        )
        rrc = RemoveRedundantConversions(proj, proj.kb, mgr)
        out = rrc.optimize(Convert(mgr.next_atom(), 128, 64, False, div))
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Div and out.signed and out.bits == 64, out
        assert out.operands[0].value == 0x8000000000000000 and out.operands[1].likes(divisor)
        # a dividend that is not the extension of a 64-bit value stays wide
        div = BinaryOp(
            mgr.next_atom(),
            BinaryOpKind.Div,
            [Const(mgr.next_atom(), 1 << 63, 128), Convert(mgr.next_atom(), 64, 128, True, divisor)],
            True,
            bits=128,
        )
        assert rrc.optimize(Convert(mgr.next_atom(), 128, 64, False, div)) is None
        # `(x >> 1) >>a 2` is `x >> 3`
        run(lambda m, x: op(m, BinaryOpKind.Sar, op(m, BinaryOpKind.Shr, x, c(m, 1, 8)), c(m, 2, 8)), edge)
        run(lambda m, x: op(m, BinaryOpKind.Shr, op(m, BinaryOpKind.Shr, x, c(m, 20, 8)), c(m, 20, 8)), edge)

    def test_widened_narrow_operation_is_the_wide_one_only_without_a_carry(self):
        # `add edi, eax; movslq` gives `sext64(trunc32(a) + trunc32(b))`, which is not the 64-bit `a + b`
        proj = angr.load_shellcode(b"\x90", "AMD64")
        opt = RemoveRedundantConversions(proj, proj.kb, Manager())
        for op in (BinaryOpKind.Add, BinaryOpKind.Sub, BinaryOpKind.Mul):
            mgr = Manager()
            a = Register(mgr.next_atom(), 16, 64)
            b = Convert(mgr.next_atom(), 32, 64, False, Register(mgr.next_atom(), 24, 32))
            narrow = BinaryOp(
                mgr.next_atom(),
                op,
                [Convert(mgr.next_atom(), 64, 32, False, a), Convert(mgr.next_atom(), 64, 32, False, b)],
                False,
                bits=32,
            )
            expr = Convert(mgr.next_atom(), 32, 64, True, narrow)
            assert opt.optimize(expr) is None, op
            # the 32-bit sum, difference and product of sign-extended bytes equal the 64-bit ones
            a8 = Convert(mgr.next_atom(), 8, 64, True, Register(mgr.next_atom(), 16, 8))
            narrow = BinaryOp(
                mgr.next_atom(),
                op,
                [Convert(mgr.next_atom(), 64, 32, False, a8), Convert(mgr.next_atom(), 64, 32, False, a8)],
                False,
                bits=32,
            )
            out = opt.optimize(Convert(mgr.next_atom(), 32, 64, True, narrow))
            assert isinstance(out, BinaryOp) and out.op == op and out.bits == 64, (op, out)
        # the 32-bit sum and product of zero-extended 16-bit values cannot carry
        mgr = Manager()
        a = Convert(mgr.next_atom(), 16, 64, False, Register(mgr.next_atom(), 16, 16))
        for op in (BinaryOpKind.Add, BinaryOpKind.Mul):
            narrow = BinaryOp(
                mgr.next_atom(),
                op,
                [Convert(mgr.next_atom(), 64, 32, False, a), Convert(mgr.next_atom(), 64, 32, False, a)],
                False,
                bits=32,
            )
            out = opt.optimize(Convert(mgr.next_atom(), 32, 64, False, narrow))
            assert isinstance(out, BinaryOp) and out.op == op and out.bits == 64, (op, out)
            f0, f1 = _fn(Convert(mgr.next_atom(), 32, 64, False, narrow)), _fn(out)
            assert all(f0(v) == f1(v) for v in (0, 1, 0x7FFF, 0x8000, 0xFFFF))

    def test_sum_under_an_extension_keeps_its_width(self):
        # `movsx eax, byte; add eax, 241`
        # `sext(x) + 241` at 32 bits is not `sext(x + 241)` at 8 bits.
        proj = angr.load_shellcode(b"\x90", "AMD64")
        for signed, op, const in (
            (True, BinaryOpKind.Add, 241),
            (False, BinaryOpKind.Add, 128),
            (True, BinaryOpKind.Sub, 48),
            (False, BinaryOpKind.Sub, 1),
        ):
            mgr = Manager()
            x = Register(mgr.next_atom(), 16, 8)
            wide = Convert(mgr.next_atom(), 8, 32, signed, x)
            expr = BinaryOp(mgr.next_atom(), op, [wide, Const(mgr.next_atom(), const, 32)], False, bits=32)
            out = peephole_optimize_expr(expr, [cls(proj, proj.kb, mgr) for cls in EXPR_OPTS])

            def value(e, v):
                if isinstance(e, Register):
                    return v & 0xFF
                if isinstance(e, Const):
                    return e.value & ((1 << e.bits) - 1)
                if isinstance(e, Convert):
                    r = value(e.operand, v)
                    if e.to_bits > e.from_bits and e.is_signed and r >> (e.from_bits - 1):
                        r -= 1 << e.from_bits
                    return r & ((1 << e.to_bits) - 1)
                a, b = (value(o, v) for o in e.operands)
                return (a + b if e.op == BinaryOpKind.Add else a - b) & ((1 << e.bits) - 1)

            bad = [v for v in range(256) if value(out, v) != value(expr, v)]
            assert not bad, f"{expr} => {out} differs at {bad[:4]}"

    def test_narrowed_division_takes_its_signedness_from_the_extensions(self):
        # `cdq; idiv` gives `Conv(64->32, sext(a) /s sext(b))`, which is `a /s b` whether or not the truncation is
        # flagged as signed.
        proj = angr.load_shellcode(b"\x90", "AMD64")
        mgr = Manager()
        opt = RemoveRedundantConversions(proj, proj.kb, mgr)
        a = Register(mgr.next_atom(), 16, 32)
        b = Register(mgr.next_atom(), 24, 32)

        def narrowed(op, a_signed, b_signed, wide_signed):
            wide = BinaryOp(
                mgr.next_atom(),
                op,
                [Convert(mgr.next_atom(), 32, 64, a_signed, a), Convert(mgr.next_atom(), 32, 64, b_signed, b)],
                wide_signed,
                bits=64,
            )
            return opt.optimize(Convert(mgr.next_atom(), 64, 32, False, wide))

        for op in (BinaryOpKind.Div, BinaryOpKind.Mod):
            r = narrowed(op, True, True, True)
            assert isinstance(r, BinaryOp) and r.op == op and r.bits == 32 and r.signed
            r = narrowed(op, False, False, False)
            assert isinstance(r, BinaryOp) and r.op == op and r.bits == 32 and not r.signed
            # differently extended operands or an unsigned division of sign-extended operands is not a 32-bit division
            assert narrowed(op, True, False, True) is None
            assert narrowed(op, True, True, False) is None
        r = narrowed(BinaryOpKind.Add, True, False, False)
        assert isinstance(r, BinaryOp) and r.op == BinaryOpKind.Add and r.bits == 32

    def test_remove_redundant_shifts_preserves_sign_extension(self):
        # (x << N) Sar N is a sign-extension of the low (bits - N) bits and must NOT be turned into a
        # zero-extending bitmask. Regression test for the simplifier dropping the sign bit, decompiling
        # `(int)(x << 20) >> 20` (sign-extend the low 12 bits) into the wrong `x & 0xfff` (zero-extend).
        mgr = Manager()

        # Arithmetic shift, standard resulting width (32 - 16 = 16): sign-extend via a *signed* outer Convert.
        x = Register(mgr.next_atom(), 16, 32)
        shl = BinaryOp(mgr.next_atom(), BinaryOpKind.Shl, [x, Const(mgr.next_atom(), 16, 8)], False, bits=32)
        sar = BinaryOp(mgr.next_atom(), BinaryOpKind.Sar, [shl, Const(mgr.next_atom(), 16, 8)], True, bits=32)
        r = RemoveRedundantShifts(None, None, mgr).optimize(sar)
        assert isinstance(r, Convert)
        assert r.from_bits == 16 and r.to_bits == 32
        assert r.is_signed is True  # the outer conversion MUST sign-extend (not zero-extend)
        assert isinstance(r.operand, Convert) and r.operand.from_bits == 32 and r.operand.to_bits == 16

        # Arithmetic shift, non-standard resulting width (32 - 20 = 12): leave the Sar/Shl pair intact rather
        # than emit a zero-extend mask that would silently drop the sign bit (12 bits has no clean C type).
        x = Register(mgr.next_atom(), 16, 32)
        shl = BinaryOp(mgr.next_atom(), BinaryOpKind.Shl, [x, Const(mgr.next_atom(), 20, 8)], False, bits=32)
        sar = BinaryOp(mgr.next_atom(), BinaryOpKind.Sar, [shl, Const(mgr.next_atom(), 20, 8)], True, bits=32)
        r = RemoveRedundantShifts(None, None, mgr).optimize(sar)
        assert r is None

        # Logical shift (Shr): the low-bit *zero*-extension is correct for any width -> unsigned outer Convert.
        x = Register(mgr.next_atom(), 16, 32)
        shl = BinaryOp(mgr.next_atom(), BinaryOpKind.Shl, [x, Const(mgr.next_atom(), 20, 8)], False, bits=32)
        shr = BinaryOp(mgr.next_atom(), BinaryOpKind.Shr, [shl, Const(mgr.next_atom(), 20, 8)], False, bits=32)
        r = RemoveRedundantShifts(None, None, mgr).optimize(shr)
        assert isinstance(r, Convert)
        assert r.from_bits == 12 and r.to_bits == 32
        assert r.is_signed is False  # zero-extend

    def test_bswap32_intrinsic_name(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = Bswap(proj, proj.kb, manager)

        # (Conv(64->32, x) << 0x18) |
        #   ((Conv(64->32, x) << 8) & 0xff0000) |
        #   ((Conv(64->32, x) >> 8) & 0xff00) |
        #   ((Conv(64->32, x) >> 0x18) & 0xff)
        # => __builtin_bswap32(Conv(64->32, x))
        conv = Convert(manager.next_atom(), 64, 32, False, Register(manager.next_atom(), 16, 64))
        p0 = BinaryOp(
            manager.next_atom(), BinaryOpKind.Shl, [conv, Const(manager.next_atom(), 0x18, 8)], False, bits=32
        )
        p1 = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.And,
            [
                BinaryOp(
                    manager.next_atom(), BinaryOpKind.Shl, [conv, Const(manager.next_atom(), 8, 8)], False, bits=32
                ),
                Const(manager.next_atom(), 0xFF0000, 32),
            ],
            False,
            bits=32,
        )
        p2 = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.And,
            [
                BinaryOp(
                    manager.next_atom(), BinaryOpKind.Shr, [conv, Const(manager.next_atom(), 8, 8)], False, bits=32
                ),
                Const(manager.next_atom(), 0xFF00, 32),
            ],
            False,
            bits=32,
        )
        p3 = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.And,
            [
                BinaryOp(
                    manager.next_atom(), BinaryOpKind.Shr, [conv, Const(manager.next_atom(), 0x18, 8)], False, bits=32
                ),
                Const(manager.next_atom(), 0xFF, 32),
            ],
            False,
            bits=32,
        )
        expr = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Or,
            [
                p0,
                BinaryOp(
                    manager.next_atom(),
                    BinaryOpKind.Or,
                    [p1, BinaryOp(manager.next_atom(), BinaryOpKind.Or, [p2, p3], False, bits=32)],
                    False,
                    bits=32,
                ),
            ],
            False,
            bits=32,
        )

        out = opt.optimize(expr)
        assert isinstance(out, Call)
        assert out.target == "__builtin_bswap32"
        assert len(out.args) == 1 and out.args[0].likes(conv)
        assert out.bits == 32

    def test_bswap16_intrinsic_name(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = Bswap(proj, proj.kb, manager)

        # ((((Conv(16->32, a) << 8) & 0xff00ff00) | ((Conv(16->32, a) >> 8) & 0xff00ff)) & 0xffff)
        # => __builtin_bswap16(a)
        reg = Register(manager.next_atom(), 16, 16)
        shl = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Shl,
            [Convert(manager.next_atom(), 16, 32, False, reg), Const(manager.next_atom(), 8, 8)],
            False,
            bits=32,
        )
        shr = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Shr,
            [Convert(manager.next_atom(), 16, 32, False, reg), Const(manager.next_atom(), 8, 8)],
            False,
            bits=32,
        )
        inner = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Or,
            [
                BinaryOp(
                    manager.next_atom(),
                    BinaryOpKind.And,
                    [shl, Const(manager.next_atom(), 0xFF00FF00, 32)],
                    False,
                    bits=32,
                ),
                BinaryOp(
                    manager.next_atom(),
                    BinaryOpKind.And,
                    [shr, Const(manager.next_atom(), 0x00FF00FF, 32)],
                    False,
                    bits=32,
                ),
            ],
            False,
            bits=32,
        )
        expr = BinaryOp(
            manager.next_atom(), BinaryOpKind.And, [inner, Const(manager.next_atom(), 0xFFFF, 32)], False, bits=32
        )

        out = opt.optimize(expr)
        assert isinstance(out, Call)
        assert out.target == "__builtin_bswap16"
        assert len(out.args) == 1 and out.args[0].likes(reg)

    def test_bitwise_inserts(self):
        manager = Manager()
        opt = SimplifyBitwiseInserts(None, None, manager)

        # Insert(a, 0<64>, (Extract(8, a, 0<8>) Or 44570<16>)) => a Or 44570<16>
        expr = Insert(
            manager.next_atom(),
            Register(manager.next_atom(), 0, 64),
            Const(manager.next_atom(), 0, 64),
            BinaryOp(
                manager.next_atom(),
                BinaryOpKind.Or,
                [
                    Extract(
                        manager.next_atom(),
                        8,
                        Register(manager.next_atom(), 0, 64),
                        Const(manager.next_atom(), 0, 8),
                        "Iend_LE",
                    ),
                    Const(manager.next_atom(), 44570, 16),
                ],
                False,
            ),
            "Iend_LE",
        )
        out = opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Or
        assert isinstance(out.operands[0], Register) and out.operands[0].bits == 64
        assert isinstance(out.operands[1], Const) and out.operands[1].value == 44570 and out.operands[1].bits == 64

        # Insert(Conv(8->64, a), 0<64>, (Conv(8->16, a) Or 44570<16>))
        #   => Conv(8->64, a) Or 44570<16>
        expr = Insert(
            manager.next_atom(),
            Convert(manager.next_atom(), 8, 64, False, Register(manager.next_atom(), 0, 8)),
            Const(manager.next_atom(), 0, 64),
            BinaryOp(
                manager.next_atom(),
                BinaryOpKind.Or,
                [
                    Convert(manager.next_atom(), 8, 16, False, Register(manager.next_atom(), 0, 8)),
                    Const(manager.next_atom(), 44570, 16),
                ],
                False,
            ),
            "Iend_LE",
        )
        out = opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Or
        assert isinstance(out.operands[0], Convert) and out.operands[0].operand.likes(
            Register(manager.next_atom(), 0, 8)
        )
        assert isinstance(out.operands[1], Const) and out.operands[1].value == 44570 and out.operands[1].bits == 64

        # Keep aggregate Inserts intact: lowering this shape to an oversized scalar Convert makes it impossible for
        # structured code generation to render the partial stack write.
        low = VirtualVariable(manager.next_atom(), 1, 32, VirtualVariableCategory.STACK, oident=-8)
        other = VirtualVariable(manager.next_atom(), 2, 32, VirtualVariableCategory.REGISTER, oident=16)

        def aggregate_insert(bits: int) -> Insert:
            return Insert(
                manager.next_atom(),
                BinaryOp(
                    manager.next_atom(),
                    BinaryOpKind.Concat,
                    [low, Const(manager.next_atom(), 0, bits - low.bits)],
                    False,
                    bits=bits,
                ),
                Const(manager.next_atom(), 0, 64),
                BinaryOp(manager.next_atom(), BinaryOpKind.Xor, [low, other], False, bits=32),
                "Iend_LE",
            )

        out = opt.optimize(aggregate_insert(512))
        assert isinstance(out, Convert) and out.from_bits == 32 and out.to_bits == 512
        for bits in (544, 608, 768, 3072):
            with self.subTest(bits=bits):
                assert opt.optimize(aggregate_insert(bits)) is None


class TestExtractOffsetIsNotATruncation(unittest.TestCase):
    """An Extract at a non-zero offset is a slice, not a truncation.

    On x86 ``test $0x20,%ah`` lifts to an 8-bit Extract at byte offset 1 of the
    full register. Rules written for truncating Converts used to be applied to
    it with the offset dropped, so the test came out as one of ``%al``, which
    is how every glibc ctype macro compiled by gcc (isspace, isdigit, isalpha,
    ...) decompiled to the wrong bit, with no diagnostic anywhere.
    """

    def _proj(self):
        return angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)

    def test_remove_noop_conversions_keeps_a_high_slice(self):
        proj = self._proj()
        manager = Manager()
        # Extract(8 bits @ byte 1, Conv(16->64, x)): the shape `movzwl; test %ah` makes
        inner = Convert(
            manager.next_atom(),
            16,
            64,
            False,
            VirtualVariable(manager.next_atom(), 1, 16, VirtualVariableCategory.REGISTER),
        )
        opt = RemoveNoopConversions(proj, proj.kb, manager, 0)

        high = Extract(manager.next_atom(), 8, inner, Const(manager.next_atom(), 1, 64), archinfo.Endness.LE)
        assert opt.optimize(high) is None, "an Extract at byte 1 is not a truncation"

        # the least-significant slice still simplifies, as before
        low = Extract(manager.next_atom(), 8, inner, Const(manager.next_atom(), 0, 64), archinfo.Endness.LE)
        assert opt.optimize(low) is not None

    def test_const_conversions_keep_a_high_slice(self):
        proj = self._proj()
        manager = Manager()
        base = Const(manager.next_atom(), 0x2000, 64)
        opt = EvaluateConstConversions(proj, proj.kb, manager, 0)

        high = Extract(manager.next_atom(), 8, base, Const(manager.next_atom(), 1, 64), archinfo.Endness.LE)
        optimized = opt.optimize(high)
        assert isinstance(optimized, Const) and optimized.value == 0x20, "0x2000 sliced at byte 1 is 0x20, not 0x00"

        low = Extract(manager.next_atom(), 8, base, Const(manager.next_atom(), 0, 64), archinfo.Endness.LE)
        optimized = opt.optimize(low)
        assert isinstance(optimized, Const) and optimized.value == 0


class TestPeepholeBlockContextFixpoint(unittest.TestCase):
    """
    Statements that BlockSimplifier judged to be at peephole fixpoint get flagged (``Statement.peephole_optimized``)
    and are skipped by later peephole passes. Expression optimizers that look at *other* statements of the block
    (via ``PeepholeOptimizationExprBase.find_definition``) may start matching once their neighborhood changes, so
    flagging a statement they did not match is only correct if they are re-run afterwards.
    """

    @staticmethod
    def _vvar(varid: int, bits: int) -> VirtualVariable:
        return VirtualVariable(varid, varid, bits, VirtualVariableCategory.REGISTER, oident=varid * 8)

    @staticmethod
    def _unfolded_31(manager: Manager) -> BinaryOp:
        # 0x10 + 0xf, which EagerEvaluation folds to 0x1f. The expression walker writes its rewrites back to the
        # block only when the whole block has been walked, so the *consumer* statement still sees the unfolded
        # definition during the first pass and only sees the folded one on the second pass.
        return BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Add,
            [Const(manager.next_atom(), 0x10, 8), Const(manager.next_atom(), 0xF, 8)],
            False,
        )

    def test_concat_simplifier_reruns_after_its_definition_changes(self):
        # vvar_10 = vvar_5 >>s 0x1f
        # vvar_11 = vvar_10 CONCAT vvar_5   =>   vvar_11 = Conv(32->s64, vvar_5)
        manager = Manager()
        v5 = self._vvar(5, 32)
        v10 = self._vvar(10, 32)
        v11 = self._vvar(11, 64)
        stmt0 = Assignment(
            manager.next_atom(),
            v10,
            BinaryOp(manager.next_atom(), BinaryOpKind.Sar, [v5, self._unfolded_31(manager)], False, bits=32),
            ins_addr=0x400000,
        )
        stmt1 = Assignment(
            manager.next_atom(),
            v11,
            BinaryOp(manager.next_atom(), BinaryOpKind.Concat, [v10, v5], False, bits=64),
            ins_addr=0x400004,
        )
        block = Block(0x400000, 8, statements=[stmt0, stmt1])

        proj = angr.load_shellcode(b"\x90", "AMD64")
        simp = BlockSimplifier(proj, block, manager, peephole_optimizations=[ConcatSimplifier, EagerEvaluation])
        result = simp.result_block
        assert result is not None

        assert isinstance(result.statements[1], Assignment)
        src = result.statements[1].src
        assert isinstance(src, Convert), f"Concat was not simplified:\n{result.dbg_repr()}"
        assert src.from_bits == 32
        assert src.to_bits == 64
        assert src.is_signed is True
        assert src.operand.likes(v5)

    def test_concat_simplifier_reaches_fixpoint_without_a_variable_high_part(self):
        manager = Manager()
        v5 = self._vvar(5, 32)
        v10 = self._vvar(10, 32)
        proj = angr.load_shellcode(b"\x90", "AMD64")

        for high, optimized in ((Const(manager.next_atom(), 0x1234, 32), True), (v10, False)):
            stmt = Assignment(
                manager.next_atom(),
                self._vvar(11, 64),
                BinaryOp(manager.next_atom(), BinaryOpKind.Concat, [high, v5], False, bits=64),
                ins_addr=0x400000,
            )
            block = Block(0x400000, 4, statements=[stmt])
            simp = BlockSimplifier(proj, block, manager, peephole_optimizations=[ConcatSimplifier])
            result = simp.result_block
            assert result is not None

            # only a variable high part may have a definition in the preceding statement
            assert result.statements[0] is stmt
            assert stmt.peephole_optimized is optimized

    def test_sar_to_signed_div_reruns_after_its_definition_changes(self):
        # vvar_10 = ((vvar_5 >> 0x1f) == 1) ? (vvar_5 + 3) : vvar_5
        # vvar_11 = vvar_10 >>s 2   =>   vvar_11 = vvar_5 /s 4
        manager = Manager()
        v5 = self._vvar(5, 32)
        v10 = self._vvar(10, 32)
        v11 = self._vvar(11, 32)
        cond = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.CmpEQ,
            [
                BinaryOp(manager.next_atom(), BinaryOpKind.Shr, [v5, self._unfolded_31(manager)], False, bits=32),
                Const(manager.next_atom(), 1, 32),
            ],
            False,
            bits=1,
        )
        ite = ITE(
            manager.next_atom(),
            cond,
            BinaryOp(
                manager.next_atom(), BinaryOpKind.Add, [v5, Const(manager.next_atom(), 3, 32)], False, bits=32
            ),  # iftrue
            v5,  # iffalse
            bits=32,
        )
        stmt0 = Assignment(manager.next_atom(), v10, ite, ins_addr=0x400000)
        stmt1 = Assignment(
            manager.next_atom(),
            v11,
            BinaryOp(manager.next_atom(), BinaryOpKind.Sar, [v10, Const(manager.next_atom(), 2, 8)], False, bits=32),
            ins_addr=0x400004,
        )
        block = Block(0x400000, 8, statements=[stmt0, stmt1])

        proj = angr.load_shellcode(b"\x90", "AMD64")
        simp = BlockSimplifier(proj, block, manager, peephole_optimizations=[SarToSignedDiv, EagerEvaluation])
        result = simp.result_block
        assert result is not None

        assert isinstance(result.statements[1], Assignment)
        src = result.statements[1].src
        assert isinstance(src, BinaryOp) and src.op == BinaryOpKind.Div, f"Sar was not rewritten:\n{result.dbg_repr()}"
        assert src.signed is True
        assert src.operands[0].likes(v5)
        assert isinstance(src.operands[1], Const) and src.operands[1].value == 4

    def test_cmpf_flag_tests(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = CmpFFlagTests(proj, proj.kb, manager)

        def c(v, bits=32):
            return Const(manager.next_atom(), v, bits)

        x = Register(manager.next_atom(), 224, 64)
        cmpf = BinaryOp(manager.next_atom(), BinaryOpKind.CmpF, [x, c(0, 64)], False, bits=32)
        # ucomisd + jbe: (CmpF & 69 | (CmpF & 69) >> 6) & 1 == 1 holds for unordered, less and equal
        masked = BinaryOp(manager.next_atom(), BinaryOpKind.And, [cmpf, c(69)], False, bits=32)
        shifted = BinaryOp(manager.next_atom(), BinaryOpKind.Shr, [masked, c(6, 8)], False, bits=32)
        test = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.And,
            [BinaryOp(manager.next_atom(), BinaryOpKind.Or, [masked, shifted], False, bits=32), c(1)],
            False,
            bits=32,
        )
        out = opt.optimize(BinaryOp(manager.next_atom(), BinaryOpKind.CmpEQ, [test, c(1)], False, bits=1))
        assert isinstance(out, UnaryOp) and out.op == UnaryOpKind.Not
        inner = out.operand
        assert isinstance(inner, BinaryOp) and inner.op == BinaryOpKind.CmpGTF
        assert inner.operands[0].likes(x)

        # ucomisd + jb: CmpF & 1 == 0 is "not (unordered or less)" -> a >= b
        bit0 = BinaryOp(manager.next_atom(), BinaryOpKind.And, [cmpf, c(1)], False, bits=32)
        out = opt.optimize(BinaryOp(manager.next_atom(), BinaryOpKind.CmpEQ, [bit0, c(0)], False, bits=1))
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpGEF

        # a test that is not a function of the CmpF outcome alone is left alone
        other = BinaryOp(
            manager.next_atom(), BinaryOpKind.And, [cmpf, Register(manager.next_atom(), 16, 32)], False, bits=32
        )
        assert opt.optimize(BinaryOp(manager.next_atom(), BinaryOpKind.CmpEQ, [other, c(0)], False, bits=1)) is None

    def test_arm_cmpf_flag_tests(self):
        proj = angr.load_shellcode(b"\x00\xbf", "ARMCortexM")
        manager = Manager()
        opt = ARMCmpF(proj, proj.kb, manager)

        def c(v, bits=32):
            return Const(manager.next_atom(), v, bits)

        def fp_cmp(op, a, b):
            return BinaryOp(manager.next_atom(), op, [a, b], False, bits=1)

        x = Register(manager.next_atom(), 128, 32)
        y = Register(manager.next_atom(), 132, 32)
        # Z | (N ^ V) of a vcmp, after its flag bits became separate comparisons
        flags = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Or,
            [
                fp_cmp(BinaryOpKind.CmpEQF, x, y),
                BinaryOp(
                    manager.next_atom(),
                    BinaryOpKind.Xor,
                    [fp_cmp(BinaryOpKind.CmpLTF, x, y), fp_cmp(BinaryOpKind.CmpUN, x, y)],
                    False,
                    bits=1,
                ),
            ],
            False,
            bits=1,
        )
        out = opt.optimize(flags)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpLEF
        assert out.operands[0].likes(x) and out.operands[1].likes(y)

        # the operands may be widened to double and the constant spelled as float bits (255.0f)
        x64 = Convert(manager.next_atom(), 32, 64, False, x, from_type=Convert.TYPE_FP, to_type=Convert.TYPE_FP)
        mixed = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Or,
            [fp_cmp(BinaryOpKind.CmpLTF, x, c(0x437F0000)), fp_cmp(BinaryOpKind.CmpEQF, x64, c(255.0, 64))],
            False,
            bits=1,
        )
        out = opt.optimize(mixed)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpLEF

        # bls: C clear or Z set, as rewritten from armg_calculate_condition(LS | COPY)
        lt_or_eq = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.LogicalOr,
            [fp_cmp(BinaryOpKind.CmpLTF, x, y), fp_cmp(BinaryOpKind.CmpEQF, x, y)],
            False,
            bits=1,
        )
        out = opt.optimize(lt_or_eq)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpLEF

        # an explicit NaN test cannot be folded into an ordered comparison
        nan_or_lt = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.LogicalOr,
            [fp_cmp(BinaryOpKind.CmpUN, x, y), fp_cmp(BinaryOpKind.CmpLTF, x, y)],
            False,
            bits=1,
        )
        assert opt.optimize(nan_or_lt) is None

    def test_arm_cmpf_flag_tests_cross_block(self):
        # vcmp in one block, vmrs + bls in a successor: the FPSCR definition is in another block and uses Tmps of it
        proj = angr.load_shellcode(b"\x00\xbf", "ARMCortexM")
        manager = Manager()
        opt = ARMCmpF(proj, proj.kb, manager)

        def c(v, bits=32):
            return Const(manager.next_atom(), v, bits)

        def binop(op, a, b, bits=32):
            return BinaryOp(manager.next_atom(), op, [a, b], False, bits=bits)

        def vvar(varid, reg):
            return VirtualVariable(manager.next_atom(), varid, 32, VirtualVariableCategory.REGISTER, oident=reg)

        def tmp(i):
            return Tmp(manager.next_atom(), i, 32)

        regs = proj.arch.registers
        x, y = vvar(1, regs["s0"][0]), vvar(2, regs["s1"][0])
        fpscr_old, fpscr, cc_dep1 = vvar(3, regs["fpscr"][0]), vvar(4, regs["fpscr"][0]), vvar(5, regs["cc_dep1"][0])

        def fpscr_def_block(addr, cmp_a, cmp_b):
            # the VEX lowering of vcmp: FPSCR = (FPSCR & 0x0fffffff) | nzcv(CmpF(a, b)) << 28
            cmpf = BinaryOp(manager.next_atom(), BinaryOpKind.CmpF, [cmp_a, cmp_b], False, bits=32)
            ix = binop(
                BinaryOpKind.Or,
                binop(BinaryOpKind.And, binop(BinaryOpKind.Shr, tmp(0), c(5, 8)), c(3)),
                binop(BinaryOpKind.And, tmp(0), c(1)),
            )
            term_l = binop(
                BinaryOpKind.Add,
                binop(
                    BinaryOpKind.Shr,
                    binop(
                        BinaryOpKind.Sub, binop(BinaryOpKind.Shl, binop(BinaryOpKind.Xor, tmp(1), c(1)), c(30, 8)), c(1)
                    ),
                    c(29, 8),
                ),
                c(1),
            )
            term_r = binop(
                BinaryOpKind.And, binop(BinaryOpKind.And, tmp(1), binop(BinaryOpKind.Shr, tmp(1), c(1, 8))), c(1)
            )
            nzcv = binop(BinaryOpKind.Shl, binop(BinaryOpKind.Sub, tmp(2), tmp(3)), c(28, 8))
            new_fpscr = binop(BinaryOpKind.Or, binop(BinaryOpKind.And, fpscr_old, c(0x0FFFFFFF)), tmp(4))
            stmts = [
                Assignment(manager.next_atom(), tmp(0), cmpf),
                Assignment(manager.next_atom(), tmp(1), ix),
                Assignment(manager.next_atom(), tmp(2), term_l),
                Assignment(manager.next_atom(), tmp(3), term_r),
                Assignment(manager.next_atom(), tmp(4), nzcv),
                Assignment(manager.next_atom(), fpscr, new_fpscr),
            ]
            return Block(addr, 4, statements=[*stmts])

        block_a = fpscr_def_block(0x1000, x, y)
        # vmrs APSR_nzcv, fpscr; the LS test as the ccall rewriter spells it: C clear or Z set
        block_b = Block(
            0x2000,
            4,
            statements=[Assignment(manager.next_atom(), cc_dep1, binop(BinaryOpKind.And, fpscr, c(0xF0000000)))],
        )
        ls = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.LogicalOr,
            [
                binop(BinaryOpKind.CmpEQ, binop(BinaryOpKind.And, cc_dep1, c(1 << 29)), c(0), bits=1),
                binop(BinaryOpKind.CmpNE, binop(BinaryOpKind.And, cc_dep1, c(1 << 30)), c(0), bits=1),
            ],
            False,
            bits=1,
        )
        graph = networkx.DiGraph()
        graph.add_edge(block_a, block_b)

        # block-local definitions alone cannot see the vcmp
        assert opt.optimize(ls, block=block_b, block_defs=BlockDefs(block_b.statements)) is None
        defs = BlockDefs(block_b.statements, all_defs=GraphVVarDefs(graph))
        out = opt.optimize(ls, block=block_b, block_defs=defs)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.CmpLEF
        assert out.operands[0].likes(x) and out.operands[1].likes(y)

        # a second definition of the FPSCR vvar (out of SSA) must not be looked through
        graph.add_edge(block_b, fpscr_def_block(0x3000, y, x))
        assert (
            opt.optimize(ls, block=block_b, block_defs=BlockDefs(block_b.statements, all_defs=GraphVVarDefs(graph)))
            is None
        )

        # a load in the compare operands is only meaningful where it was evaluated
        graph = networkx.DiGraph()
        graph.add_edge(fpscr_def_block(0x1000, Load(manager.next_atom(), x, 4, "Iend_LE"), y), block_b)
        assert (
            opt.optimize(ls, block=block_b, block_defs=BlockDefs(block_b.statements, all_defs=GraphVVarDefs(graph)))
            is None
        )

    def test_magic_division(self):
        proj = angr.load_shellcode(b"\x90", "AMD64")
        manager = Manager()
        opt = MagicDivisionSimplifier(proj, proj.kb, manager)

        def c(v, bits=64):
            return Const(manager.next_atom(), v, bits)

        def signed_div10(magic):
            # ((x + hi(M * x)) >>a 3) - (x >>a 63), as Go emits for x / 10
            x = Register(manager.next_atom(), 16, 64)
            mull = BinaryOp(manager.next_atom(), BinaryOpKind.Mull, [c(magic), x], True, bits=128)
            hi = Convert(
                manager.next_atom(),
                128,
                64,
                False,
                BinaryOp(manager.next_atom(), BinaryOpKind.Shr, [mull, c(64, 8)], False, bits=128),
            )
            add = BinaryOp(manager.next_atom(), BinaryOpKind.Add, [hi, x], False, bits=64)
            q = BinaryOp(manager.next_atom(), BinaryOpKind.Sar, [add, c(3, 8)], True, bits=64)
            sign = BinaryOp(manager.next_atom(), BinaryOpKind.Sar, [x, c(63, 8)], True, bits=64)
            return x, BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [q, sign], False, bits=64)

        magic_opt = OptimizedDivisionSimplifier(proj, proj.kb, manager)
        x, expr = signed_div10(0xCCCCCCCCCCCCCCCD)
        out = magic_opt.optimize(expr)
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Div and out.signed
        assert out.operands[0].likes(x) and out.operands[1].value == 10
        # a wrong magic number is not a division
        _, expr = signed_div10(0xCCCCCCCCCCCCCCCB)
        assert magic_opt.optimize(expr) is None

        # (x + ((x >>a 63) >> 62)) >>a 2  =>  x /s 4
        x = Register(manager.next_atom(), 16, 64)
        bias = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.Shr,
            [BinaryOp(manager.next_atom(), BinaryOpKind.Sar, [x, c(63, 8)], True, bits=64), c(62, 8)],
            False,
            bits=64,
        )
        add = BinaryOp(manager.next_atom(), BinaryOpKind.Add, [x, bias], False, bits=64)
        out = opt.optimize(BinaryOp(manager.next_atom(), BinaryOpKind.Sar, [add, c(2, 8)], True, bits=64))
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Div and out.signed and out.operands[1].value == 4
        # x - ((x + bias) & -4)  =>  x %s 4
        masked = BinaryOp(manager.next_atom(), BinaryOpKind.And, [add, c(0xFFFFFFFFFFFFFFFC)], False, bits=64)
        out = opt.optimize(BinaryOp(manager.next_atom(), BinaryOpKind.Sub, [x, masked], False, bits=64))
        assert isinstance(out, BinaryOp) and out.op == BinaryOpKind.Mod and out.signed and out.operands[1].value == 4
        # a mismatched bias shift is not a division
        add = BinaryOp(manager.next_atom(), BinaryOpKind.Add, [x, bias], False, bits=64)
        assert opt.optimize(BinaryOp(manager.next_atom(), BinaryOpKind.Sar, [add, c(3, 8)], True, bits=64)) is None


class TestRemoveRedundantITEBranches(unittest.TestCase):
    """ITE(cond, a, ITE(!cond, b, c)) only collapses when the inner condition really negates the outer one."""

    @staticmethod
    def _nested_ite(outer_signed: bool, inner_signed: bool) -> ITE:
        a, b = Register(None, 0, 32), Register(None, 8, 32)
        outer = BinaryOp(None, BinaryOpKind.CmpLT, [a, b], outer_signed, bits=1)
        inner = BinaryOp(None, BinaryOpKind.CmpGE, [a, b], inner_signed, bits=1)
        x, y, z = (Const(None, v, 32) for v in (1, 2, 3))
        return ITE(None, outer, x, ITE(None, inner, y, z))

    def test_matching_signedness_is_collapsed(self):
        opt = RemoveRedundantITEBranches(None, None, Manager())
        for signed in (False, True):
            result = opt.optimize(self._nested_ite(signed, signed))
            assert isinstance(result, ITE) and not isinstance(result.iffalse, ITE)

    def test_swapped_operands_are_collapsed(self):
        # 0 <= a ? x : (a < 0 ? y : z)
        a, zero = Register(None, 0, 32), Const(None, 0, 32)
        x, y, z = (Const(None, v, 32) for v in (1, 2, 3))
        opt = RemoveRedundantITEBranches(None, None, Manager())
        for inner_op, collapsed in ((BinaryOpKind.CmpLT, True), (BinaryOpKind.CmpLE, False)):
            outer = BinaryOp(None, BinaryOpKind.CmpLE, [zero, a], True, bits=1)
            inner = BinaryOp(None, inner_op, [a, zero], True, bits=1)
            result = opt.optimize(ITE(None, outer, x, ITE(None, inner, y, z)))
            assert (result is not None) is collapsed
            assert result is None or (isinstance(result, ITE) and result.iffalse.likes(y))

    def test_mixed_signedness_is_left_alone(self):
        opt = RemoveRedundantITEBranches(None, None, Manager())
        assert opt.optimize(self._nested_ite(True, False)) is None
        assert opt.optimize(self._nested_ite(False, True)) is None


if __name__ == "__main__":
    unittest.main()
