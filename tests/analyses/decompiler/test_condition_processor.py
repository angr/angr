#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import unittest
from unittest import TestCase
from unittest.mock import patch

import archinfo
import networkx

import angr
from angr import ailment, claripy
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    Convert,
    Extract,
    Load,
    StackBaseOffset,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import ConditionalJump, Jump, Return
from angr.analyses.decompiler import condition_processor as cp_mod
from angr.analyses.decompiler.condition_processor import ConditionProcessor
from angr.analyses.decompiler.structurer_nodes import ConditionNode, SequenceNode
from angr.analyses.decompiler.utils import peephole_optimize_expr
from tests.common import bin_location


def _vvar(idx, bits, oident):
    return VirtualVariable(idx, idx, bits, VirtualVariableCategory.REGISTER, oident=oident)


def _eval(e, env: dict[int, int]) -> int:
    """Evaluate an integer AIL expression. `env` maps the varid of each variable to its value."""
    mask = (1 << e.bits) - 1
    if isinstance(e, Const):
        return int(e.value) & mask
    if isinstance(e, ailment.Expr.VirtualVariable):
        return env[e.varid]
    if isinstance(e, Convert):
        assert not e.is_signed
        return _eval(e.operand, env) & mask
    if isinstance(e, ailment.Expr.UnaryOp):
        v = _eval(e.operand, env)
        return {UnaryOpKind.Not: int(v == 0), UnaryOpKind.BitwiseNeg: ~v & mask}[e.op]
    assert isinstance(e, BinaryOp), e
    a, b = (_eval(o, env) for o in e.operands)
    return {
        BinaryOpKind.Shr: lambda: a >> b,
        BinaryOpKind.And: lambda: a & b,
        BinaryOpKind.Or: lambda: a | b,
        BinaryOpKind.Xor: lambda: a ^ b,
        BinaryOpKind.LogicalAnd: lambda: int(bool(a) and bool(b)),
        BinaryOpKind.LogicalOr: lambda: int(bool(a) or bool(b)),
        BinaryOpKind.CmpEQ: lambda: int(a == b),
        BinaryOpKind.CmpNE: lambda: int(a != b),
    }[e.op]() & mask


class TestConditionProcessor(TestCase):
    def test_extract_placeholders_include_semantic_properties(self):
        arch = archinfo.ArchAMD64()
        manager = ailment.Manager()
        condition_processor = ConditionProcessor(arch, manager)

        base = VirtualVariable(0, 1, 64, VirtualVariableCategory.REGISTER, oident=arch.registers["rax"][0])
        offset = Const(1, 0, 64)
        extract_byte = Extract(2, 8, base, offset, arch.memory_endness)
        extract_word = Extract(3, 16, base, offset, arch.memory_endness)
        extract_byte_be = Extract(4, 8, base, offset, archinfo.Endness.BE)

        byte_ast = condition_processor.claripy_ast_from_ail_condition(extract_byte)
        word_ast = condition_processor.claripy_ast_from_ail_condition(extract_word)
        byte_be_ast = condition_processor.claripy_ast_from_ail_condition(extract_byte_be)

        assert byte_ast.args[0] != word_ast.args[0]
        assert byte_ast.args[0] != byte_be_ast.args[0]
        assert condition_processor.convert_claripy_bool_ast(byte_ast) is extract_byte
        assert condition_processor.convert_claripy_bool_ast(word_ast) is extract_word
        assert condition_processor.convert_claripy_bool_ast(byte_be_ast) is extract_byte_be

    def test_operands_of_different_widths_are_unified(self):
        # a shift amount wider than the value (busybox encode_then_append_var_plusminus) used to trip an assertion, and
        # a comparison whose operands convert to bit-vectors of different widths died in claripy
        arch = archinfo.ArchAMD64()
        manager = ailment.Manager()
        cp = ConditionProcessor(arch, manager)
        byte = Load(0, _vvar(1, 64, 16), 1, arch.memory_endness, bits=8)
        amount = Convert(2, 8, 64, False, _vvar(3, 8, 24))
        shifted = cp.claripy_ast_from_ail_condition(BinaryOp(4, BinaryOpKind.Shr, [byte, amount], False, bits=8))
        assert shifted.size() == 8
        cmp = BinaryOp(5, BinaryOpKind.CmpEQ, [_vvar(6, 32, 16), _vvar(7, 64, 24)], False, bits=1)
        assert cp.claripy_ast_from_ail_condition(cmp) is not None

    def test_float_constant_operand_is_converted(self):
        # a float-valued Const must go through the bit-pattern conversion instead of being handed to claripy as-is
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        for op in (BinaryOpKind.AddF, BinaryOpKind.MulF):
            expr = BinaryOp(0, op, [_vvar(1, 64, 16), Const(2, 1.0, 64)], False, bits=64)
            ast = cp.claripy_ast_from_ail_condition(expr)
            assert isinstance(ast, claripy.ast.BV) and ast.size() == 64

    def test_float_comparison_of_mismatched_widths_stays_as_written(self):
        # 0.0 <= x with a 64-bit constant and an 80-bit long double: bringing the operands to one width would
        # truncate the long double's bit pattern to 64 bits
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        x = _vvar(1, 80, 16)
        cmp = BinaryOp(2, BinaryOpKind.CmpLEF, [Const(3, 0.0, 64), x], False, bits=1)
        back = cp.convert_claripy_bool_ast(cp.claripy_ast_from_ail_condition(cmp))
        assert back.likes(cmp), back
        # the integer comparison is still brought to one width
        int_cmp = BinaryOp(4, BinaryOpKind.CmpLE, [Const(5, 0, 64), x], False, bits=1)
        assert cp.claripy_ast_from_ail_condition(int_cmp).op != "BoolS"

    def test_long_double_comparison_with_a_long_double_constant_stays_as_written(self):
        # fxam of a long double: x == 0.0 with an 80-bit float constant, which has no claripy bit pattern
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        cmp = BinaryOp(2, BinaryOpKind.CmpEQF, [_vvar(1, 80, 16), Const(3, 0.0, 80)], False, bits=1)
        back = cp.convert_claripy_bool_ast(cp.claripy_ast_from_ail_condition(cmp))
        assert back.likes(cmp), back

    def test_float_and_integer_zero_stay_apart(self):
        # 0.0f and 0 have the same bit pattern, so each one must convert back to its own constant
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        f = BinaryOp(2, BinaryOpKind.CmpEQF, [_vvar(1, 32, 16), Const(3, 0.0, 32)], False, bits=1)
        i = BinaryOp(5, BinaryOpKind.CmpLT, [_vvar(4, 32, 24), Const(6, 0, 32)], True, bits=1)
        # the integer comparison first, so that the float constant would overwrite its mapping
        cond = BinaryOp(7, BinaryOpKind.LogicalAnd, [i, f], False, bits=1)
        back = cp.convert_claripy_bool_ast(cp.claripy_ast_from_ail_condition(cond))
        assert str(back.operands[0].operands[1]) == "0<32>" and str(back.operands[1].operands[1]) == "0.0<32>", back

    def test_bitwise_op_on_one_bit_operands_round_trips(self):
        # a 1-bit operand of a bitwise op must stay a bit-vector; as a Bool, claripy coerces it into If(b, 1, 0),
        # which has no AIL conversion
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        a = Convert(1, 32, 1, False, _vvar(2, 32, 16))
        b = Convert(3, 32, 1, False, _vvar(4, 32, 24))
        for op in (BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.Xor):
            expr = BinaryOp(5, op, [a, b], False, bits=1)
            cond = BinaryOp(6, BinaryOpKind.CmpNE, [expr, Const(7, 0, 1)], False, bits=1)
            ast = cp.claripy_ast_from_ail_condition(cond)
            assert "If" not in repr(ast), ast
            assert cp.convert_claripy_bool_ast(ast) is not None

    def test_float_negation_stays_a_float_negation(self):
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        x, y = _vvar(1, 64, 16), _vvar(2, 64, 24)
        neg = UnaryOp(3, UnaryOpKind.NegF, x, bits=64)
        cmp = BinaryOp(4, BinaryOpKind.CmpLTF, [y, neg], False, bits=1)
        back = cp.convert_claripy_bool_ast(cp.claripy_ast_from_ail_condition(cmp))
        assert isinstance(back, BinaryOp) and back.op == BinaryOpKind.CmpLTF, back
        assert back.operands[1].likes(neg), back
        # an integer negation stays an integer one
        int_neg = UnaryOp(5, UnaryOpKind.Neg, y, bits=64)
        back = cp.convert_claripy_bool_ast(cp.claripy_ast_from_ail_condition(int_neg))
        assert isinstance(back, UnaryOp) and back.op == UnaryOpKind.Neg, back

    def test_float_comparisons_are_claripy_float_operations(self):
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        x, y = _vvar(1, 64, 16), _vvar(2, 64, 24)
        for op in (
            BinaryOpKind.CmpEQF,
            BinaryOpKind.CmpNEF,
            BinaryOpKind.CmpLTF,
            BinaryOpKind.CmpLEF,
            BinaryOpKind.CmpGTF,
            BinaryOpKind.CmpGEF,
        ):
            for rhs in (y, Const(3, 1.5, 64), Const(None, 1.5, 64)):
                cmp = BinaryOp(4, op, [x, rhs], False, bits=1)
                ast = cp.claripy_ast_from_ail_condition(cmp)
                assert "fp" in repr(ast), ast
                back = cp.convert_claripy_bool_ast(ast)
                assert back.likes(cmp), back
        # the negation of an ordering is not the opposite ordering: both are false on a NaN
        lt = cp.claripy_ast_from_ail_condition(BinaryOp(5, BinaryOpKind.CmpLTF, [x, y], False, bits=1))
        ge = cp.claripy_ast_from_ail_condition(BinaryOp(6, BinaryOpKind.CmpGEF, [x, y], False, bits=1))
        assert not claripy.is_true(claripy.Or(lt, ge))
        assert claripy.is_false(claripy.And(lt, claripy.Not(lt)))
        # x != x is the NaN test
        nan = BinaryOp(7, BinaryOpKind.CmpNEF, [x, x], False, bits=1)
        ast = cp.claripy_ast_from_ail_condition(nan)
        assert not claripy.is_false(ast)
        assert cp.convert_claripy_bool_ast(ast).likes(nan)

    def test_float_arithmetic_is_not_integer_arithmetic(self):
        # x < 3.0f * 0.5f: multiplying the bit patterns of the two constants as integers gives 0
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        x = _vvar(1, 32, 16)
        for op in (BinaryOpKind.AddF, BinaryOpKind.SubF, BinaryOpKind.MulF, BinaryOpKind.DivF):
            arith = BinaryOp(4, op, [Const(2, 3.0, 32), Const(3, 0.5, 32)], False, bits=32)
            cmp = BinaryOp(5, BinaryOpKind.CmpLTF, [x, arith], False, bits=1)
            back = cp.convert_claripy_bool_ast(cp.claripy_ast_from_ail_condition(cmp))
            assert back.likes(cmp), back
        # integer arithmetic is still evaluated
        int_sum = BinaryOp(8, BinaryOpKind.Add, [Const(6, 3, 32), Const(7, 5, 32)], False, bits=32)
        back = cp.convert_claripy_bool_ast(cp.claripy_ast_from_ail_condition(int_sum))
        assert isinstance(back, Const) and back.value == 8, back

    def test_complemented_bit_test_round_trips_without_a_bitwise_not(self):
        # In clarirs, `(~x & 64) != 0` is `~x[6:6] != 0`. A one-bit BitwiseNeg prints as `~`, which is always nonzero
        # in C.
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        x = _vvar(1, 64, 16)
        for op, mask, back in (
            (BinaryOpKind.CmpNE, 64, BinaryOpKind.CmpEQ),
            (BinaryOpKind.CmpEQ, 64, BinaryOpKind.CmpNE),
            (BinaryOpKind.CmpNE, 1, BinaryOpKind.CmpEQ),
        ):
            neg = ailment.Expr.UnaryOp(2, UnaryOpKind.BitwiseNeg, x, bits=64)
            masked = BinaryOp(3, BinaryOpKind.And, [neg, Const(4, mask, 64)], False, bits=64)
            cond = BinaryOp(5, op, [masked, Const(6, 0, 64)], False, bits=1)
            out = cp.convert_claripy_bool_ast(cp.claripy_ast_from_ail_condition(cond))
            assert "BitwiseNeg" not in str(out), out
            assert isinstance(out, BinaryOp) and out.op == back, out

    def test_one_bit_arithmetic_converts_to_logic(self):
        # At one bit, `~b` is `!b` and `a + b = a - b = a ^ b`. In C, `~`, `+` and `-` are int arithmetic.
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        x = cp.claripy_ast_from_ail_condition(_vvar(1, 32, 16), nobool=True)
        y = cp.claripy_ast_from_ail_condition(_vvar(2, 32, 24), nobool=True)
        assert x.size() == 32 and y.size() == 32
        a, b, c = x[11:11], x[7:7], y[3:3]
        one = claripy.BVV(1, 1)
        for ast in (
            (a + b) == one,
            (a - b) != one,
            (a + b + c) == one,
            (~a | c) == one,
            (~(a + b) & ~c) != one,
        ):
            out = cp.convert_claripy_bool_ast(ast)
            text = str(out)
            assert "Add" not in text and "Sub" not in text and "BitwiseNeg" not in text, out
            for bits in range(8):
                xv, yv = (bits & 1) << 11 | (bits >> 1 & 1) << 7, (bits >> 2) << 3
                want = claripy.is_true(ast.replace(x, claripy.BVV(xv, 32)).replace(y, claripy.BVV(yv, 32)))
                assert _eval(out, {1: xv, 2: yv}) == int(want), (ast, out, bits)
        # wider operands keep their arithmetic
        wide = cp.convert_claripy_bool_ast((~x[8:7] + y[4:3]) == claripy.BVV(1, 2))
        assert "Add" in str(wide) and "BitwiseNeg" in str(wide), wide

    def test_signed_comparisons_map_to_signed_claripy_operations(self):
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        for ail_op, claripy_op in (
            (BinaryOpKind.CmpLE, "SLE"),
            (BinaryOpKind.CmpLT, "SLT"),
            (BinaryOpKind.CmpGE, "SGE"),
            (BinaryOpKind.CmpGT, "SGT"),
        ):
            cmp = BinaryOp(0, ail_op, [_vvar(1, 32, 16), _vvar(2, 32, 24)], True, bits=1)
            assert cp.claripy_ast_from_ail_condition(cmp).op == claripy_op

    def test_signed_division_in_a_condition_stays_signed(self):
        # `if (x %s 90)` used to come back as an unsigned Mod, which is true for x = -90
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        for op, claripy_op in ((BinaryOpKind.Div, "SDiv"), (BinaryOpKind.Mod, "SMod")):
            for signed in (True, False):
                expr = BinaryOp(3, op, [_vvar(2, 32, 16), Const(4, 90, 32)], signed, bits=32)
                cond = BinaryOp(5, BinaryOpKind.CmpNE, [expr, Const(6, 0, 32)], False, bits=1)
                ast = cp.claripy_ast_from_ail_condition(cond)
                assert (ast.args[0].op == claripy_op) == signed, ast
                out = cp.convert_claripy_bool_ast(ast)
                back = out.operands[0]
                assert isinstance(back, BinaryOp) and back.op == op and bool(back.signed) == signed, out
        # check by value that `-90 %s 90 == 0`, whereas `-90 %u 90 != 0`
        ast = cp.claripy_ast_from_ail_condition(
            BinaryOp(3, BinaryOpKind.Mod, [Const(2, -90 & 0xFFFFFFFF, 32), Const(4, 90, 32)], True, bits=32),
            nobool=True,
        )
        assert claripy.simplify(ast).concrete_value == 0

    def test_folded_comparison_terms_convert_back_to_themselves(self):
        # claripy folds `(x & ~x) <s 0` to False. The folded terms of an 8-bit x and a 32-bit x used to share one
        # variable, so we converted the 8-bit condition back with the 32-bit term.
        cp = ConditionProcessor(archinfo.ArchAMD64(), ailment.Manager())

        def _flags_cond(idx, x, signed):
            not_x = ailment.Expr.UnaryOp(idx + 2, UnaryOpKind.BitwiseNeg, x)
            contradiction = BinaryOp(idx + 1, BinaryOpKind.And, [x, not_x], False)
            sf = BinaryOp(idx + 3, BinaryOpKind.CmpLT, [x, Const(idx + 4, 0, x.bits)], True, bits=1)
            tw = BinaryOp(idx + 5, BinaryOpKind.CmpLT, [contradiction, Const(idx + 6, 0, x.bits)], signed, bits=1)
            zf = BinaryOp(idx + 7, BinaryOpKind.CmpEQ, [x, Const(idx + 8, 0, x.bits)], False, bits=1)
            of = BinaryOp(idx + 10, BinaryOpKind.CmpNE, [sf, tw], False, bits=1)
            return BinaryOp(idx + 9, BinaryOpKind.LogicalOr, [of, zf], False)

        # the last two conditions only differ in the signedness of the folded comparison
        conds = [
            _flags_cond(100, _vvar(1, 8, 16), True),
            _flags_cond(200, _vvar(2, 32, 24), True),
            _flags_cond(300, _vvar(2, 32, 24), False),
        ]
        asts = [cp.claripy_ast_from_ail_condition(c, must_bool=True) for c in conds]
        for cond, ast in zip(conds, asts):
            assert cp.convert_claripy_bool_ast(ast).likes(cond), cond
        # structurally equal terms share one variable
        again = cp.claripy_ast_from_ail_condition(_flags_cond(400, _vvar(1, 8, 16), True), must_bool=True)
        assert again is asts[0]

    def test_opaque_placeholders_tell_signed_from_unsigned_operands(self):
        # `x <s y ? x : y` and `x <u y ? x : y` have the same repr, and they used to share one variable
        cp = ConditionProcessor(archinfo.ArchAMD64(), ailment.Manager())
        x = _vvar(1, 32, 16)
        y = _vvar(2, 32, 24)
        conds = []
        for idx, signed in ((10, True), (20, False), (30, True)):
            ite = ailment.Expr.ITE(idx, BinaryOp(idx + 1, BinaryOpKind.CmpLT, [x, y], signed, bits=1), x, y, bits=32)
            conds.append(BinaryOp(idx + 2, BinaryOpKind.CmpEQ, [ite, Const(idx + 3, 0, 32)], False, bits=1))
        asts = [cp.claripy_ast_from_ail_condition(c) for c in conds]
        assert asts[0] is not asts[1] and asts[0] is asts[2]
        for cond, ast in zip(conds, asts):
            assert cp.convert_claripy_bool_ast(ast).likes(cond), cond

    def test_convert_placeholders_include_signedness_and_types(self):
        # `(int)(char)x == (unsigned int)(unsigned char)x` used to fold to true
        cp = ConditionProcessor(archinfo.ArchAMD64(), ailment.Manager())
        x = _vvar(1, 8, 16)
        y = _vvar(2, 32, 24)
        sext = Convert(3, 8, 32, True, x)
        zext = Convert(4, 8, 32, False, x)
        to_fp = Convert(5, 8, 32, True, x, from_type=Convert.TYPE_INT, to_type=Convert.TYPE_FP)
        both = BinaryOp(6, BinaryOpKind.CmpEQ, [sext, zext], False, bits=1)
        assert not claripy.is_true(cp.claripy_ast_from_ail_condition(both))
        asts = [
            cp.claripy_ast_from_ail_condition(BinaryOp(7, BinaryOpKind.CmpEQ, [e, y], False, bits=1))
            for e in (sext, zext)
        ]
        assert cp.convert_claripy_bool_ast(asts[0]).operands[0].likes(sext)
        assert cp.convert_claripy_bool_ast(asts[1]).operands[0].likes(zext)
        names = {cp.claripy_ast_from_ail_condition(e).args[0] for e in (sext, zext, to_fp)}
        assert len(names) == 3

    def test_stack_base_offset_operand_is_abstracted_instead_of_raising(self):
        # A comparison against a raw stack address -- (sp+0 == 0) in a 32-bit ARM ELF of a
        # corpus sweep -- reached the op-handler lookup, which reads .op. A
        # StackBaseOffset has no operation, so the lookup raised AttributeError instead of
        # falling through to the catch-all, and the whole function decompiled to nothing.
        arch = archinfo.ArchARMEL()
        cp = ConditionProcessor(arch, ailment.Manager())
        cmp = BinaryOp(0, BinaryOpKind.CmpEQ, [StackBaseOffset(1, 32, 0), Const(2, 0, 32)], False, bits=1)
        assert cp.claripy_ast_from_ail_condition(cmp) is not None
        operand = cp.claripy_ast_from_ail_condition(StackBaseOffset(3, 32, -8))
        assert isinstance(operand, claripy.ast.BV)
        assert operand.size() == 32

    def test_division_by_constant_zero_stays_opaque(self):
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        for op in (BinaryOpKind.Div, BinaryOpKind.Mod):
            for lhs in (Const(1, 7, 64), _vvar(2, 64, 16)):
                expr = BinaryOp(3, op, [lhs, Const(4, 0, 64)], False, bits=64)
                cmp = BinaryOp(5, BinaryOpKind.CmpEQ, [expr, Const(6, 1, 64)], False, bits=1)
                assert cp.claripy_ast_from_ail_condition(cmp) is not None

    @staticmethod
    def _nested_condition(cp: ConditionProcessor):
        a = cp.claripy_ast_from_ail_condition(
            BinaryOp(0, BinaryOpKind.CmpEQ, [_vvar(1, 32, 16), Const(2, 0, 32)], False, bits=1), must_bool=True
        )
        b = cp.claripy_ast_from_ail_condition(
            BinaryOp(3, BinaryOpKind.CmpLT, [_vvar(4, 32, 24), Const(5, 10, 32)], True, bits=1), must_bool=True
        )
        c = cp.claripy_ast_from_ail_condition(
            BinaryOp(6, BinaryOpKind.CmpNE, [_vvar(7, 64, 32), Const(8, 0, 64)], False, bits=1), must_bool=True
        )
        # !(a && b) fires the De Morgan rule at the root, whose new Not children then fold into negated comparisons
        return claripy.And(claripy.Not(claripy.And(a, b)), claripy.Or(c, claripy.Not(a)))

    def test_peephole_runs_once_per_node_bottom_up(self):
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        cond = self._nested_condition(cp)
        with (
            patch.object(cp_mod, "peephole_optimize_expr", wraps=peephole_optimize_expr) as full,
            patch.object(cp_mod, "peephole_optimize_expr_shallow", wraps=cp_mod.peephole_optimize_expr_shallow) as node,
        ):
            r = cp.convert_claripy_bool_ast(cond)
        # one shallow pass per distinct node (14: 4 logical ops, 4 comparisons, 6 distinct leaves); a full re-walk only
        # where a rule fired (the single Not)
        assert node.call_count == 14
        assert full.call_count == 1
        assert r.op == BinaryOpKind.LogicalAnd
        assert [o.op for o in r.operands] == [BinaryOpKind.LogicalOr, BinaryOpKind.LogicalOr]
        assert [o.op for o in r.operands[0].operands] == [BinaryOpKind.CmpNE, BinaryOpKind.CmpGE]

        # same result as running a full peephole walk at every level
        ref_cp = ConditionProcessor(arch, ailment.Manager())
        ref_cond = self._nested_condition(ref_cp)
        with patch.object(cp_mod, "peephole_optimize_expr_shallow", peephole_optimize_expr):
            ref = ref_cp.convert_claripy_bool_ast(ref_cond)
        assert str(ref) == str(r)

    def test_conversion_memo_is_scoped_to_one_conversion(self):
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())
        cond = self._nested_condition(cp)
        with patch.object(
            ConditionProcessor,
            "convert_claripy_bool_ast_core",
            autospec=True,
            side_effect=ConditionProcessor.convert_claripy_bool_ast_core,
        ) as core:
            r = cp.convert_claripy_bool_ast(cond)
            # 14 distinct nodes converted once each; the repeated leaves (vvar_1 and 0) hit the memo
            assert core.call_count == 14
            # the memo does not outlive the call: a later conversion rebuilds the tree with fresh atom ids (AIL
            # equality includes idx), as a leaf may have been remapped in between
            assert cp._conversion_memo is None
            assert cp.convert_claripy_bool_ast(cond) != r
            assert core.call_count == 28

        # one remove_claripy_bool_asts() traversal shares a memo across all its nodes
        block = ailment.Block(0x400000, 0)
        seq = SequenceNode(
            0x400000, [ConditionNode(0x400000, None, cond, block), ConditionNode(0x400010, None, cond, block)]
        )
        with patch.object(
            ConditionProcessor,
            "convert_claripy_bool_ast_core",
            autospec=True,
            side_effect=ConditionProcessor.convert_claripy_bool_ast_core,
        ) as core:
            out = cp.remove_claripy_bool_asts(seq)
            assert core.call_count == 14
        assert out.nodes[0].condition == out.nodes[1].condition
        assert cp._conversion_memo is None

    def test_decompiler_reuses_conversions(self):
        proj = angr.Project(os.path.join(bin_location, "tests", "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = proj.kb.functions["main"]
        with (
            patch.object(cp_mod, "peephole_optimize_expr", wraps=peephole_optimize_expr) as full,
            patch.object(
                ConditionProcessor,
                "convert_claripy_bool_ast_core",
                autospec=True,
                side_effect=ConditionProcessor.convert_claripy_bool_ast_core,
            ) as core,
        ):
            dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and "authenticate" in dec.codegen.text
        assert core.call_count > 0
        assert full.call_count < core.call_count

    def test_simplify_condition_cached_memoizes_by_ast(self):
        cp = ConditionProcessor(archinfo.ArchAMD64(), ailment.Manager())
        a, b = claripy.BoolS("a"), claripy.BoolS("b")
        cond = claripy.Or(claripy.And(a, b), claripy.And(a, claripy.Not(b)))
        expected = ConditionProcessor.simplify_condition(cond)

        calls = []
        orig = ConditionProcessor.simplify_condition

        def simplify(c, *args, **kwargs):
            calls.append(c)
            return orig(c, *args, **kwargs)

        with patch.object(ConditionProcessor, "simplify_condition", staticmethod(simplify)):
            first = cp.simplify_condition_cached(cond)
            second = cp.simplify_condition_cached(claripy.Or(claripy.And(a, b), claripy.And(a, claripy.Not(b))))
            assert first is second
            assert len(calls) == 1
            assert str(first) == str(expected)
            cp.clear()
            cp.simplify_condition_cached(cond)
            assert len(calls) == 2

    def test_reaching_conditions_of_targets_only(self):
        arch = archinfo.ArchAMD64()
        cp = ConditionProcessor(arch, ailment.Manager())

        def _cmp(idx, vvar_idx):
            return BinaryOp(idx, BinaryOpKind.CmpEQ, [_vvar(vvar_idx, 64, 16), Const(idx + 1, 0, 64)], False, bits=1)

        head = Block(
            0x1000, 4, [ConditionalJump(0, _cmp(10, 1), Const(1, 0x1010, 64), Const(2, 0x1020, 64), ins_addr=0x1000)]
        )
        left = Block(0x1010, 4, [Jump(3, Const(4, 0x1030, 64), ins_addr=0x1010)])
        right = Block(
            0x1020, 4, [ConditionalJump(5, _cmp(20, 2), Const(6, 0x1030, 64), Const(7, 0x1040, 64), ins_addr=0x1020)]
        )
        join = Block(0x1030, 4, [Return(8, [], ins_addr=0x1030)])
        exit_ = Block(0x1040, 4, [Return(9, [], ins_addr=0x1040)])
        graph = networkx.DiGraph()
        graph.add_edges_from([(head, left), (head, right), (left, join), (right, join), (right, exit_)])

        cp.recover_reaching_conditions(None, graph=graph)
        full_reaching = dict(cp.reaching_conditions)
        full_guarding = dict(cp.guarding_conditions)
        assert set(full_reaching) == {head, left, right, join, exit_}
        assert set(full_guarding) == {join}

        cp.recover_reaching_conditions(None, graph=graph, targets=[exit_])
        assert set(cp.reaching_conditions) == {head, right, exit_}
        assert all(str(cp.reaching_conditions[n]) == str(full_reaching[n]) for n in cp.reaching_conditions)
        assert str(cp.guarding_conditions[join]) == str(full_guarding[join])

        cp.recover_reaching_conditions(None, graph=graph, targets=[left])
        assert set(cp.reaching_conditions) == {head, left}
        assert str(cp.reaching_conditions[left]) == str(full_reaching[left])


if __name__ == "__main__":
    unittest.main()
