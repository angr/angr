#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import angr
from angr.ailment import AILBlockRewriter, BinaryOp, BinaryOpKind, Block, Const, Expr, Manager, Stmt
from angr.analyses.decompiler import Decompiler
from angr.analyses.decompiler.structurer_nodes import CascadingConditionNode, MultiNode, SequenceNode
from angr.analyses.decompiler.structuring.structurer_base import StructurerBase
from angr.analyses.decompiler.utils import collect_vvars
from tests.common import bin_location, complete_calling_conventions_for

test_location = os.path.join(bin_location, "tests")


class TestConditionalJumpWithoutTarget(unittest.TestCase):
    def test_a_conditional_jump_with_no_target_left_is_dropped(self):
        func_addr = 0x408B90
        proj = angr.Project(os.path.join(test_location, "i386", "windows", "rain32.upx"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        complete_calling_conventions_for(proj, [func_addr], recover_variables=True)
        dec = proj.analyses.Decompiler(cfg.functions[func_addr], cfg=cfg.model)

        assert dec.codegen is not None and dec.codegen.text is not None
        assert dec.codegen.text.strip()
        assert "Goto None" not in dec.codegen.text

    def test_fallthrough_load_does_not_introduce_a_goto(self):
        func_addr = 0x407C60
        proj = angr.Project(os.path.join(test_location, "s390x", "ld64.so.1"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        complete_calling_conventions_for(proj, [func_addr], recover_variables=True)
        for flavor, prefix in (("pseudocode", "(void)"), ("go", "_ = "), ("rust", "if ")):
            with self.subTest(flavor=flavor):
                dec = proj.analyses[Decompiler].prep(fail_fast=True)(
                    cfg.functions[func_addr],
                    cfg=cfg.model,
                    preset="full",
                    flavor=flavor,
                    use_cache=False,
                )
                assert dec.codegen is not None and dec.codegen.text is not None
                text = dec.codegen.text
                self.assertNotIn("Goto None", text)
                self.assertNotIn("goto LABEL_0x407d00", text)
                self.assertRegex(text, rf"(?m)^\s*{re.escape(prefix)}.*_rtld_global_ro")

    def test_fallthrough_keeps_mask_simplified_in_else_if(self):
        func_addr = 0x409498
        proj = angr.Project(os.path.join(test_location, "s390x", "ld64.so.1"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        complete_calling_conventions_for(proj, [func_addr], recover_variables=True)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[func_addr], cfg=cfg.model, preset="full")
        assert dec.codegen is not None and dec.codegen.text is not None
        self.assertNotIn("Goto None", dec.codegen.text)
        self.assertIn("& 0x7fff) < 3", dec.codegen.text)
        self.assertNotRegex(dec.codegen.text, r"_INSERT\(.*& 0x7fff")

    def test_cascade_predicates_are_counted_once(self):
        var = Expr.VirtualVariable(0, 1, 64, Expr.VirtualVariableCategory.REGISTER, oident=16)
        first = BinaryOp(1, BinaryOpKind.CmpEQ, [var, Const(2, 0, 64)], bits=1)
        second = Expr.Register(3, 0, 1)
        cascade = CascadingConditionNode(0x1000, [(first, Block(0x2000, 4)), (second, Block(0x3000, 4))])

        self.assertEqual(collect_vvars(cascade).occurrences, {1: 1})

    def test_fallthrough_discards_pure_logical_comparison(self):
        cmp_ne = BinaryOp(0, BinaryOpKind.CasCmpNE, [Expr.Register(1, 0, 64), Const(2, 0, 64)], bits=1)
        cond = BinaryOp(3, BinaryOpKind.LogicalOr, [Expr.Register(4, 8, 1), cmp_ne], bits=1)
        jump = Stmt.ConditionalJump(5, cond, Const(6, 0x2000, 64), None)
        block = Block(0x1000, 4, statements=[jump])
        seq = SequenceNode(block.addr, [block, Block(0x2000, 4)])

        StructurerBase.remove_redundant_jumps(seq, Manager())
        self.assertFalse(block.statements)

    def test_fallthrough_preserves_potentially_trapping_division(self):
        quotient = BinaryOp(0, BinaryOpKind.Div, [Const(1, 1, 64), Expr.Register(2, 0, 64)], bits=64)
        cond = BinaryOp(3, BinaryOpKind.CmpEQ, [quotient, Const(4, 0, 64)], bits=1)
        jump = Stmt.ConditionalJump(5, cond, Const(6, 0x2000, 64), None)
        block = Block(0x1000, 4, statements=[jump])
        seq = SequenceNode(block.addr, [block, Block(0x2000, 4)])

        StructurerBase.remove_redundant_jumps(seq, Manager())
        (effect,) = block.statements
        assert isinstance(effect, Stmt.SideEffectStatement)
        assert effect.expr == cond

    def test_fallthrough_keeps_the_call_in_the_condition(self):
        manager = Manager()
        call = Expr.Call(0, Const(1, 0x3000, 64), args=[], bits=64, ins_addr=0x1004)
        cond = BinaryOp(2, BinaryOpKind.CmpNE, [call, Const(3, 0, 64)], bits=1)
        dest = Const(4, 0x2000, 64)
        jump = Stmt.ConditionalJump(5, cond, dest, dest, ins_addr=0x1008)
        block = Block(0x1000, 12, statements=[jump])
        seq = SequenceNode(block.addr, [block, Block(0x2000, 4)])

        StructurerBase.remove_redundant_jumps(seq, manager)
        StructurerBase.remove_redundant_jumps(seq, manager)
        (effect,) = block.statements
        assert isinstance(effect, Stmt.SideEffectStatement)
        assert effect.expr == call
        assert effect.tags["ins_addr"] == 0x1004

    def test_guarded_call_stays_conditional(self):
        call = Expr.Call(0, Const(1, 0x3000, 64), args=[], bits=1)
        cond = BinaryOp(2, BinaryOpKind.LogicalAnd, [Expr.Register(3, 0, 1), call], bits=1)
        jump = Stmt.ConditionalJump(4, cond, Const(5, 0x2000, 64), None)
        block = Block(0x1000, 4, statements=[jump])
        seq = SequenceNode(block.addr, [block, Block(0x2000, 4)])

        StructurerBase.remove_redundant_jumps(seq, Manager())
        (effect,) = block.statements
        assert isinstance(effect, Stmt.SideEffectStatement)
        assert effect.expr == cond

    def test_false_only_load_keeps_its_evaluation(self):
        cond = Expr.Load(0, Const(1, 0x3000, 64), 1, "Iend_LE")
        dest = Const(2, 0x2000, 64)
        jump = Stmt.ConditionalJump(3, cond, None, dest, false_target_idx=2)
        block = Block(0x1000, 4, statements=[jump])
        seq = SequenceNode(block.addr, [block, Block(0x2000, 4, idx=2)])

        StructurerBase.remove_redundant_jumps(seq, Manager())
        (effect,) = block.statements
        assert isinstance(effect, Stmt.SideEffectStatement)
        assert effect.expr == cond

    def test_rewriter_updates_the_address_in_a_discarded_load(self):
        class ChangeAddress(AILBlockRewriter):
            def _handle_Const(self, expr_idx, expr, stmt_idx, stmt, block):
                if expr.value == 0x3000:
                    return Const(expr.idx, 0x4000, expr.bits)
                return super()._handle_Const(expr_idx, expr, stmt_idx, stmt, block)

        cond = Expr.Load(0, Const(1, 0x3000, 64), 1, "Iend_LE")
        stmt = Stmt.SideEffectStatement(2, cond)
        effect = ChangeAddress().walk_statement(stmt)
        assert isinstance(effect, Stmt.SideEffectStatement)
        assert isinstance(effect.expr, Expr.Load) and isinstance(effect.expr.addr, Const)
        self.assertEqual(effect.expr.addr.value, 0x4000)

    def test_two_blocks_at_the_same_address(self):
        dest = Const(0, 0x2000, 64)
        jump = Stmt.ConditionalJump(1, Expr.Register(2, 0, 1), dest, dest, true_target_idx=1, false_target_idx=2)
        block = Block(0x1000, 4, statements=[jump])
        node = MultiNode([block, Block(0x2000, 4, idx=2)])

        StructurerBase.remove_redundant_jumps(node, Manager())
        StructurerBase.remove_redundant_jumps(node, Manager())
        (remaining,) = block.statements
        assert isinstance(remaining, Stmt.ConditionalJump)
        assert remaining.true_target == dest and remaining.true_target_idx == 1
        assert remaining.false_target is None


if __name__ == "__main__":
    unittest.main()
