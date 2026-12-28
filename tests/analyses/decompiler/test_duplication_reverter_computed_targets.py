#!/usr/bin/env python3
from __future__ import annotations

# pylint: disable=missing-class-docstring,no-self-use
import os.path
import unittest
from unittest import TestCase

import networkx

import angr
from angr.ailment import Block
from angr.ailment.expression import Const, Register
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Return
from angr.analyses.decompiler.block_similarity import is_similar
from angr.analyses.decompiler.decompiler import Decompiler
from angr.analyses.decompiler.optimization_passes.duplication_reverter.ail_merge_graph import AILBlockSplit
from angr.analyses.decompiler.optimization_passes.duplication_reverter.errors import SAILRSemanticError
from angr.analyses.decompiler.optimization_passes.duplication_reverter.utils import correct_jump_targets
from tests.common import bin_location

# The ARM loader's jump tables (`addls pc, pc, r2, lsl #2`) are lifted as conditional jumps whose true target is
# computed. In sub_400c3c and sub_4017d4 such a jump leads to a block the pass gives a new address, and in sub_418030
# and sub_418254 it leads to a merged candidate; reading the computed target as a constant raised, and the Decompiler
# redid each function with the basic preset.
LDSO_ARMEL_BIN = os.path.join(bin_location, "tests", "armel", "ld-linux.so.3")
LDSO_ARMEL_FUNCS = (0x400C3C, 0x4017D4, 0x418030, 0x418254)
LDSO_S390X_BIN = os.path.join(bin_location, "tests", "s390x", "ld64.so.1")


class TestDuplicationReverterJumpTargets(TestCase):
    def test_jump_tables_with_a_computed_target_are_decompiled_with_the_full_preset(self):
        proj = angr.Project(LDSO_ARMEL_BIN, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)
        for func_addr in LDSO_ARMEL_FUNCS:
            func = cfg.functions[func_addr]
            dec = proj.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, preset="full")
            assert dec.codegen is not None and dec.codegen.text is not None, hex(func_addr)

    def test_a_branch_of_a_conditional_jump_does_not_skip_the_merged_block(self):
        # in 0x419548 both branches of one conditional jump lead to a copy of the assignment of 0x8000, and the pass
        # merges the copies into one block that both branches enter. wiring one branch to a later piece of the block it
        # used to enter would drop the assignment on that path
        proj = angr.Project(LDSO_S390X_BIN, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)
        func = cfg.functions[0x419548]
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, preset="full")
        assert dec.codegen is not None and dec.codegen.text is not None
        assert dec.codegen.text.count(" = 0x8000;") == 2

    def test_correcting_a_conditional_jump_rewrites_only_its_constant_targets(self):
        computed = Register(None, 8, 32)
        cond = Const(None, 1, 1)

        jump = ConditionalJump(None, cond, computed, Const(None, 0x1004, 32), ins_addr=0x1000)
        fixed = correct_jump_targets(jump, {0x1004: 0x3000})
        assert isinstance(fixed, ConditionalJump)
        assert fixed.true_target is not None and fixed.true_target.likes(computed)
        assert isinstance(fixed.false_target, Const) and fixed.false_target.value == 0x3000

        # a jump in the middle of a block has no false target; it falls through to the next statement
        mid_block_jump = ConditionalJump(None, cond, Const(None, 0x2000, 32), None, ins_addr=0x1000)
        fixed = correct_jump_targets(mid_block_jump, {0x2000: 0x3000})
        assert isinstance(fixed, ConditionalJump)
        assert isinstance(fixed.true_target, Const) and fixed.true_target.value == 0x3000
        assert fixed.false_target is None

    def test_conditional_jumps_without_two_constant_targets_are_compared_target_by_target(self):
        cond = Const(None, 1, 1)
        ret_a = Block(0x2000, 4, statements=[Return(None, [], ins_addr=0x2000)])
        ret_b = Block(0x3000, 4, statements=[Return(None, [], ins_addr=0x3000)])
        graph = networkx.DiGraph()
        graph.add_nodes_from((ret_a, ret_b))

        def _jump(true_target, false_target):
            return ConditionalJump(None, cond, true_target, false_target, ins_addr=0x1000)

        # the true targets are different blocks with the same statements; the false targets are both missing
        assert is_similar(_jump(Const(None, 0x2000, 32), None), _jump(Const(None, 0x3000, 32), None), graph=graph)
        assert not is_similar(
            _jump(Const(None, 0x2000, 32), None), _jump(Const(None, 0x3000, 32), Const(None, 0x3000, 32)), graph=graph
        )
        # a computed target is similar only to the same computation
        assert is_similar(
            _jump(Register(None, 8, 32), Const(None, 0x2000, 32)),
            _jump(Register(None, 8, 32), Const(None, 0x3000, 32)),
            graph=graph,
        )
        assert not is_similar(
            _jump(Register(None, 8, 32), Const(None, 0x2000, 32)),
            _jump(Const(None, 0x2000, 32), Const(None, 0x3000, 32)),
            graph=graph,
        )

    def test_a_block_is_not_split_before_a_conditional_jump_in_its_middle(self):
        def _assign(i):
            return Assignment(None, Register(None, 0, 32), Const(None, i, 32), ins_addr=0x1000 + 4 * i)

        block = Block(
            0x1000,
            20,
            statements=[
                _assign(0),
                ConditionalJump(None, Const(None, 1, 1), Const(None, 0x2000, 32), None, ins_addr=0x1004),
                _assign(2),
                _assign(3),
                Jump(None, Const(None, 0x3000, 32), ins_addr=0x1010),
            ],
        )
        # the jump would end the piece above the match, sit inside a match that has a piece below it, or sit above a
        # match that ends the block
        for split_idx, split_len in ((2, 2), (1, 2), (2, 3)):
            with self.assertRaises(SAILRSemanticError):
                AILBlockSplit.split_ail_block(block, split_idx, split_len)

        # in the last piece the jump stays an exit of the piece that holds the block's other exit
        up, match, down = AILBlockSplit.split_ail_block(block, 0, 1)
        assert up is None and match is not None and down is not None
        assert len(match.statements) == 1 and len(down.statements) == 4


if __name__ == "__main__":
    unittest.main()
