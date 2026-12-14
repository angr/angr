#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

from angr.ailment import Block
from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.ailment.statement import ConditionalJump, Jump, Label, Return
from angr.analyses.decompiler.optimization_passes.return_duplicator_high import ReturnDuplicatorHigh


def _jump_only(addr, target):
    return Block(
        addr,
        2,
        statements=[
            Label(0, f"LABEL_{addr:x}", ins_addr=addr, block_idx=0),
            Jump(1, Const(None, target, 64), ins_addr=addr),
        ],
    )


def _branch(m, addr, true_target, false_target):
    cond = BinaryOp(
        m.next_atom(),
        BinaryOpKind.CmpEQ,
        [VirtualVariable(m.next_atom(), 1, 32, VirtualVariableCategory.REGISTER, oident=16), Const(None, 0, 32)],
        False,
        bits=1,
    )
    return Block(
        addr,
        2,
        statements=[
            ConditionalJump(
                m.next_atom(), cond, Const(None, true_target, 64), Const(None, false_target, 64), ins_addr=addr
            )
        ],
    )


def _duplicator(m):
    dup = ReturnDuplicatorHigh.__new__(ReturnDuplicatorHigh)
    dup._max_calls_in_region = 2
    dup._minimize_copies_for_regions = False
    dup.scratch = {}
    dup._manager = m
    dup.vvar_id_start = 100
    return dup


class TestReturnDuplicatorBranchArms(unittest.TestCase):
    """
    A branch whose two arms only jump to a return block leaves one block. ReturnDuplicatorHigh must not give the two
    arms their own copies of the return block, or the branch survives as `if (c) return 0; return 0;`.
    """

    def test_arms_of_one_branch_are_not_duplicated(self):
        m = Manager()
        head = _branch(m, 0x1000, 0x2000, 0x3000)
        arm_a, arm_b = _jump_only(0x2000, 0x4000), _jump_only(0x3000, 0x4000)
        ret = Block(0x4000, 1, statements=[Return(m.next_atom(), [Const(None, 0, 32)], ins_addr=0x4000)])
        graph = networkx.DiGraph([(head, arm_a), (head, arm_b), (arm_a, ret), (arm_b, ret)])

        _duplicator(m)._analyze_core(graph)

        assert list(graph.successors(arm_a)) == list(graph.successors(arm_b)) == [ret]

    def test_arms_of_one_branch_share_a_copy(self):
        m = Manager()
        head = _branch(m, 0x1000, 0x2000, 0x3000)
        arm_a, arm_b = _jump_only(0x2000, 0x4000), _jump_only(0x3000, 0x4000)
        other = _branch(m, 0x5000, 0x4000, 0x6000)
        ret = Block(0x4000, 1, statements=[Return(m.next_atom(), [Const(None, 0, 32)], ins_addr=0x4000)])
        end = Block(0x6000, 1, statements=[Return(m.next_atom(), [Const(None, 1, 32)], ins_addr=0x6000)])
        graph = networkx.DiGraph(
            [(head, arm_a), (head, arm_b), (arm_a, ret), (arm_b, ret), (other, ret), (other, end)]
        )

        _duplicator(m)._analyze_core(graph)

        (copy_a,) = graph.successors(arm_a)
        (copy_b,) = graph.successors(arm_b)
        assert copy_a is copy_b
        (copy_other,) = (s for s in graph.successors(other) if s.addr == 0x4000)
        assert copy_other is not copy_a

    def test_arms_of_a_jump_table_get_their_own_copies(self):
        # the cases of a switch are not the two arms of one conditional jump, so each case gets its own return
        m = Manager()
        target = VirtualVariable(m.next_atom(), 1, 64, VirtualVariableCategory.REGISTER, oident=16)
        head = Block(0x1000, 2, statements=[Jump(m.next_atom(), target, ins_addr=0x1000)])
        arms = [_jump_only(addr, 0x4000) for addr in (0x2000, 0x3000, 0x3800)]
        ret = Block(0x4000, 1, statements=[Return(m.next_atom(), [Const(None, 0, 32)], ins_addr=0x4000)])
        graph = networkx.DiGraph([(head, arm) for arm in arms] + [(arm, ret) for arm in arms])

        _duplicator(m)._analyze_core(graph)

        copies = {next(iter(graph.successors(arm))) for arm in arms}
        assert len(copies) == 3

    def test_branch_next_to_a_jump_table_gets_its_own_copy(self):
        # the range check of a switch and the jump table both reach the default return. The range check is the only
        # predecessor that can be retargeted, and it still gets its own copy of the return block.
        m = Manager()
        head = _branch(m, 0x1000, 0x4000, 0x1100)
        target = VirtualVariable(m.next_atom(), 1, 64, VirtualVariableCategory.REGISTER, oident=16)
        table = Block(0x1100, 2, statements=[Jump(m.next_atom(), target, ins_addr=0x1100)])
        case = Block(0x2000, 1, statements=[Return(m.next_atom(), [Const(None, 1, 32)], ins_addr=0x2000)])
        ret = Block(0x4000, 1, statements=[Return(m.next_atom(), [Const(None, 0, 32)], ins_addr=0x4000)])
        graph = networkx.DiGraph([(head, ret), (head, table), (table, case), (table, ret)])

        _duplicator(m)._analyze_core(graph)

        (copy,) = (s for s in graph.successors(head) if s.addr == 0x4000)
        assert copy is not ret
        assert ret in graph.successors(table)


if __name__ == "__main__":
    unittest.main()
