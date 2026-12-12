#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import archinfo
import networkx

from angr.ailment import Block, Manager
from angr.ailment.expression import BinaryOp, BinaryOpKind, Const, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import ConditionalJump
from angr.analyses.decompiler.condition_processor import ConditionProcessor
from angr.analyses.decompiler.optimization_passes.deadblock_remover import DeadblockRemover


class TestDeadblockRemoverDeadEdges(unittest.TestCase):
    def test_edge_contradicting_a_conjunct_of_the_incoming_condition_is_dead(self):
        # head: if (a != 5 && b == 3) goto mid; mid: if (a == 5) goto dead else goto live
        manager = Manager()

        def reg(offset):
            return VirtualVariable(manager.next_atom(), offset, 64, VirtualVariableCategory.REGISTER, oident=offset)

        def cmp(op, var, value):
            return BinaryOp(manager.next_atom(), op, [var, Const(manager.next_atom(), value, 64)], False, bits=1)

        def jump(cond, true_addr, false_addr):
            return ConditionalJump(
                manager.next_atom(),
                cond,
                Const(manager.next_atom(), true_addr, 64),
                Const(manager.next_atom(), false_addr, 64),
                ins_addr=0,
            )

        a, b = reg(16), reg(24)
        both = BinaryOp(
            manager.next_atom(),
            BinaryOpKind.LogicalAnd,
            [cmp(BinaryOpKind.CmpNE, a, 5), cmp(BinaryOpKind.CmpEQ, b, 3)],
            False,
            bits=1,
        )
        head = Block(0x1000, 4, statements=[jump(both, 0x2000, 0x5000)])
        mid = Block(0x2000, 4, statements=[jump(cmp(BinaryOpKind.CmpEQ, a, 5), 0x3000, 0x4000)])
        dead, live, other = (Block(addr, 4, statements=[]) for addr in (0x3000, 0x4000, 0x5000))
        graph = networkx.DiGraph([(head, mid), (head, other), (mid, dead), (mid, live)])

        cond_proc = ConditionProcessor(archinfo.ArchAMD64(), manager)
        cond_proc.recover_reaching_conditions(
            region=None, graph=graph, simplify_conditions=False, with_guarding_conditions=False
        )
        assert cond_proc.edge_conditions[(head, mid)].op == "And"

        remover = object.__new__(DeadblockRemover)
        remover._graph = graph
        remover._jumptable_addrs = frozenset()
        assert remover._find_dead_edges(cond_proc, graph) == [(mid, dead)]


if __name__ == "__main__":
    unittest.main()
