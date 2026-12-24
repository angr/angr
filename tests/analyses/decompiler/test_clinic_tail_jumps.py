#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import itertools
import unittest
from types import SimpleNamespace

import networkx

import angr
from angr.ailment.block import Block
from angr.ailment.expression import Const
from angr.ailment.statement import Jump, Return, SideEffectStatement
from angr.analyses.decompiler.clinic import Clinic

FUNC = 0x1000
CALLEE = 0x2000


class TestReplaceTailJumpsWithCalls(unittest.TestCase):
    def _run(self, target: int, vm_deobfuscation: bool):
        proj = angr.load_shellcode(b"\xc3" * 0x10, "amd64", load_address=FUNC)
        proj.kb.functions.function(addr=FUNC, create=True)
        callee = proj.kb.functions.function(addr=CALLEE, create=True)
        callee.returning = True

        ids = itertools.count(100)
        block_addrs = itertools.count(0x9000)
        clinic = SimpleNamespace(
            project=proj,
            kb=proj.kb,
            function=proj.kb.functions[FUNC],
            _retarget_stale_jumps=vm_deobfuscation,
            _ail_manager=SimpleNamespace(next_atom=lambda: next(ids)),
            new_block_addr=lambda: next(block_addrs),
        )

        jump = Jump(1, Const(2, target, 64), target_idx=3, ins_addr=FUNC)
        block = Block(FUNC, 4, statements=[jump])
        succ = Block(0x1008, 1, statements=[Return(4, [], ins_addr=0x1008)], idx=3)
        graph = networkx.DiGraph([(block, succ)])

        Clinic._replace_tail_jumps_with_calls(clinic, graph)
        return graph, block, succ, jump

    def test_stock_keeps_jump_to_successor(self):
        graph, block, _, jump = self._run(0x1008, False)
        assert block.statements[-1] is jump
        assert graph.number_of_nodes() == 2

    def test_stock_converts_jump_to_function(self):
        graph, block, succ, _ = self._run(CALLEE, False)
        last = block.statements[-1]
        assert isinstance(last, SideEffectStatement)
        assert last.expr.target.value == CALLEE
        ret_blocks = [b for b in graph.successors(block) if b is not succ]
        assert len(ret_blocks) == 1
        assert isinstance(ret_blocks[0].statements[-1], Return)

    def test_vm_points_jump_at_successor(self):
        graph, block, succ, _ = self._run(CALLEE, True)
        last = block.statements[-1]
        assert isinstance(last, Jump)
        assert last.target.value == succ.addr
        assert graph.number_of_nodes() == 2


if __name__ == "__main__":
    unittest.main()
