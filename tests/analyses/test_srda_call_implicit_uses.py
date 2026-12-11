#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import unittest
from unittest import mock

import networkx

import angr
from angr.ailment import Block
from angr.ailment.expression import Call, Const, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, NoOp, Return, SideEffectStatement
from angr.analyses.s_reaching_definitions import SRDAModel, SReachingDefinitions, refresh_call_implicit_uses
from angr.code_location import AILCodeLocation

ADDR = 0x400000


class TestCallImplicitUses(unittest.TestCase):
    @staticmethod
    def _build(project: angr.Project, graph: networkx.DiGraph) -> SRDAModel:
        func = project.kb.functions.function(ADDR, create=True)
        assert func is not None
        return SReachingDefinitions(project, subject=func, func_graph=graph).model

    def test_no_dominators_without_observation_points(self):
        project = angr.load_shellcode(b"\xc3", "amd64", load_address=ADDR)
        rdi = project.arch.registers["rdi"][0]
        vvar = VirtualVariable(2, 1, 64, VirtualVariableCategory.REGISTER, oident=rdi)
        block = Block(
            ADDR,
            8,
            statements=[
                Assignment(1, vvar, Const(3, 5, 64), ins_addr=ADDR),
                Return(4, [], ins_addr=ADDR + 4),
            ],
            idx=0,
        )
        graph = networkx.DiGraph()
        graph.add_node(block)

        with mock.patch("networkx.immediate_dominators") as immediate_dominators:
            model = self._build(project, graph)
        immediate_dominators.assert_not_called()
        assert not model.implicit_use_ids

    def test_refresh_after_removing_a_call(self):
        project = angr.load_shellcode(b"\xc3", "amd64", load_address=ADDR)
        rdi = project.arch.registers["rdi"][0]
        vvar = VirtualVariable(2, 1, 64, VirtualVariableCategory.REGISTER, oident=rdi)
        head = Block(
            ADDR,
            8,
            statements=[
                Assignment(1, vvar, Const(3, 5, 64), ins_addr=ADDR),
                SideEffectStatement(4, Call(5, Const(6, 0x500000, 64)), ins_addr=ADDR + 4),
            ],
            idx=0,
        )
        tail = Block(
            ADDR + 8,
            8,
            statements=[
                SideEffectStatement(7, Call(8, Const(9, 0x600000, 64)), ins_addr=ADDR + 8),
                Return(10, [], ins_addr=ADDR + 12),
            ],
            idx=0,
        )
        graph = networkx.DiGraph()
        graph.add_edge(head, tail)

        first, second = AILCodeLocation(ADDR, 0, 1), AILCodeLocation(ADDR + 8, 0, 0)
        model = self._build(project, graph)
        # the first call clobbers rdi
        assert model.all_vvar_uses[1] == [(None, first)]

        head.statements[1] = NoOp(4, ins_addr=ADDR + 4)
        model.update_after_block_edits([head])
        assert model.all_vvar_uses[1] == [(None, first)]
        refresh_call_implicit_uses(model, project, ADDR)
        assert model.all_vvar_uses[1] == [(None, second)]
        assert model.implicit_uses == [(1, ADDR + 8, 0, 0)]
        assert model.canonical_form() == self._build(project, graph).canonical_form()

        tail.statements[0] = NoOp(7, ins_addr=ADDR + 8)
        model.update_after_block_edits([tail])
        refresh_call_implicit_uses(model, project, ADDR)
        assert 1 not in model.all_vvar_uses
        assert model.call_implicit_uses == []
        assert model.implicit_uses == []
        assert model.implicit_use_ids == set()
        assert model.canonical_form() == self._build(project, graph).canonical_form()


if __name__ == "__main__":
    unittest.main()
