#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

import angr
from angr.ailment import Block
from angr.ailment.expression import Call, Const, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, Return, SideEffectStatement
from angr.analyses.decompiler.stackarg_offset_manager import StackArgOffsetManager
from angr.analyses.s_reaching_definitions import VVarLocator

ADDR = 0x400000


class TestStackArgOffsetManager(unittest.TestCase):
    def test_update_stackoff_vvars_with_a_locator(self):
        project = angr.load_shellcode(b"\xc3", "amd64", load_address=ADDR)
        stack_arg = VirtualVariable(2, 1, 64, VirtualVariableCategory.STACK, oident=-0x20)
        other = VirtualVariable(5, 2, 64, VirtualVariableCategory.STACK, oident=-0x28)
        head = Block(
            ADDR,
            8,
            statements=[
                Assignment(1, stack_arg, Const(3, 5, 64), ins_addr=ADDR),
                Assignment(4, other, Const(6, 7, 64), ins_addr=ADDR + 4),
            ],
            idx=0,
        )
        tail = Block(
            ADDR + 8,
            8,
            statements=[
                SideEffectStatement(7, Call(8, Const(9, 0x500000, 64)), ins_addr=ADDR + 8),
                Return(10, [], ins_addr=ADDR + 12),
            ],
            idx=0,
        )
        graph = networkx.DiGraph()
        graph.add_edge(head, tail)

        manager = StackArgOffsetManager(project.arch.bits)
        manager.add_call_stack_arg_offset(ADDR + 8, 0, ADDR + 8, -0x20, 8)
        manager.update_stackoff_vvars(VVarLocator.from_project(project, graph, set()))

        assert manager.stackoff_to_vvars == {-0x20: {1}}
        assert manager.all_stackarg_vvars == {1}
        assert manager.is_stackarg_vvar(1)
        assert not manager.is_stackarg_vvar(2)


if __name__ == "__main__":
    unittest.main()
