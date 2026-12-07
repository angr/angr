#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import networkx

import angr
from angr.ailment import Block, Manager
from angr.ailment.expression import BinaryOp, Call, Const, Load, Register, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, Jump, Return, SideEffectStatement
from angr.analyses.decompiler.region_overlay import OverlayManager
from angr.analyses.decompiler.sequence_walker import SequenceWalker
from angr.analyses.decompiler.structurer_nodes import BreakNode, SwitchCaseNode
from angr.analyses.decompiler.structuring.phoenix import PhoenixStructurer
from angr.analyses.decompiler.utils import sequence_to_blocks
from angr.knowledge_plugins.cfg import IndirectJump, IndirectJumpType

TABLE = 0x600000
END = 0x400060


class TestPhoenixNoDefaultSwitch(unittest.TestCase):
    def setUp(self):
        self.project = angr.load_shellcode(b"\xc3", arch="x86", load_address=0x400000)
        self.manager = Manager()

    def _const(self, value):
        return Const(self.manager.next_atom(), value, 32)

    def _call(self, addr, target):
        call = Call(self.manager.next_atom(), self._const(target), args=[], bits=32)
        return SideEffectStatement(self.manager.next_atom(), call, ins_addr=addr)

    def _jump(self, addr, target):
        return Jump(self.manager.next_atom(), self._const(target), ins_addr=addr)

    def _table_target(self):
        # the index is bounded by the mask, so the switch has no default case
        index = BinaryOp(
            self.manager.next_atom(), "And", [Register(self.manager.next_atom(), 8, 32), self._const(3)], False, bits=32
        )
        offset = BinaryOp(self.manager.next_atom(), "Mul", [index, self._const(4)], False, bits=32)
        address = BinaryOp(self.manager.next_atom(), "Add", [offset, self._const(TABLE)], False, bits=32)
        return Load(self.manager.next_atom(), address, 4, "Iend_LE")

    def _structure(self, dispatch_statements):
        # switch (x & 3) { case 0: f(); break; case 1: g(); case 2: h(); break; case 3: return 1; } return 0;
        # the block of case 1 ends with a call and falls through to the block after the switch
        dispatch = Block(0x400000, 4, statements=dispatch_statements)
        case0 = Block(0x400020, 4, statements=[self._call(0x400020, 0x500000), self._jump(0x400020, END)])
        case2 = Block(0x400030, 4, statements=[self._call(0x400030, 0x500020), self._jump(0x400030, END)])
        case3 = Block(0x400040, 4, statements=[Return(self.manager.next_atom(), [self._const(1)], ins_addr=0x400040)])
        case1 = Block(0x400050, 4, statements=[self._call(0x400050, 0x500010)])
        end = Block(END, 4, statements=[Return(self.manager.next_atom(), [self._const(0)], ins_addr=END)])
        cases = [case0, case1, case2, case3]
        graph = networkx.DiGraph([(dispatch, case) for case in cases] + [(case0, end), (case1, end), (case2, end)])
        overlay = OverlayManager(graph)
        overlay.root.head = dispatch

        jump = IndirectJump(dispatch.addr, dispatch.addr, dispatch.addr, "Ijk_Boring", 0)
        jump.type = IndirectJumpType.Jumptable_AddressLoadedFromMemory
        jump.jumptable = True
        jump.add_jumptable(TABLE, len(cases) * 4, 4, [case.addr for case in cases], is_primary=True)

        result = self.project.analyses[PhoenixStructurer].prep(fail_fast=True)(
            overlay.root, jump_tables={dispatch.addr: jump}, ail_manager=self.manager
        )
        assert result.result is not None
        blocks = sequence_to_blocks(result.result)
        missing = [hex(b.addr) for b in (*cases, end) if b not in blocks]
        assert not missing, missing

        switches: list[SwitchCaseNode] = []

        def handle_switch(node, **kwargs):
            switches.append(node)
            return walker._handle_SwitchCase(node, **kwargs)  # pylint:disable=protected-access

        walker = SequenceWalker(handlers={SwitchCaseNode: handle_switch})
        walker.walk(result.result)
        assert len(switches) == 1
        return switches[0], case1

    def test_jump_target_assigned_before_the_jump(self):
        # the jump target has another use, so it stays in a variable that the statement before the jump assigns
        target = VirtualVariable(self.manager.next_atom(), 100, 32, VirtualVariableCategory.REGISTER, oident=16)
        assignment = Assignment(self.manager.next_atom(), target, self._table_target(), ins_addr=0x400000)
        switch, _ = self._structure([assignment, Jump(self.manager.next_atom(), target, ins_addr=0x400004)])
        assert list(switch.cases) == [0, 1, 2, 3]
        assert switch.default_node is None

    def test_case_falling_through_to_the_switch_successor_breaks(self):
        switch, case1 = self._structure([Jump(self.manager.next_atom(), self._table_target(), ins_addr=0x400000)])
        assert list(switch.cases) == [0, 1, 2, 3]
        assert switch.default_node is None
        case_node = switch.cases[1]
        assert sequence_to_blocks(case_node)[0] is case1
        # case 2 follows case 1, so case 1 must leave the switch explicitly
        last = case_node.nodes[-1]
        assert isinstance(last, BreakNode) and last.target == END


if __name__ == "__main__":
    unittest.main()
