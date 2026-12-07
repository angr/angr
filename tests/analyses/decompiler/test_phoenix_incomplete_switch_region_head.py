#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

import networkx

import angr
from angr.ailment import Block, Manager
from angr.ailment.expression import BinaryOp, Call, Const, Load, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Jump, SideEffectStatement
from angr.analyses import Decompiler
from angr.analyses.decompiler.region_overlay import OverlayManager
from angr.analyses.decompiler.sequence_walker import SequenceWalker
from angr.analyses.decompiler.structurer_nodes import LoopNode, SwitchCaseNode
from angr.analyses.decompiler.structuring.phoenix import PhoenixStructurer
from angr.analyses.decompiler.utils import sequence_to_blocks
from angr.knowledge_plugins.cfg import IndirectJump, IndirectJumpType
from tests.common import WORKER, bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestPhoenixIncompleteSwitchRegionHead(unittest.TestCase):
    def test_jump_table_latch_does_not_absorb_loop_head(self):
        # The loop at 0x422deb ends in the block at 0x422dd0, which is "setne al; jmp [eax*4+0x443634]". The two
        # jump table entries are the loop successor 0x422c92 and the loop head 0x422deb.
        bin_path = os.path.join(
            test_location, "i386", "windows", "50e5f670700243535f8ff558831dbbc314b215092f523355aa7a1c26205ece37"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            show_progressbar=not WORKER,
            normalize=True,
            regions=[(0x422C92, 0x422CA0), (0x422DD0, 0x4231F5)],
            function_starts=[0x422DEB],
            symbols=False,
            function_prologues=False,
            start_at_entry=False,
            force_smart_scan=False,
            force_complete_scan=False,
        )
        assert cfg.model.jump_tables[0x422DD0].jumptable_entries == [0x422C92, 0x422DEB]

        d = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x422DEB], cfg=cfg.model)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)
        assert d.structuring_failures == []
        text = d.codegen.text
        # the indirect jump stays at the end of the loop body
        loop_start = text.index("while (1)")
        dispatch = text.index("goto *((void *)(g_443634[", loop_start)
        # the code of the loop head is in the loop body
        assert loop_start < text.index("sub_408a50(") < dispatch

    def test_unpacking_incomplete_switch_at_loop_head(self):
        """
        The head of the loop is a jump table dispatch without a bounds check, and both cases go to the latch. The
        no-default switch-case matcher unpacks the incomplete switch-case node when the node is the region head.
        """
        project = angr.load_shellcode(b"\xc3", arch="x86", load_address=0x400000)
        manager = Manager()

        def constant(value):
            return Const(manager.next_atom(), value, 32)

        def goto_block(addr, target, dst):
            call = SideEffectStatement(
                manager.next_atom(), Call(manager.next_atom(), constant(target), args=[], bits=32), ins_addr=addr
            )
            return Block(addr, 4, statements=[call, Jump(manager.next_atom(), dst, ins_addr=addr)])

        index = VirtualVariable(manager.next_atom(), 1, 32, VirtualVariableCategory.REGISTER, oident=8)
        offset = BinaryOp(manager.next_atom(), "Mul", [index, constant(4)], False, bits=32)
        address = BinaryOp(manager.next_atom(), "Add", [offset, constant(0x600000)], False, bits=32)
        dispatch = goto_block(0x400010, 0x500000, Load(manager.next_atom(), address, 4, "Iend_LE"))
        case0 = goto_block(0x400020, 0x500010, constant(0x400040))
        case1 = goto_block(0x400030, 0x500020, constant(0x400040))
        latch = goto_block(0x400040, 0x500030, constant(0x400010))

        graph = networkx.DiGraph(
            [(dispatch, case0), (dispatch, case1), (case0, latch), (case1, latch), (latch, dispatch)]
        )
        overlay = OverlayManager(graph)
        region = overlay.root.create_subregion(dispatch, list(graph.nodes), cyclic=True)

        jump = IndirectJump(dispatch.addr, dispatch.addr, dispatch.addr, "Ijk_Boring", 0)
        jump.type = IndirectJumpType.Jumptable_AddressLoadedFromMemory
        jump.jumptable = True
        jump.add_jumptable(0x600000, 8, 4, [case0.addr, case1.addr], is_primary=True)

        result = project.analyses[PhoenixStructurer].prep(fail_fast=True)(
            region, jump_tables={dispatch.addr: jump}, ail_manager=manager
        )
        assert isinstance(result.result, LoopNode)

        switches: list[SwitchCaseNode] = []

        def handle_switch(node, **kwargs):
            switches.append(node)
            return walker._handle_SwitchCase(node, **kwargs)  # pylint:disable=protected-access

        walker = SequenceWalker(handlers={SwitchCaseNode: handle_switch})
        walker.walk(result.result)
        assert len(switches) == 1
        assert set(switches[0].cases) == {0, 1}
        assert switches[0].default_node is None

        block_addrs = {block.addr for block in sequence_to_blocks(result.result)}
        assert block_addrs == {dispatch.addr, case0.addr, case1.addr, latch.addr}


if __name__ == "__main__":
    unittest.main()
