#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.ailment import Block, Manager
from angr.ailment.expression import Const
from angr.ailment.statement import Jump
from angr.analyses.decompiler.region_simplifiers.goto import GotoSimplifier
from angr.analyses.decompiler.structurer_nodes import SequenceNode


class TestGotoSimplifier(unittest.TestCase):
    def test_only_gotos_that_leave_the_function_are_kept(self):
        # 0x400000: test eax, eax; je 0x400005; nop; 0x400005: nop; ret
        # 0x400010: test eax, eax; je 0x400015; nop; 0x400015: jmp 0x400005
        code = bytes.fromhex("85c074019090c3") + b"\xcc" * 9 + bytes.fromhex("85c0740190ebee")
        project = angr.load_shellcode(code, arch="amd64", load_address=0x400000)
        project.analyses.CFGFast(normalize=True, function_starts=[0x400000, 0x400010])
        func = project.kb.functions[0x400010]
        assert 0x400015 in func.block_addrs_set
        assert 0x400005 not in func.block_addrs_set
        assert any(dst.addr == 0x400005 and data["outside"] for _, dst, data in func.transition_graph.edges(data=True))
        manager = Manager()

        def goto_block(addr: int, target: int) -> Block:
            return Block(
                addr, 2, statements=[Jump(manager.next_atom(), Const(manager.next_atom(), target, 64), ins_addr=addr)]
            )

        # The first goto targets a block of the function that is no longer in the structured output
        # The second goto targets a block of the other function that this function jumps to
        # The third goto targets an address that is not a block
        to_removed_block = goto_block(0x400010, 0x400015)
        to_foreign_block = goto_block(0x400012, 0x400005)
        to_no_block = goto_block(0x400014, 0x400016)
        seq = SequenceNode(0x400010, nodes=[to_removed_block, to_foreign_block, to_no_block])

        simp = GotoSimplifier(seq, function=func, kb=project.kb)

        assert to_removed_block.statements == []
        assert len(to_foreign_block.statements) == 1
        assert isinstance(to_foreign_block.statements[0], Jump)
        assert to_no_block.statements == []
        assert {goto.dst_addr for goto in simp.irreducible_gotos} == {0x400005}


if __name__ == "__main__":
    unittest.main()
