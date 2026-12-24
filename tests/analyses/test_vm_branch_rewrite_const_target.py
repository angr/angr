from __future__ import annotations

from types import SimpleNamespace
from unittest import TestCase, main

import archinfo
import networkx
import pyvex

from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation
from angr.errors import AngrAnalysisError
from angr.knowledge_plugins.cfg.block_id import BlockID


class _Node:
    is_simprocedure = False

    def __init__(self, addr, irsb=None):
        self.addr = addr
        self.irsb = irsb
        self.block_id = BlockID.new(addr, None, "normal", None)


class TestVMBranchRewriteConstTarget(TestCase):
    def test_two_successors_of_constant_jump(self):
        arch = archinfo.ArchX86()
        # push 0x414259; ret
        irsb = pyvex.lift(bytes.fromhex("6859424100c3"), 0x401000, arch)
        irsb.next = pyvex.expr.Const(pyvex.const.U32(0x414259))
        node, succ0, succ1 = _Node(0x401000, irsb), _Node(0xB01038), _Node(0x414259)
        graph = networkx.DiGraph([(node, succ0), (node, succ1)])
        analysis = SimpleNamespace(
            find_exit_stmt=lambda irsb: VMDeobfuscation.find_exit_stmt(None, irsb),
            convert_addr_to_int=lambda addr, block_id: addr,
            project=SimpleNamespace(arch=arch),
        )
        with self.assertRaisesRegex(AngrAnalysisError, "two successors"):
            VMDeobfuscation.create_new_node_with_block_id_addr(
                analysis, node, None, SimpleNamespace(graph=graph), {}, set()
            )


if __name__ == "__main__":
    main()
