from __future__ import annotations

from types import SimpleNamespace
from unittest import TestCase, main

import archinfo
import networkx
import pyvex

from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation
from angr.engines.vex.data_sensitive import DataSensitiveRdTmp, DataSensitiveU64
from angr.errors import AngrAnalysisError
from angr.knowledge_base import KnowledgeBase
from angr.knowledge_plugins.cfg.block_id import BlockID


def _fake_project(**attrs):
    project = SimpleNamespace(**attrs)
    project.kb = KnowledgeBase(project)
    return project


class _Node:
    is_simprocedure = False
    simprocedure_name = None
    no_ret = False
    function_address = 0x401000
    thumb = False
    byte_string = None
    is_syscall = False
    name = None
    size = 16

    def __init__(self, addr, irsb=None, context=None):
        self.addr = addr
        self.irsb = irsb
        self.block_id = BlockID.new(addr, context, "normal", None)
        self.instruction_addrs = []


class TestVMBranchRewriteIndirectNext(TestCase):
    """
    A lock-prefixed instruction lifts to a CAS and an exit that retries the instruction. The retry exit is never taken,
    so the decompilation graph does not have an edge for it, and the retry exit keeps its original target.
    """

    RETRY_ADDR = 0x401005
    RET_SITE = 0x402000

    def _rewrite(self, retry_block_id, successors_of):
        arch = archinfo.ArchAMD64()
        # mov eax, 1; lock xadd dword ptr [rcx+0x15c], eax; inc eax; ret
        irsb = pyvex.lift(bytes.fromhex("b801000000f00fc1815c010000ffc0c3"), 0x401000, arch)
        retry = _Node(self.RETRY_ADDR)
        ret_site = _Node(self.RET_SITE)
        exit_idx = next(i for i, stmt in enumerate(irsb.statements) if isinstance(stmt, pyvex.stmt.Exit))
        exit_stmt = irsb.statements[exit_idx]
        assert exit_stmt.dst.value == self.RETRY_ADDR
        irsb.statements[exit_idx] = pyvex.stmt.Exit(
            exit_stmt.guard,
            DataSensitiveU64(self.RETRY_ADDR, retry_block_id(retry)),
            exit_stmt.jk,
            exit_stmt.offsIP,
        )
        irsb.next = DataSensitiveRdTmp(irsb.next.tmp, ret_site.block_id)
        node = _Node(0x401000, irsb)
        graph = networkx.DiGraph([(node, succ) for succ in successors_of(retry, ret_site)])
        analysis = SimpleNamespace(
            find_exit_stmt=lambda irsb: VMDeobfuscation.find_exit_stmt(None, irsb),
            convert_addr_to_int=lambda addr, block_id, stmt_idx=0: addr + 0x7000_0000,
            project=_fake_project(arch=arch),
        )
        new_node, _ = VMDeobfuscation.create_new_node_with_block_id_addr(
            analysis, node, None, SimpleNamespace(graph=graph), {}, set()
        )
        return new_node.irsb

    def test_retry_exit_and_ret(self):
        for order in (lambda retry, ret_site: [retry, ret_site], lambda retry, ret_site: [ret_site, retry]):
            irsb = self._rewrite(lambda retry: retry.block_id, order)
            exits = [stmt for stmt in irsb.statements if isinstance(stmt, pyvex.stmt.Exit)]
            assert len(exits) == 1
            assert exits[0].dst.value == self.RETRY_ADDR
            assert isinstance(irsb.next, pyvex.expr.Const)
            assert irsb.next.con.value == self.RET_SITE + 0x7000_0000
            assert irsb.jumpkind == "Ijk_Boring"

    def test_exit_that_reaches_no_successor(self):
        # the ret has two targets and the exit has none, which we cannot express as a branch
        other = BlockID.new(self.RETRY_ADDR, (0x1234,), "normal", None)
        with self.assertRaisesRegex(AngrAnalysisError, "cannot tell which of its successors"):
            self._rewrite(lambda retry: other, lambda retry, ret_site: [retry, ret_site])

    def test_retry_exit_before_branch(self):
        arch = archinfo.ArchAMD64()
        # mov eax, 1; lock xadd dword ptr [rcx+0x15c], eax; test eax, eax; je 0x401020
        irsb = pyvex.lift(bytes.fromhex("b801000000f00fc1815c01000085c0740f"), 0x401000, arch)
        retry, taken, fallthrough = _Node(self.RETRY_ADDR), _Node(0x401020), _Node(0x401011)
        for idx, stmt in enumerate(irsb.statements):
            if isinstance(stmt, pyvex.stmt.Exit):
                succ = retry if stmt.dst.value == retry.addr else taken
                irsb.statements[idx] = pyvex.stmt.Exit(
                    stmt.guard, DataSensitiveU64(succ.addr, succ.block_id), stmt.jk, stmt.offsIP
                )
        irsb.next = pyvex.expr.Const(DataSensitiveU64(fallthrough.addr, fallthrough.block_id))
        node = _Node(0x401000, irsb)
        graph = networkx.DiGraph([(node, taken), (node, retry), (node, fallthrough)])
        analysis = SimpleNamespace(
            find_exit_stmt=lambda irsb: VMDeobfuscation.find_exit_stmt(None, irsb),
            convert_addr_to_int=lambda addr, block_id, stmt_idx=0: addr + 0x7000_0000,
            project=_fake_project(arch=arch),
        )
        analysis._retarget_early_exits = lambda *args: VMDeobfuscation._retarget_early_exits(analysis, *args)
        new_node, _ = VMDeobfuscation.create_new_node_with_block_id_addr(
            analysis, node, None, SimpleNamespace(graph=graph), {}, set()
        )
        exits = [stmt.dst.value for stmt in new_node.irsb.statements if isinstance(stmt, pyvex.stmt.Exit)]
        assert exits == [retry.addr, taken.addr + 0x7000_0000]
        assert new_node.irsb.next.con.value == fallthrough.addr + 0x7000_0000
        assert VMDeobfuscation._drop_lock_retry_successors(node, [taken, retry, fallthrough]) == [taken, fallthrough]

    def test_retry_target_that_the_jump_also_reaches(self):
        arch = archinfo.ArchAMD64()
        # lock xadd dword ptr [rcx+0x15c], eax; jmp 0x401000
        irsb = pyvex.lift(bytes.fromhex("f00fc1815c010000ebf6"), 0x401000, arch)
        node = _Node(0x401000, irsb)
        irsb.next = pyvex.expr.Const(DataSensitiveU64(node.addr, node.block_id))
        for idx, stmt in enumerate(irsb.statements):
            if isinstance(stmt, pyvex.stmt.Exit):
                irsb.statements[idx] = pyvex.stmt.Exit(
                    stmt.guard, DataSensitiveU64(node.addr, node.block_id), stmt.jk, stmt.offsIP
                )
        # the loop edge is also the edge of the jump, so we keep it
        assert VMDeobfuscation._drop_lock_retry_successors(node, [node]) == [node]

    def test_retry_exit_without_cas(self):
        arch = archinfo.ArchAMD64()
        # xchg dword ptr [rcx+0x15c], eax; jmp 0x401020
        irsb = pyvex.lift(bytes.fromhex("87815c010000eb12"), 0x401000, arch)
        retry, target = _Node(0x401000), _Node(0x401020)
        # CAS_to_mov_simplification turns the CAS of an xchg into a load and a store
        cas_idx, cas = next((i, s) for i, s in enumerate(irsb.statements) if isinstance(s, pyvex.stmt.CAS))
        irsb.statements[cas_idx : cas_idx + 1] = [
            pyvex.stmt.WrTmp(cas.oldLo, pyvex.expr.Load(cas.endness, irsb.tyenv.lookup(cas.oldLo), cas.addr)),
            pyvex.stmt.Store(cas.addr, cas.dataLo, cas.endness),
        ]
        node = _Node(0x401000, irsb)
        # the retry exit stays in the block, so we keep its edge
        assert VMDeobfuscation._drop_lock_retry_successors(node, [retry, target]) == [retry, target]


if __name__ == "__main__":
    main()
