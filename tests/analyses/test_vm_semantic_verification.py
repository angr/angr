#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import pickle
import tempfile
import unittest

import pyvex

import angr
from angr.analyses.cfg.vm_cfg_model import VMCFGModel
from angr.analyses.cfg.vm_cfg_node import VMCFGENode
from angr.analyses.vm_deobfuscation.semantic_verification import walk_simplified_graph
from angr.engines.vex.data_sensitive import DataSensitiveRdTmp, DataSensitiveU64
from angr.knowledge_plugins.cfg.block_id import BlockID

# mov eax, 1; jmp +0 / ret
CODE = bytes.fromhex("b801000000eb00c3")
# mov eax, 2; jmp +0 / ret
OTHER_CODE = bytes.fromhex("b802000000eb00c3")


def _simplified_cfg(proj, code):
    model = VMCFGModel("test", cfg_manager=proj.kb.cfgs, addr_type="block_id")
    nodes = []
    for addr, size in ((0x1000, 7), (0x1007, 1)):
        irsb = pyvex.lift(code[addr - 0x1000 : addr - 0x1000 + size], addr, proj.arch)
        block_id = BlockID.new(addr, (), "normal", None)
        node = VMCFGENode(addr, size, model, irsb=irsb, block_id=block_id, function_address=0x1000)
        model.add_node(block_id, node)
        nodes.append(node)
    # the exits of a simplified graph carry the block IDs of their targets
    nodes[0].irsb.next = pyvex.expr.Const(DataSensitiveU64(0x1007, nodes[1].block_id))
    nodes[1].irsb.next = DataSensitiveRdTmp(nodes[1].irsb.next.tmp, None)
    model.graph.add_edge(nodes[0], nodes[1], jumpkind="Ijk_Boring")
    return model


class TestSemanticVerificationRun(unittest.TestCase):
    def _verify(self, pickles):
        proj = angr.load_shellcode(CODE, "AMD64", load_address=0x1000, selfmodifying_code=True)
        # the verification run reads the directory of the binary
        proj.filename = "/shellcode"
        state = proj.factory.blank_state(addr=0x1000)
        state.regs.rsp = 0x7FFF0000
        state.memory.store(0x7FFF0000, 0x4000, 8, endness="Iend_LE")
        with tempfile.TemporaryDirectory() as d:
            for name, code in pickles.items():
                with open(os.path.join(d, name), "wb") as f:
                    pickle.dump(_simplified_cfg(proj, code), f)
            analysis = proj.analyses.VMDeobfuscation(
                None,
                start_addr=0x1000,
                artifacts_dir=d,
                only_verification_test=True,
                verification_state=state,
            )
        return analysis.final_state

    def test_final_state_of_final_cfg_pickle(self):
        final_state = self._verify({"pickled_final_cfg": CODE})
        assert final_state.addr == 0x4000
        assert final_state.solver.eval_one(final_state.regs.rax) == 1
        assert final_state.solver.eval_one(final_state.regs.rsp) == 0x7FFF0008

    def test_themida_pickle_takes_precedence(self):
        final_state = self._verify({"pickled_final_cfg": CODE, "themida_simplification_cfg": OTHER_CODE})
        assert final_state.solver.eval_one(final_state.regs.rax) == 2


# test edi, edi; jz 0x100a / mov eax, 1; ret / mov eax, 2; ret
BRANCH_CODE = bytes.fromhex("85ff7406b801000000c3b802000000c3")


def _branch_graph(proj, with_block_ids=True):
    model = VMCFGModel("test", cfg_manager=proj.kb.cfgs, addr_type="block_id")
    nodes = []
    for addr, size in ((0x1000, 4), (0x1004, 6), (0x100A, 6)):
        irsb = pyvex.lift(BRANCH_CODE[addr - 0x1000 : addr - 0x1000 + size], addr, proj.arch)
        block_id = BlockID.new(addr, (), "normal", None)
        node = VMCFGENode(addr, size, model, irsb=irsb, block_id=block_id, function_address=0x1000)
        model.add_node(block_id, node)
        nodes.append(node)
    head, fallthrough, taken = nodes
    head.irsb.statements[-1].dst = DataSensitiveU64(0x100A, taken.block_id if with_block_ids else None)
    head.irsb.next = pyvex.expr.Const(DataSensitiveU64(0x1004, fallthrough.block_id if with_block_ids else None))
    for node in (fallthrough, taken):
        node.irsb.next = DataSensitiveRdTmp(node.irsb.next.tmp, None)
        model.graph.add_edge(head, node, jumpkind="Ijk_Boring")
    return model, nodes


class TestWalkSimplifiedGraph(unittest.TestCase):
    def _walk(self, rdi, with_block_ids=True):
        proj = angr.load_shellcode(BRANCH_CODE, "AMD64", load_address=0x1000, selfmodifying_code=True)
        model, nodes = _branch_graph(proj, with_block_ids=with_block_ids)
        state = proj.factory.blank_state(addr=0x1000, add_options={angr.sim_options.DO_CCALLS})
        state.regs.rdi = rdi
        state.regs.rsp = 0x7FFF0000
        state.memory.store(0x7FFF0000, 0x4000, 8, endness="Iend_LE")
        nodes[0].input_state = state
        final_state = walk_simplified_graph(proj, model.graph, nodes[0])
        return nodes, final_state

    def test_walk_follows_the_concrete_path(self):
        for rdi, rax, executed, skipped in ((0, 2, 2, 1), (5, 1, 1, 2)):
            nodes, final_state = self._walk(rdi)
            assert final_state.addr == 0x4000
            assert final_state.solver.eval_one(final_state.regs.rax) == rax
            assert nodes[executed].final_states == [final_state]
            assert nodes[executed].input_state is nodes[0].final_states[0]
            assert nodes[skipped].input_state is None

    def test_walk_follows_addresses_without_block_ids(self):
        nodes, final_state = self._walk(0, with_block_ids=False)
        assert final_state.solver.eval_one(final_state.regs.rax) == 2
        assert nodes[1].input_state is None


if __name__ == "__main__":
    unittest.main()
