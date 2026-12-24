#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
"""Stock classes keep their upstream surface for objects without a VM identity."""

from __future__ import annotations

import inspect
import pickle
import unittest

from angr.analyses.cfg.cfg_job_base import CFGJobBase
from angr.analyses.cfg.vm_cfg_model import VMCFGModel
from angr.analyses.cfg.vm_cfg_node import VMCFGENode
from angr.code_location import CodeLocation
from angr.codenode import BlockNode
from angr.knowledge_plugins.cfg import CFGModel
from angr.knowledge_plugins.cfg.block_id import BlockID, vm_block_id_text
from angr.knowledge_plugins.cfg.cfg_node import CFGENode


class TestBlockNodeRepr(unittest.TestCase):
    def test_repr_without_block_id(self):
        assert repr(BlockNode(0x1000, 4)) == "<BlockNode at 0x1000 (size 4)>"

    def test_repr_with_block_id(self):
        bid = BlockID(0x1000, None, "normal", vm_vpc=7)
        assert repr(BlockNode(0x1000, 4, block_id=bid)) == f"<BlockNode at 0x1000 (size 4) VM-VPC is {bid}>"

    def test_repr_with_a_block_id_without_a_vpc(self):
        bid = BlockID(0x1000, None, "normal")
        assert repr(BlockNode(0x1000, 4, block_id=bid)) == (
            "<BlockNode at 0x1000 (size 4) VM-VPC is <BlockID 0x001000 (None) VM-VPC:None % Jump Type:normal>>"
        )


class TestBlockIDRepr(unittest.TestCase):
    def test_repr_without_a_vpc(self):
        bid = BlockID(0x1000, (None, 0x2000), "normal")
        assert repr(bid) == str(bid) == "<BlockID 0x001000 (None@0x2000) % normal>"

    def test_repr_with_a_vpc(self):
        bid = BlockID(0x1000, (None, 0x2000), "normal", vm_vpc=7)
        assert repr(bid) == str(bid) == "<BlockID 0x001000 (None@0x2000) VM-VPC:7 % Jump Type:normal>"

    def test_vm_text(self):
        assert (
            vm_block_id_text(BlockID(0x1000, (None, 0x2000), "normal"))
            == "<BlockID 0x001000 (None@0x2000) VM-VPC:None % Jump Type:normal>"
        )
        assert vm_block_id_text(BlockID(0x1000, None, "exit", vm_vpc=7)) == repr(
            BlockID(0x1000, None, "exit", vm_vpc=7)
        )
        assert vm_block_id_text(0x1000) == "4096"

    def test_code_location_repr(self):
        bid = BlockID(0x1000, None, "normal")
        assert repr(CodeLocation(0x1000, 2, block_id=bid)) == (
            "<0x1000[2]<BlockID 0x001000 (None) VM-VPC:None % Jump Type:normal> contextless>"
        )
        assert repr(CodeLocation(0x1000, 2)) == "<0x1000[2] contextless>"


class TestCFGENode(unittest.TestCase):
    def test_stock_node_has_no_vm_members(self):
        node = CFGENode(0x1000, 4, CFGModel("stock"), callstack_key=(None, 0x1000))
        assert repr(node) == "<CFGENode 0x1000[4]>"
        assert hash(node) == hash(((None, 0x1000), 0x1000, 0, None, None))
        assert not hasattr(node, "vm_vpc")
        assert "vm_vpc" not in inspect.signature(CFGENode.__init__).parameters
        assert "vm_vpc" not in node.__getstate__()
        assert "to_codenode" not in vars(CFGENode)
        assert node.to_codenode().block_id is None

    def test_stock_node_loads_a_state_with_a_vm_vpc(self):
        state = CFGENode(0x1000, 4, None).__getstate__()
        state["vm_vpc"] = 7
        node = CFGENode.__new__(CFGENode)
        node.__setstate__(state)
        assert node.addr == 0x1000

    def test_vm_node_keeps_its_identity(self):
        bid = BlockID(0x1000, (None, 0x1000), "normal", vm_vpc=7)
        model = VMCFGModel("vm")
        node = VMCFGENode(0x1000, 4, model, block_id=bid, vm_vpc=7, callstack_key=(None, 0x1000))
        assert repr(node) == "<CFGENode 0x1000 (None0x1000 )vm-vpc:7 [4]>"
        assert hash(node) == hash(((None, 0x1000), 7, 0x1000, 0, None, None))
        assert node.to_codenode().block_id == bid
        assert pickle.loads(pickle.dumps(node)).vm_vpc == 7

        no_vpc = VMCFGENode(0x1000, 4, model, block_id=bid, callstack_key=(None, 0x1000))
        assert repr(no_vpc) == "<CFGENode 0x1000 (None0x1000 )vm-vpc:None [4]>"
        assert hash(no_vpc) == hash(((None, 0x1000), None, 0x1000, 0, None, None))
        assert node != no_vpc


class TestCFGModelAndJob(unittest.TestCase):
    def test_only_the_vm_model_has_nodes_by_addr(self):
        assert not hasattr(CFGModel("stock"), "_nodes_by_addr")
        model = VMCFGModel("vm")
        model._nodes_by_addr[0x1000].append(None)  # pylint:disable=protected-access
        assert "_nodes_by_addr" in model.__getstate__()

    def test_job_base_signature(self):
        params = list(inspect.signature(CFGJobBase.__init__).parameters)
        assert params[1:6] == ["addr", "state", "context_sensitivity_level", "block_id", "src_block_id"]
        assert "vm_vpc" not in params


if __name__ == "__main__":
    unittest.main()
