#!/usr/bin/env python3
# pylint:disable=missing-class-docstring
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.cfg"  # pylint:disable=redefined-builtin

import copy
import pickle
import unittest

import archinfo
import pyvex

import angr

from angr.engines.vex.data_sensitive import DataSensitiveRdTmp, DataSensitiveU64
from angr.knowledge_plugins.cfg.block_id import BlockID
from angr.analyses.cfg.vm_cfg_node import VMCFGENode
from angr.block import Block
from angr.knowledge_plugins.cfg.cfg_node import CFGENode, clone_irsb

# mov rax, 1; add rax, rbx; ret
STRAIGHT = b"\x48\xc7\xc0\x01\x00\x00\x00\x48\x01\xd8\xc3"
# mov rax, 1; add rax, rbx; cmp rax, 2; je +2
BRANCH = b"\x48\xc7\xc0\x01\x00\x00\x00\x48\x01\xd8\x48\x83\xf8\x02\x74\x02"


def _lift(code):
    return pyvex.lift(code, 0x401000, archinfo.ArchAMD64(), opt_level=0)


def _put_index(irsb, data_type, value=None):
    return next(
        i
        for i, s in enumerate(irsb.statements)
        if isinstance(s, pyvex.stmt.Put)
        and isinstance(s.data, data_type)
        and (value is None or s.data.con.value == value)
    )


class TestCFGENodeIRSBCopy(unittest.TestCase):
    def test_node_owns_a_copy_that_shares_the_arch(self):
        irsb = _lift(STRAIGHT)
        node = VMCFGENode(0x401000, irsb.size, None, irsb=irsb, instruction_addrs=list(irsb.instruction_addresses))

        assert node.irsb is not irsb
        assert node.irsb.arch is irsb.arch
        assert str(node.irsb) == str(irsb)
        assert all(a is not b for a, b in zip(node.irsb.statements, irsb.statements))

        # rewriting the node must not touch the source
        node.irsb.statements = node.irsb.statements[:1]
        node.irsb.jumpkind = "Ijk_Boring"
        assert len(irsb.statements) > 1
        assert irsb.jumpkind == "Ijk_Ret"

    def test_stock_node_does_not_keep_the_irsb(self):
        irsb = _lift(STRAIGHT)
        node = CFGENode(0x401000, irsb.size, None, irsb=irsb, vm_vpc=7)

        assert node.irsb is None
        assert list(node.instruction_addrs) == list(irsb.instruction_addresses)
        assert "irsb" not in node.__getstate__()
        loaded = pickle.loads(pickle.dumps(node))
        assert type(loaded) is CFGENode
        assert loaded.irsb is None
        assert loaded.vm_vpc == 7

    def test_owned_irsb_is_not_cloned(self):
        irsb = _lift(STRAIGHT)
        node = VMCFGENode(0x401000, irsb.size, None, irsb=irsb, irsb_owned=True)
        assert node.irsb is irsb

    def test_block_wraps_the_irsb_of_the_node(self):
        proj = angr.load_shellcode(STRAIGHT, "amd64", load_address=0x401000)
        model = proj.kb.cfgs.new_model("vm")
        node = VMCFGENode(0x401000, len(STRAIGHT), model, irsb=_lift(STRAIGHT))
        node.irsb.statements = node.irsb.statements[:1]

        block = node.block
        assert isinstance(block, Block)
        assert block.vex is node.irsb

    def test_pickle_and_copy_keep_the_class_the_irsb_and_the_vpc(self):
        irsb = _lift(STRAIGHT)
        bid = BlockID(0x401000, None, "normal", 7)
        node = VMCFGENode(0x401000, irsb.size, None, irsb=irsb, block_id=bid, vm_vpc=7)

        for other in (pickle.loads(pickle.dumps(node)), node.copy(), copy.copy(node)):
            assert type(other) is VMCFGENode
            assert other.vm_vpc == 7
            assert other.irsb is not node.irsb
            assert str(other.irsb) == str(irsb)
            assert other == node and hash(other) == hash(node)

        # a node of the base class with the same key is the same graph node
        stock = CFGENode(0x401000, irsb.size, None, block_id=bid, vm_vpc=7)
        assert stock == node and node == stock and hash(stock) == hash(node)

    def test_clone_matches_deepcopy(self):
        irsb = _lift(BRANCH)
        assert irsb.exit_statements  # populate the lazy cache so that the clone must remap the cache
        bid = BlockID(0x401000, None, "normal", 0x1234)
        const_idx = _put_index(irsb, pyvex.expr.Const, value=1)  # mov rax, 1
        tmp_idx = _put_index(irsb, pyvex.expr.RdTmp)
        irsb.statements[tmp_idx].data = DataSensitiveRdTmp(irsb.statements[tmp_idx].data.tmp, bid)
        irsb.next = pyvex.expr.Const(DataSensitiveU64(0x401010, bid))

        clone = clone_irsb(irsb)
        ref = copy.deepcopy(irsb)
        assert str(clone) == str(ref)
        assert clone.tyenv is not irsb.tyenv and clone.tyenv.types == irsb.tyenv.types
        assert clone.instruction_addresses == irsb.instruction_addresses

        # `exit_statements` refer to the statements of the clone, as with deepcopy
        assert clone.exit_statements
        for _, idx, stmt in clone.exit_statements:
            assert stmt is clone.statements[idx]

        # data-sensitive extras survive and are independent objects
        assert isinstance(clone.statements[tmp_idx].data, DataSensitiveRdTmp)
        assert clone.statements[tmp_idx].data.block_id == bid
        assert clone.statements[tmp_idx].data is not irsb.statements[tmp_idx].data
        assert isinstance(clone.next.con, DataSensitiveU64)
        assert clone.next.con.block_id == bid
        assert clone.next.con is not irsb.next.con

        # in-place statement rewrites stay local to the clone
        clone.statements[const_idx].data = pyvex.expr.Const(pyvex.const.U64(7))
        assert irsb.statements[const_idx].data.con.value == 1


if __name__ == "__main__":
    unittest.main()
