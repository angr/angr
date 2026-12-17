#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import unittest
from unittest.mock import patch

import angr
from angr.knowledge_plugins.cfg.cfg_model import CFGModel
from angr.knowledge_plugins.cfg.cfg_node import CFGNode
from tests.common import bin_location, minimal_project

test_location = os.path.join(bin_location, "tests")
arches = {"i386", "x86_64"}


# pylint: disable=missing-class-docstring
# pylint: disable=no-self-use
class TestCfgGetAnyNode(unittest.TestCase):
    def test_unavailable_exact_record(self):
        model = CFGModel("CFGFast")
        model.add_node(0, CFGNode(0, 4, model))
        # the two lookups of the store that create a node view
        with (
            patch.object(type(model.graph), "get_node_by_key", side_effect=KeyError),
            patch.object(type(model.graph), "_node_of_id", side_effect=KeyError),
        ):
            assert model.get_any_node(0, force_fastpath=True) is None
            assert model.get_any_node(0, is_syscall=False) is None

    def test_get_any_node_overlaps_and_misses(self):
        # pylint: disable=protected-access
        model = CFGModel("CFGFast")
        for addr in range(20):
            model.add_node(addr, CFGNode(addr, 1, model))
        outer = CFGNode(20, 16, model, is_syscall=False)
        inner = CFGNode(24, 8, model, is_syscall=True)
        model.add_node(20, outer)
        model.add_node(24, inner)

        assert model.get_any_node(26) is None
        assert model._node_addrs is None
        assert model.get_any_node(26, anyaddr=True, force_fastpath=True) is None
        with patch.object(type(model.graph), "get_node_by_key", wraps=model.graph.get_node_by_key) as load:
            assert model.get_any_node(26, anyaddr=True) is outer
            load.assert_called_once_with((20, 16))
        assert model.get_any_node(24, anyaddr=True) is inner
        assert model.get_any_node(24, anyaddr=True, is_syscall=False) is outer
        assert model.get_any_node(26, anyaddr=True, is_syscall=True) is inner
        assert model.get_any_node(36, anyaddr=True) is None
        model.remove_node(20, outer)
        assert model.get_any_node(26, anyaddr=True) is inner

    def test_get_any_node_thumb_start(self):
        model = CFGModel("CFGFast", is_arm=True)
        node = CFGNode(0x101, 4, model, thumb=True)
        model.add_node(0x101, node)
        assert model.get_any_node(0x100, force_fastpath=True) is None
        assert model.get_any_node(0x100) is node
        assert model.get_any_node(0x103, anyaddr=True) is node
        assert model.get_any_node(0x104, anyaddr=True) is None

    def test_get_any_node_spilled(self):
        # pylint: disable=protected-access
        model = minimal_project(cache_limits={"cfg_segment_bytes": 1 << 20}).kb.cfgs["CFGFast"]
        spanning = CFGNode(0x1FFFF8, 0x10, model, block_id=0x1FFFF8)
        short = CFGNode(0x1FFFF0, 4, model, block_id=0x1FFFF0)
        inside = CFGNode(0x200100, 0x20, model, block_id=0x200100)
        inside_later = CFGNode(0x200100, 0x40, model, block_id=0x200100)
        overlapping = CFGNode(0x200110, 0x20, model, block_id=0x200110)
        others = [CFGNode(addr, 4, model, block_id=addr) for addr in (0x1000, 0x300000, 0x500000)]
        for node in (spanning, short, inside, inside_later, overlapping, *others):
            model.graph.add_node(node)
        model.graph._graph.evict_all()
        loads = model.graph.segment_stats()["loads"]

        # the block with the lowest address wins, and the first block wins at one address
        assert model.get_any_node(0x200118, anyaddr=True) is inside
        assert model.get_any_node(0x200128, anyaddr=True) is overlapping
        assert model.get_any_node(0x200138, anyaddr=True) is None
        assert model.graph.segment_stats()["loads"] - loads == 1
        # the previous segment is loaded only when one of its blocks reaches the address
        assert model.get_any_node(0x200004, anyaddr=True) is spanning
        assert model.get_any_node(0x200004) is None
        assert model.graph.segment_stats()["loads"] - loads == 2
        assert model.get_any_node(0x300002, anyaddr=True) is others[1]
        assert model.get_any_node(0x400002, anyaddr=True) is None
        assert model.graph.segment_stats()["loads"] - loads == 3
        assert model._node_addrs is None

    def test_cfg_get_any_node(self):
        for arch in arches:
            self.run_cfg_get_any_node(arch)

    def run_cfg_get_any_node(self, arch):
        test_file = os.path.join(test_location, arch, "hello_world")
        proj = angr.Project(test_file, auto_load_libs=False)
        cfg = proj.analyses.CFGFast()

        for node1 in cfg.model.nodes():
            if node1.size == 0:
                node2 = cfg.model.get_any_node(addr=node1.addr, anyaddr=True)
                assert node2 is not None


if __name__ == "__main__":
    unittest.main()
