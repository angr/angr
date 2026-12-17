#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import unittest
from unittest.mock import patch

import angr
from angr.knowledge_plugins.cfg.cfg_model import CFGModel
from angr.knowledge_plugins.cfg.cfg_node import CFGNode
from tests.common import bin_location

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
        # Both the key lookup and the native range lookup materialize a node by ID.
        with patch.object(type(model.graph), "_node_of_id", wraps=model.graph._node_of_id) as load:
            assert model.get_any_node(26, anyaddr=True) is outer
            load.assert_called_once_with(model.graph._id_of_node(outer))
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
