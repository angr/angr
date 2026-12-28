#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.analyses.cfg import CFGFast

try:
    import pysoot
except ModuleNotFoundError:
    pysoot = None

from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


# pylint: disable=missing-class-docstring
# pylint: disable=no-self-use
@unittest.skipUnless(pysoot, "pysoot not available")
class TestCfgfastSoot(unittest.TestCase):
    def test_simple1(self):
        binary_path = os.path.join(test_location, "java", "simple1.jar")
        p = angr.Project(binary_path, main_opts={"entry_point": "simple1.Class1.main"}, auto_load_libs=False)
        cfg = p.analyses.CFGFastSoot()
        assert cfg.graph.nodes()
        assert not isinstance(cfg, CFGFast)
        assert p.kb.cfgs.get_most_accurate() is cfg.model

    def test_simple2(self):
        binary_path = os.path.join(test_location, "java", "simple2.jar")
        p = angr.Project(binary_path, main_opts={"entry_point": "simple2.Class1.main"}, auto_load_libs=False)
        cfg = p.analyses.CFGFastSoot()
        assert cfg.graph.nodes()

    def test_simple2_without_entry_point(self):
        # simple2.jar has no Main-Class manifest attribute, so without an explicit entry_point the loader leaves
        # Project.entry at 0. CFGFastSoot must still analyze every method of every class.
        binary_path = os.path.join(test_location, "java", "simple2.jar")
        p = angr.Project(binary_path, auto_load_libs=False)
        assert p.entry == 0
        cfg = p.analyses.CFGFastSoot()
        assert cfg.graph.nodes()
        function_names = {f.name for f in p.kb.functions.values()}
        assert "simple2.Class1.main(java.lang.String[])" in function_names
        # methods that no entry point reaches are analyzed too
        assert "simple2.Class1.unreachable(int)" in function_names

    def test_invokespecial_on_an_interface(self):
        # Impl.greet() calls Greeter.super.greet(), so the invoke's declaring class is an interface.
        # Resolving it asks SootClassHierarchy whether that interface is a subclass of Impl;
        # get_super_classes has no chain to walk for an interface and raises, which aborted the CFG.
        binary_path = os.path.join(test_location, "java", "interface_default.jar")
        p = angr.Project(binary_path, main_opts={"entry_point": "iface.Impl.main"}, auto_load_libs=False)

        cfg = p.analyses.CFGFastSoot()

        assert cfg.graph.nodes()
        names = {f.name for f in cfg.kb.functions.values()}
        assert any("greet" in name for name in names), names

    def _hooked_callee(self, procedure: angr.SimProcedure):
        binary_path = os.path.join(test_location, "java", "simple2.jar")
        p = angr.Project(binary_path, main_opts={"entry_point": "simple2.Class1.main"}, auto_load_libs=False)
        callee = next(f for f in p.analyses.CFGFastSoot().kb.functions.values() if "doStuff" in f.name)
        hooked_addr = callee.startpoint.addr

        p = angr.Project(binary_path, main_opts={"entry_point": "simple2.Class1.main"}, auto_load_libs=False)
        p.hook(hooked_addr, procedure)
        cfg = p.analyses.CFGFastSoot()

        node = cfg.model.get_any_node(hooked_addr)
        assert node is not None
        assert node.is_simprocedure
        assert not list(cfg.graph.successors(node))
        assert any(data["jumpkind"] == "Ijk_Call" for _, _, data in cfg.graph.in_edges(node, data=True))
        return node, p.kb.functions[hooked_addr.method]

    def test_hooked_returning_procedure(self):
        node, func = self._hooked_callee(angr.SIM_PROCEDURES["stubs"]["ReturnUnconstrained"]())
        assert node.no_ret is False
        assert func.returning is True

    def test_hooked_nonreturning_procedure(self):
        node, _ = self._hooked_callee(angr.SIM_PROCEDURES["stubs"]["PathTerminator"]())
        assert node.no_ret is True


if __name__ == "__main__":
    unittest.main()
