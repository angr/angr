# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import logging
import os
import unittest
from unittest import mock

from angr.analyses.decompiler.region_identifier import RegionIdentifier
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestRegionIdentifierIrreducibleLoops(unittest.TestCase):
    """
    Functions with an irreducible loop nested in another loop. The loop heads chosen for the irreducible strongly
    connected component used to leave a loop body whose every node has a successor in the body other than the loop
    head. Acyclic region identification then found no end node in that body, logged "No end node is found in a
    supposedly acyclic graph" and left the loop body unstructured.
    """

    def _decompile(self, bin_path: str, addr: int, preset: str | None) -> str:
        proj, cfg = load_project_with_scoped_cfg(bin_path, addr, project_kwargs={"auto_load_libs": False})

        # acyclic region identification structures a loop body from its head to an end node: a node with no successor
        # in the body other than the head. check that every loop body has one when its loop region is made.
        bodies_without_end_node = []
        abstract_cyclic_region = RegionIdentifier._abstract_cyclic_region

        def check_loop_body(ri, graph, loop_nodes, head, *args):
            loop_nodes = set(loop_nodes)
            if not any(all(s == head or s not in loop_nodes for s in graph.successors(n)) for n in loop_nodes):
                bodies_without_end_node.append(head.addr)
            return abstract_cyclic_region(ri, graph, loop_nodes, head, *args)

        with (
            mock.patch.object(RegionIdentifier, "_abstract_cyclic_region", autospec=True, side_effect=check_loop_body),
            self.assertNoLogs("angr.analyses.decompiler.region_identifier", level=logging.CRITICAL),
        ):
            dec = proj.analyses.Decompiler(proj.kb.functions[addr], cfg=cfg.model, preset=preset)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert not dec.structuring_failures
        assert not bodies_without_end_node, (
            f"loop bodies without an end node: {[hex(a) for a in bodies_without_end_node]}"
        )
        return dec.codegen.text

    def test_ls_get_funky_string(self):
        # coreutils get_funky_string(): a state machine whose ground state and escape states form an irreducible
        # strongly connected component with several entries
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "ls.o")
        for preset in (None, "full"):
            with self.subTest(preset=preset):
                text = self._decompile(bin_path, 0x4001D0, preset)
                # one loop over the input, left at its single return
                assert text.count("return ") == 1
                assert "switch (" in text

    def test_loop_with_two_entry_inner_loop_x86_64(self):
        # the inner loop of 0x180157109 is entered at 0x18015710f and at 0x18015713a
        bin_path = os.path.join(
            test_location,
            "x86_64",
            "windows",
            "444a401b900eb825f216e95111dcb6ef94b01a81fc7b88a48599867db8c50365.sys",
        )
        for preset in (None, "full"):
            with self.subTest(preset=preset):
                text = self._decompile(bin_path, 0x180157107, preset)
                # the outer loop and the inner loop
                assert text.count("while (1)") == 2

    def test_loop_with_two_entry_inner_loop_i386(self):
        bin_path = os.path.join(
            test_location, "i386", "windows", "56f41bc38419e26de02bfb9438d7ddefd8561c668018fd29dc56521c060ab3e3"
        )
        for preset in (None, "full"):
            with self.subTest(preset=preset):
                self._decompile(bin_path, 0x41B676, preset)

    def test_coreutils_dir_0x405740(self):
        # an irreducible strongly connected component nested in the loop at 0x405740
        bin_path = os.path.join(test_location, "x86_64", "decbench_coreutils_dir_O2_noinline_stripped")
        for preset in (None, "full"):
            with self.subTest(preset=preset):
                self._decompile(bin_path, 0x405740, preset)


if __name__ == "__main__":
    unittest.main()
