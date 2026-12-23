#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
import angr.analyses.decompiler
from angr.utils.ail import has_call
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


# pylint: disable=missing-class-docstring
# pylint: disable=no-self-use
class TestClinic(unittest.TestCase):
    def test_ite_in_the_delay_slot_of_a_branch(self):
        # 0x454174: b 0x454190
        # 0x454178: movt $v0, $zero, $fcc0
        proj = angr.Project(os.path.join(test_location, "mipsel", "busybox"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True, regions=[(0x45412C, 0x4541A4)], function_starts=[0x45412C], start_at_entry=False
        )
        clinic = proj.analyses.Clinic(cfg.kb.functions[0x45412C], cfg=cfg.model)
        assert clinic.graph is not None
        block = next(b for b in clinic.graph if any(s.tags.get("ins_addr") == 0x454178 for s in b.statements))
        assert [b.addr for b in clinic.graph.successors(block)] == [0x454190]

        # 0x423ef0: jalr $t9
        # 0x423ef4: swr $a2, 0x1a($sp)
        cfg = proj.analyses.CFGFast(
            normalize=True, regions=[(0x423E98, 0x423F30)], function_starts=[0x423E98], start_at_entry=False
        )
        clinic = proj.analyses.Clinic(cfg.kb.functions[0x423E98], cfg=cfg.model)
        assert clinic.graph is not None
        assert has_call(next(b for b in clinic.graph if b.addr == 0x423ECC))

    def test_smoketest(self):
        binary_path = os.path.join(test_location, "x86_64", "all")
        proj = angr.Project(binary_path, auto_load_libs=False, load_debug_info=True)

        cfg = proj.analyses.CFG(normalize=True)
        main_func = cfg.kb.functions["main"]

        proj.analyses.Clinic(main_func)


if __name__ == "__main__":
    unittest.main()
