#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

from angr.analyses import Decompiler
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestVirtualizeEdgeKeepsCondition(unittest.TestCase):
    def test_tac_check_node_accept_goto_keeps_its_condition(self):
        # Phoenix virtualizes an edge in check_node_accept() of tac and then rolls the region back.
        # The source block of the virtualized edge must keep its conditional jump after the rollback.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tac")
        func_addr = 0x414EE0
        proj, cfg = load_project_with_scoped_cfg(bin_path, func_addr, include_plt=True, expand_call_tree=False)
        d = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[func_addr], cfg=cfg.model)
        assert d.codegen is not None and d.codegen.text is not None
        text = d.codegen.text
        print_decompilation_result(d)

        assert re.search(r"if \(v\d+ == 10\)\s*goto LABEL_414ff1;", text) is not None, text


if __name__ == "__main__":
    unittest.main()
