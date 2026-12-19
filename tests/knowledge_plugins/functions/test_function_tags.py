#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.knowledge_plugins.functions.function_manager import SpillingFunctionDict
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")

TAGS = ("HAS_XOR", "HAS_SQL")


class TestFunctionTags(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin_path = os.path.join(test_location, "x86_64", "fauxware")

    def _project(self) -> tuple[angr.Project, int]:
        proj = angr.Project(self.bin_path, auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        func = proj.kb.functions["main"]
        func.tags = TAGS
        return proj, func.addr

    def test_tags_survive_spilling(self):
        proj, addr = self._project()
        fm = proj.kb.functions
        fm.cache_limit = 1
        function_map = fm._function_map
        assert isinstance(function_map, SpillingFunctionDict)
        assert addr in function_map._spilled_keys
        assert fm.get_func_tags(addr) == TAGS
        assert fm.get_by_addr(addr, meta_only=True).tags == TAGS
        assert fm[addr].tags == TAGS


if __name__ == "__main__":
    unittest.main()
