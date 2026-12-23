#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
"""
Changes to the FunctionCore fields of a function are saved when the function is spilled, and a held evicted function
follows the changes that the function manager makes to the stored record of the function.
"""

from __future__ import annotations

import os
import unittest

import angr
from angr.knowledge_plugins.functions.function_manager import SpillingFunctionDict
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestFunctionCoreSpilling(unittest.TestCase):
    def setUp(self):
        self.proj = angr.Project(
            os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False, cache_limits={"functions": 8}
        )
        self.proj.analyses.CFGFast(normalize=True)
        self.fm = self.proj.kb.functions
        func_map = self.fm._function_map
        assert isinstance(func_map, SpillingFunctionDict)
        self.func_map = func_map

    def test_setting_core_fields_marks_the_function_dirty(self):
        addr = self.fm["main"].addr
        new_values = {"normalized": False, "is_default_name": True, "binary_name": "renamed", "ran_cca": True}
        for name, value in new_values.items():
            self.func_map.evict_all_cached()
            main = self.fm.get_by_addr(addr)
            assert not main.dirty
            setattr(main, name, getattr(main, name))
            assert not main.dirty
            setattr(main, name, value)
            assert main.dirty
            del main

        self.func_map.evict_all_cached()
        main = self.fm.get_by_addr(addr)
        for name, value in new_values.items():
            assert getattr(main, name) == value

    def test_mark_alignments_updates_a_held_evicted_function(self):
        main = self.fm["main"]
        addr = main.addr
        self.func_map.evict_all_cached()
        assert main.evicted and not main.is_alignment

        self.fm.mark_alignments([addr])
        assert main.is_alignment and self.fm.get_by_addr(addr) is main
        assert self.fm.is_alignment_cached(addr)

        del main
        self.func_map.evict_all_cached()
        assert self.fm.get_by_addr(addr).is_alignment

    def test_mark_alignments_updates_a_spilled_function(self):
        addr = self.fm["main"].addr
        self.func_map.evict_all_cached()
        self.fm.mark_alignments([addr])
        assert not self.func_map.is_cached(addr)
        assert self.fm.is_alignment_cached(addr)
        assert self.fm.get_by_addr(addr).is_alignment


if __name__ == "__main__":
    unittest.main()
