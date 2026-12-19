#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.knowledge_plugins.functions.function_manager import FunctionManager, SpillingFunctionDict
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


def _expected(fm: FunctionManager) -> dict[int, tuple[int, int]]:
    return {addr: (func.size, func.cyclomatic_complexity) for addr, func in fm.items()}


def _cached(fm: FunctionManager) -> dict[int, tuple[int | None, int | None]]:
    return {addr: (fm.get_func_size(addr), fm.get_func_cyclomatic_complexity(addr)) for addr in fm}


def _forbid_loads(fm: FunctionManager) -> None:
    function_map = fm._function_map
    assert isinstance(function_map, SpillingFunctionDict)
    assert fm.spilled_function_count > 0

    def no_load(*args, **kwargs):
        raise AssertionError("a function was loaded")

    function_map._load_from_lmdb = no_load  # type: ignore[method-assign]


class TestFunctionSizeCache(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin_path = os.path.join(test_location, "x86_64", "fauxware")

    def _project(self, normalize: bool) -> angr.Project:
        proj = angr.Project(self.bin_path, auto_load_libs=False)
        proj.analyses.CFGFast(normalize=normalize)
        return proj

    def test_spilled_functions(self):
        fm = self._project(True).kb.functions
        expected = _expected(fm)
        assert len({size for size, _ in expected.values()}) > 5
        assert _cached(fm) == expected
        fm.cache_limit = 2
        _forbid_loads(fm)
        assert _cached(fm) == expected
        assert fm.get_func_size(0x12345) is None
        assert fm.get_func_cyclomatic_complexity(0x12345) is None

    def test_spilled_functions_without_cached_sizes(self):
        fm = self._project(True).kb.functions
        expected = _expected(fm)
        fm.cache_limit = 2
        for addr in fm:
            fm._index.discard_size_info(addr)
        # the sizes come from the stored graphs
        _forbid_loads(fm)
        assert _cached(fm) == expected


if __name__ == "__main__":
    unittest.main()
