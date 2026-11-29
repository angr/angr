#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import tempfile
import unittest
from unittest import mock

import angr
from angr.angrdb import AngrDB
from angr.knowledge_plugins.functions.function_manager import FunctionManager, SpillingFunctionDict
from angr.knowledge_plugins.functions.recovery import RecoveryFunctionManager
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

    def test_normalization(self):
        fm = self._project(False).kb.functions
        fm.cache_limit = 2
        before = _cached(fm)
        assert before == _expected(fm)
        for addr in list(fm):
            func = fm[addr]
            if not func.is_simprocedure and not func.is_plt:
                func.normalize()
        expected = _expected(fm)
        assert expected != before
        assert _cached(fm) == expected

    def test_mutation_of_a_loaded_function(self):
        fm = self._project(True).kb.functions
        fm.cache_limit = 2
        addr = fm["main"].addr
        others = [a for a in fm if a != addr][:4]
        size = fm.get_func_size(addr)
        assert size is not None
        func = fm[addr]
        block = next(iter(func.blocks))
        func._graph.set_block_size(block.addr, block.size + 1)
        func.mark_dirty()
        assert fm.get_func_size(addr) == size + 1
        assert func.cyclomatic_complexity == fm.get_func_cyclomatic_complexity(addr)
        del func, block
        for other in others:
            assert fm[other] is not None
        assert addr in fm._function_map._spilled_keys
        assert fm.get_func_size(addr) == size + 1
        assert fm[addr].size == size + 1

    def test_removed_function(self):
        fm = self._project(True).kb.functions
        fm.cache_limit = 2
        addr = next(iter(fm._function_map._spilled_keys))
        assert fm._index.size_info(addr) is not None
        del fm[addr]
        assert fm._index.size_info(addr) is None
        assert fm.get_func_size(addr) is None

    def test_size_recovered_when_missing(self):
        fm = self._project(True).kb.functions
        expected = _expected(fm)
        fm.cache_limit = 2
        addr = next(iter(fm._function_map._spilled_keys))
        fm._index.discard_size_info(addr)
        assert (fm.get_func_size(addr), fm.get_func_cyclomatic_complexity(addr)) == expected[addr]
        assert fm._index.size_info(addr) == expected[addr]

    def test_angrdb(self):
        proj = self._project(True)
        expected = _expected(proj.kb.functions)
        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "fauxware.adb")
            AngrDB(proj, nullpool=True).dump(db_file)
            assert _cached(AngrDB(nullpool=True).load(db_file).kb.functions) == expected
            # a small cache limit makes AngrDB import the functions as spilled functions
            with mock.patch.object(angr.Project, "get_function_cache_limit", return_value=2):
                fm = AngrDB(nullpool=True).load(db_file).kb.functions
        _forbid_loads(fm)
        assert _cached(fm) == expected

    def test_recovery_manager(self):
        proj = angr.Project(self.bin_path, auto_load_libs=False)
        fm = RecoveryFunctionManager(proj.kb)
        func = fm.function(addr=0x400580, create=True)
        assert func is not None
        fm._add_node(0x400580, proj.factory.snippet(0x400580, size=4))
        assert fm.get_func_size(0x400580) == func.size == 4
        assert fm.get_func_cyclomatic_complexity(0x400580) == func.cyclomatic_complexity
        assert fm.get_func_size(0x12345) is None


if __name__ == "__main__":
    unittest.main()
