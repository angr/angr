#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
"""
The function manager returns editable functions. An evicted function that is still referenced remains the function
of its address, and no change to the function is lost. Read-only copies and meta-only copies cannot be modified.
"""

from __future__ import annotations

import os
import threading
import unittest
from unittest import mock

import angr
from angr.errors import AngrMetaOnlyFunctionError, AngrReadOnlyFunctionError
from angr.knowledge_plugins.functions.function import Function
from angr.knowledge_plugins.functions.function_manager import SpillingFunctionDict
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestEditableAndReadOnlyFunctions(unittest.TestCase):
    def setUp(self):
        self.proj = angr.Project(
            os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False, cache_limits={"functions": 8}
        )
        self.proj.analyses.CFGFast(normalize=True)
        self.fm = self.proj.kb.functions
        func_map = self.fm._function_map
        assert isinstance(func_map, SpillingFunctionDict)
        self.func_map = func_map

    def _read_all_in_thread(self) -> None:
        def read():
            for func in self.fm.values():
                assert func.block_addrs_set is not None

        thread = threading.Thread(target=read)
        thread.start()
        thread.join()

    def test_held_function_survives_reads_of_another_thread(self):
        main = self.fm["main"]
        addr = main.addr
        self._read_all_in_thread()
        assert main.evicted and not self.func_map.is_cached(addr)
        assert self.fm["main"] is main
        assert not main.evicted

        main.info["note"] = "kept"
        del main
        self._read_all_in_thread()
        assert not self.func_map.is_cached(addr)
        assert self.fm.get_by_addr(addr).info["note"] == "kept"

    def test_modifying_an_evicted_function_puts_it_back(self):
        main = self.fm["main"]
        addr = main.addr
        self.func_map.evict_all_cached()
        assert main.evicted and not self.func_map.is_cached(addr)

        main.returning = False
        assert not main.evicted and self.func_map.is_cached(addr)
        assert self.fm.get_by_addr(addr) is main

        del main
        self.func_map.evict_all_cached()
        assert self.fm.get_by_addr(addr).returning is False

    def test_read_only_copies(self):
        main = self.fm["main"]
        addr = main.addr
        name = main.name
        blocks = set(main.block_addrs_set)
        del main
        self.func_map.evict_all_cached()

        # a meta-only copy does not load the function
        meta = self.fm.get_by_addr(addr, meta_only=True)
        assert meta.read_only and meta.meta_only and not self.func_map.is_cached(addr)
        with self.assertRaises(AngrMetaOnlyFunctionError):
            _ = meta.block_addrs_set

        # a read-only copy is a cache access
        copy = self.fm.get_by_addr(addr, read_only=True)
        assert copy.read_only and not copy.meta_only and self.func_map.is_cached(addr)
        assert copy.block_addrs_set == blocks
        main = self.fm.get_by_addr(addr)
        assert copy is not main and not main.read_only
        cached_meta = self.fm.get_by_addr(addr, meta_only=True)
        assert cached_meta.read_only and cached_meta.meta_only and cached_meta is not main

        for func in (meta, copy, cached_meta):
            with self.assertRaises(AngrReadOnlyFunctionError):
                func.name = "renamed"
            with self.assertRaises(AngrReadOnlyFunctionError):
                func.info["note"] = "x"
            with self.assertRaises(AngrReadOnlyFunctionError):
                func.ran_cca = not func.ran_cca
        assert self.fm.get_by_addr(addr).name == name
        assert next(iter(self.fm.get_by_name(name))) is main

        # the copies do not follow the function
        main.name = "renamed"
        assert copy.name == name and cached_meta.name == name
        assert self.fm.get_by_addr(addr, read_only=True).name == "renamed"

    def test_iteration_skips_removed_functions(self):
        addrs = list(self.fm)
        values = self.fm.values()
        first = next(values)
        assert first.addr == addrs[0]
        del self.fm[addrs[1]]
        assert [func.addr for func in values] == addrs[2:]

    def test_sp_delta_is_saved(self):
        main = self.fm["main"]
        addr = main.addr
        self.func_map.evict_all_cached()
        main.sp_delta = -8
        assert self.func_map.is_cached(addr)
        del main
        self.func_map.evict_all_cached()
        assert self.fm.get_by_addr(addr).sp_delta == -8
        with self.assertRaises(AngrReadOnlyFunctionError):
            self.fm.get_by_addr(addr, read_only=True).sp_delta = 0

    def test_function_that_fails_to_serialize_stays_cached(self):
        main = self.fm["main"]
        addr = main.addr
        main.info["note"] = "kept"
        serialize = Function.serialize_to_cmessage

        def failing(func: Function):
            if func.addr == addr:
                raise ValueError("unserializable")
            return serialize(func)

        with mock.patch.object(Function, "serialize_to_cmessage", failing), self.assertRaises(ValueError):
            self.func_map.evict_all_cached()
        assert self.func_map.is_cached(addr) and main.dirty and not main.evicted

        del main
        self.func_map.evict_all_cached()
        assert not self.func_map.is_cached(addr)
        assert self.fm.get_by_addr(addr).info["note"] == "kept"


if __name__ == "__main__":
    unittest.main()
