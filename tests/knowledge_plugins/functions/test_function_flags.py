#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import tempfile
import unittest

import angr
from angr.angrdb import AngrDB
from angr.knowledge_plugins.functions.function_manager import FunctionManager, SpillingFunctionDict
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")

ALIGNMENT, SYSCALL, SIMPROCEDURE, PLAIN = 0x500000, 0x500010, 0x500020, 0x500030


def _flags(fm: FunctionManager, addr: int) -> tuple[bool, bool, bool]:
    return fm.is_syscall_cached(addr), fm.is_simprocedure_cached(addr), fm.is_alignment_cached(addr)


class TestFunctionFlags(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin_path = os.path.join(test_location, "x86_64", "fauxware")

    def _project(self) -> angr.Project:
        proj = angr.Project(self.bin_path, auto_load_libs=False)
        fm = proj.kb.functions
        for addr in (ALIGNMENT, SYSCALL, SIMPROCEDURE, PLAIN):
            fm.function(addr=addr, create=True)
        fm.get_by_addr(ALIGNMENT).is_alignment = True
        fm.get_by_addr(SYSCALL).is_syscall = True
        fm.get_by_addr(SIMPROCEDURE).is_simprocedure = True
        return proj

    def _assert_no_loads(self, fm: FunctionManager):
        function_map = fm._function_map
        assert isinstance(function_map, SpillingFunctionDict)

        def no_load(*args, **kwargs):
            raise AssertionError("a function was loaded")

        function_map._load_from_lmdb = no_load  # type: ignore[method-assign]

    def test_setters_update_flags(self):
        fm = self._project().kb.functions
        assert _flags(fm, ALIGNMENT) == (False, False, True)
        assert _flags(fm, SYSCALL) == (True, False, False)
        assert _flags(fm, SIMPROCEDURE) == (False, True, False)
        assert _flags(fm, PLAIN) == (False, False, False)

        fm[ALIGNMENT].is_alignment = False
        fm[PLAIN].is_alignment = True
        assert _flags(fm, ALIGNMENT) == (False, False, False)
        assert _flags(fm, PLAIN) == (False, False, True)

        del fm[PLAIN]
        assert fm._index.flags(PLAIN) is None
        assert _flags(fm, PLAIN) == (False, False, False)
        assert _flags(fm, 0x12345) == (False, False, False)

    def test_demangled_name_without_loading(self):
        proj = self._project()
        fm = proj.kb.functions
        mangled = "_ZN3foo3barEv"
        fm[PLAIN].name = mangled
        assert fm[PLAIN].demangled_name == "foo::bar()"
        fm[ALIGNMENT].name = "plain_name"
        fm.cache_limit = 1
        assert fm.spilled_function_count > 0
        self._assert_no_loads(fm)
        assert fm.get_func_demangled_name(PLAIN) == "foo::bar()"
        assert fm.get_func_demangled_name(ALIGNMENT) == "plain_name"
        assert fm.get_func_demangled_name(0x12345) is None

    def test_mark_alignments_of_spilled_function(self):
        proj = angr.Project(self.bin_path, auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        fm = proj.kb.functions
        main = fm["main"].addr
        authenticate = fm["authenticate"].addr
        expected = fm[main].serialize_to_cmessage()
        assert not expected.alignment
        expected.alignment = True

        fm.cache_limit = 2
        function_map = fm._function_map
        assert isinstance(function_map, SpillingFunctionDict)
        function_map.evict_all_cached()
        _ = fm[authenticate]
        fm.mark_alignments([main, authenticate])
        # the spilled function is updated in LMDB
        assert not function_map.is_cached(main)
        assert fm.is_alignment_cached(main)
        assert fm[authenticate].is_alignment
        # the stored function is what angr serializes for the function with the flag set
        assert function_map._funcsdb is not None
        with function_map.rtdb.begin_txn(function_map._funcsdb) as txn:
            stored = txn.get(str(main).encode("utf-8"))
        assert stored == expected.SerializeToString()
        func = fm[main]
        assert func.is_alignment
        assert not func.dirty
        assert func.serialize() == stored

    def test_plt_flag_agrees_with_functions(self):
        proj = angr.Project(self.bin_path, auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        fm = proj.kb.functions
        plt_addrs = {addr for addr, func in fm.items() if func.is_plt}
        assert plt_addrs
        assert all(fm.is_plt_cached(addr) == (addr in plt_addrs) for addr in fm)

        # a function that CFG recovery marks as a PLT function is not a PLT stub of the loader
        main = fm["main"].addr
        fm[main].is_plt = True
        assert fm.is_plt_cached(main)
        assert not fm.is_plt_stub_addr(main)

        fm.cache_limit = 1
        function_map = fm._function_map
        assert isinstance(function_map, SpillingFunctionDict)
        function_map.evict_all_cached()
        self._assert_no_loads(fm)
        assert {addr for addr in fm if fm.is_plt_cached(addr)} == plt_addrs | {main}
        assert not fm.is_plt_cached(0x12345)

    def test_plt_flag_of_functions_that_cfg_recovery_marks(self):
        bin_path = os.path.join(test_location, "x86_64", "windows", "control_flow_guard_test.exe")
        proj = angr.Project(bin_path, auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        fm = proj.kb.functions
        plt_addrs = {addr for addr, func in fm.items() if func.is_plt}
        # the loader does not list PLT stubs for a PE file
        assert plt_addrs
        assert not any(fm.is_plt_stub_addr(addr) for addr in plt_addrs)
        assert {addr for addr in fm if fm.is_plt_cached(addr)} == plt_addrs

    def test_plt_flag_after_loading_angrdb(self):
        proj = angr.Project(self.bin_path, auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        fm = proj.kb.functions
        main = fm["main"].addr
        fm[main].is_plt = True
        expected = {addr for addr, func in fm.items() if func.is_plt}

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "fauxware.adb")
            AngrDB(proj).dump(db_path)
            loaded = AngrDB().load(db_path).kb.functions
            assert {addr for addr in loaded if loaded.is_plt_cached(addr)} == expected


if __name__ == "__main__":
    unittest.main()
