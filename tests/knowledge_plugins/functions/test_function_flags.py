#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import pickle
import tempfile
import unittest
from unittest import mock

import angr
from angr.angrdb import AngrDB
from angr.knowledge_plugins.functions.function_index import (
    FLAG_ALIGNMENT,
    FLAG_SIMPROCEDURE,
    FLAG_SYSCALL,
    PyFunctionIndex,
)
from angr.knowledge_plugins.functions.function_manager import FunctionManager, SpillingFunctionDict
from angr.knowledge_plugins.functions.recovery import RecoveryFunctionManager
from angr.rustylib.function_core import FunctionIndex
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")

ALIGNMENT, SYSCALL, SIMPROCEDURE, PLAIN = 0x500000, 0x500010, 0x500020, 0x500030


def _flags(fm: FunctionManager, addr: int) -> tuple[bool, bool, bool]:
    return fm.is_syscall_cached(addr), fm.is_simprocedure_cached(addr), fm.is_alignment_cached(addr)


def _expected(fm: FunctionManager) -> dict[int, tuple[bool, bool, bool]]:
    return {addr: (f.is_syscall, f.is_simprocedure, f.is_alignment) for addr, f in fm.items()}


class TestFunctionFlags(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin_path = os.path.join(test_location, "x86_64", "fauxware")

    def _project(self) -> angr.Project:
        proj = angr.Project(self.bin_path, auto_load_libs=False)
        fm = proj.kb.functions
        fm.function(addr=ALIGNMENT, create=True).is_alignment = True
        fm.function(addr=SYSCALL, create=True).is_syscall = True
        fm.function(addr=SIMPROCEDURE, create=True).is_simprocedure = True
        fm.function(addr=PLAIN, create=True)
        return proj

    def _assert_no_loads(self, fm: FunctionManager):
        function_map = fm._function_map
        assert isinstance(function_map, SpillingFunctionDict)

        def no_load(*args, **kwargs):
            raise AssertionError("a function was loaded")

        function_map._load_from_lmdb = no_load  # type: ignore[method-assign]

    def test_index_flags(self):
        for index in (FunctionIndex(), PyFunctionIndex()):
            assert index.flags(1) is None
            index.set_flag(1, FLAG_ALIGNMENT, True)
            assert index.flags(1) is None
            index.function_added(1, None, 0, None, "f", FLAG_SYSCALL)
            assert index.flags(1) == FLAG_SYSCALL
            index.set_flag(1, FLAG_ALIGNMENT, True)
            index.set_flag(1, FLAG_SYSCALL, False)
            assert index.flags(1) == FLAG_ALIGNMENT
            assert index.copy().flags(1) == FLAG_ALIGNMENT
            index.set_flags(1, FLAG_SIMPROCEDURE)
            assert index.flags(1) == FLAG_SIMPROCEDURE
            index.function_removed(1, [])
            assert index.flags(1) is None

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

    def test_copied_function(self):
        fm = self._project().kb.functions
        copied = fm[ALIGNMENT].copy()
        del fm[ALIGNMENT]
        fm[ALIGNMENT] = copied
        assert _flags(fm, ALIGNMENT) == (False, False, True)

    def test_spilled_functions_are_not_loaded(self):
        proj = self._project()
        proj.analyses.CFGFast(normalize=True)
        fm = proj.kb.functions
        expected = _expected(fm)
        fm.cache_limit = 2
        assert fm.spilled_function_count > 0
        self._assert_no_loads(fm)
        assert {addr: _flags(fm, addr) for addr in expected} == expected

    def test_flags_recovered_when_missing(self):
        fm = self._project().kb.functions
        fm._index.clear_caches()
        assert fm._index.flags(ALIGNMENT) is None
        assert _flags(fm, ALIGNMENT) == (False, False, True)
        assert fm._index.flags(ALIGNMENT) == FLAG_ALIGNMENT

    def test_pickle(self):
        proj = self._project()
        fm = pickle.loads(pickle.dumps(proj.kb.functions))
        fm.set_kb(proj.kb)
        assert fm._index.flags(ALIGNMENT) == FLAG_ALIGNMENT
        assert fm._index.flags(SYSCALL) == FLAG_SYSCALL
        assert fm._index.flags(SIMPROCEDURE) == FLAG_SIMPROCEDURE
        assert fm._index.flags(PLAIN) == 0

    def test_angrdb(self):
        proj = self._project()
        expected = _expected(proj.kb.functions)
        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "fauxware.adb")
            AngrDB(proj, nullpool=True).dump(db_file)
            # a small cache limit makes AngrDB import the functions as spilled functions
            with mock.patch.object(angr.Project, "get_function_cache_limit", return_value=2):
                fm = AngrDB(nullpool=True).load(db_file).kb.functions
        assert fm.spilled_function_count > 0
        self._assert_no_loads(fm)
        assert {addr: _flags(fm, addr) for addr in expected} == expected

    def test_recovery_manager(self):
        proj = angr.Project(self.bin_path, auto_load_libs=False)
        fm = RecoveryFunctionManager(proj.kb)
        func = fm.function(addr=ALIGNMENT, create=True)
        assert func is not None
        assert _flags(fm, ALIGNMENT) == (False, False, False)
        func.is_alignment = True
        assert _flags(fm, ALIGNMENT) == (False, False, True)
        assert _flags(fm, PLAIN) == (False, False, False)


if __name__ == "__main__":
    unittest.main()
