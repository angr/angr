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

    def test_tags_of_a_loaded_function_survive_spilling(self):
        proj, addr = self._project()
        fm = proj.kb.functions
        fm.cache_limit = 1
        # the function is clean after it is loaded
        fm[addr].tags = ("HAS_BITSHIFTS",)
        other = next(a for a in fm if a != addr)
        assert fm[other] is not None
        assert addr in fm._function_map._spilled_keys
        assert fm[addr].tags == ("HAS_BITSHIFTS",)

    def test_manager_tags(self):
        proj, addr = self._project()
        fm = proj.kb.functions
        other = next(a for a in fm if a != addr)
        assert fm.get_func_tags(addr) == TAGS
        assert fm.get_func_tags(other) == ()
        assert fm.copy().get_func_tags(addr) == TAGS
        fm[addr].tags = ()
        assert addr not in fm._func_tags
        fm[addr].tags = TAGS
        del fm[addr]
        assert fm.get_func_tags(addr) == ()

    def test_pickle(self):
        proj, addr = self._project()
        func = pickle.loads(pickle.dumps(proj.kb.functions[addr]))
        assert func.tags == TAGS
        fm = pickle.loads(pickle.dumps(proj.kb.functions))
        fm.set_kb(proj.kb)
        assert fm.get_func_tags(addr) == TAGS
        assert fm[addr].tags == TAGS

    def test_old_pickle_state(self):
        proj, addr = self._project()
        func = proj.kb.functions[addr]
        state = func.__getstate__()
        del state["_tags"]
        state["tags"] = TAGS
        restored = func.__class__.__new__(func.__class__)
        restored.__setstate__(state)
        assert restored.tags == TAGS

    def test_angrdb(self):
        proj, addr = self._project()
        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "fauxware.adb")
            AngrDB(proj, nullpool=True).dump(db_file)
            assert AngrDB(nullpool=True).load(db_file).kb.functions[addr].tags == TAGS
            # a small cache limit makes AngrDB import the functions as spilled functions
            with mock.patch.object(angr.Project, "get_function_cache_limit", return_value=2):
                fm = AngrDB(nullpool=True).load(db_file).kb.functions
        assert fm.spilled_function_count > 0
        assert fm.get_func_tags(addr) == TAGS
        assert fm[addr].tags == TAGS


if __name__ == "__main__":
    unittest.main()
