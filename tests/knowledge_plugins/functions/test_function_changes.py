#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
"""The opt-in function-address change log of FunctionManager."""

from __future__ import annotations

import os
import unittest

import angr
from tests.common import bin_location

FAUXWARE = os.path.join(bin_location, "tests", "x86_64", "fauxware")


class TestFunctionManagerChanges(unittest.TestCase):
    def test_function_manager(self):
        proj = angr.Project(FAUXWARE, auto_load_libs=False)
        for cache_limit in (None, 2):
            with self.subTest(cache_limit=cache_limit):
                kb = angr.KnowledgeBase(proj)
                fm = kb.functions
                if cache_limit is not None:
                    fm.cache_limit = cache_limit
                fm.function(addr=0x400580, create=True)
                c = fm.changes_cursor()
                for addr in (0x400600, 0x400640, 0x400680, 0x4006C0):
                    fm.function(addr=addr, create=True)
                del fm[0x400580]
                del fm[0x400640]
                changes = fm.changes_since(c)
                assert changes is not None
                added, removed, c2 = changes
                assert (added, removed) == ([0x400600, 0x400680, 0x4006C0], [0x400580])
                assert fm.changes_since(c2) == ([], [], c2)
                assert fm.copy().changes_since(c2) is None
                fm.clear()
                assert fm.changes_since(c2) is None


if __name__ == "__main__":
    unittest.main()
