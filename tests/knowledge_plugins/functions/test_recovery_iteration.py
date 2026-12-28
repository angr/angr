#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.knowledge_plugins.functions.recovery import RecoveryFunctionManager
from tests.common import bin_location

FIRST, SECOND, THIRD = 0x400000, 0x400100, 0x400200


class TestRecoveryFunctionManagerIteration(unittest.TestCase):
    """
    Iterating over a RecoveryFunctionManager does not create functions.
    """

    def setUp(self):
        proj = angr.Project(os.path.join(bin_location, "tests", "x86_64", "fauxware"), auto_load_libs=False)
        self.fm = RecoveryFunctionManager(proj.kb)
        for addr in (FIRST, SECOND, THIRD):
            self.fm.function(addr=addr, create=True)

    def test_functions_removed_during_an_iteration_stay_removed(self):
        fm = self.fm
        iterators = (fm.values(), fm.items(), fm._function_map.values(), fm._function_map.items())
        firsts = [next(it) for it in iterators]
        del fm[SECOND]
        rests = [list(it) for it in iterators]

        assert not fm.contains_addr(SECOND)
        assert list(fm) == [FIRST, THIRD]
        assert firsts[0] is fm.get_by_addr(FIRST)
        assert rests[0] == [fm.get_by_addr(THIRD)]
        assert rests[1] == [(THIRD, fm.get_by_addr(THIRD))]
        assert rests[2] == rests[0]
        assert rests[3] == rests[1]


if __name__ == "__main__":
    unittest.main()
