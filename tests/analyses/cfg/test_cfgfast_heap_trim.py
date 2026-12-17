#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import unittest
from unittest import mock

import angr
from angr.analyses.cfg.cfg_fast import CFGFast
from tests.common import bin_location

FAUXWARE = os.path.join(bin_location, "tests", "x86_64", "fauxware")


class TestCFGFastHeapTrim(unittest.TestCase):
    def test_class_attribute_switches_the_trim_off(self):
        proj = angr.Project(FAUXWARE, auto_load_libs=False)
        with (
            mock.patch("angr.analyses.cfg.cfg_fast.release_freed_heap") as trim,
            mock.patch.object(CFGFast, "_trim_heap_after_analysis", False),
        ):
            proj.analyses.CFGFast(normalize=True)
        trim.assert_not_called()


if __name__ == "__main__":
    unittest.main()
