#!/usr/bin/env python3
from __future__ import annotations

import gc
import os
import unittest

import angr
from angr.utils.garbage_collection import YOUNG_GENERATION_THRESHOLD, large_young_generation
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


# pylint: disable=missing-class-docstring,disable=no-self-use
class TestLargeYoungGeneration(unittest.TestCase):
    def setUp(self):
        self._thresholds = gc.get_threshold()
        self._enabled = gc.isenabled()
        gc.set_threshold(2000, 10, 10)

    def tearDown(self):
        gc.set_threshold(*self._thresholds)
        if self._enabled:
            gc.enable()

    def test_raise_and_restore(self):
        with large_young_generation():
            assert gc.get_threshold() == (YOUNG_GENERATION_THRESHOLD, 10, 10)
        assert gc.get_threshold() == (2000, 10, 10)

    def test_nested(self):
        with large_young_generation():
            with large_young_generation():
                assert gc.get_threshold()[0] == YOUNG_GENERATION_THRESHOLD
            assert gc.get_threshold()[0] == YOUNG_GENERATION_THRESHOLD
        assert gc.get_threshold() == (2000, 10, 10)

    def test_decompiler(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        seen = []
        dec = proj.analyses.Decompiler(
            proj.kb.functions["authenticate"],
            cfg=cfg.model,
            progress_callback=lambda *_args, **_kwargs: seen.append(gc.get_threshold()[0]),  # pyright: ignore[reportCallIssue]
        )
        assert dec.codegen is not None and dec.codegen.text
        assert seen and all(t == YOUNG_GENERATION_THRESHOLD for t in seen)
        assert gc.get_threshold() == (2000, 10, 10)


if __name__ == "__main__":
    unittest.main()
