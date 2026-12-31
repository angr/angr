#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
"""CFGFast's Rust scan under angr-management's call: low_priority=True and a progress callback."""

from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import unittest
from unittest import mock

import angr
from angr.analyses.cfg import cfg_fast
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestCFGFastLowPriorityCFB(unittest.TestCase):
    def _project(self, binary: str):
        return angr.Project(os.path.join(test_location, binary), auto_load_libs=False)

    def test_abort_from_progress_callback(self):
        proj = self._project("x86_64/fauxware")
        full = proj.analyses.CFGFast(normalize=True).model.graph.number_of_nodes()

        proj = self._project("x86_64/fauxware")

        def progress(percentage, text=None, cfg=None):
            if cfg is not None:
                cfg.abort()

        # notify on every job so that the abort lands in the middle of the Rust scan
        with mock.patch.object(cfg_fast, "PROGRESS_NOTIFY_INTERVAL", 0):
            cfg = proj.analyses.CFGFast(normalize=True, low_priority=True, progress_callback=progress)
        assert cfg._block_scan_stats["rust"] > 0
        assert 0 < cfg.model.graph.number_of_nodes() < full

    def test_traversal_progress_is_throttled(self):
        proj = self._project("x86_64/fauxware")
        percentages = []

        def progress(percentage, text=None, cfg=None):
            percentages.append(percentage)

        make_functions = cfg_fast.CFGFast._make_functions_in_rust
        with (
            mock.patch.object(cfg_fast.CFGFast, "_TRAVERSAL_PROGRESS_STARTS", 8),
            mock.patch.object(
                cfg_fast.CFGFast, "_make_functions_in_rust", autospec=True, side_effect=make_functions
            ) as spy,
        ):
            cfg = proj.analyses.CFGFast(normalize=True, low_priority=True, progress_callback=progress)
        spy.assert_called_once()
        traversal = [p for p in percentages if 50.0 <= p < 99.9]
        assert traversal == sorted(traversal)
        assert traversal[0] == 50.0
        # A timed report of another pass repeats the last percentage
        assert 2 < len(set(traversal)) <= len(cfg.kb.functions) // 8 + 2


if __name__ == "__main__":
    unittest.main()
