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


if __name__ == "__main__":
    unittest.main()
