#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
"""Project.loader_snapshot(): one LoaderSnapshot per loader state, shared by CFGModel's data-reference tidying."""

from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.cfg"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestLoaderSnapshotCache(unittest.TestCase):
    def _project(self):
        return angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)

    def test_rebuilt_on_new_backer(self):
        proj = self._project()
        snap = proj.loader_snapshot()
        addr = (proj.loader.max_addr + 0x10000) & ~0xFFF
        proj.loader.memory.add_backer(addr, bytearray(0x100))
        new = proj.loader_snapshot()
        assert new is not snap
        assert new.load_byte(addr) == 0


if __name__ == "__main__":
    unittest.main()
