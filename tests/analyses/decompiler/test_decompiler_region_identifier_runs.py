#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import os
import unittest
from unittest import mock

from angr.analyses.decompiler.decompiler import Decompiler
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")


class TestDecompilerRegionIdentifierRuns(unittest.TestCase):
    """
    The decompiler structures the regions that it recovered last. It does not recover regions again when no
    optimization pass changes the graph after the last region recovery.
    """

    def test_region_identifier_runs_once(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x400664)
        func = cfg.kb.functions["authenticate"]

        with mock.patch.object(
            Decompiler, "_recover_regions", autospec=True, side_effect=Decompiler._recover_regions
        ) as m:
            dec = proj.analyses.Decompiler(func, cfg=cfg.model)

        assert m.call_count == 1
        assert m.call_args.kwargs["update_graph"] is False
        assert dec.clinic is not None
        # the regions are made of the blocks of the graph that the decompiler continues with
        assert dec.region_identifier.graph_copy is dec.clinic.graph
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "strcmp" in dec.codegen.text


if __name__ == "__main__":
    unittest.main()
