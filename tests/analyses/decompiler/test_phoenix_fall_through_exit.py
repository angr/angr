#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import angr
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestPhoenixFallThroughExit(unittest.TestCase):
    def test_loop_exit_through_the_end_of_an_if_then(self):
        # the option loop of head: when getopt_long() returns -1, head sets print_headers under a condition, and leaves
        # the loop in either case. The path that skips the assignment has no jump, and we used to lose this exit.
        proj = angr.Project(os.path.join(test_location, "x86_64", "decompiler", "head.o"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        dec = proj.analyses.Decompiler(proj.kb.functions["main"], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text

        m = re.search(
            r"while \(1\)\s*\{\s*(v\d+) = getopt_long\([^;]*;\s*(?:v\d+ = v\d+;\s*)?"
            r"if \(\(unsigned int\)\1 == 0xffffffff\)\s*\{\s*"
            r"if \([^;]*\)\s*print_headers = 1;\s*break;\s*\}",
            text,
        )
        assert m is not None, text


if __name__ == "__main__":
    unittest.main()
