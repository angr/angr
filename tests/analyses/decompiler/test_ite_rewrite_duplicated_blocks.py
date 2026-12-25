#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest
from collections import Counter

import angr
from tests.common import bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestIteRewriteDuplicatedBlocks(unittest.TestCase):
    def test_default_case_with_cmov_shared_with_null_check(self):
        bin_path = os.path.join(test_location, "x86_64", "switch_default_case_cmov_shared")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()
        func = cfg.functions["clamp_kind"]

        dec = proj.analyses.Decompiler(func, cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # SwitchDefaultCaseDuplicator copies the default-case block, and each copy becomes its own diamond
        assert dec.clinic is not None and dec.clinic.cc_graph is not None
        block_ids = Counter((block.addr, block.idx) for block in dec.clinic.cc_graph)
        assert [block_id for block_id, count in block_ids.items() if count > 1] == []

        text = dec.codegen.text
        assert "default:" in text
        # the null check and the default case each select the limit
        assert text.count("0x7fffffffffffffff") == 2


if __name__ == "__main__":
    unittest.main()
