#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")


def _decompile(binary: str, func_addr: int, window: int) -> str:
    proj, cfg = load_project_with_scoped_cfg(
        os.path.join(test_location, binary), func_addr, window=window, expand_call_tree=False
    )
    dec = proj.analyses.Decompiler(cfg.functions[func_addr], cfg=cfg, fail_fast=True)
    assert not dec.structuring_failures
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


class TestPhoenixSwitchDispatch(unittest.TestCase):
    def test_every_branch_of_a_case_goes_back_to_the_switch_head(self):
        # The code of case 37 ends with `cmp r0, 0x25; bne loop_head`, so the case must not run into the default case
        binary = os.path.join("armel", "decbench_cleanflight_DALRCF405_O0_stripped.elf")
        text = _decompile(binary, 0x800E5A1, 0x400)
        assert re.search(r"a1\(a0, 37\);\s*\w+ \+= 1;\s*continue;\s*\}\s*\}\s*continue;\s*default:", text)


if __name__ == "__main__":
    unittest.main()
