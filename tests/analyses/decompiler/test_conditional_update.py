#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests", "armel")


class TestConditionalUpdateUnfolder(unittest.TestCase):
    def test_unrelated_arms_stay_a_ternary(self):
        # nxsched_set_scheduler in NuttX: bic r3, #24; itte ne; orrne r3, #8; ...; str r3, [r4, #68]
        # only one arm of `*p = c ? *p & m | 8 : *p & m` is a compound update of *p
        proj, cfg = load_project_with_scoped_cfg(
            os.path.join(test_location, "nuttx_cortexm_stripped"), 0x8003A59, window=0x100, call_tree_depth=1
        )
        dec = proj.analyses.Decompiler(cfg.functions[0x8003A59], cfg=cfg, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert re.search(r"(\S+) = \(a1 != 1 \? \1 & 0xffffffe7 \| 8 : \1 & 0xffffffe7\);", text) is not None


if __name__ == "__main__":
    unittest.main()
