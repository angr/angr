#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests", "x86_64")


def _decompile(binary: str, addr: int, **kwargs) -> str:
    proj, cfg = load_project_with_scoped_cfg(os.path.join(test_location, binary), addr, **kwargs)
    dec = proj.analyses.Decompiler(cfg.functions[addr], cfg=cfg.model, fail_fast=True)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


class TestKnownPatternsPutcUnlocked(unittest.TestCase):
    def test_putc_unlocked(self):
        # print_element in uname (coreutils, -O2): if (printed) putchar(' '); glibc expands the call into a test of
        # the write pointer of stdout, a store, and a call to __overflow
        text = _decompile(os.path.join("decbench", "coreutils_uname_O2_stripped"), 0x402AB0)
        assert "if (g_40b0c9)\n        putc_unlocked(32, stdout);" in text
        assert "__overflow" not in text


if __name__ == "__main__":
    unittest.main()
