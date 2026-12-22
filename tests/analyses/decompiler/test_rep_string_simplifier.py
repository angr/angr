#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests", "x86_64")


def _decompile(binary: str, addr: int, **kwargs) -> str:
    proj, cfg = load_project_with_scoped_cfg(os.path.join(test_location, binary), addr, **kwargs)
    dec = proj.analyses.Decompiler(cfg.functions[addr], cfg=cfg.model, fail_fast=True)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


class TestRepStringSimplifier(unittest.TestCase):
    def test_rep_movs_with_constant_count(self):
        # usage() in gnutls-cli (-O2) copies its help text to the stack with `mov ecx, 748; rep movsq`
        text = _decompile(os.path.join("decompiler", "decbench_gnutls_cli_O2_noinline"), 0x414840)
        assert re.search(r'memcpy\(\w+, "gnutls-cli - GnuTLS client\\nUsage: .*", 5984\);', text)
        assert "for (" not in text and "while" not in text and "goto" not in text


if __name__ == "__main__":
    unittest.main()
