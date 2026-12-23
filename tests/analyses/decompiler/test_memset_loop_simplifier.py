#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import re
import unittest

import angr
from tests.common import bin_location, load_project_with_scoped_cfg


def _decompile(code: str) -> str:
    proj = angr.load_shellcode(bytes.fromhex(code), "AMD64", load_address=0x400000)
    cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000])
    dec = proj.analyses.Decompiler(cfg.kb.functions[0x400000], cfg=cfg.model)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


# xor eax, eax; L: mov edx, eax; add eax, 1; mov byte ptr [rdi+rdx], 0; cmp eax, esi; jb L; xor eax, eax; ret
BYTE_FILL_LOOP = "31c089c283c001c604170039f072f331c0c3"


class TestMemsetLoopSimplifier(unittest.TestCase):
    def test_byte_fill_loops_after_zero_count_tests(self):
        # cmp() in cmp (diffutils, -O2) pads both buffers to a word boundary with inlined memset calls of at most
        # seven bytes: `test eax, eax; je` and then `mov byte ptr [rdi+rdx], 0; cmp eax, esi; jb`
        bin_path = os.path.join(bin_location, "tests", "x86_64", "decbench", "diffutils_cmp_O2_noinline_stripped")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x4035E0, call_tree_depth=1)
        dec = proj.analyses.Decompiler(cfg.functions[0x4035E0], cfg=cfg.model, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        fills = re.findall(r"\n\s+memset\(&(\w+)\[\w+ \+ 1\], 0, \(unsigned int\)~\w+ & 7\);", text)
        # The code reads the pointer to the second buffer once, before calls that may write `g_40d0e8`
        assert len(fills) == 2 and re.findall(rf"\n\s+{fills[1]} = (.*);", text) == ["g_40d0e8"]
        # the two calls follow each other: the zero-count tests are gone
        assert re.search(r"memset\([^\n]*\n\s+memset\(", text)
        assert re.search(r"\] = 0;\n\s+\}", text) is None

    def test_byte_fill_loop_without_zero_count_test(self):
        # the loop stores one byte when the count is zero
        text = _decompile(BYTE_FILL_LOOP)
        assert "memset" not in text
        assert "while" in text


if __name__ == "__main__":
    unittest.main()
